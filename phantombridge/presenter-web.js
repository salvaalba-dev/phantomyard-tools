'use strict';

const {spawn} = require('node:child_process');
const {resolve4} = require('node:dns/promises');
const http = require('node:http');
const net = require('node:net');
const os = require('node:os');

const HOST = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$/;
const reserved = new net.BlockList();
for (const [prefix, bits] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24],
  ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24],
  ['224.0.0.0', 3],
]) reserved.addSubnet(prefix, bits);

function publicHost(host) {
  return HOST.test(host) && !/\.(?:localhost|local|internal|test|invalid|example|onion|ts\.net)$/.test(host);
}

function publicWebUrl(value) {
  if (value.length > 2048) return null;
  try {
    const url = new URL(value);
    if (url.protocol === 'https:' && !url.port && !url.username && !url.password && publicHost(url.hostname)) {
      return url.href;
    }
  } catch {
    // Invalid input is rejected before a browser is started.
  }
  return null;
}

async function publicAddress(host, resolve = resolve4, local = new Set()) {
  if (!publicHost(host)) throw new Error('Public hostname required');
  const addresses = await resolve(host);
  if (!addresses.length || addresses.some(addr => !net.isIPv4(addr) || reserved.check(addr) || local.has(addr))) {
    throw new Error('Public IPv4 destinations required');
  }
  return addresses[0];
}

async function openProxy(blockedHost) {
  const local = new Set(Object.values(os.networkInterfaces()).flat().map(info => info.address));
  const sockets = new Set();
  const proxy = http.createServer({maxHeaderSize: 4096}, (req, res) => res.writeHead(403).end());
  function watch(socket) {
    sockets.add(socket);
    socket.setTimeout(15000, () => socket.destroy());
    socket.on('error', () => socket.destroy());
    socket.once('close', () => sockets.delete(socket));
  }
  proxy.on('connection', watch);
  proxy.on('connect', async (req, downstream, head) => {
    const host = /^([a-z0-9.-]+):443$/.exec(req.url)?.[1];
    if (!host || host === blockedHost) return downstream.destroy();
    try {
      const address = await publicAddress(host, resolve4, local);
      if (downstream.destroyed) return;
      const upstream = net.connect({host: address, port: 443, family: 4});
      watch(upstream);
      downstream.once('close', () => upstream.destroy());
      upstream.once('close', () => downstream.destroy());
      upstream.once('connect', () => {
        downstream.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head.length) upstream.write(head);
        downstream.pipe(upstream).pipe(downstream);
      });
    } catch {
      downstream.destroy();
    }
  });
  proxy.maxConnections = 32;
  await new Promise((resolve, reject) => {
    proxy.once('error', reject);
    proxy.listen(0, '127.0.0.1', resolve);
  });
  return {
    port: proxy.address().port,
    close() {
      for (const socket of sockets) socket.destroy();
      proxy.close();
    },
  };
}

function devTools(browser, signal) {
  const pending = new Map();
  let sequence = 0;
  let buffer = '';
  function disconnect() {
    for (const respond of pending.values()) respond({error: true});
  }
  browser.once('error', disconnect);
  browser.once('exit', disconnect);
  browser.stdio[3].on('error', disconnect);
  browser.stdio[4].on('error', disconnect);
  browser.stdio[4].setEncoding('utf8');
  browser.stdio[4].on('data', chunk => {
    buffer += chunk;
    let end;
    while ((end = buffer.indexOf('\0')) !== -1) {
      const raw = buffer.slice(0, end);
      buffer = buffer.slice(end + 1);
      try {
        const message = JSON.parse(raw);
        pending.get(message.id)?.(message);
      } catch {
        disconnect();
      }
    }
  });
  return (method, params, sessionId) => new Promise((resolve, reject) => {
    signal.throwIfAborted();
    const id = ++sequence;
    const respond = message => {
      clearTimeout(timer);
      signal.removeEventListener('abort', fail);
      pending.delete(id);
      if (message.error) reject(new Error('Web browser command failed'));
      else resolve(message.result);
    };
    const fail = () => respond({error: true});
    const timer = setTimeout(fail, 7000);
    pending.set(id, respond);
    signal.addEventListener('abort', fail, {once: true});
    browser.stdio[3].write(JSON.stringify({id, method, params, sessionId}) + '\0');
  });
}

async function openWebPresentation({chrome, profile, env, host, url, signal}) {
  const proxy = await openProxy(host);
  let browser;
  let closed = false;
  const close = () => {
    if (closed) return;
    closed = true;
    signal.removeEventListener('abort', close);
    if (browser?.pid) {
      try { process.kill(process.platform === 'win32' ? browser.pid : -browser.pid, 'SIGKILL'); }
      catch (error) { if (error.code !== 'ESRCH') throw error; }
    }
    proxy.close();
  };
  try {
    signal.throwIfAborted();
    browser = spawn(chrome, ['--headless=new', '--disable-dev-shm-usage', '--no-first-run',
      '--no-default-browser-check', '--disable-background-networking', '--disable-quic',
      '--force-webrtc-ip-handling-policy=disable_non_proxied_udp', '--proxy-bypass-list=<-loopback>',
      '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1', '--remote-debugging-pipe',
      '--proxy-server=http://127.0.0.1:' + proxy.port, '--user-data-dir=' + profile, 'about:blank'],
    {env, detached: true, stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe']});
    signal.addEventListener('abort', close, {once: true});
    const send = devTools(browser, signal);
    await send('Browser.setDownloadBehavior', {behavior: 'deny'});
    const {targetId} = await send('Target.createTarget', {url: 'about:blank'});
    const {sessionId} = await send('Target.attachToTarget', {targetId, flatten: true});
    await send('Emulation.setDeviceMetricsOverride', {width: 1280, height: 720, deviceScaleFactor: 1, mobile: false}, sessionId);
    const result = await send('Page.navigate', {url}, sessionId);
    if (result.errorText || result.isDownload) throw new Error('Web page could not be opened');
    let capturing = false;
    return {
      async frame() {
        if (capturing) return null;
        capturing = true;
        try {
          const {frameTree} = await send('Page.getFrameTree', {}, sessionId);
          if (!publicWebUrl(frameTree.frame.url) || frameTree.frame.unreachableUrl) return null;
          const {data} = await send('Page.captureScreenshot', {format: 'jpeg', quality: 80}, sessionId);
          return Buffer.from(data, 'base64');
        } finally {
          capturing = false;
        }
      },
      close,
    };
  } catch (error) {
    close();
    throw error;
  }
}

module.exports = {publicAddress, publicWebUrl, openWebPresentation};
