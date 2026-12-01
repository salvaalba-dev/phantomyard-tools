'use strict';

const {spawn} = require('node:child_process');
const {resolve4} = require('node:dns/promises');
const http = require('node:http');
const https = require('node:https');
const fs = require('node:fs/promises');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const {timingSafeEqual} = require('node:crypto');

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

async function webDestination(host, resolve = resolve4, local = new Set(), allowIsolated = false) {
  if (!publicHost(host)) throw new Error('Public hostname required');
  const addresses = await resolve(host);
  if (!addresses.length || addresses.some(addr => !net.isIPv4(addr) || reserved.check(addr))) {
    throw new Error('Public IPv4 destinations required');
  }
  if (addresses.some(addr => local.has(addr))) {
    if (!allowIsolated) throw new Error('Local IPv4 destinations are blocked');
    return {isolated: true};
  }
  return {address: addresses[0], isolated: false};
}

function webEgressSettings(config) {
  const endpoint = new URL(config.url);
  if (endpoint.protocol !== 'https:' || endpoint.username || endpoint.password ||
      endpoint.pathname !== '/' || endpoint.search || endpoint.hash ||
      !path.isAbsolute(config.tokenFile) ||
      (config.caFile !== undefined && !path.isAbsolute(config.caFile))) {
    throw new Error('Invalid isolated web egress configuration');
  }
  return {url: endpoint.origin, tokenFile: config.tokenFile, caFile: config.caFile};
}

async function readToken(file) {
  const token = (await fs.readFile(file, 'utf8')).trim();
  if (!/^[A-Za-z0-9_-]{32,128}$/.test(token)) throw new Error('Invalid web egress token');
  return token;
}

function egressTunnel(egress, authority, downstream) {
  return new Promise((resolve, reject) => {
    const request = https.request(egress.url, {
      method: 'CONNECT', path: authority, agent: false, ca: egress.ca,
      headers: {'Proxy-Authorization': 'Bearer ' + egress.token},
    });
    const cancel = () => request.destroy();
    downstream.once('close', cancel);
    request.setTimeout(8000, cancel);
    request.once('error', reject);
    request.once('connect', (response, socket, head) => {
      downstream.off('close', cancel);
      if (response.statusCode !== 200 || downstream.destroyed) {
        socket.destroy();
        return reject(new Error('Web egress denied the connection'));
      }
      if (head.length) socket.unshift(head);
      resolve(socket);
    });
    request.end();
  });
}

async function openProxy(blockedHost, {egress, gateway} = {}) {
  const local = new Set(Object.values(os.networkInterfaces()).flat().map(info => info.address));
  const sockets = new Set();
  const deny = (req, res) => res.writeHead(403).end();
  const proxy = gateway ? https.createServer({maxHeaderSize: 4096, ...gateway.tls}, deny)
    : http.createServer({maxHeaderSize: 4096}, deny);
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
    if (gateway) {
      const provided = Buffer.from(req.headers['proxy-authorization'] ?? '');
      if (provided.length !== gateway.authorization.length ||
          !timingSafeEqual(provided, gateway.authorization)) return downstream.destroy();
    }
    try {
      const {address, isolated} = await webDestination(host, resolve4, local, Boolean(egress));
      if (downstream.destroyed) return;
      const upstream = isolated ? await egressTunnel(egress, host + ':443', downstream)
        : net.connect({host: address, port: 443, family: 4});
      watch(upstream);
      downstream.once('close', () => upstream.destroy());
      upstream.once('close', () => downstream.destroy());
      const pipe = () => {
        downstream.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head.length) upstream.write(head);
        downstream.pipe(upstream).pipe(downstream);
      };
      if (isolated) pipe();
      else upstream.once('connect', pipe);
    } catch {
      downstream.destroy();
    }
  });
  proxy.maxConnections = 32;
  await new Promise((resolve, reject) => {
    proxy.once('error', reject);
    proxy.listen(gateway?.port ?? 0, gateway?.bind ?? '127.0.0.1', resolve);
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

async function openWebPresentation({chrome, profile, env, host, url, signal, webEgress}) {
  const egress = webEgress && {
    url: webEgress.url,
    token: await readToken(webEgress.tokenFile),
    ca: webEgress.caFile && await fs.readFile(webEgress.caFile),
  };
  const proxy = await openProxy(host, {egress});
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

module.exports = {webDestination, publicWebUrl, openWebPresentation, webEgressSettings};

if (require.main === module) {
  (async () => {
    const config = JSON.parse(await fs.readFile(process.argv[2], 'utf8'));
    if (!net.isIP(config.bind) || !Number.isInteger(config.port) || config.port < 1024 ||
        config.port > 65535 || !publicHost(config.blockedHost)) throw new Error('Invalid gateway configuration');
    const proxy = await openProxy(config.blockedHost, {gateway: {
      bind: config.bind, port: config.port,
      authorization: Buffer.from('Bearer ' + await readToken(config.tokenFile)),
      tls: {key: await fs.readFile(config.keyFile), cert: await fs.readFile(config.certFile)},
    }});
    for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => proxy.close());
  })().catch(() => {
    console.error('Unable to start isolated web egress');
    process.exitCode = 1;
  });
}
