'use strict';

const {execFile, spawn} = require('node:child_process');
const {randomBytes} = require('node:crypto');
const fs = require('node:fs/promises');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const {promisify} = require('node:util');

const run = promisify(execFile);
const MAX_PAGES = 20;
const SLIDE_MS = 8000;
const ID = /^[a-z0-9][a-z0-9-]{0,47}$/;

function createRoomPresenter(config, {publish = publishPresentation} = {}) {
  if (!config || !/^[a-z0-9_-]{1,48}$/i.test(config.persona) ||
      typeof config.host !== 'string' || !/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(config.host) ||
      !path.isAbsolute(config.chrome || '') || !path.isAbsolute(config.pdftoppm || '') ||
      !config.decks || Array.isArray(config.decks) || typeof config.decks !== 'object') {
    throw new Error('Invalid roomPresenter configuration');
  }
  const decks = new Map(Object.entries(config.decks));
  for (const [id, file] of decks) {
    if (!ID.test(id) || typeof file !== 'string' || !path.isAbsolute(file) || !file.endsWith('.pdf')) {
      throw new Error('roomPresenter decks require a slug and an absolute PDF path');
    }
  }
  const mention = new RegExp(
    '^' + config.persona + ',\\s*(?:(?:por favor,?\\s*)?(?:muestra(?:nos)?|comparte)(?:\\s+la)?\\s+presentaci[oó]n|(?:show|share)\\s+(?:the\\s+)?presentation)\\s+([a-z0-9-]+)[.!]?$', 'i');
  let active;

  function start(room, text) {
    const id = mention.exec(text.trim())?.[1].toLowerCase();
    if (!decks.has(id) || (config.room && config.room !== room)) return null;
    if (active) return Promise.resolve({busy: true});

    const controller = new AbortController();
    active = {room, controller};
    let ready;
    const started = new Promise(resolve => { ready = resolve; });
    void (async () => {
      try {
        await publish({
          host: config.host, chrome: config.chrome, pdftoppm: config.pdftoppm,
          room, persona: config.persona, file: decks.get(id), signal: controller.signal,
          ready: () => ready({id}),
        });
      } catch (error) {
        if (!controller.signal.aborted) console.error('[presenter]', error.message);
      } finally {
        active = undefined;
        ready({failed: true});
      }
    })();
    return started;
  }

  function stop(room) {
    if (active && (!room || active.room === room)) active.controller.abort();
  }

  return {start, stop};
}

async function publishPresentation({host, room, persona, file, pdftoppm, chrome, signal, ready}) {
  if (process.platform !== 'linux' || process.getuid() === 0) {
    throw new Error('Presentation requires unprivileged Linux Chromium');
  }
  if (!/^[a-z0-9][a-z0-9_-]{0,127}$/.test(room)) throw new Error('Invalid presentation room');
  const stat = await fs.stat(file);
  if (!stat.isFile() || stat.size > 25 * 1024 * 1024) throw new Error('Invalid presentation PDF');

  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'phantom-presenter-'));
  const env = {
    PATH: '/usr/bin:/bin',
    HOME: dir,
    XDG_CONFIG_HOME: dir,
    XDG_CACHE_HOME: dir,
    LANG: 'C.UTF-8',
  };
  let server;
  let browser;
  let timer;
  const stop = () => {
    if (browser?.pid) {
      try { process.kill(-browser.pid, 'SIGKILL'); }
      catch (error) { if (error.code !== 'ESRCH') throw error; }
    }
  };
  signal.addEventListener('abort', stop, {once: true});
  try {
    await run(pdftoppm, ['-png', '-scale-to', '1280', '-f', '1', '-l', String(MAX_PAGES + 1),
      file, path.join(dir, 'slide')], {env, signal, timeout: 12000});
    const slides = (await fs.readdir(dir)).filter(name => /^slide-\d+\.png$/.test(name))
      .sort((a, b) => a.localeCompare(b, 'en', {numeric: true}));
    if (!slides.length || slides.length > MAX_PAGES) throw new Error('Unsupported presentation page count');
    const token = '/' + randomBytes(24).toString('hex') + '/';
    const routes = new Map(slides.map((name, index) => [token + index, name]));
    const html = await fs.readFile(path.join(__dirname, 'room-presenter.html'));
    const app = await fs.readFile(path.join(__dirname, 'room-presenter-browser.js'));
    const config = JSON.stringify({host, room, displayName: persona + ' · presentation', slides: slides.length, slideMs: SLIDE_MS});
    server = http.createServer(async (req, res) => {
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Referrer-Policy', 'no-referrer');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      if (req.method !== 'GET') return res.writeHead(405).end();
      if (req.url === token) return res.writeHead(200, {'Content-Type': 'text/html'}).end(html);
      if (req.url === token + 'app.js') return res.writeHead(200, {'Content-Type': 'text/javascript'}).end(app);
      if (req.url === token + 'config') return res.writeHead(200, {'Content-Type': 'application/json'}).end(config);
      const name = routes.get(req.url);
      if (!name) return res.writeHead(404).end();
      try {
        const slide = await fs.readFile(path.join(dir, name));
        res.writeHead(200, {'Content-Type': 'image/png'}).end(slide);
      } catch {
        res.writeHead(500).end();
      }
    });
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', resolve);
    });
    signal.throwIfAborted();
    browser = spawn(chrome, ['--headless=new', '--disable-dev-shm-usage', '--no-first-run',
      '--no-default-browser-check', '--disable-background-networking', '--enable-logging=stderr',
      '--user-data-dir=' + path.join(dir, 'chrome'), 'http://127.0.0.1:' + server.address().port + token],
    {env, detached: true, stdio: ['ignore', 'ignore', 'pipe']});
    let published = false;
    let logs = '';
    timer = setTimeout(stop, 25000);
    browser.stderr.setEncoding('utf8');
    browser.stderr.on('data', chunk => {
      if (published) return;
      logs = (logs + chunk).slice(-4096);
      if (!logs.includes('PHANTOM_PRESENTATION_PUBLISHED')) return;
      published = true;
      clearTimeout(timer);
      timer = setTimeout(stop, Math.max(24000, slides.length * SLIDE_MS + 8000));
      ready();
    });
    await new Promise((resolve, reject) => {
      browser.once('error', reject);
      browser.once('close', resolve);
    });
    if (!published && !signal.aborted) throw new Error('Browser did not publish the presentation track');
  } finally {
    signal.removeEventListener('abort', stop);
    clearTimeout(timer);
    stop();
    server?.closeAllConnections();
    server?.close();
    await fs.rm(dir, {recursive: true, force: true, maxRetries: 2});
  }
}

module.exports = {createRoomPresenter};
