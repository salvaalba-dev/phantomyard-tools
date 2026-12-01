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
const ROOM = /^[a-z0-9][a-z0-9_-]{0,127}$/;
const PERSONA = /^[a-z0-9_-]{1,48}$/i;
const COMMAND = /^([a-z0-9_-]{1,48}),\s*(?:(?:por favor,?\s*)?(?:muestra(?:nos)?|comparte)(?:\s+la)?\s+presentaci[oó]n|(?:show|share)\s+(?:the\s+)?presentation)\s+([a-z0-9-]+)[.!]?$/i;
const SYSTEM_ENV = {PATH: '/usr/bin:/bin', LANG: 'C.UTF-8'};

function absolute(value) {
  return typeof value === 'string' && path.isAbsolute(value);
}

function catalog(decks) {
  if (!decks || Array.isArray(decks) || typeof decks !== 'object') {
    throw new Error('Invalid roomPresenter configuration');
  }
  const entries = new Map(Object.entries(decks));
  for (const [id, file] of entries) {
    if (!ID.test(id) || !absolute(file) || !file.endsWith('.pdf')) {
      throw new Error('roomPresenter decks require a slug and an absolute PDF path');
    }
  }
  return entries;
}

async function lookupDepartment(argv, room, signal) {
  const {stdout} = await run(argv[0], [...argv.slice(1), 'room:' + room], {
    env: SYSTEM_ENV, signal, timeout: 5000, maxBuffer: 4096,
  });
  return stdout.trim();
}

function createRoomPresenter(config, {publish, lookup = lookupDepartment} = {}) {
  if (!config || typeof config.host !== 'string' || !/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(config.host) ||
      !absolute(config.chrome) || !absolute(config.pdftoppm)) {
    throw new Error('Invalid roomPresenter configuration');
  }
  const shared = Object.hasOwn(config, 'personas');
  const policies = new Map();
  if (shared) {
    if (Object.hasOwn(config, 'persona') || !config.personas || Array.isArray(config.personas) ||
        typeof config.personas !== 'object' || !Array.isArray(config.orderLookup) ||
        !absolute(config.orderLookup[0]) || !config.orderLookup.every(arg => typeof arg === 'string')) {
      throw new Error('Shared roomPresenter requires personas and an absolute orderLookup command');
    }
    for (const [name, policy] of Object.entries(config.personas)) {
      if (!PERSONA.test(name) || policies.has(name.toLowerCase()) ||
          !Array.isArray(policy?.departments) || !policy.departments.length ||
          !policy.departments.every(department => typeof department === 'string' && /^[a-z0-9][a-z0-9_-]{0,79}$/.test(department))) {
        throw new Error('Invalid shared roomPresenter persona or departments');
      }
      policies.set(name.toLowerCase(), {name, departments: new Set(policy.departments), decks: catalog(policy.decks)});
    }
  } else {
    if (typeof config.persona !== 'string' || !PERSONA.test(config.persona)) {
      throw new Error('Invalid roomPresenter persona');
    }
    policies.set(config.persona.toLowerCase(), {name: config.persona, decks: catalog(config.decks)});
  }
  const worker = config.worker;
  if (Object.hasOwn(config, 'worker') && (!absolute(worker?.setpriv) ||
      ![worker.uid, worker.gid].every(id => Number.isInteger(id) && id > 0 && id < 4294967295))) {
    throw new Error('roomPresenter worker requires setpriv and a non-root UID and GID');
  }
  if (shared && !worker && process.platform === 'linux' && process.getuid() === 0 && !publish) {
    throw new Error('A root-run shared bridge requires an unprivileged roomPresenter worker');
  }
  const emit = publish ?? (worker ? job => publishAsWorker(worker, job) : publishPresentation);
  let active;

  function start(room, text, canPresent = () => true) {
    const match = COMMAND.exec(text.trim());
    if (!match || !ROOM.test(room) || (config.room && config.room !== room)) return null;
    const policy = policies.get(match[1].toLowerCase());
    const id = match[2].toLowerCase();
    if (!policy?.decks.has(id) || !canPresent(policy.name, shared)) return null;
    if (active) return Promise.resolve({busy: true});

    const controller = new AbortController();
    active = {room, controller};
    let ready;
    const started = new Promise(resolve => { ready = resolve; });
    void (async () => {
      try {
        if (shared) {
          let department;
          try {
            department = await lookup(config.orderLookup, room, controller.signal);
          } catch {
            ready({denied: true});
            return;
          }
          if (controller.signal.aborted || !policy.departments.has(department) || !canPresent(policy.name, true)) {
            ready({denied: true});
            return;
          }
        }
        await emit({
          host: config.host, chrome: config.chrome, pdftoppm: config.pdftoppm,
          room, persona: policy.name, file: policy.decks.get(id), signal: controller.signal,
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

async function publishAsWorker(worker, {signal, ready, ...job}) {
  signal.throwIfAborted();
  const child = spawn(worker.setpriv, ['--reuid', String(worker.uid), '--regid', String(worker.gid),
    '--clear-groups', '--no-new-privs', process.execPath, __filename], {
    env: SYSTEM_ENV, cwd: __dirname, stdio: ['ignore', 'ignore', 'inherit', 'ipc'],
  });
  const stop = () => child.kill('SIGTERM');
  signal.addEventListener('abort', stop, {once: true});
  try {
    await new Promise((resolve, reject) => {
      child.once('error', reject);
      child.once('close', (code) => {
        if (code === 0 || signal.aborted) resolve();
        else reject(new Error('Unprivileged presentation worker failed'));
      });
      child.once('message', message => {
        if (message === 'published') ready();
      });
      child.send(job, error => { if (error) stop(); });
    });
  } finally {
    signal.removeEventListener('abort', stop);
  }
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

if (require.main === module && process.send) {
  const controller = new AbortController();
  process.once('SIGTERM', () => controller.abort());
  process.once('disconnect', () => controller.abort());
  process.once('message', async job => {
    try {
      await publishPresentation({...job, signal: controller.signal, ready: () => {
        if (process.connected) process.send('published', () => {});
      }});
    } catch (error) {
      if (!controller.signal.aborted) {
        console.error('[presenter]', error.message);
        process.exitCode = 1;
      }
    } finally {
      if (process.connected) process.disconnect();
    }
  });
}
