'use strict';

const {execFile, spawn} = require('node:child_process');
const {randomBytes} = require('node:crypto');
const fs = require('node:fs/promises');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const {pipeline} = require('node:stream/promises');
const {promisify} = require('node:util');
const {ID, MAX_PDF_BYTES, MAX_VIDEO_BYTES, managedFile, mediaType} = require('./presenter-catalog');

const run = promisify(execFile);
const MAX_PAGES = 20;
const SLIDE_MS = 8000;
const MAX_VIDEO_SECONDS = 300;
const ROOM = /^[a-z0-9][a-z0-9_-]{0,127}$/;
const PERSONA = /^[a-z0-9_-]{1,48}$/i;
const COMMAND = /^([a-z0-9_-]{1,48}),\s*(?:(?:por favor,?\s*)?(?:muestra(?:nos)?|comparte|reproduce)(?:\s+(?:la|el))?\s+|(?:show|share|play)\s+(?:the\s+)?)(presentaci[oó]n|presentation|v[ií]deo)\s+([a-z0-9-]+)[.!]?$/i;
const SYSTEM_ENV = {PATH: '/usr/bin:/bin', LANG: 'C.UTF-8'};

function absolute(value) {
  return typeof value === 'string' && path.isAbsolute(value);
}

function catalog(entries, extensions) {
  if (!entries || Array.isArray(entries) || typeof entries !== 'object') {
    throw new Error('Invalid roomPresenter configuration');
  }
  const files = new Map(Object.entries(entries));
  for (const [id, file] of files) {
    if (!ID.test(id) || !absolute(file) || !extensions.includes(path.extname(file))) {
      throw new Error('roomPresenter entries require a slug and an absolute ' + extensions.join(' or ') + ' path');
    }
  }
  return files;
}

function mediaCatalog(policy) {
  if (!Object.hasOwn(policy, 'decks') && !Object.hasOwn(policy, 'videos') &&
      !Object.hasOwn(policy, 'catalogDirectory')) {
    throw new Error('roomPresenter requires a media catalog');
  }
  if (Object.hasOwn(policy, 'catalogDirectory') && !absolute(policy.catalogDirectory)) {
    throw new Error('roomPresenter catalogDirectory must be absolute');
  }
  return {
    decks: catalog(Object.hasOwn(policy, 'decks') ? policy.decks : {}, ['.pdf']),
    videos: catalog(Object.hasOwn(policy, 'videos') ? policy.videos : {}, ['.mp4', '.webm']),
    directory: policy.catalogDirectory && path.resolve(policy.catalogDirectory),
  };
}

async function lookupDepartment(argv, room, signal) {
  const {stdout} = await run(argv[0], [...argv.slice(1), 'room:' + room], {
    env: SYSTEM_ENV, signal, timeout: 5000, maxBuffer: 4096,
  });
  return stdout.trim();
}

function presenterPolicies(config) {
  if (!config || typeof config.host !== 'string' || !/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(config.host) ||
      !absolute(config.chrome) || !absolute(config.pdftoppm)) {
    throw new Error('Invalid roomPresenter configuration');
  }
  const shared = Object.hasOwn(config, 'personas');
  const {videoFrameScale = 1} = config;
  if (!Number.isFinite(videoFrameScale) || videoFrameScale < 0.25 || videoFrameScale > 1) {
    throw new Error('roomPresenter videoFrameScale must be between 0.25 and 1');
  }
  const policies = new Map();
  const directories = new Set();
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
      const media = mediaCatalog(policy);
      if (media.directory && directories.has(media.directory)) {
        throw new Error('Each presenter requires a distinct catalogDirectory');
      }
      if (media.directory) directories.add(media.directory);
      policies.set(name.toLowerCase(), {name, departments: new Set(policy.departments), ...media});
    }
  } else {
    if (typeof config.persona !== 'string' || !PERSONA.test(config.persona)) {
      throw new Error('Invalid roomPresenter persona');
    }
    policies.set(config.persona.toLowerCase(), {name: config.persona, ...mediaCatalog(config)});
  }
  return {shared, policies};
}

function createRoomPresenter(config, {publish, lookup = lookupDepartment} = {}) {
  const {shared, policies} = presenterPolicies(config);
  const {videoFrameScale = 1} = config;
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
    const video = /^v[ií]deo$/i.test(match[2]);
    const id = match[3].toLowerCase();
    if (!ID.test(id) || !policy || !canPresent(policy.name, shared)) return null;
    const file = (video ? policy.videos : policy.decks).get(id) ??
      managedFile(policy.directory, video ? 'video' : 'pdf', id);
    if (!file) return null;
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
          room, persona: policy.name, file, video, videoFrameScale, signal: controller.signal,
          ready: () => ready(video ? {id, video} : {id}),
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

async function publishPresentation({host, room, persona, file, video, videoFrameScale, pdftoppm, chrome, signal, ready}) {
  if (process.platform !== 'linux' || process.getuid() === 0) {
    throw new Error('Presentation requires unprivileged Linux Chromium');
  }
  if (!/^[a-z0-9][a-z0-9_-]{0,127}$/.test(room)) throw new Error('Invalid presentation room');
  const stat = await fs.stat(file);
  if (!stat.isFile() || !stat.size || stat.size > (video ? MAX_VIDEO_BYTES : MAX_PDF_BYTES)) {
    throw new Error('Invalid presentation asset');
  }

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
    let slides = [];
    if (!video) {
      await run(pdftoppm, ['-png', '-scale-to', '1280', '-f', '1', '-l', String(MAX_PAGES + 1),
        file, path.join(dir, 'slide')], {env, signal, timeout: 12000});
      slides = (await fs.readdir(dir)).filter(name => /^slide-\d+\.png$/.test(name))
        .sort((a, b) => a.localeCompare(b, 'en', {numeric: true}));
      if (!slides.length || slides.length > MAX_PAGES) throw new Error('Unsupported presentation page count');
    }
    const token = '/' + randomBytes(24).toString('hex') + '/';
    const routes = new Map(slides.map((name, index) => [token + index, name]));
    const html = await fs.readFile(path.join(__dirname, 'room-presenter.html'));
    const app = await fs.readFile(path.join(__dirname, 'room-presenter-browser.js'));
    const config = JSON.stringify({host, room, displayName: persona + (video ? ' · video' : ' · presentation'),
      slides: slides.length, slideMs: SLIDE_MS, video, videoFrameScale, maxVideoSeconds: MAX_VIDEO_SECONDS});
    server = http.createServer(async (req, res) => {
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Referrer-Policy', 'no-referrer');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      if (req.method !== 'GET') return res.writeHead(405).end();
      if (req.url === token) return res.writeHead(200, {'Content-Type': 'text/html'}).end(html);
      if (req.url === token + 'app.js') return res.writeHead(200, {'Content-Type': 'text/javascript'}).end(app);
      if (req.url === token + 'config') return res.writeHead(200, {'Content-Type': 'application/json'}).end(config);
      if (video && req.url === token + 'clip') {
        let clip;
        try {
          clip = await fs.open(file, 'r');
          const current = await clip.stat();
          if (!current.isFile() || current.size !== stat.size || signal.aborted) return res.writeHead(404).end();
          let type = file.endsWith('.mp4') ? 'video/mp4' : 'video/webm';
          if (file.endsWith('.video')) {
            const header = Buffer.alloc(4096);
            const {bytesRead} = await clip.read(header, 0, header.length, 0);
            type = mediaType(header.subarray(0, bytesRead));
            if (!type?.startsWith('video/')) return res.writeHead(404).end();
          }
          res.writeHead(200, {'Content-Type': type, 'Content-Length': stat.size});
          await pipeline(clip.createReadStream({start: 0, end: stat.size - 1, autoClose: false}), res, {signal});
        } catch {
          if (!res.headersSent && !res.destroyed) res.writeHead(404).end();
        } finally {
          await clip?.close().catch(() => {});
        }
        return;
      }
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
      ...(video ? ['--autoplay-policy=no-user-gesture-required'] : []),
      '--user-data-dir=' + path.join(dir, 'chrome'), 'http://127.0.0.1:' + server.address().port + token],
    {env, detached: true, stdio: ['ignore', 'ignore', 'pipe']});
    let published = false;
    let logs = '';
    timer = setTimeout(stop, 25000);
    browser.stderr.setEncoding('utf8');
    browser.stderr.on('data', chunk => {
      logs = (logs + chunk).slice(-4096);
      if (video && logs.includes('PHANTOM_VIDEO_ENDED')) return stop();
      if (published) return;
      if (!logs.includes('PHANTOM_PRESENTATION_PUBLISHED')) return;
      published = true;
      clearTimeout(timer);
      timer = setTimeout(stop, video ? (MAX_VIDEO_SECONDS + 5) * 1000 : Math.max(24000, slides.length * SLIDE_MS + 8000));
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

module.exports = {createRoomPresenter, presenterPolicies};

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
