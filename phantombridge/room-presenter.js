'use strict';

const {execFile, spawn} = require('node:child_process');
const {randomBytes} = require('node:crypto');
const fs = require('node:fs/promises');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const {pipeline} = require('node:stream/promises');
const {promisify} = require('node:util');
const {ID, ROOM, DEPARTMENT, MAX_PDF_BYTES, MAX_VIDEO_BYTES, managedFile, mediaType, meetingDirectory} = require('./presenter-catalog');
const {driveId, copyDriveDocument} = require('./presenter-drive');
const {publicWebUrl, openWebPresentation, webEgressSettings} = require('./presenter-web');

const run = promisify(execFile);
const MAX_PAGES = 20;
const SLIDE_MS = 8000;
const MAX_VIDEO_SECONDS = 300;
const PERSONA = /^[a-z0-9_-]{1,48}$/i;
const COMMAND = /^([a-z0-9_-]{1,48}),\s*(?:(?:por favor,?\s*)?(?:muestra(?:nos)?|comparte|reproduce)(?:\s+(?:la|el))?\s+|(?:show|share|play)\s+(?:the\s+)?)(presentaci[oó]n|presentation|v[ií]deo)\s+([a-z0-9-]+)[.!]?$/i;
const SOURCE_COMMAND = /^([a-z0-9_-]{1,48}),\s*(?:por favor,?\s*)?(?:mu[eé]stra(?:me|nos)?|comparte|abre|show|share|open)\s+(?:(?:la|el|the)\s+)?(?:(?:documento de\s+)?(drive)|(web|p[aá]gina))\s+(\S+)(?:\s+(?:como|as)\s+([a-z0-9-]+))?$/i;
const NATURAL_WEB_COMMAND = /^(?:([a-z0-9_-]{1,48})\s*,\s*)?¿?\s*(?:por favor,?\s*)?(?:me gustar[ií]a qu\s*e(?:\s*(?:me|nos)\s+|\s+)|(?:me |nos )?(?:puedes\s+)?)?(?:mu[eé]str(?:a(?:me|nos|s)?|es?|ar)|compart(?:es?|as|ir)|abr(?:es?|as|ir))\s+(?:la\s+)?(?:web|p[aá]gina(?:\s+web)?)\s+(?:de\s+)?([^\s?!]+(?:\?[^\s?!]+)?)[?!]?$/iu;
const STOP_COMMAND = /^([a-z0-9_-]{1,48})(?:\s*,\s*|\s+)(?:deja de compartir|stop sharing)[.!]?$/i;
const SYSTEM_ENV = {PATH: '/usr/bin:/bin', LANG: 'C.UTF-8'};

function websiteReference(target) {
  return publicWebUrl(/^[a-z0-9.-]+(?:[/?#]|$)/i.test(target) ? 'https://' + target : target);
}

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

function mediaCatalog(policy, meetingCatalogDirectory) {
  if (!Object.hasOwn(policy, 'decks') && !Object.hasOwn(policy, 'videos') &&
      !Object.hasOwn(policy, 'catalogDirectory') && !meetingCatalogDirectory) {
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

function scopedPolicy(policy, meetingCatalogDirectory) {
  if (!Array.isArray(policy?.departments) || !policy.departments.length ||
      !policy.departments.every(department => typeof department === 'string' && DEPARTMENT.test(department))) {
    throw new Error('Invalid roomPresenter departments');
  }
  const sockets = new Map(Object.entries(policy.driveSockets ?? {}));
  for (const [department, socket] of sockets) {
    if (!meetingCatalogDirectory || !policy.departments.includes(department) || !absolute(socket)) {
      throw new Error('Invalid roomPresenter Drive socket');
    }
  }
  return {...mediaCatalog(policy, meetingCatalogDirectory), departments: new Set(policy.departments), sockets};
}

async function presenterDepartment(config, room, signal, lookup = lookupDepartment) {
  if (!ROOM.test(room)) return null;
  if (!config.enrolledRoomsFile) return lookup(config.orderLookup, room, signal);
  const file = await fs.open(config.enrolledRoomsFile, 'r');
  try {
    const info = await file.stat();
    if (!info.isFile() || info.size > 2 * 1024 * 1024 ||
        (process.getuid && (info.uid !== 0 || info.mode & 0o022)) ||
        await fs.realpath(config.enrolledRoomsFile) !== config.enrolledRoomsFile) return null;
    const {rooms} = JSON.parse(await file.readFile({encoding: 'utf8', signal}));
    return Array.isArray(rooms) && rooms.includes(room) ? config.departments[0] : null;
  } finally {
    await file.close();
  }
}

function presenterPolicies(config) {
  if (!config || typeof config.host !== 'string' || !/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(config.host) ||
      !absolute(config.chrome) || !absolute(config.pdftoppm)) {
    throw new Error('Invalid roomPresenter configuration');
  }
  const shared = Object.hasOwn(config, 'personas');
  const {meetingCatalogDirectory} = config;
  if (Object.hasOwn(config, 'meetingCatalogDirectory') && !absolute(meetingCatalogDirectory)) {
    throw new Error('roomPresenter meetingCatalogDirectory must be absolute');
  }
  const enrolled = Object.hasOwn(config, 'enrolledRoomsFile');
  if (enrolled && (shared || !meetingCatalogDirectory || !absolute(config.enrolledRoomsFile) ||
      config.departments?.length !== 1 || Object.hasOwn(config, 'orderLookup'))) {
    throw new Error('An enrollment file requires a dedicated catalog and exactly one department');
  }
  if ((shared || (meetingCatalogDirectory && !enrolled)) &&
      (!Array.isArray(config.orderLookup) || !absolute(config.orderLookup[0]) ||
       !config.orderLookup.every(arg => typeof arg === 'string'))) {
    throw new Error('Scoped roomPresenter requires an absolute orderLookup command');
  }
  if (Object.hasOwn(config, 'web') && config.web !== true) throw new Error('roomPresenter web must be true');
  const {videoFrameScale = 1} = config;
  if (!Number.isFinite(videoFrameScale) || videoFrameScale < 0.25 || videoFrameScale > 1) {
    throw new Error('roomPresenter videoFrameScale must be between 0.25 and 1');
  }
  const policies = new Map();
  const directories = new Set();
  if (shared) {
    if (Object.hasOwn(config, 'persona') || !config.personas || Array.isArray(config.personas) ||
        typeof config.personas !== 'object') {
      throw new Error('Shared roomPresenter requires personas');
    }
    for (const [name, policy] of Object.entries(config.personas)) {
      if (!PERSONA.test(name) || policies.has(name.toLowerCase())) {
        throw new Error('Invalid shared roomPresenter persona');
      }
      const media = scopedPolicy(policy, meetingCatalogDirectory);
      if (media.directory && directories.has(media.directory)) {
        throw new Error('Each presenter requires a distinct catalogDirectory');
      }
      if (media.directory) directories.add(media.directory);
      policies.set(name.toLowerCase(), {name, ...media});
    }
  } else {
    if (typeof config.persona !== 'string' || !PERSONA.test(config.persona)) {
      throw new Error('Invalid roomPresenter persona');
    }
    const policy = meetingCatalogDirectory ? scopedPolicy(config, meetingCatalogDirectory) : mediaCatalog(config);
    policies.set(config.persona.toLowerCase(), {name: config.persona, ...policy});
  }
  return {shared, policies};
}

function createRoomPresenter(config, {publish, lookup = lookupDepartment, copyDrive = copyDriveDocument} = {}) {
  const {shared, policies} = presenterPolicies(config);
  const {videoFrameScale = 1, meetingCatalogDirectory} = config;
  if (config.webEgress && !config.web) throw new Error('Web egress requires web presentations');
  const webEgress = config.webEgress && webEgressSettings(config.webEgress);
  const worker = config.worker;
  if (Object.hasOwn(config, 'worker') && (!absolute(worker?.setpriv) ||
      ![worker.uid, worker.gid].every(id => Number.isInteger(id) && id > 0 && id < 4294967295))) {
    throw new Error('roomPresenter worker requires setpriv and a non-root UID and GID');
  }
  if ((shared || config.web) && !worker && process.platform === 'linux' && process.getuid() === 0 && !publish) {
    throw new Error('A root-run scoped bridge requires an unprivileged roomPresenter worker');
  }
  const emit = publish ?? (worker ? job => publishAsWorker(worker, job) : publishPresentation);
  let active;

  function start(room, text, canPresent = () => true) {
    if (!ROOM.test(room) || (config.room && config.room !== room)) return null;
    const stopRequest = STOP_COMMAND.exec(text.trim());
    if (stopRequest) {
      const policy = policies.get(stopRequest[1].toLowerCase());
      if (!policy) return null;
      return stopFor(room, policy, canPresent);
    }
    const source = SOURCE_COMMAND.exec(text.trim());
    // Jitsi can put an auto-linked URL and its punctuation on separate lines.
    const naturalWeb = source ? null : NATURAL_WEB_COMMAND.exec(text.trim().replace(/\s+([?!])$/, '$1'));
    const sourceRequest = source ?? naturalWeb;
    const match = sourceRequest ?? COMMAND.exec(text.trim());
    if (!match) return null;
    const name = match[1] ?? (!shared && naturalWeb ? config.persona : undefined);
    const policy = name && policies.get(name.toLowerCase());
    if (!policy) return null;
    const drive = source?.[2];
    const web = source?.[3] || naturalWeb;
    const video = !sourceRequest && /^v[ií]deo$/i.test(match[2]);
    const id = sourceRequest ? source?.[5]?.toLowerCase() ?? (drive ? 'drive-' + randomBytes(6).toString('hex') : 'web')
      : match[3].toLowerCase();
    const webTarget = source?.[4] ?? naturalWeb?.[2];
    const reference = drive ? driveId(source[4]) : web ? websiteReference(webTarget) : null;
    if (sourceRequest && (!canPresent(policy.name, shared) || !reference || !ID.test(id) ||
        (drive && !policy.sockets?.size) || (web && (!config.web || source?.[5])))) {
      return Promise.resolve({denied: true});
    }
    if (!ID.test(id) || !canPresent(policy.name, shared)) return null;
    return play(room, policy, {id, video, web, reference, drive, sourceRequest}, canPresent);
  }

  function applyPlan(room, persona, plan, authorize) {
    const policy = policies.get(persona);
    if (!policy || !ROOM.test(room) || (config.room && config.room !== room) || !authorize()) {
      return Promise.resolve({denied: true});
    }
    if (plan.action === 'stop') return stopFor(room, policy, authorize);
    if (plan.action === 'web' && config.web) {
      const reference = websiteReference(plan.target);
      if (reference) return play(room, policy, {id: 'web', web: true, reference, sourceRequest: true}, authorize);
    }
    if (plan.action === 'drive' && policy.sockets?.size) {
      if (plan.fileId && driveId(plan.fileId) === plan.fileId) {
        return play(room, policy, {id: 'drive-' + randomBytes(6).toString('hex'), drive: true,
          reference: plan.fileId, expectedDepartment: plan.department, sourceRequest: true}, authorize);
      }
    }
    if ((plan.action === 'pdf' || plan.action === 'video') && ID.test(plan.target)) {
      return play(room, policy, {id: plan.target, video: plan.action === 'video'}, authorize)
        ?? Promise.resolve({missing: true});
    }
    return Promise.resolve({denied: true});
  }

  function play(room, policy, {id, video, web, reference, drive, expectedDepartment, sourceRequest}, canPresent) {
    const kind = video ? 'video' : 'pdf';
    let file = (video ? policy.videos : policy.decks).get(id);
    if (!sourceRequest && !meetingCatalogDirectory) {
      file ??= managedFile(policy.directory, kind, id);
      if (!file) return null;
    }
    if (active) return Promise.resolve({busy: true});

    const controller = new AbortController();
    active = {room, controller, persona: policy.name};
    let ready;
    const started = new Promise(resolve => { ready = resolve; });
    void (async () => {
      try {
        let department;
        if (shared || meetingCatalogDirectory) {
          try {
            department = await presenterDepartment(config, room, controller.signal, lookup);
          } catch {
            ready({denied: true});
            return;
          }
          if (controller.signal.aborted || !policy.departments.has(department) || !canPresent(policy.name, shared)) {
            ready({denied: true});
            return;
          }
        }
        if (drive) {
          const socket = policy.sockets.get(department);
          if (!socket || (expectedDepartment && department !== expectedDepartment)) return ready({denied: true});
          file = await copyDrive({root: meetingCatalogDirectory, department, room, id, socket, reference,
            signal: controller.signal, authorize: () => canPresent(policy.name, shared)});
        } else if (!sourceRequest && meetingCatalogDirectory) {
          const directory = meetingDirectory(meetingCatalogDirectory, department, room);
          file = managedFile(directory, kind, id) ?? file;
        }
        if (!web && !file) return ready({missing: true});
        if (controller.signal.aborted || !canPresent(policy.name, shared)) return ready({denied: true});
        await emit({
          host: config.host, chrome: config.chrome, pdftoppm: config.pdftoppm,
          room, persona: policy.name, file, video, videoFrameScale, webUrl: web ? reference : undefined,
          webEgress: web ? webEgress : undefined,
          privateCatalog: Boolean(meetingCatalogDirectory), signal: controller.signal,
          ready: () => ready(video ? {id, video} : web ? {id, web: true} : {id}),
        });
      } catch (error) {
        if (!controller.signal.aborted) {
          console.error('[presenter]', sourceRequest || meetingCatalogDirectory ? 'Unable to start presentation' : error.message);
        }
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

  function stopFor(room, policy, canPresent) {
    if (!canPresent(policy.name, shared)) return Promise.resolve({denied: true});
    if (active?.room !== room || active.persona !== policy.name) return Promise.resolve({idle: true});
    stop(room);
    return Promise.resolve({stopped: true});
  }

  async function driveDepartment(room, persona) {
    const policy = policies.get(persona);
    if (!policy?.sockets?.size || (config.room && config.room !== room)) return undefined;
    const department = await presenterDepartment(config, room, AbortSignal.timeout(6000), lookup);
    return policy.departments.has(department) && policy.sockets.has(department) ? department : undefined;
  }

  return {start, stop, applyPlan, driveDepartment, shared, personas: new Set(policies.keys())};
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

async function publishPresentation({host, room, persona, file, video, videoFrameScale, webUrl, webEgress, pdftoppm, chrome, signal, ready}) {
  if (process.platform !== 'linux' || process.getuid() === 0) {
    throw new Error('Presentation requires unprivileged Linux Chromium');
  }
  if (!/^[a-z0-9][a-z0-9_-]{0,127}$/.test(room)) throw new Error('Invalid presentation room');
  const stat = webUrl ? null : await fs.stat(file);
  if (stat && (!stat.isFile() || !stat.size || stat.size > (video ? MAX_VIDEO_BYTES : MAX_PDF_BYTES))) {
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
  let web;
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
    if (webUrl) {
      web = await openWebPresentation({chrome, profile: path.join(dir, 'web'), env, host, url: webUrl, signal, webEgress});
    } else if (!video) {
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
    const config = JSON.stringify({host, room, displayName: persona + (web ? ' · web' : video ? ' · video' : ' · presentation'),
      slides: slides.length, slideMs: SLIDE_MS, video, web: Boolean(web), videoFrameScale, maxVideoSeconds: MAX_VIDEO_SECONDS});
    server = http.createServer(async (req, res) => {
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Referrer-Policy', 'no-referrer');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      if (req.method !== 'GET') return res.writeHead(405).end();
      if (req.url === token) return res.writeHead(200, {'Content-Type': 'text/html'}).end(html);
      if (req.url === token + 'app.js') return res.writeHead(200, {'Content-Type': 'text/javascript'}).end(app);
      if (req.url === token + 'config') return res.writeHead(200, {'Content-Type': 'application/json'}).end(config);
      if (web && req.url === token + 'frame') {
        try {
          const frame = await web.frame();
          return frame ? res.writeHead(200, {'Content-Type': 'image/jpeg'}).end(frame) : res.writeHead(503).end();
        } catch {
          return res.writeHead(503).end();
        }
      }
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
      timer = setTimeout(stop, web ? 120000 : video ? (MAX_VIDEO_SECONDS + 5) * 1000
        : Math.max(24000, slides.length * SLIDE_MS + 8000));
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
    web?.close();
    server?.closeAllConnections();
    server?.close();
    await fs.rm(dir, {recursive: true, force: true, maxRetries: 2});
  }
}

module.exports = {createRoomPresenter, presenterPolicies, presenterDepartment};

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
        console.error('[presenter]', job.webUrl || job.privateCatalog ? 'Unable to start presentation' : error.message);
        process.exitCode = 1;
      }
    } finally {
      if (process.connected) process.disconnect();
    }
  });
}
