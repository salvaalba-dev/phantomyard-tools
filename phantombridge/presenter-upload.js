'use strict';

const {createHash} = require('node:crypto');
const {execFile} = require('node:child_process');
const fs = require('node:fs/promises');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const {promisify} = require('node:util');
const {addMedia} = require('./add-presenter-media');
const {presenterPolicies} = require('./room-presenter');
const {ID, MAX_PDF_BYTES, MAX_VIDEO_BYTES} = require('./presenter-catalog');

const run = promisify(execFile);
const ROOM = /^[a-z0-9][a-z0-9_-]{0,127}$/;
const TOKEN = /^[A-Za-z0-9_-]{43,128}$/;

function createUploadHandler(grants, loadConfig) {
  const scopes = new Map();
  for (const {sha256, persona, department} of grants) {
    if (!/^[a-f0-9]{64}$/.test(sha256) || scopes.has(sha256) ||
        !/^[a-z0-9_-]{1,48}$/.test(persona) || !/^[a-z0-9][a-z0-9_-]{0,79}$/.test(department)) {
      throw new Error('Invalid upload grant');
    }
    scopes.set(sha256, {persona, department});
  }
  if (!scopes.size) throw new Error('At least one upload grant is required');

  let busy = false;
  return async (req, res) => {
    const reply = (status, data) => {
      res.writeHead(status, {'Content-Type': 'application/json', 'Cache-Control': 'no-store', Connection: 'close'});
      res.end(JSON.stringify(data));
    };
    const match = /^\/v1\/catalog\/([a-z0-9_-]+)\/([a-z0-9_-]+)\/(pdf|video)\/([a-z0-9-]+)$/.exec(req.url);
    if (req.method !== 'POST' || !match) return reply(404, {error: 'Unknown upload route'});
    const [, room, persona, kind, alias] = match;
    if (!ROOM.test(room) || !ID.test(alias)) return reply(400, {error: 'Invalid room or alias'});
    const token = /^Bearer ([^ ]+)$/.exec(req.headers.authorization || '')?.[1];
    const scope = token && TOKEN.test(token) && scopes.get(createHash('sha256').update(token).digest('hex'));
    if (!scope) return reply(401, {error: 'Upload credential required'});
    if (persona !== scope.persona) return reply(403, {error: 'Persona not authorized'});
    const size = Number(req.headers['content-length']);
    if (!Number.isSafeInteger(size) || size < 1 || size > (kind === 'pdf' ? MAX_PDF_BYTES : MAX_VIDEO_BYTES)) {
      return reply(413, {error: 'Missing or invalid file length'});
    }
    if (req.headers['content-type'] !== 'application/octet-stream') {
      return reply(415, {error: 'Expected application/octet-stream'});
    }
    if (busy) return reply(503, {error: 'Upload in progress; retry later'});
    busy = true;
    let staging;
    let response;
    const finish = (status, data) => { response = [status, data]; };
    try {
      const {roomPresenter} = await loadConfig();
      const {shared, policies} = presenterPolicies(roomPresenter);
      const policy = policies.get(persona);
      if (!shared || !policy?.directory || !policy.departments.has(scope.department) ||
          (roomPresenter.room && roomPresenter.room !== room)) {
        return finish(403, {error: 'Catalog not authorized'});
      }
      const [command, ...args] = roomPresenter.orderLookup;
      const order = await run(command, [...args, 'room:' + room], {
        env: {PATH: '/usr/bin:/bin', LANG: 'C.UTF-8'}, timeout: 5000, maxBuffer: 4096,
      }).catch(() => null);
      if (order?.stdout.trim() !== scope.department) return finish(403, {error: 'Room is not authorized'});
      staging = await fs.mkdtemp(path.join(os.tmpdir(), 'phantommeet-upload-'));
      const file = path.join(staging, 'upload');
      const handle = await fs.open(file, 'wx', 0o600);
      let received = 0;
      try {
        for await (const chunk of req) {
          received += chunk.length;
          if (received > size) throw new Error('Incorrect upload length');
          await handle.writeFile(chunk);
        }
      } finally {
        await handle.close();
      }
      if (received !== size || !req.complete) return finish(400, {error: 'Incomplete upload'});
      await addMedia(roomPresenter, persona, kind, alias, file);
      return finish(201, {ok: true, persona, kind, alias});
    } catch (error) {
      if (res.destroyed) return;
      if (error.message.startsWith('Alias is already')) return finish(409, {error: 'Alias already registered'});
      if (error.message === 'Media content must be PDF, MP4 or WebM as selected') {
        return finish(422, {error: 'Unsupported file content'});
      }
      return finish(500, {error: 'Catalog upload failed'});
    } finally {
      try {
        if (staging) await fs.rm(staging, {recursive: true, force: true});
      } catch {
        console.error('Unable to remove temporary upload');
      } finally {
        busy = false;
      }
      if (response && !res.destroyed) reply(...response);
    }
  };
}

async function main() {
  const [config, policyFile] = process.argv.slice(2);
  const {port, grants} = JSON.parse(await fs.readFile(policyFile, 'utf8'));
  if (!Number.isInteger(port) || port < 1024 || port > 65535) throw new Error('Invalid upload port');
  const handler = createUploadHandler(grants, async () => JSON.parse(await fs.readFile(config, 'utf8')));
  const server = http.createServer({requestTimeout: 120000, headersTimeout: 10000}, (req, res) => {
    void handler(req, res).catch(() => res.destroy());
  });
  server.setTimeout(15000, socket => socket.destroy());
  server.listen(port, '127.0.0.1');
}

if (require.main === module) {
  main().catch(error => {
    console.error(error.message);
    process.exitCode = 1;
  });
}

module.exports = {createUploadHandler};
