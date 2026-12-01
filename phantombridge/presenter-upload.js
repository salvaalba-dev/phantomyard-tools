'use strict';

const {createHash} = require('node:crypto');
const fs = require('node:fs/promises');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const {addMedia} = require('./add-presenter-media');
const {presenterPolicies, presenterDepartment} = require('./room-presenter');
const {ID, ROOM, DEPARTMENT, MAX_PDF_BYTES, MAX_VIDEO_BYTES, deleteMeeting,
  meetingDirectory, managedFile} = require('./presenter-catalog');

const TOKEN = /^[A-Za-z0-9_-]{43,128}$/;

function createUploadHandler(grants, loadConfig) {
  const scopes = new Map();
  for (const {sha256, persona, department, canDelete = false} of grants) {
    if (!/^[a-f0-9]{64}$/.test(sha256) || scopes.has(sha256) ||
        !/^[a-z0-9_-]{1,48}$/.test(persona) || !DEPARTMENT.test(department) || typeof canDelete !== 'boolean') {
      throw new Error('Invalid upload grant');
    }
    scopes.set(sha256, {persona, department, canDelete});
  }
  if (!scopes.size) throw new Error('At least one upload grant is required');

  let busy = false;
  return async (req, res) => {
    const reply = (status, data) => {
      res.writeHead(status, {'Content-Type': 'application/json', 'Cache-Control': 'no-store', Connection: 'close'});
      res.end(JSON.stringify(data));
    };
    const upload = req.method === 'POST' && /^\/v1\/catalog\/([a-z0-9_-]+)\/([a-z0-9_-]+)\/(pdf|video)\/([a-z0-9-]+)(?:\/copy\/([a-z0-9_-]+))?$/.exec(req.url);
    const removeRoom = req.method === 'DELETE' && /^\/v1\/catalog\/([a-z0-9_-]+)\/([a-z0-9_-]+)$/.exec(req.url);
    const removeAll = req.method === 'DELETE' && /^\/v1\/department-catalog\/([a-z0-9_-]+)\/([a-z0-9_-]+)$/.exec(req.url);
    if (!upload && !removeRoom && !removeAll) return reply(404, {error: 'Unknown catalog route'});
    const [, target, persona, kind, alias, fromRoom] = upload || removeRoom || removeAll;
    const room = removeAll ? undefined : target;
    if ((room !== undefined && !ROOM.test(room)) || (upload && !ID.test(alias)) ||
        (fromRoom && (!ROOM.test(fromRoom) || fromRoom === room))) return reply(400, {error: 'Invalid room or alias'});
    const token = /^Bearer ([^ ]+)$/.exec(req.headers.authorization || '')?.[1];
    const scope = token && TOKEN.test(token) && scopes.get(createHash('sha256').update(token).digest('hex'));
    if (!scope) return reply(401, {error: 'Upload credential required'});
    if (persona !== scope.persona) return reply(403, {error: 'Persona not authorized'});
    if (!upload && (!scope.canDelete || (removeAll && target !== scope.department))) {
      return reply(403, {error: 'Deletion not authorized'});
    }
    const size = Number(req.headers['content-length']);
    if (upload && !fromRoom && (!Number.isSafeInteger(size) || size < 1 ||
        size > (kind === 'pdf' ? MAX_PDF_BYTES : MAX_VIDEO_BYTES))) {
      return reply(413, {error: 'Missing or invalid file length'});
    }
    if (upload && !fromRoom && req.headers['content-type'] !== 'application/octet-stream') {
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
      const root = roomPresenter.meetingCatalogDirectory;
      if ((!root && (!shared || !policy?.directory || !upload || fromRoom)) ||
          !policy?.departments?.has(scope.department) ||
          (roomPresenter.room && (roomPresenter.room !== room || fromRoom))) {
        return finish(403, {error: 'Catalog not authorized'});
      }
      const matchesScope = async name => (await presenterDepartment(roomPresenter, name)
        .catch(() => null)) === scope.department;
      if (upload && !await matchesScope(room)) {
        return finish(403, {error: 'Room is not authorized'});
      }
      const add = file => addMedia(roomPresenter, persona, kind, alias, file, {department: scope.department, room});
      if (!upload) {
        // Existing directories were admitted under this exact department; the meeting order may have expired.
        deleteMeeting(root, scope.department, room);
        return finish(200, {ok: true});
      }
      if (fromRoom) {
        const source = meetingDirectory(root, scope.department, fromRoom);
        const file = managedFile(source, kind, alias);
        if (!file) return finish(404, {error: 'Source media not found'});
        await add(file);
        return finish(201, {ok: true, persona, kind, alias});
      }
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
      if (root && !await matchesScope(room)) return finish(403, {error: 'Room is not authorized'});
      await add(file);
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
