'use strict';

const http = require('node:http');
const path = require('node:path');
const {spawn} = require('node:child_process');
const fs = require('node:fs');
const {parsePresentationPlan, MAX_TEXT} = require('./presenter-conversation');
const {driveId} = require('./presenter-drive');

function interpret(binary, persona, text) {
  return new Promise((resolve, reject) => {
    const child = spawn(binary, ['ask', 'stdin', '--presentation-planner', '--persona', persona], {
      stdio: ['pipe', 'pipe', 'ignore'], signal: AbortSignal.timeout(50000), killSignal: 'SIGKILL',
    });
    let output = '';
    child.stdout.on('data', chunk => {
      output += chunk;
      if (Buffer.byteLength(output) > 4096) child.kill('SIGKILL');
    });
    child.stdin.on('error', reject);
    child.once('error', reject);
    child.once('close', code => code === 0 ? resolve(parsePresentationPlan(output))
      : reject(new Error('Presentation interpretation failed')));
    child.stdin.end(text);
  });
}

function findDriveFile(socketPath, title) {
  return new Promise((resolve, reject) => {
    const request = http.request({socketPath, method: 'POST', path: '/resolve-name',
      signal: AbortSignal.timeout(20000), headers: {'Content-Length': Buffer.byteLength(title)}}, async res => {
      try {
        if (res.statusCode === 404) {
          res.resume();
          return resolve(null);
        }
        if (res.statusCode !== 200) throw new Error('Drive lookup failed');
        let id = '';
        for await (const chunk of res) {
          id += chunk;
          if (id.length > 150) throw new Error('Drive lookup returned an invalid reference');
        }
        resolve(driveId(id) === id ? id : null);
      } catch (error) {
        res.destroy();
        reject(error);
      }
    });
    request.once('error', reject);
    request.end(title);
  });
}

function main() {
  const [binary, persona, config, flag] = process.argv.slice(2);
  if (flag || !path.isAbsolute(binary ?? '') || !/^[a-z0-9_-]{1,48}$/.test(persona ?? '') ||
      process.env.LISTEN_PID !== String(process.pid) || process.env.LISTEN_FDS !== '1' || process.getuid() === 0) {
    throw new Error('A non-root persona and a systemd-activated socket are required');
  }
  const sockets = new Map(config ? Object.entries(JSON.parse(fs.readFileSync(config, 'utf8'))) : []);
  for (const [department, socket] of sockets) {
    if (!/^[a-z0-9_-]{1,64}$/.test(department) || !path.isAbsolute(socket)) throw new Error('Invalid Drive socket policy');
  }
  let active = false;
  const server = http.createServer({maxHeaderSize: 4096, requestTimeout: 5000}, async (req, res) => {
    if (req.method !== 'POST' || req.url !== '/') return res.writeHead(404).end();
    if (active) return res.writeHead(429).end();
    const length = Number(req.headers['content-length']);
    if (!Number.isInteger(length) || length < 1 || length > MAX_TEXT * 6 + 128) return res.writeHead(400).end();
    active = true;
    try {
      let raw = '';
      req.setEncoding('utf8');
      for await (const chunk of req) {
        raw += chunk;
        if (Buffer.byteLength(raw) > length) throw new Error('Oversized planner request');
      }
      const {text, department} = JSON.parse(raw);
      if (typeof text !== 'string' || !text.trim() || text.length > MAX_TEXT) return res.writeHead(400).end();
      const plan = await interpret(binary, persona, text);
      let fileId;
      if (plan?.action === 'drive') {
        const socket = sockets.get(department);
        fileId = null;
        if (socket && text.normalize('NFC').toLowerCase().includes(plan.target.normalize('NFC').toLowerCase())) {
          fileId = plan.target.startsWith('https://') ? driveId(plan.target)
            : await findDriveFile(socket, plan.target.trim());
        }
      }
      res.writeHead(200, {'Content-Type': 'application/json', 'Cache-Control': 'no-store'})
        .end(JSON.stringify({plan: plan ?? {action: 'none'}, fileId}));
    } catch { res.writeHead(503).end(); }
    finally { active = false; }
  });
  server.listen({fd: 3});
}

if (require.main === module) main();
