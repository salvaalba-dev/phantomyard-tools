'use strict';

const http = require('node:http');
const path = require('node:path');
const {spawn} = require('node:child_process');
const {parsePresentationPlan, MAX_TEXT} = require('./presenter-conversation');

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

function main() {
  const [binary, persona, flag] = process.argv.slice(2);
  if (flag || !path.isAbsolute(binary ?? '') || !/^[a-z0-9_-]{1,48}$/.test(persona ?? '') ||
      process.env.LISTEN_PID !== String(process.pid) || process.env.LISTEN_FDS !== '1' || process.getuid() === 0) {
    throw new Error('A non-root persona and a systemd-activated socket are required');
  }
  let active = false;
  const server = http.createServer({maxHeaderSize: 4096, requestTimeout: 5000}, async (req, res) => {
    if (req.method !== 'POST' || req.url !== '/') return res.writeHead(404).end();
    if (active) return res.writeHead(429).end();
    const length = Number(req.headers['content-length']);
    if (!Number.isInteger(length) || length < 1 || length > MAX_TEXT * 6 + 20) return res.writeHead(400).end();
    active = true;
    try {
      let raw = '';
      req.setEncoding('utf8');
      for await (const chunk of req) {
        raw += chunk;
        if (Buffer.byteLength(raw) > length) throw new Error('Oversized planner request');
      }
      const {text} = JSON.parse(raw);
      if (typeof text !== 'string' || !text.trim() || text.length > MAX_TEXT) return res.writeHead(400).end();
      const plan = await interpret(binary, persona, text);
      res.writeHead(200, {'Content-Type': 'application/json', 'Cache-Control': 'no-store'})
        .end(JSON.stringify(plan ?? {action: 'none'}));
    } catch { res.writeHead(503).end(); }
    finally { active = false; }
  });
  server.listen({fd: 3});
}

if (require.main === module) main();
