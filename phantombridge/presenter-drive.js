'use strict';

const fs = require('node:fs/promises');
const {createWriteStream} = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const {Transform} = require('node:stream');
const {pipeline} = require('node:stream/promises');
const {MAX_PDF_BYTES, meetingDirectory} = require('./presenter-catalog');

const DRIVE_ID = /^[a-zA-Z0-9_-]{10,150}$/;

function driveId(value) {
  if (DRIVE_ID.test(value)) return value;
  try {
    const url = new URL(value);
    if (url.protocol !== 'https:' || url.username || url.password || url.port) return null;
    let id;
    if (url.hostname === 'drive.google.com') {
      id = /^\/file\/d\/([^/]+)(?:\/view)?\/?$/.exec(url.pathname)?.[1];
      if (url.pathname === '/open') id = url.searchParams.get('id');
    } else if (url.hostname === 'docs.google.com') {
      id = /^\/(?:document|spreadsheets|presentation)\/d\/([^/]+)(?:\/(?:edit|view))?\/?$/.exec(url.pathname)?.[1];
    }
    return id && DRIVE_ID.test(id) ? id : null;
  } catch {
    return null;
  }
}

async function copyDriveDocument({root, department, room, id, socket, reference, byName, signal, authorize}) {
  const {copyMedia} = require('./add-presenter-media');
  if (byName ? !reference || reference.length > 200 : !DRIVE_ID.test(reference)) {
    throw new Error('Invalid Drive document');
  }
  const deadline = AbortSignal.any([signal, AbortSignal.timeout(60000)]);
  const staging = await fs.mkdtemp(path.join(os.tmpdir(), 'phantommeet-drive-'));
  try {
    const temp = path.join(staging, 'document.pdf');
    const response = await new Promise((resolve, reject) => {
      const request = http.request({socketPath: socket, path: byName ? '/by-name' : '/', method: 'POST', signal: deadline,
        headers: {'Content-Type': 'text/plain', 'Content-Length': Buffer.byteLength(reference)}}, resolve);
      request.once('error', reject);
      request.end(reference);
    });
    if (byName && response.statusCode === 404) {
      response.destroy();
      return null;
    }
    if (response.statusCode !== 200 || response.headers['content-type'] !== 'application/pdf') {
      response.destroy();
      throw new Error('Drive document unavailable');
    }
    let size = 0;
    const limit = new Transform({
      transform(chunk, encoding, done) {
        size += chunk.length;
        if (size > MAX_PDF_BYTES) return done(new Error('Drive document too large'));
        done(null, chunk);
      },
    });
    await pipeline(response, limit, createWriteStream(temp, {flags: 'wx', mode: 0o600}), {signal: deadline});
    deadline.throwIfAborted();
    if (!authorize()) throw new Error('Room presentation no longer authorized');
    const directory = meetingDirectory(root, department, room, true);
    await copyMedia(directory, 'pdf', id, temp);
    return path.join(directory, id + '.pdf');
  } finally {
    await fs.rm(staging, {recursive: true, force: true});
  }
}

module.exports = {driveId, copyDriveDocument};
