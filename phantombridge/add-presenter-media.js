#!/usr/bin/env node
'use strict';

const {constants} = require('node:fs');
const fs = require('node:fs/promises');
const path = require('node:path');
const {parseArgs} = require('node:util');
const {presenterPolicies} = require('./room-presenter');
const {entryName, meetingDirectory, trustedDirectory, mediaType, MAX_PDF_BYTES, MAX_VIDEO_BYTES} = require('./presenter-catalog');

async function addMedia(config, persona, kind, id, source, scope) {
  const {policies} = presenterPolicies(config);
  const policy = policies.get(persona.toLowerCase());
  if (config.meetingCatalogDirectory) {
    if (!scope?.room || !policy?.departments?.has(scope.department)) throw new Error('Catalog not authorized');
    const directory = meetingDirectory(config.meetingCatalogDirectory, scope.department, scope.room, true);
    await copyMedia(directory, kind, id, source);
    return policy.name;
  }
  if (!policy?.directory) throw new Error('Persona has no managed catalog');
  if ((kind === 'pdf' ? policy.decks : policy.videos).has(id)) {
    throw new Error('Alias is already registered in the bridge configuration');
  }
  await copyMedia(policy.directory, kind, id, source);
  return policy.name;
}

async function copyMedia(directory, kind, id, source) {
  const name = entryName(kind, id);
  const owner = trustedDirectory(directory);
  if (process.getuid && owner.uid !== process.getuid()) {
    throw new Error('Run this command as the catalog directory owner');
  }

  const input = await fs.open(source, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  let temporary;
  try {
    const info = await input.stat();
    const limit = kind === 'pdf' ? MAX_PDF_BYTES : MAX_VIDEO_BYTES;
    if (!info.isFile() || !info.size || info.size > limit) throw new Error('Invalid media file or size');
    const header = Buffer.alloc(4096);
    const {bytesRead} = await input.read(header, 0, header.length, 0);
    const type = mediaType(header.subarray(0, bytesRead));
    if (kind === 'pdf' ? type !== 'application/pdf' : !type?.startsWith('video/')) {
      throw new Error('Media content must be PDF, MP4 or WebM as selected');
    }

    temporary = await fs.mkdtemp(path.join(directory, '.add-'));
    const pending = path.join(temporary, name);
    const output = await fs.open(pending, 'wx', 0o600);
    try {
      const buffer = Buffer.allocUnsafe(64 * 1024);
      let copied = 0;
      while (copied < info.size) {
        const {bytesRead} = await input.read(buffer, 0, Math.min(buffer.length, info.size - copied), copied);
        if (!bytesRead) throw new Error('Source changed while being copied');
        await output.writeFile(buffer.subarray(0, bytesRead));
        copied += bytesRead;
      }
      const last = await input.stat();
      if ((await output.stat()).size !== info.size ||
          last.size !== info.size || last.mtimeMs !== info.mtimeMs || last.ctimeMs !== info.ctimeMs) {
        throw new Error('Source changed while being copied');
      }
      if (process.getuid && (await output.stat()).gid !== owner.gid) {
        await output.chown(owner.uid, owner.gid);
      }
      await output.chmod(0o640);
      await output.sync();
    } finally {
      await output.close();
    }
    try {
      // The final alias appears atomically and an existing entry cannot be replaced.
      await fs.link(pending, path.join(directory, name));
    } catch (error) {
      if (error.code === 'EEXIST') throw new Error('Alias is already registered in this catalog');
      throw error;
    }
  } finally {
    await input.close();
    if (temporary) await fs.rm(temporary, {recursive: true, force: true});
  }
}

async function main() {
  const {values} = parseArgs({
    options: {
      config: {type: 'string'},
      persona: {type: 'string'},
      type: {type: 'string'},
      alias: {type: 'string'},
      file: {type: 'string'},
    },
  });
  const {config, persona, type, alias, file} = values;
  if (!config || !persona || !type || !alias || !file) {
    throw new Error('Usage: add-presenter-media --config FILE --persona NAME --type pdf|video --alias ID --file FILE');
  }
  const {roomPresenter} = JSON.parse(await fs.readFile(config, 'utf8'));
  const registered = await addMedia(roomPresenter, persona, type, alias, file);
  console.log('Registered ' + type + ' ' + alias + ' for ' + registered);
}

if (require.main === module) {
  main().catch(error => {
    console.error(error.message);
    process.exitCode = 1;
  });
}

module.exports = {addMedia, copyMedia};
