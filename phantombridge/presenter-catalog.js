'use strict';

const fs = require('node:fs');
const path = require('node:path');

const ID = /^[a-z0-9][a-z0-9-]{0,47}$/;
const MAX_PDF_BYTES = 25 * 1024 * 1024;
const MAX_VIDEO_BYTES = 100 * 1024 * 1024;

function entryName(kind, id) {
  if (typeof id !== 'string' || !ID.test(id) || !['pdf', 'video'].includes(kind)) {
    throw new Error('Invalid catalog type or alias');
  }
  return id + '.' + kind;
}

function trustedDirectory(directory) {
  const resolved = fs.realpathSync(directory);
  const info = fs.lstatSync(resolved);
  const uid = process.getuid?.();
  if (resolved !== path.resolve(directory) || !info.isDirectory() ||
      (uid !== undefined && ((info.uid !== 0 && info.uid !== uid) || (info.mode & 0o022)))) {
    throw new Error('Catalog directory must be a canonical, administrator-managed directory');
  }
  return info;
}

function managedFile(directory, kind, id) {
  if (!directory) return null;
  const file = path.join(directory, entryName(kind, id));
  try {
    const owner = trustedDirectory(directory);
    const info = fs.lstatSync(file);
    if (!info.isFile() || (process.getuid && (info.uid !== owner.uid || info.gid !== owner.gid ||
        (info.mode & 0o027)))) return null;
    return file;
  } catch {
    return null;
  }
}

function mediaType(header) {
  if (header.subarray(0, 5).toString('ascii') === '%PDF-') return 'application/pdf';
  if (header.subarray(4, 8).toString('ascii') === 'ftyp') return 'video/mp4';
  if (header.subarray(0, 4).equals(Buffer.from('1a45dfa3', 'hex')) &&
      header.includes(Buffer.from([0x42, 0x82, 0x84, 0x77, 0x65, 0x62, 0x6d]))) return 'video/webm';
  return null;
}

module.exports = {ID, MAX_PDF_BYTES, MAX_VIDEO_BYTES, entryName, trustedDirectory, managedFile, mediaType};
