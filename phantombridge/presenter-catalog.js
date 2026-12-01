'use strict';

const fs = require('node:fs');
const path = require('node:path');

const ID = /^[a-z0-9][a-z0-9-]{0,47}$/;
const ROOM = /^[a-z0-9][a-z0-9_-]{0,127}$/;
const DEPARTMENT = /^[a-z0-9][a-z0-9_-]{0,79}$/;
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

function meetingDirectory(root, department, room, create = false) {
  if (!DEPARTMENT.test(department) || (room !== undefined && !ROOM.test(room))) {
    throw new Error('Invalid meeting catalog scope');
  }
  trustedDirectory(root);
  let directory = root;
  for (const segment of room === undefined ? [department] : [department, room]) {
    directory = path.join(directory, segment);
    if (create) {
      // The shared root supplies setgid inheritance. Dedicated DynamicUser
      // units may prohibit requesting setgid in the mkdir mode.
      try { fs.mkdirSync(directory, {mode: 0o750}); }
      catch (error) { if (error.code !== 'EEXIST') throw error; }
    }
    try { trustedDirectory(directory); }
    catch (error) { if (!create && error.code === 'ENOENT') return null; throw error; }
  }
  return directory;
}

function deleteMeeting(root, department, room) {
  const directory = meetingDirectory(root, department, room);
  if (!directory) return;
  if (room !== undefined) {
    fs.rmSync(directory, {recursive: true, force: true});
    return;
  }
  for (const entry of fs.readdirSync(directory, {withFileTypes: true})) {
    if (entry.isDirectory() && ROOM.test(entry.name)) deleteMeeting(root, department, entry.name);
  }
}

function mediaType(header) {
  if (header.subarray(0, 5).toString('ascii') === '%PDF-') return 'application/pdf';
  if (header.subarray(4, 8).toString('ascii') === 'ftyp') return 'video/mp4';
  if (header.subarray(0, 4).equals(Buffer.from('1a45dfa3', 'hex')) &&
      header.includes(Buffer.from([0x42, 0x82, 0x84, 0x77, 0x65, 0x62, 0x6d]))) return 'video/webm';
  return null;
}

module.exports = {
  ID, ROOM, DEPARTMENT, MAX_PDF_BYTES, MAX_VIDEO_BYTES, entryName, trustedDirectory,
  managedFile, mediaType, meetingDirectory, deleteMeeting,
};
