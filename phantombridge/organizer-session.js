'use strict';

const fs = require('node:fs');
const path = require('node:path');
const {createHmac, timingSafeEqual} = require('node:crypto');
const {ROOM} = require('./presenter-catalog');

const NS = 'urn:phantommeet:organizer:1';
const HEX = /^[0-9a-f]{64}$/;
const MAX_LIFETIME = 600;

function organizerMac(key, occupant, jid, identity, expires) {
  return createHmac('sha256', key)
    .update([NS, occupant, jid, identity, String(expires)].join('\n')).digest('hex');
}

function organizerVerifier(config) {
  if (!path.isAbsolute(config?.keyFile ?? '')) throw new Error('Expected absolute organizer key file path');
  const key = fs.readFileSync(config.keyFile, 'utf8').trim();
  if (!HEX.test(key)) throw new Error('Expected a 256-bit hex organizer attestation key');
  return (room, occupant, jid, proof, now = Math.floor(Date.now() / 1000)) => {
    if (!ROOM.test(room) || !occupant?.startsWith(room + '@') || !jid ||
        [occupant, jid].some(value => value.length > 1024 || /[\r\n]/.test(value)) ||
        !HEX.test(proof?.identity ?? '') || !HEX.test(proof?.mac ?? '') ||
        !/^\d{10}$/.test(proof?.exp ?? '')) return null;
    const expires = Number(proof.exp);
    if (expires <= now || expires > now + MAX_LIFETIME) return null;
    const expected = organizerMac(key, occupant, jid, proof.identity, expires);
    return timingSafeEqual(Buffer.from(proof.mac, 'hex'), Buffer.from(expected, 'hex'))
      ? {identity: proof.identity, expires} : null;
  };
}

function organizerVerificationRequired(config) {
  if (!config) return () => false;
  const {rooms, issuedRoomsDirectory} = config;
  if (rooms === undefined && issuedRoomsDirectory === undefined) return () => true;
  if (rooms !== undefined && (!Array.isArray(rooms) || rooms.length === 0 || rooms.some(room =>
    typeof room !== 'string' || !ROOM.test(room)))) {
    throw new Error('Expected exact organizer verification room names');
  }
  const protectedRooms = new Set(rooms);
  if (issuedRoomsDirectory === undefined) return room => protectedRooms.has(room);
  if (!path.isAbsolute(issuedRoomsDirectory)) throw new Error('Expected absolute issued rooms directory');
  const handle = fs.lstatSync(issuedRoomsDirectory);
  const protectedDirectory = info => info.isDirectory() && info.uid === 0 && !(info.mode & 0o022);
  if (!protectedDirectory(handle)) throw new Error('Expected an operator-owned issued rooms directory');
  return room => {
    if (protectedRooms.has(room) || !ROOM.test(room)) return true;
    try {
      const current = fs.lstatSync(issuedRoomsDirectory);
      if (!protectedDirectory(current) || current.dev !== handle.dev || current.ino !== handle.ino) return true;
      return fs.lstatSync(path.join(issuedRoomsDirectory, room), {throwIfNoEntry: false}) !== undefined;
    } catch {
      return true;
    }
  };
}

module.exports = {NS, organizerVerifier, organizerMac, organizerVerificationRequired};
