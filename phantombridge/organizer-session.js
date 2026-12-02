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
  const {rooms} = config;
  if (rooms === undefined) return () => true;
  if (!Array.isArray(rooms) || rooms.length === 0 || rooms.some(room =>
    typeof room !== 'string' || !ROOM.test(room))) {
    throw new Error('Expected exact organizer verification room names');
  }
  const protectedRooms = new Set(rooms);
  return room => protectedRooms.has(room);
}

module.exports = {NS, organizerVerifier, organizerMac, organizerVerificationRequired};
