'use strict';

const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const mode = process.env.PHANTOMBRIDGE_TEST_ROOM_MODE;
if (!mode) {
  for (const testMode of ['jitsi', 'both']) {
    execFileSync(process.execPath, [__filename], {
      env: {...process.env, PHANTOMBRIDGE_TEST_ROOM_MODE: testMode},
      stdio: 'inherit',
    });
  }
  process.exit(0);
}
const {EventEmitter} = require('node:events');
const path = require('node:path');
const {createCipheriv, createECDH, hkdfSync, randomBytes} = require('node:crypto');
const {setTimeout: delay} = require('node:timers/promises');
const {generateSecretKey, getPublicKey, getEventHash, finalizeEvent, nip19} = require('nostr-tools');
const nip44 = require('nostr-tools/nip44');
const {setup} = require('./testlib.js');

const agentKey = generateSecretKey();
const otherKey = generateSecretKey();
const relayKey = generateSecretKey();
const keyA = generateSecretKey();
const keyB = generateSecretKey();
const rooms = ['test-room-a', 'test-room-b'];
process.env.TEST_JITSI_RELAY = nip19.nsecEncode(relayKey);
process.env.TEST_ROOM_A = nip19.nsecEncode(keyA);
process.env.TEST_ROOM_B = nip19.nsecEncode(keyB);
process.env.TEST_XMPP_PASSWORD = 'synthetic';
setup({
  mode,
  restrictJoinsToReplyRooms: true,
  xmpp: {password: 'env:TEST_XMPP_PASSWORD'},
  agents: {tester: getPublicKey(agentKey), other: getPublicKey(otherKey)},
  roomAgents: {'test-room-a': ['tester'], 'test-room-b': ['tester']},
  roomPresenter: {
    persona: 'tester', host: 'meet.example.invalid', chrome: path.resolve('chrome'),
    pdftoppm: path.resolve('pdftoppm'), decks: {demo: path.resolve('demo.pdf')},
  },
  routing: {permissions: {tester: ['other']}},
  nostr: {
    relay: 'ws://127.0.0.1:19999',
    nsec: 'env:PHANTOMBRIDGE_TEST_NSEC',
    relayNsec: 'env:TEST_JITSI_RELAY',
    roomReplySecrets: {'test-room-a': 'env:TEST_ROOM_A', 'test-room-b': 'env:TEST_ROOM_B'},
  },
});

const xmppLib = require('@xmpp/client');
const xml = xmppLib.xml;
const xmpp = new EventEmitter();
const conference = '@conference.meet.example.com';
const sent = [];
const presences = [];
let onPresence = confirmPresence;

function confirmPresence(stanza) {
  xmpp.emit('stanza', xml('presence', {from: stanza.attrs.to, id: stanza.attrs.id},
    xml('x', {xmlns: 'http://jabber.org/protocol/muc#user'}, xml('status', {code: '110'}))));
}

xmpp.send = async (stanza) => {
  assert.equal(xmpp.status, 'online', 'No stanza may be sent before XMPP authentication');
  if (stanza.is('message')) sent.push(stanza);
  if (stanza.is('presence') && !stanza.attrs.type) {
    presences.push(stanza);
    onPresence(stanza);
  }
  if (stanza.is('iq')) {
    xmpp.emit('stanza', xml('iq', {type: 'result', id: stanza.attrs.id, from: 'focus.test'},
      xml('conference', {xmlns: 'http://jitsi.org/protocol/focus', ready: 'true'})));
  }
};

const socketFrames = [];
globalThis.WebSocket = class {
  constructor() {
    this.frames = [];
    socketFrames.push(this);
    queueMicrotask(() => this.receive(['AUTH', 'test-challenge']));
  }
  send(frame) {
    const data = JSON.parse(frame);
    this.frames.push(data);
    if (data[0] === 'AUTH') {
      this.receive(['OK', 'unrelated-event-id', true]);
      setTimeout(() => {
        assert.ok(!this.frames.some(frame => frame[0] === 'REQ' || frame[0] === 'EVENT'));
        this.receive(['OK', data[1].id, true]);
      }, 380);
    }
    if (data[0] === 'EVENT') queueMicrotask(() => this.receive(['OK', data[1].id, true]));
  }
  receive(frame) {
    return this.onmessage({data: JSON.stringify(frame)});
  }
  close() {}
};

const Module = require('node:module');
const load = Module._load;
const publications = [];
Module._load = function (name, ...args) {
  if (name === '@xmpp/client') return {...xmppLib, client: () => xmpp};
  if (name === './room-presenter.js') {
    const {createRoomPresenter} = load.call(this, name, ...args);
    return {createRoomPresenter: config => createRoomPresenter(config, {
      publish: async job => { publications.push(job); job.ready(); },
    })};
  }
  return load.call(this, name, ...args);
};
const bridge = require('./bridge.js');
Module._load = load;

function wrap(senderKey, recipient, content, claimedRecipient = recipient) {
  const created_at = Math.floor(Date.now() / 1000);
  const rumor = {kind: 14, created_at, pubkey: getPublicKey(senderKey), tags: [['p', claimedRecipient]], content};
  rumor.id = getEventHash(rumor);
  const seal = finalizeEvent({
    kind: 13, created_at, tags: [], content: nip44.encrypt(JSON.stringify(rumor),
      nip44.getConversationKey(senderKey, recipient)),
  }, senderKey);
  const ephemeral = generateSecretKey();
  return finalizeEvent({
    kind: 1059, created_at, tags: [['p', recipient]], content: nip44.encrypt(JSON.stringify(seal),
      nip44.getConversationKey(ephemeral, recipient)),
  }, ephemeral);
}

function wrapV2(senderKey, recipient, content, claimedSender = getPublicKey(senderKey)) {
  const tags = [['p', recipient], ['v', 'pc-v2']];
  const created_at = Math.floor(Date.now() / 1000);
  const rumor = {kind: 14, created_at, pubkey: claimedSender, tags, content};
  rumor.id = getEventHash(rumor);
  const ecdh = createECDH('secp256k1');
  ecdh.setPrivateKey(senderKey);
  const shared = ecdh.computeSecret(Buffer.from('02' + recipient, 'hex'));
  const key = hkdfSync('sha256', shared, Buffer.alloc(0), 'pc-v2', 32);
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  const data = Buffer.concat([nonce, cipher.update(JSON.stringify(rumor)), cipher.final(), cipher.getAuthTag()]);
  return finalizeEvent({kind: 1059, created_at, tags, content: data.toString('base64url')}, generateSecretKey());
}

function decodeSent(event) {
  const seal = JSON.parse(nip44.decrypt(event.content, nip44.getConversationKey(agentKey, event.pubkey)));
  return JSON.parse(nip44.decrypt(seal.content, nip44.getConversationKey(agentKey, seal.pubkey)));
}

async function until(predicate) {
  for (let i = 0; i < 80; i++) {
    if (predicate()) return;
    await delay(25);
  }
  assert.fail('Timed out waiting for expected bridge activity');
}

async function run() {
  const bridgePk = getPublicKey(nip19.decode(process.env.PHANTOMBRIDGE_TEST_NSEC).data);
  const publicKeys = [keyA, keyB].map(getPublicKey);
  const unconfigured = await bridge._joinRoomForTest('room-without-reply-identity');
  assert.deepEqual(unconfigured, {ok: false, error: 'room has no configured reply identity'});
  xmpp.status = 'open';
  let joined = false;
  const first = bridge._joinRoomForTest(rooms[0], {nick: 'tester', displayName: 'Test Persona'});
  const duplicate = bridge._joinRoomForTest(rooms[0], {nick: 'duplicate'});
  first.then(() => { joined = true; });
  onPresence = stanza => xmpp.emit('stanza', xml('presence', {from: stanza.attrs.to},
    xml('x', {xmlns: 'http://jabber.org/protocol/muc#user'}, xml('status', {code: '100'}))));
  await delay(120);
  assert.equal(presences.length, 0);
  xmpp.status = 'online';
  await until(() => presences.length === 1);
  assert.equal(joined, false, 'Only Jitsi self-presence confirms the join');
  confirmPresence(presences[0]);
  assert.equal((await first).ok, true);
  assert.equal((await duplicate).ok, true);

  onPresence = stanza => xmpp.emit('stanza', xml('presence', {
    from: stanza.attrs.to, type: 'error', id: stanza.attrs.id,
  }, xml('error', {type: 'auth'}, xml('not-authorized', {xmlns: 'urn:ietf:params:xml:ns:xmpp-stanzas'}))));
  assert.deepEqual(await bridge._joinRoomForTest(rooms[1], {nick: 'other'}),
    {ok: false, error: 'Jitsi rejected the room presence: not-authorized'});
  onPresence = () => {
    xmpp.status = 'disconnect';
    xmpp.emit('disconnect');
  };
  const reconnect = bridge._joinRoomForTest(rooms[1], {nick: 'other'});
  await until(() => presences.length === 3);
  onPresence = confirmPresence;
  xmpp.status = 'online';
  assert.equal((await reconnect).ok, true);
  assert.deepEqual(presences.map(stanza => [
    stanza.attrs.to.split('/').at(-1),
    stanza.getChild('nick', 'http://jabber.org/protocol/nick')?.getText(),
  ]), [['tester', 'Test Persona'], ['other', 'other'], ['other', 'other'], ['other', 'other']]);
  bridge._subscribeIncomingForTest();
  const subs = socketFrames.slice();
  await until(() => subs.length === 3 && subs.every(socket => socket.frames.some(frame => frame[0] === 'REQ')));
  assert.deepEqual(subs.map(socket => socket.frames.find(frame => frame[0] === 'AUTH')[1].pubkey),
    [bridgePk, ...publicKeys]);
  assert.deepEqual(subs.map(socket => socket.frames.find(frame => frame[0] === 'REQ')[2]['#p']),
    [[bridgePk], ...publicKeys.map(pk => [pk])]);

  for (const [i, room] of rooms.entries()) {
    xmpp.emit('stanza', xml('message', {type: 'groupchat', from: room + conference + '/human'},
      xml('body', {}, 'Question ' + i)));
  }
  xmpp.emit('stanza', xml('message', {type: 'chat', from: rooms[0] + conference + '/human'},
    xml('body', {}, 'private test')));
  await until(() => socketFrames.flatMap(socket => socket.frames).filter(frame => frame[0] === 'EVENT').length === 2);
  assert.equal(socketFrames.length, subs.length + 2, 'Private Jitsi input must not publish');
  const forwarded = socketFrames.slice(3).map(socket => decodeSent(socket.frames.find(frame => frame[0] === 'EVENT')[1]));
  for (const [i, message] of forwarded.entries()) {
    assert.equal(message.pubkey, publicKeys[i]);
    assert.match(message.content, new RegExp('Question ' + i));
  }

  // Reply to B first, then A. A must never be redirected by the last room seen.
  const replyB = wrapV2(agentKey, publicKeys[1], 'Answer B');
  const replyA = wrap(agentKey, publicKeys[0], 'Answer A');
  const rejected = [
    wrap(agentKey, publicKeys[0], '/dm someone private text'),
    wrap(agentKey, publicKeys[0], '@other private text'),
    wrap(agentKey, publicKeys[0], 'join [test-room-b]'),
    wrap(agentKey, publicKeys[0], '[test-room-b] redirect'),
    wrapV2(otherKey, publicKeys[0], 'Agent outside roster'),
    wrapV2(agentKey, publicKeys[0], 'Sender impersonation', getPublicKey(otherKey)),
    wrapV2(agentKey, publicKeys[0], '/dm someone private text'),
  ];
  await subs[2].receive(['EVENT', 'bridge-in', replyB]);
  await subs[1].receive(['EVENT', 'bridge-in', replyA]);
  for (const event of rejected) await subs[1].receive(['EVENT', 'bridge-in', event]);
  await until(() => sent.length >= 2 && rejected.every(event => bridge.isSeen(event.id) && bridge.deliveryStatus(event.id) === null));
  assert.deepEqual(sent.map(stanza => [stanza.attrs.type, stanza.attrs.to.split('@')[0], stanza.getChildText('body')]).sort(),
    [['groupchat', rooms[0], '[tester] Answer A'], ['groupchat', rooms[1], '[tester] Answer B']]);
  assert.equal(socketFrames.length, subs.length + 2, 'Inter-agent routing must not run');

  const prompt = 'Tester, show the presentation demo';
  const from = rooms[0] + conference + '/human';
  const muc = 'http://jabber.org/protocol/muc#user';
  xmpp.emit('stanza', xml('presence', {from}, xml('x', {xmlns: muc}, xml('item', {role: 'participant'}))));
  xmpp.emit('stanza', xml('message', {type: 'groupchat', from}, xml('body', {}, prompt)));
  xmpp.emit('stanza', xml('presence', {from}, xml('x', {xmlns: muc}, xml('item', {role: 'moderator'}))));
  xmpp.emit('stanza', xml('message', {type: 'groupchat', from},
    xml('body', {}, prompt), xml('delay', {xmlns: 'urn:xmpp:delay'})));
  xmpp.emit('stanza', xml('message', {type: 'chat', from}, xml('body', {}, prompt)));
  assert.equal(publications.length, 0);
  const originalLog = console.log;
  const presenterLogs = [];
  console.log = (...parts) => presenterLogs.push(parts.join(' '));
  try {
    xmpp.emit('stanza', xml('message', {type: 'groupchat', from}, xml('body', {}, prompt)));
    await until(() => sent.length === 3);
  } finally {
    console.log = originalLog;
  }
  assert.ok(presenterLogs.every(line => !line.includes('Presentación iniciada: demo')));
  assert.equal(publications.length, 1);
  assert.equal(publications[0].room, rooms[0]);
  assert.equal(sent[2].getChildText('body'), '[PhantomMeet] Presentación iniciada: demo');
}

run().then(() => process.exit(0), (error) => { console.error(error); process.exit(1); });
