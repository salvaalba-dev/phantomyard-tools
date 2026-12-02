'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const {createRoomPresenter} = require('./room-presenter');
const {addMedia} = require('./add-presenter-media');
const {driveId} = require('./presenter-drive');
const {webDestination, publicWebUrl, webEgressSettings} = require('./presenter-web');
const {createConversationPresenter, parsePresentationPlan} = require('./presenter-conversation');
const {organizerVerifier, organizerMac, organizerVerificationRequired} = require('./organizer-session');

async function checkOrganizerSession() {
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'organizer-session-'));
  try {
    const keyFile = path.join(tmp, 'key');
    const key = 'a'.repeat(64);
    await fs.writeFile(keyFile, key);
    const verify = organizerVerifier({keyFile});
    const now = 1800000000;
    const exp = now + 60;
    const room = 'test-room';
    const required = organizerVerificationRequired({keyFile, rooms: [room]});
    assert.equal(required(room), true);
    assert.equal(required('another-room'), false);
    assert.equal(organizerVerificationRequired({keyFile})('another-room'), true);
    assert.equal(organizerVerificationRequired(undefined)(room), false);
    assert.throws(() => organizerVerificationRequired({keyFile, rooms: ['test-*']}));
    assert.throws(() => organizerVerificationRequired({keyFile, rooms: []}));
    if (process.getuid?.() === 0) {
      const issuedRoomsDirectory = path.join(tmp, 'issued');
      await fs.mkdir(issuedRoomsDirectory, {mode: 0o755});
      const issued = organizerVerificationRequired({keyFile, issuedRoomsDirectory, rooms: ['pilot']});
      assert.equal(issued('pilot'), true);
      assert.equal(issued(room), false);
      await fs.writeFile(path.join(issuedRoomsDirectory, room), '');
      assert.equal(issued(room), true);
      assert.equal(issued('another-room'), false);
      await fs.rename(issuedRoomsDirectory, issuedRoomsDirectory + '-moved');
      assert.equal(issued('another-room'), true);
    }
    const endpoint = room + '@conference.example.test/endpoint';
    const jid = 'session@meet.example.test/connection';
    const identity = 'b'.repeat(64);
    const proof = {identity, exp: String(exp), mac: organizerMac(key, endpoint, jid, identity, exp)};
    assert.deepEqual(verify(room, endpoint, jid, proof, now), {identity, expires: exp});
    assert.equal(verify(room, endpoint, jid, undefined, now), null);
    assert.equal(verify(room, endpoint, 'different@meet.example.test/connection', proof, now), null);
    assert.equal(verify(room, endpoint + '-taken', jid, proof, now), null);
    assert.equal(verify('elsewhere', 'elsewhere@conference.example.test/endpoint', jid, proof, now), null);
    assert.equal(verify(room, endpoint, jid, proof, exp), null);
  } finally {
    await fs.rm(tmp, {recursive: true, force: true});
  }
}

async function checkConversationPresenter() {
  const socket = path.resolve('planner.sock');
  let allowed = true;
  let calls = 0;
  let plan = {action: 'drive', target: 'Workshop agenda.pdf', fileId: 'ResolvedFile123'};
  const controller = createConversationPresenter({first: {socket, moderatorDelegatesDrive: true}},
    new Set(['first', 'second']), async (target, text) => {
      assert.equal(target, socket);
      assert.match(text, /workshop|example\.com/i);
      return plan;
    });
  const options = {driveScope: async () => 'dept-a', perform: async (name, action, authorize) => {
    calls++;
    assert.equal(name, 'first');
    assert.ok(authorize());
    return action;
  }};
  assert.equal(controller.start('show the workshop agenda', () => allowed, options), null);
  const driveRequest = 'First, please show Workshop agenda.pdf';
  assert.deepEqual(await controller.start(driveRequest, () => allowed, options), {...plan, department: 'dept-a'});
  const webOnly = createConversationPresenter({first: {socket}}, new Set(['first']), async () => plan);
  assert.deepEqual(await webOnly.start(driveRequest, () => allowed, options), {denied: true});
  const protectedRoom = createConversationPresenter({first: {socket, moderatorDelegatesDrive: true,
    driveRooms: ['approved']}}, new Set(['first']), async () => plan);
  assert.deepEqual(await protectedRoom.start(driveRequest, () => allowed, {...options, room: 'other'}),
    {denied: true});
  await new Promise(resolve => setImmediate(resolve));
  allowed = false;
  assert.deepEqual(await controller.start('First, show the workshop agenda', () => allowed, options), {pass: true});
  allowed = true;
  const inFlight = controller.start(driveRequest, () => allowed, options);
  allowed = false;
  assert.deepEqual(await inFlight, {denied: true});
  assert.equal(calls, 1);
  assert.equal(parsePresentationPlan('{"action":"drive","target":"file","room":"elsewhere"}'), null);
  plan = {action: 'web', target: 'example.com'};
  assert.deepEqual(await controller.start('show the workshop website example.com', () => true,
    {...options, dedicated: 'first'}), plan);
}

async function checkMeetingCatalog() {
  const tmp = await fs.mkdtemp(path.join(await fs.realpath(os.tmpdir()), 'meeting-catalog-test-'));
  const socket = process.platform === 'win32' ? '\\\\.\\pipe\\presenter-' + path.basename(tmp) : path.join(tmp, 'drive.sock');
  const reference = 'ValidDocumentID123';
  const pdf = Buffer.from('%PDF-1.7\n');
  let requests = 0;
  const drive = http.createServer(async (req, res) => {
    let received = '';
    for await (const chunk of req) received += chunk;
    requests++;
    assert.equal(received, reference);
    res.writeHead(200, {'Content-Type': 'application/pdf', 'Content-Length': pdf.length}).end(pdf);
  });
  try {
    await new Promise((resolve, reject) => {
      drive.once('error', reject);
      drive.listen(socket, resolve);
    });
    const published = [];
    const presenter = createRoomPresenter({
      persona: 'example', host: 'meet.example.invalid', chrome: process.execPath, pdftoppm: process.execPath,
      orderLookup: [process.execPath], meetingCatalogDirectory: tmp, departments: ['dept-a'],
      driveSockets: {'dept-a': socket}, web: true,
    }, {
      lookup: async (_argv, room) => room === 'outside' ? 'dept-b' : 'dept-a',
      async publish(job) { published.push(job); job.ready(); },
    });
    const command = 'Example, muéstrame el documento de Drive https://drive.google.com/file/d/' + reference + '/view como agenda';
    assert.equal(driveId('https://drive.google.com.evil.example/file/d/' + reference + '/view'), null);
    assert.deepEqual(await presenter.start('room-a', command, () => false), {denied: true});
    assert.deepEqual(await presenter.start('outside', command), {denied: true});
    assert.equal(requests, 0);
    assert.deepEqual(await presenter.start('room-a', command), {id: 'agenda'});
    assert.deepEqual(await fs.readFile(published[0].file), pdf);
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(await presenter.applyPlan('room-a', 'example',
      {action: 'drive', target: 'Workshop agenda.pdf'}, () => true), {denied: true});
    const planned = await presenter.applyPlan('room-a', 'example',
      {action: 'drive', fileId: reference, department: 'dept-a'}, () => true);
    assert.match(planned.id, /^drive-/);
    assert.deepEqual(await fs.readFile(published.at(-1).file), pdf);
    assert.deepEqual(await presenter.start('room-b', 'Example, show the presentation agenda'), {missing: true});
    assert.deepEqual(await presenter.start('room-a', 'Example, show the presentation agenda'), {id: 'agenda'});
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(await presenter.start('room-a', 'Example, abre la web https://example.com/'), {id: 'web', web: true});
    assert.equal(published.at(-1).webUrl, 'https://example.com/');
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(await presenter.start('room-a', 'me gustaria qu eme muestres la web de example.com'),
      {id: 'web', web: true});
    assert.equal(published.at(-1).webUrl, 'https://example.com/');
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(await presenter.start('room-a', 'Example, ¿me muestras la web de example.com/a?x=1?'),
      {id: 'web', web: true});
    assert.equal(published.at(-1).webUrl, 'https://example.com/a?x=1');
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(await presenter.start('room-a', 'Example, ¿me muestras la web de\nexample.com\n?'),
      {id: 'web', web: true});
    assert.equal(published.at(-1).webUrl, 'https://example.com/');
    assert.deepEqual(await presenter.start('room-a', 'Example, ¿me muestras la web de example.com?', () => false),
      {denied: true});
    assert.deepEqual(await presenter.start('room-a', 'Example, abre la web http://example.com/'), {denied: true});
    assert.deepEqual(await presenter.start('room-a', 'Example, abre la web https://localhost/'), {denied: true});
    assert.equal(publicWebUrl('https://example.com:8443/'), null);
    assert.equal(publicWebUrl('https://alice:secret@example.com/'), null);
    const tokenFile = path.join(tmp, 'egress-token');
    const egress = {url: 'https://egress.example.test:8443', tokenFile};
    assert.equal(webEgressSettings(egress).url, egress.url);
    assert.throws(() => webEgressSettings({...egress, url: 'http://egress.example.test'}), /isolated web egress/);
    assert.throws(() => webEgressSettings({...egress, url: 'https://user:secret@egress.example.test'}), /isolated web egress/);
    const resolve = async () => ['93.184.215.14'];
    const local = new Set(['93.184.215.14']);
    assert.deepEqual(await webDestination('example.com', resolve), {address: '93.184.215.14', isolated: false});
    await assert.rejects(webDestination('example.com', resolve, local));
    assert.deepEqual(await webDestination('example.com', resolve, local, true), {isolated: true});
    await assert.rejects(webDestination('example.com', async () => ['93.184.215.14', '127.0.0.1'], local, true));
  } finally {
    await new Promise(resolve => drive.close(resolve));
    await fs.rm(tmp, {recursive: true, force: true});
  }
}

async function checkManagedCatalog(config) {
  const temp = await fs.mkdtemp(path.join(await fs.realpath(os.tmpdir()), 'presenter-catalog-'));
  try {
    const directory = path.join(temp, 'approved');
    await fs.mkdir(directory, {mode: 0o750});
    const registered = {...config, personas: {
      first: {...config.personas.first, catalogDirectory: directory},
      second: config.personas.second,
    }};
    const played = [];
    const bridge = createRoomPresenter(registered, {
      async lookup(argv, room) { return room === 'room-a' ? 'dept-a' : 'dept-b'; },
      async publish(job) { played.push(job); job.ready(); },
    });
    const sharedWeb = createRoomPresenter({...registered, web: true}, {
      async lookup() { return 'dept-a'; },
      async publish(job) { played.push(job); job.ready(); },
    });
    assert.equal(sharedWeb.start('room-a', '¿me muestras la web de example.com?'), null);
    assert.deepEqual(await sharedWeb.start('room-a', 'First, ¿me muestras la web de example.com?'),
      {id: 'web', web: true});
    assert.equal(played.pop().webUrl, 'https://example.com/');
    const pdf = path.join(temp, 'sample.pdf');
    const video = path.join(temp, 'sample.mp4');
    const webm = path.join(temp, 'sample.webm');
    await fs.writeFile(pdf, '%PDF-1.7\n');
    await fs.writeFile(video, Buffer.from('000000146674797069736f6d', 'hex'));
    await fs.writeFile(webm, Buffer.from('1a45dfa38b4282847765626d', 'hex'));
    assert.equal(bridge.start('room-a', 'first, show presentation meeting'), null);
    await assert.rejects(addMedia(registered, 'second', 'pdf', 'meeting', pdf), /no managed catalog/);
    await assert.rejects(addMedia(registered, 'first', 'pdf', '../meeting', pdf), /Invalid catalog/);
    await assert.rejects(addMedia(registered, 'first', 'pdf', 'demo', pdf), /bridge configuration/);
    await assert.rejects(addMedia(registered, 'first', 'video', 'meeting', pdf), /Media content/);
    await addMedia(registered, 'first', 'pdf', 'meeting', pdf);
    const race = await Promise.allSettled([
      addMedia(registered, 'first', 'video', 'meeting', video),
      addMedia(registered, 'first', 'video', 'meeting', webm),
    ]);
    assert.equal(race.filter(result => result.status === 'fulfilled').length, 1);
    assert.match(race.find(result => result.status === 'rejected').reason.message, /already registered/);
    assert.equal(bridge.start('room-a', 'second, play the video meeting'), null);
    assert.deepEqual(await bridge.start('room-b', 'first, play the video meeting'), {denied: true});
    assert.deepEqual(await bridge.start('room-a', 'first, show presentation meeting'), {id: 'meeting'});
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(await bridge.start('room-a', 'first, play video meeting'), {id: 'meeting', video: true});
    assert.deepEqual(played.map(job => job.file), ['meeting.pdf', 'meeting.video'].map(name => path.join(directory, name)));
    if (process.getuid) {
      const {mode} = await fs.stat(played[0].file);
      assert.equal(mode & 0o777, 0o640);
      await fs.symlink(pdf, path.join(directory, 'elsewhere.pdf'));
      assert.equal(bridge.start('room-a', 'first, show presentation elsewhere'), null);
    }
  } finally {
    await fs.rm(temp, {recursive: true, force: true});
  }
}

async function main() {
  await checkOrganizerSession();
  await checkConversationPresenter();
  await checkMeetingCatalog();
  const file = path.resolve('demo.pdf');
  const published = [];
  const presenter = createRoomPresenter({
    persona: 'example', host: 'meet.example.invalid', chrome: path.resolve('chrome'),
    pdftoppm: path.resolve('pdftoppm'), decks: {demo: file},
  }, {
    publish: async job => {
      published.push(job);
      job.ready();
      await new Promise(resolve => job.signal.addEventListener('abort', resolve, {once: true}));
    },
  });
  assert.equal(presenter.start('alpha', 'Example, muestra la presentación ../private.pdf'), null);
  assert.equal(presenter.start('alpha', 'Example, muestra la presentación constructor'), null);
  assert.equal(presenter.start('alpha', 'Say: Example, show presentation demo'), null);
  assert.equal(presenter.start('alpha', 'Ordinary reply'), null);
  assert.deepEqual(await presenter.start('alpha', 'Example, muestra la presentación demo'), {id: 'demo'});
  assert.equal(published[0].file, file);
  assert.equal(published[0].room, 'alpha');

  assert.deepEqual(await presenter.start('beta', 'Example, share the presentation demo.'), {busy: true});
  presenter.stop('beta');
  assert.equal(published[0].signal.aborted, false);
  assert.deepEqual(await presenter.start('alpha', 'Example deja de compartir', () => false), {denied: true});
  assert.deepEqual(await presenter.start('alpha', 'Example deja de compartir'), {stopped: true});
  assert.equal(published[0].signal.aborted, true);

  assert.equal(published.length, 1);

  const scoped = [];
  const clip = path.resolve('sample.mp4');
  let releaseLookup;
  let lookupCount = 0;
  const sharedConfig = {
    host: 'meet.example.invalid', chrome: path.resolve('chrome'), pdftoppm: path.resolve('pdftoppm'),
    worker: {setpriv: path.resolve('setpriv'), uid: 1001, gid: 1001},
    orderLookup: [path.resolve('lookup'), '--readonly'],
    personas: {
      first: {departments: ['dept-a'], decks: {demo: file}},
      second: {departments: ['dept-b'], decks: {demo: path.resolve('other.pdf')}, videos: {demo: clip}},
    },
  };
  assert.throws(() => createRoomPresenter({...sharedConfig, orderLookup: ['lookup']}), /absolute/);
  assert.throws(() => createRoomPresenter({...sharedConfig, worker: {setpriv: path.resolve('setpriv'), uid: 0, gid: 1}}), /non-root/);
  const shared = createRoomPresenter(sharedConfig, {
    async lookup(argv, room) {
      lookupCount++;
      assert.deepEqual(argv, sharedConfig.orderLookup);
      if (room === 'missing') throw new Error('No matching order');
      if (room === 'slow') return new Promise(resolve => { releaseLookup = resolve; });
      return room === 'room-a' ? 'dept-a' : 'dept-b';
    },
    async publish(job) { scoped.push(job); job.ready(); },
  });
  let allowed = true;
  const canPresent = (name, sharedMode) => sharedMode && allowed && name !== 'unknown';
  assert.equal(shared.start('room-a', 'unknown, show presentation demo', canPresent), null);
  assert.equal(shared.start('invalid/room', 'first, show presentation demo', canPresent), null);
  assert.equal(shared.start('room-a', 'first, show presentation private', canPresent), null);
  assert.equal(shared.start('room-b', 'first, play the video demo', canPresent), null);
  assert.equal(shared.start('room-b', 'second, reproduce el vídeo ../sample', canPresent), null);
  assert.equal(lookupCount, 0);
  assert.deepEqual(await shared.start('room-a', 'second, show presentation demo', canPresent), {denied: true});
  assert.deepEqual(await shared.start('missing', 'first, show presentation demo', canPresent), {denied: true});
  const pending = shared.start('slow', 'first, show presentation demo', canPresent);
  assert.deepEqual(await shared.start('room-b', 'second, show presentation demo', canPresent), {busy: true});
  allowed = false;
  releaseLookup('dept-a');
  assert.deepEqual(await pending, {denied: true});
  allowed = true;
  const leaving = shared.start('slow', 'first, show presentation demo', canPresent);
  shared.stop('slow');
  releaseLookup('dept-a');
  assert.deepEqual(await leaving, {denied: true});
  assert.deepEqual(await shared.start('room-b', 'SECOND, show presentation demo', canPresent), {id: 'demo'});
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(await shared.start('room-a', 'first, show presentation demo', canPresent), {id: 'demo'});
  assert.deepEqual(scoped.map(job => [job.room, job.persona, job.file]),
    [['room-b', 'second', path.resolve('other.pdf')], ['room-a', 'first', file]]);
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(await shared.start('room-a', 'Second, reproduce el vídeo demo', canPresent), {denied: true});
  assert.deepEqual(await shared.start('room-b', 'Second, reproduce el vídeo demo', canPresent), {id: 'demo', video: true});
  assert.equal(scoped.at(-1).file, clip);
  assert.equal(scoped.at(-1).video, true);
  assert.equal(scoped.at(-1).videoFrameScale, 1);
  assert.throws(() => createRoomPresenter({...sharedConfig, videoFrameScale: Number.NaN}), /videoFrameScale/);
  assert.throws(() => createRoomPresenter({...sharedConfig, personas: {
    first: {departments: ['dept-a'], videos: {demo: file}},
  }}), /\.mp4 or \.webm/);
  await checkManagedCatalog(sharedConfig);
  console.log('Presenter and managed catalog checks passed');
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
