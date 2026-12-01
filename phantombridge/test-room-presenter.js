'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const {createRoomPresenter} = require('./room-presenter');
const {addMedia} = require('./add-presenter-media');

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
  presenter.stop('alpha');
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
