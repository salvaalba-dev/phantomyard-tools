'use strict';

const assert = require('node:assert/strict');
const path = require('node:path');
const {createRoomPresenter} = require('./room-presenter');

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
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
