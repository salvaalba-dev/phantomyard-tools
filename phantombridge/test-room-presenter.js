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
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
