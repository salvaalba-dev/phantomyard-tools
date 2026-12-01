'use strict';

const assert = require('node:assert/strict');
const {createHash} = require('node:crypto');
const fs = require('node:fs/promises');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const {createUploadHandler} = require('../presenter-upload');

async function main() {
  const tmp = await fs.mkdtemp(path.join(await fs.realpath(os.tmpdir()), 'presenter-upload-'));
  let server;
  try {
    const catalogDirectory = path.join(tmp, 'catalog');
    await fs.mkdir(catalogDirectory, {mode: 0o750});
    const token = 'a'.repeat(43);
    const grant = {persona: 'example', department: 'secretariat',
      sha256: createHash('sha256').update(token).digest('hex')};
    const admin = 'b'.repeat(43);
    const roomPresenter = {
      host: 'meet.example.invalid', chrome: process.execPath, pdftoppm: process.execPath,
      orderLookup: [process.execPath, '-e',
        'console.log(process.argv[1].startsWith("room:secretariat-") ? "secretariat" : "another-department")'],
      personas: {example: {catalogDirectory, departments: ['secretariat']}},
    };
    const handler = createUploadHandler([grant, {...grant, canDelete: true,
      sha256: createHash('sha256').update(admin).digest('hex')}], async () => ({roomPresenter}));
    server = http.createServer((req, res) => void handler(req, res).catch(() => res.destroy()));
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const base = 'http://127.0.0.1:' + server.address().port + '/v1/catalog/';
    const pdf = Buffer.from('%PDF-1.7\n');
    const mp4 = Buffer.from('000000146674797069736f6d', 'hex');
    async function upload(route, body, credential = token) {
      const response = await fetch(base + route, {
        method: 'POST', headers: {authorization: 'Bearer ' + credential, 'content-type': 'application/octet-stream'}, body,
      });
      await response.json();
      return response.status;
    }
    assert.equal(await upload('secretariat-test/example/pdf/agenda', pdf, 'z'.repeat(43)), 401);
    assert.equal(await upload('another-room/example/pdf/agenda', pdf), 403);
    assert.equal(await upload('secretariat-test/another-persona/pdf/agenda', pdf), 403);
    assert.equal(await upload('secretariat-test/example/video/intro', pdf), 422);
    assert.equal(await upload('secretariat-test/example/pdf/agenda', pdf), 201);
    assert.equal(await upload('secretariat-test/example/pdf/agenda', pdf), 409);
    assert.equal(await upload('secretariat-test/example/video/intro', mp4), 201);
    roomPresenter.personas.example.departments = ['another-department'];
    assert.equal(await upload('secretariat-test/example/video/denied', mp4), 403);
    assert.deepEqual(await fs.readFile(path.join(catalogDirectory, 'agenda.pdf')), pdf);
    assert.deepEqual(await fs.readFile(path.join(catalogDirectory, 'intro.video')), mp4);
    assert.deepEqual((await fs.readdir(catalogDirectory)).sort(), ['agenda.pdf', 'intro.video']);

    const meetingCatalogDirectory = path.join(tmp, 'meetings');
    await fs.mkdir(meetingCatalogDirectory, {mode: 0o750});
    if (process.platform === 'linux') await fs.chmod(meetingCatalogDirectory, 0o2750);
    roomPresenter.meetingCatalogDirectory = meetingCatalogDirectory;
    roomPresenter.personas.example.departments = ['secretariat'];
    const roomA = 'secretariat-test/example';
    const roomB = 'secretariat-other/example';
    const first = path.join(meetingCatalogDirectory, 'secretariat', 'secretariat-test');
    const second = path.join(meetingCatalogDirectory, 'secretariat', 'secretariat-other');
    const anotherDepartment = path.join(meetingCatalogDirectory, 'another-department', 'another-room');
    await fs.mkdir(anotherDepartment, {recursive: true, mode: 0o750});
    await fs.writeFile(path.join(anotherDepartment, 'unrelated.pdf'), pdf);
    async function manage(route, method, credential = admin) {
      const response = await fetch(new URL(route, base), {method, headers: {authorization: 'Bearer ' + credential}});
      await response.json();
      return response.status;
    }
    assert.equal(await upload(roomA + '/pdf/agenda', pdf), 201);
    assert.deepEqual(await fs.readFile(path.join(first, 'agenda.pdf')), pdf);
    if (process.platform === 'linux') {
      assert.equal((await fs.stat(first)).mode & 0o2777, 0o2750);
    }
    assert.equal(await manage(roomB + '/pdf/agenda/copy/secretariat-test', 'POST', token), 201);
    assert.deepEqual(await fs.readFile(path.join(second, 'agenda.pdf')), pdf);
    assert.equal(await manage(roomB + '/pdf/unrelated/copy/another-room', 'POST', token), 404);
    assert.equal(await manage(roomA, 'DELETE', token), 403);
    assert.equal(await manage('../department-catalog/another-department/example', 'DELETE'), 403);
    assert.equal(await manage(roomA, 'DELETE'), 200);
    await assert.rejects(fs.stat(first), {code: 'ENOENT'});
    assert.deepEqual(await fs.readFile(path.join(second, 'agenda.pdf')), pdf);
    assert.equal(await manage('../department-catalog/secretariat/example', 'DELETE'), 200);
    assert.deepEqual(await fs.readdir(path.dirname(first)), []);
    assert.deepEqual(await fs.readFile(path.join(anotherDepartment, 'unrelated.pdf')), pdf);
    assert.deepEqual(await fs.readFile(path.join(catalogDirectory, 'agenda.pdf')), pdf);

    // Dedicated bridges have no personas map, but the same verified order and grant checks.
    delete roomPresenter.personas;
    roomPresenter.persona = 'example';
    roomPresenter.departments = ['secretariat'];
    assert.equal(await upload(roomA + '/pdf/agenda', pdf), 201);
    assert.equal(await manage(roomA, 'DELETE'), 200);
    await assert.rejects(fs.stat(first), {code: 'ENOENT'});
    console.log('Presenter upload authorization checks passed');
  } finally {
    if (server) await new Promise(resolve => server.close(resolve));
    await fs.rm(tmp, {recursive: true, force: true});
  }
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
