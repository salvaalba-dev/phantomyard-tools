#!/usr/bin/node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { parseEnv } = require('node:util');
const { createHash } = require('node:crypto');
const { generateSecretKey, getPublicKey, nip19 } = require('nostr-tools');

const PROFILE_FILE = '/etc/phantombridge/room-enrollment.json';

function run(program, args, options = {}) {
  const result = spawnSync(program, args, {
    timeout: 90000, encoding: 'utf8', env: { PATH: '/usr/bin:/bin', LANG: 'C.UTF-8' }, ...options,
  });
  if (result.status !== 0) throw new Error(program + ' failed');
  return result.stdout;
}

function read(target) {
  const fd = fs.openSync(target, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try {
    if (!fs.fstatSync(fd).isFile()) throw new Error('Expected a regular file');
    return fs.readFileSync(fd, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
}

function replace(target, data) {
  const { mode, uid, gid } = fs.lstatSync(target);
  const staging = fs.mkdtempSync(path.join(path.dirname(target), '.room-enrollment-'));
  const temporary = path.join(staging, 'file');
  try {
    const fd = fs.openSync(temporary, 'wx', mode & 0o777);
    try {
      if (process.getuid() === 0) fs.fchownSync(fd, uid, gid);
      fs.fchmodSync(fd, mode & 0o777);
      fs.writeFileSync(fd, data);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(temporary, target);
  } finally {
    if (fs.existsSync(temporary)) fs.unlinkSync(temporary);
    fs.rmdirSync(staging);
  }
}

async function enroll(account, room) {
  const profiles = JSON.parse(read(PROFILE_FILE));
  if (!Object.hasOwn(profiles, account)) throw new Error('Account has no enrollment profile');
  const profile = profiles[account];
  const { persona, department, bridgeConfig, bridgeSecrets, joinRoutes, chatConfig,
    bridgeUnit, personaUnit, liveRelayNpubsFile, orderLookup } = profile;
  for (const file of [bridgeConfig, bridgeSecrets, joinRoutes, chatConfig, orderLookup?.[0]]) {
    if (typeof file !== 'string' || !path.isAbsolute(file)) throw new Error('Expected absolute deployment paths');
  }
  if (liveRelayNpubsFile !== undefined &&
      (typeof liveRelayNpubsFile !== 'string' || !path.isAbsolute(liveRelayNpubsFile))) {
    throw new Error('Expected an absolute live relay registry path');
  }
  if (run(orderLookup[0], [...orderLookup.slice(1), 'room:' + room]).trim() !== department) {
    throw new Error('No verified meeting order for the enrollment project');
  }

  const lock = '/run/phantombridge-room-enrollment-' + account;
  fs.mkdirSync(lock, { mode: 0o700 });
  let preserveRecovery = false;
  const backups = ['bridge-config', 'bridge-secrets', 'join-routes',
    liveRelayNpubsFile ? 'relay-npubs' : 'chat-config'];
  try {
    const uid = Number(run('/usr/bin/id', ['-u', account]));
    if (!uid) throw new Error('Enrollment requires a non-root persona');
    if (liveRelayNpubsFile) {
      const registry = fs.lstatSync(liveRelayNpubsFile);
      if (!registry.isFile() || registry.uid !== 0 || (registry.mode & 0o022) !== 0) {
        throw new Error('Expected a root-managed live relay registry');
      }
    }
    const chat = (action, input) => run('/usr/sbin/runuser',
      ['-u', account, '--', process.execPath, __filename, action, chatConfig], { input });
    const readRelayConfig = () => liveRelayNpubsFile ? read(liveRelayNpubsFile) : chat('--read');
    const old = [read(bridgeConfig), read(bridgeSecrets), read(joinRoutes), readRelayConfig()];
    const [bridge, routes, config] = [old[0], old[2], old[3]].map(value => JSON.parse(value));
    const relayNpubs = liveRelayNpubsFile ? config : config.relay_npubs;
    if (bridge.restrictJoinsToReplyRooms !== true || bridge.mode !== 'jitsi' ||
        Object.keys(bridge.agents || {}).join() !== persona || !Array.isArray(routes.rooms) ||
        !Array.isArray(relayNpubs) || !bridge.nostr?.roomReplySecrets) {
      throw new Error('Expected a dedicated, group-only bridge for the configured persona');
    }
    if (liveRelayNpubsFile && relayNpubs.some(npub => typeof npub !== 'string' || nip19.decode(npub).type !== 'npub')) {
      throw new Error('Expected only npubs in the live relay registry');
    }
    const tokenRef = bridge.httpAdminToken;
    if (typeof tokenRef !== 'string' || !/^env:[A-Z0-9_]+$/.test(tokenRef)) {
      throw new Error('Expected an environment-backed bridge admin token');
    }
    const secrets = parseEnv(old[1]);
    const token = secrets[tokenRef.slice(4)];
    if (!token || !Number.isInteger(bridge.httpPort)) throw new Error('Missing local bridge control configuration');
    const api = async (endpoint, body) => {
      const response = await fetch('http://127.0.0.1:' + bridge.httpPort + endpoint, {
        method: body ? 'POST' : 'GET',
        headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
        body: body && JSON.stringify(body),
        signal: AbortSignal.timeout(2500),
      });
      if (!response.ok) throw new Error('Bridge control rejected ' + endpoint + ' (HTTP ' + response.status + ')');
      return response.json();
    };
    const known = bridge.nostr.roomReplySecrets[room];
    if (known || Object.hasOwn(bridge.roomAgents, room) || routes.rooms.includes(room)) {
      const secret = known?.startsWith('env:') && secrets[known.slice(4)];
      const npub = secret && nip19.npubEncode(getPublicKey(nip19.decode(secret).data));
      const enrolled = npub && (relayNpubs.includes(npub) ||
        (liveRelayNpubsFile && JSON.parse(chat('--read')).relay_npubs?.includes(npub)));
      const status = await api('/status');
      if (enrolled && routes.rooms.includes(room) && bridge.roomAgents[room]?.join() === persona &&
          status.roomAgents?.[room]?.join() === persona && status.replyRooms?.includes(room) &&
          !status.paused.jitsi) return;
      throw new Error('Inconsistent enrollment; operator reconciliation required');
    }

    const sk = generateSecretKey();
    const variable = 'ROOM_REPLY_' + createHash('sha256').update(room).digest('hex').toUpperCase();
    if (Object.hasOwn(secrets, variable)) throw new Error('Room identity already exists');
    bridge.roomAgents[room] = [persona];
    bridge.nostr.roomReplySecrets[room] = 'env:' + variable;
    routes.rooms.push(room);
    relayNpubs.push(nip19.npubEncode(getPublicKey(sk)));
    const json = (object) => JSON.stringify(object, null, 2) + '\n';
    const change = [json(bridge), old[1].trimEnd() + '\n' + variable + '=' + nip19.nsecEncode(sk) + '\n',
      json(routes), json(config)];
    function install(values) {
      replace(bridgeConfig, values[0]);
      replace(bridgeSecrets, values[1]);
      replace(joinRoutes, values[2]);
      if (liveRelayNpubsFile) replace(liveRelayNpubsFile, values[3]);
      else chat('--write', values[3]);
    }
    async function restart() {
      run('/usr/bin/systemctl', ['restart', bridgeUnit]);
      if (!liveRelayNpubsFile) {
        run('/usr/bin/systemctl', ['--user', '--machine=' + account + '@', 'restart', personaUnit]);
      }
      run('/usr/bin/systemctl', ['--user', '--machine=' + account + '@', 'is-active', '--quiet', personaUnit]);
      for (let attempt = 0; attempt < 20; attempt++) {
        try {
          const status = await api('/status');
          if (status.xmpp === 'online') return status;
        } catch { /* The bridge may still be starting. */ }
        await new Promise(resolve => setTimeout(resolve, 500));
      }
      throw new Error('Bridge did not come online');
    }
    const status = await api('/status');
    if (status.supportsIdlePause !== true) throw new Error('Bridge does not support idle enrollment');
    if (status.paused?.jitsi || status.rooms?.length) throw new Error('Bridge is busy; retry when its rooms are idle');
    const pause = { side: 'jitsi', paused: true, onlyIfIdle: true };
    const resume = { side: 'jitsi', paused: false };
    for (const [index, name] of backups.entries()) {
      fs.writeFileSync(path.join(lock, name), old[index], { mode: 0o600, flag: 'wx' });
    }
    preserveRecovery = true;
    let guarded;
    try {
      guarded = await api('/pause', pause);
    } catch (error) {
      // An explicit busy rejection confirms the bridge did not reserve the room.
      if (error.message.endsWith('(HTTP 409)')) preserveRecovery = false;
      throw error;
    }
    if (guarded.state?.jitsi !== true) throw new Error('Could not reserve the idle bridge');
    if (old[3] !== readRelayConfig() || old[0] !== read(bridgeConfig) ||
        old[1] !== read(bridgeSecrets) || old[2] !== read(joinRoutes)) {
      await api('/pause', resume);
      preserveRecovery = false;
      throw new Error('Configuration changed; retry enrollment');
    }
    try {
      install(change);
      const restarted = await restart();
      if (restarted.roomAgents?.[room]?.join() !== persona || !restarted.replyRooms?.includes(room) ||
          !restarted.paused?.jitsi) {
        throw new Error('Restarted bridge did not load the guarded room binding');
      }
    } catch (error) {
      try {
        install(old);
        await restart();
        await api('/pause', resume);
        preserveRecovery = false;
      } catch {
        throw new Error('Enrollment rollback failed; inspect the dedicated bridge before resuming it');
      }
      throw error;
    }
    await api('/pause', resume);
    preserveRecovery = false;
  } finally {
    if (!preserveRecovery) {
      for (const name of backups) {
        const backup = path.join(lock, name);
        if (fs.existsSync(backup)) fs.unlinkSync(backup);
      }
      fs.rmdirSync(lock);
    }
  }
}

async function main() {
  const [first, second, ...extra] = process.argv.slice(2);
  if (process.getuid() !== 0) {
    if (extra.length || !path.isAbsolute(second || '')) throw new Error('Invalid local file operation');
    if (first === '--read') process.stdout.write(read(second));
    else if (first === '--write') replace(second, fs.readFileSync(0, 'utf8'));
    else throw new Error('The system enrollment service must run as root');
    return;
  }
  const account = process.env.SUDO_USER || (first === '--account' && second);
  const room = process.env.SUDO_USER ? first : extra[0];
  if (!/^[a-z_][a-z0-9_-]*$/.test(account || '') || !/^[a-z0-9][a-z0-9_-]{0,127}$/.test(room || '') ||
      (process.env.SUDO_USER ? second !== undefined : extra.length !== 1)) {
    throw new Error('Expected one room name from a configured persona account');
  }
  await enroll(account, room);
  console.log('Group chat enrolled');
}

main().catch(error => {
  console.error('Room enrollment failed: ' + error.message);
  process.exitCode = 1;
});
