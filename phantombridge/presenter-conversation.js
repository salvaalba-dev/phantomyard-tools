'use strict';

const http = require('node:http');
const path = require('node:path');
const {driveId} = require('./presenter-drive');
const {ROOM} = require('./presenter-catalog');

const MAX_TEXT = 2400;
const MAX_REPLY = 4096;
const PERSONA = /^[a-z0-9_-]{1,48}$/i;

function parsePresentationPlan(text) {
  let plan;
  try { plan = JSON.parse(text); } catch { return null; }
  if (!plan || typeof plan !== 'object' || Array.isArray(plan)) return null;
  const keys = Object.keys(plan);
  if (keys.length === 1 && (plan.action === 'stop' || plan.action === 'none')) return plan;
  if (keys.length !== 2 || typeof plan.target !== 'string' || /[\u0000-\u001f\u007f]/u.test(plan.target)) return null;
  if (plan.action === 'web' && plan.target.length <= 2048) return plan;
  if (plan.action === 'drive' && plan.target.length <= 200 && plan.target.trim()) return plan;
  if ((plan.action === 'pdf' || plan.action === 'video') && /^[a-z0-9][a-z0-9-]{0,47}$/.test(plan.target)) return plan;
  return null;
}

function plannerRequest(socketPath, text, department) {
  return new Promise((resolve, reject) => {
    const body = JSON.stringify({text, department});
    const signal = AbortSignal.timeout(75000);
    const request = http.request({socketPath, method: 'POST', path: '/', signal,
      headers: {'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body)}}, async res => {
      try {
        if (res.statusCode !== 200) {
          res.destroy();
          throw new Error('Presentation interpretation unavailable');
        }
        let content = '';
        res.setEncoding('utf8');
        for await (const chunk of res) {
          content += chunk;
          if (Buffer.byteLength(content) > MAX_REPLY) throw new Error('Presentation interpretation too large');
        }
        const reply = JSON.parse(content);
        const plan = parsePresentationPlan(JSON.stringify(reply?.plan));
        if (plan?.action !== 'drive') return resolve(plan);
        const reference = reply.fileId;
        if (reference !== null && (typeof reference !== 'string' || driveId(reference) !== reference)) {
          throw new Error('Invalid resolved Drive reference');
        }
        resolve({...plan, fileId: reference});
      } catch (error) { reject(error); }
    });
    request.once('error', reject);
    request.end(body);
  });
}

function createConversationPresenter(settings, personaNames, interpret = plannerRequest) {
  if (!settings || Array.isArray(settings) || typeof settings !== 'object') {
    throw new Error('Invalid conversational presenter configuration');
  }
  const policies = new Map();
  for (const [persona, policy] of Object.entries(settings)) {
    if (!personaNames.has(persona) || !path.isAbsolute(policy?.socket ?? '') ||
        Object.keys(policy).some(key => !['socket', 'moderatorDelegatesDrive', 'driveRooms'].includes(key)) ||
        (policy.moderatorDelegatesDrive !== undefined && typeof policy.moderatorDelegatesDrive !== 'boolean') ||
        (policy.driveRooms !== undefined && (!Array.isArray(policy.driveRooms) ||
          !policy.driveRooms.every(room => typeof room === 'string' && ROOM.test(room))))) {
      throw new Error('Invalid conversational presenter persona policy');
    }
    policies.set(persona, policy);
  }
  const pending = new Set();
  function start(text, canPresent, {dedicated, perform, driveScope, room}) {
    const addressed = /^@?([a-z0-9_-]{1,48})\s*(?:[:,]\s*|\s+)/i.exec(text);
    const named = addressed?.[1].toLowerCase();
    const persona = personaNames.has(named) ? named : dedicated;
    const policy = policies.get(persona);
    if (!policy || !PERSONA.test(persona)) return null;
    if (!canPresent(persona) || text.length > MAX_TEXT) return Promise.resolve({pass: true});
    if (pending.has(persona)) return Promise.resolve({busy: true});
    pending.add(persona);
    return (async () => {
      try {
        const delegated = policy.moderatorDelegatesDrive === true &&
          (policy.driveRooms === undefined || policy.driveRooms.includes(room));
        const department = delegated ? await driveScope(persona) : undefined;
        if (!canPresent(persona)) return {denied: true};
        const plan = await interpret(policy.socket, text, department);
        if (!canPresent(persona)) return {denied: true};
        if (!plan || plan.action === 'none') return {pass: true};
        if (plan.target) {
          const target = plan.action === 'web' ? plan.target.replace(/^https:\/\//i, '').replace(/\/$/, '') : plan.target;
          if (!target || !text.normalize('NFC').toLowerCase().includes(target.normalize('NFC').toLowerCase())) {
            return {pass: true};
          }
        }
        if (plan.action === 'drive') {
          if (!department) return {denied: true};
          if (!plan.fileId) return {driveMissing: true};
        }
        return await perform(persona, plan.action === 'drive' ? {...plan, department} : plan,
          () => canPresent(persona));
      } catch {
        return {failed: true};
      } finally {
        pending.delete(persona);
      }
    })();
  }
  return {start};
}

module.exports = {createConversationPresenter, parsePresentationPlan, MAX_TEXT};
