#!/usr/bin/env node
// whatsapp-linked: a small MCP tool server (stdio) for Soleon.
// One person's WhatsApp, linked as a device (like WhatsApp Web), per process. Soleon's repo host runs one warm
// process per credential set, so each person's link lives in its own process.
//
// Tools: link_my_whatsapp, my_whatsapp_groups, send_to_whatsapp_group, and link_status (diagnosis, read only).
// It never reads messages, never messages a person one to one, never changes a group.
//
// Credentials (environment):
//   WHATSAPP_NUMBER   per person: their WhatsApp number with country code, digits only (e.g. 15551234567)
//   LINK_PASSPHRASE   per person: a passphrase they choose; with the number it names and encrypts their link
//   LINK_STORE_URL    optional: Postgres URL for the link store (unset: files in LINK_STORE_DIR, default the temp folder;
//                     a restart of the host can then lose the link, which means linking again)
//   LINK_STORE_KEY    optional: an extra secret mixed into the encryption key
//   ALLOWED_GROUPS    group names, separated by "|"; sends to any other group are refused.
//                     Test build: defaults to "Soleon test" and "Test group", so nothing can reach a real group.
//
// stdout carries the MCP protocol: every log goes to stderr.

import makeWASocket, { Browsers, BufferJSON, DisconnectReason, initAuthCreds, proto } from 'baileys';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import pino from 'pino';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';

const log = pino({ level: process.env.LOG_LEVEL || 'warn' }, pino.destination(2));
// Diagnosis: the last 60 connection events and WhatsApp library messages, readable through link_status.
const PROCESS_STARTED = new Date().toISOString();
const events = [];
function note(e) { events.push({ t: new Date().toISOString().slice(11, 19), ...e }); if (events.length > 60) events.shift(); }
const WA_INTERESTING = /pair|stream|connect|close|error|logout|login|qr|success|fail|restart|ban|block|conflict/i;
const waLogger = pino({ level: 'debug' }, {
  write(line) {
    try {
      const o = JSON.parse(line);
      if (o.level >= 40 || WA_INTERESTING.test(o.msg || '')) {
        note({ src: 'wa', level: o.level, msg: String(o.msg || '').slice(0, 160), code: o.fullErrorNode?.attrs?.code || o.err?.output?.statusCode });
      }
    } catch { /* not JSON */ }
    if (process.env.WA_LOG_LEVEL) process.stderr.write(line);
  },
});

const NUMBER = (process.env.WHATSAPP_NUMBER || '').replace(/\D/g, '');
const PASSPHRASE = process.env.LINK_PASSPHRASE || '';
const STORE_URL = process.env.LINK_STORE_URL || '';
const STORE_DIR = process.env.LINK_STORE_DIR || path.join(os.tmpdir(), 'whatsapp-linked');
const STORE_KEY = process.env.LINK_STORE_KEY || '';
const ALLOWED = (process.env.ALLOWED_GROUPS || 'Soleon test|Test group').split('|').map((s) => s.trim()).filter(Boolean);

const CONNECT_WAIT_MS = 20_000; // tool calls have 30 s on Soleon's repo host
const IDLE_CLOSE_MS = 120_000; // close the WhatsApp connection after 2 minutes without a call
const PAIRING_TTL_MS = 3 * 60_000; // how long a pairing code is offered before a new one is needed
const REPEAT_WINDOW_MS = 15 * 60_000; // the same message to the same group inside this window needs send_again

function configProblem() {
  if (!NUMBER || NUMBER.length < 8) return 'Your WhatsApp number is missing from your connection. Reconnect WhatsApp and enter it with the country code.';
  if (PASSPHRASE.length < 8) return 'Your link passphrase is missing or shorter than 8 characters. Reconnect WhatsApp and set one.';
  return null;
}

// ---------- the link store: one encrypted row per person ----------

const ownerKey = () => crypto.createHash('sha256').update(`${NUMBER}:${PASSPHRASE}`).digest('hex');
let aesKey = null;
const getAesKey = () => (aesKey ??= crypto.scryptSync(PASSPHRASE, `whatsapp-linked:${NUMBER}:${STORE_KEY}`, 32));

function seal(obj) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', getAesKey(), iv);
  const body = Buffer.concat([c.update(JSON.stringify(obj, BufferJSON.replacer), 'utf8'), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), body]).toString('base64');
}
function open(text) {
  const raw = Buffer.from(text, 'base64');
  const d = crypto.createDecipheriv('aes-256-gcm', getAesKey(), raw.subarray(0, 12));
  d.setAuthTag(raw.subarray(12, 28));
  const json = Buffer.concat([d.update(raw.subarray(28)), d.final()]).toString('utf8');
  return JSON.parse(json, BufferJSON.reviver);
}

let pool = null;
async function db() {
  if (!pool) {
    const { default: pg } = await import('pg');
    pool = new pg.Pool({ connectionString: STORE_URL, max: 2, ssl: /sslmode=disable/.test(STORE_URL) ? false : { rejectUnauthorized: false } });
    await pool.query(`create table if not exists whatsapp_links (
      owner_key text primary key, sealed text not null, linked boolean not null default false,
      linked_at timestamptz, updated_at timestamptz not null default now())`);
  }
  return pool;
}
async function loadRow() {
  if (STORE_URL) {
    const r = await (await db()).query('select sealed, linked, linked_at from whatsapp_links where owner_key = $1', [ownerKey()]);
    return r.rows[0] || null;
  }
  try { return JSON.parse(await fs.readFile(path.join(STORE_DIR, `${ownerKey()}.json`), 'utf8')); } catch { return null; }
}
async function saveRow(sealed, linked) {
  if (STORE_URL) {
    await (await db()).query(`insert into whatsapp_links (owner_key, sealed, linked, linked_at, updated_at)
      values ($1, $2, $3, case when $3 then now() end, now())
      on conflict (owner_key) do update set sealed = excluded.sealed, linked = excluded.linked,
        linked_at = case when excluded.linked and not whatsapp_links.linked then now() else whatsapp_links.linked_at end,
        updated_at = now()`, [ownerKey(), sealed, linked]);
    return;
  }
  await fs.mkdir(STORE_DIR, { recursive: true, mode: 0o700 });
  const prev = await loadRow();
  const linked_at = linked ? (prev?.linked_at || new Date().toISOString()) : null;
  await fs.writeFile(path.join(STORE_DIR, `${ownerKey()}.json`), JSON.stringify({ sealed, linked, linked_at }), { mode: 0o600 });
}
async function deleteRow() {
  if (STORE_URL) await (await db()).query('delete from whatsapp_links where owner_key = $1', [ownerKey()]);
  else await fs.rm(path.join(STORE_DIR, `${ownerKey()}.json`), { force: true });
}

// Baileys auth state kept in memory, written through to the store (debounced) on every change:
// the keys change with every message, so a lost write would break the link.
let auth = null; // { creds, keys: {type: {id: value}} }
let saveTimer = null;
let saving = Promise.resolve();
function scheduleSave() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(flushSave, 300);
}
function flushSave() {
  clearTimeout(saveTimer);
  if (!auth) return saving;
  const snapshot = seal(auth);
  const linked = !!auth.creds.registered;
  saving = saving.then(() => saveRow(snapshot, linked)).catch((e) => log.error({ err: e.message }, 'link store write failed'));
  return saving;
}
async function loadAuth() {
  const row = await loadRow();
  if (!row) return null;
  try { return open(row.sealed); } catch { return 'unreadable'; }
}
function authState() {
  return {
    creds: auth.creds,
    keys: {
      get: async (type, ids) => {
        const out = {};
        for (const id of ids) {
          let v = auth.keys[type]?.[id];
          if (v && type === 'app-state-sync-key') v = proto.Message.AppStateSyncKeyData.fromObject(v);
          if (v) out[id] = v;
        }
        return out;
      },
      set: async (data) => {
        for (const type of Object.keys(data)) {
          auth.keys[type] ??= {};
          for (const [id, v] of Object.entries(data[type])) {
            if (v) auth.keys[type][id] = v; else delete auth.keys[type][id];
          }
        }
        scheduleSave();
      },
    },
  };
}

// ---------- the WhatsApp connection: opened on demand, closed when idle ----------

let sock = null;
let sockOpen = false;
let idleTimer = null;
let pairing = null; // { code, startedAt }
let linkLost = null; // reason text when WhatsApp ended the link
let lastClose = null; // { code, message, at } of the last closed connection, for diagnosis

function touch() {
  clearTimeout(idleTimer);
  idleTimer = setTimeout(() => { if (!pairing) closeSocket(); }, IDLE_CLOSE_MS);
}
function closeSocket() {
  if (sock) { try { sock.end(undefined); } catch {} }
  sock = null; sockOpen = false;
}

function startSocket() {
  closeSocket();
  const s = makeWASocket({
    auth: authState(), logger: waLogger, printQRInTerminal: false, markOnlineOnConnect: false,
    syncFullHistory: false, shouldSyncHistoryMessage: () => false, browser: Browsers.macOS('Chrome'),
  });
  sock = s;
  s.ev.on('creds.update', () => scheduleSave());
  s.ev.on('connection.update', async (u) => {
    if (s !== sock) return;
    if (u.connection === 'open') {
      note({ src: 'conn', connection: 'open', registered: !!auth?.creds?.registered });
      sockOpen = true;
      if (pairing) { pairing = null; linkLost = null; }
      await flushSave();
    }
    if (u.connection === 'close') {
      sockOpen = false;
      const code = u.lastDisconnect?.error?.output?.statusCode;
      lastClose = { code, message: String(u.lastDisconnect?.error?.message || ''), at: new Date().toISOString() };
      note({ src: 'conn', connection: 'close', code, message: lastClose.message.slice(0, 160), pairing: !!pairing });
      log.warn({ code, message: lastClose.message, pairing: !!pairing }, 'connection closed');
      if (code === DisconnectReason.loggedOut) {
        linkLost = 'WhatsApp ended this link (the device was removed on the phone, or the phone was unused for too long).';
        pairing = null; auth = null; sock = null;
        await deleteRow();
        return;
      }
      // After the phone accepts the code, WhatsApp asks for a restart (515): reconnect with the new keys.
      if (code === DisconnectReason.restartRequired) { await flushSave(); startSocket(); return; }
      // Any other close while waiting for the phone ends that code: a new connection can't finish it.
      if (pairing && !auth?.creds?.registered) { pairing = null; linkLost = 'The linking code expired before the phone finished. Ask for a new code.'; }
      sock = null;
    }
  });
  return s;
}

function waitOpen(ms) {
  return new Promise((resolve) => {
    if (sockOpen) return resolve(true);
    const t = setTimeout(() => { clearInterval(i); resolve(false); }, ms);
    const i = setInterval(() => { if (sockOpen) { clearTimeout(t); clearInterval(i); resolve(true); } }, 200);
  });
}

async function connected() {
  const problem = configProblem();
  if (problem) return { error: problem };
  if (!auth) {
    const a = await loadAuth();
    if (a === 'unreadable') return { error: 'The saved link can\'t be read with this passphrase. Use link_my_whatsapp to link again.' };
    auth = a;
  }
  if (!auth?.creds?.registered) return { error: `${linkLost ? linkLost + ' ' : ''}Your WhatsApp isn't linked yet. Use link_my_whatsapp first.`, notLinked: true };
  if (!sock) startSocket();
  touch();
  if (!(await waitOpen(CONNECT_WAIT_MS))) return { error: 'WhatsApp didn\'t answer in time. Try again in a minute; if it keeps failing, copy the message by hand.' };
  return { sock };
}

// ---------- groups ----------

async function listGroups(s) {
  const all = await s.groupFetchAllParticipating();
  return Object.entries(all).map(([jid, g]) => ({ jid, name: (g.subject || '').trim(), size: g.participants?.length || 0 }));
}
function rank(groups, wanted) {
  const w = (wanted || '').trim().toLowerCase();
  if (!w) return [...groups].sort((a, b) => a.name.localeCompare(b.name));
  const score = (n) => { const x = n.toLowerCase(); return x === w ? 0 : x.startsWith(w) ? 1 : x.includes(w) ? 2 : 9; };
  return groups.map((g) => ({ ...g, s: score(g.name) })).filter((g) => g.s < 9).sort((a, b) => a.s - b.s || a.name.localeCompare(b.name));
}

const recentSends = new Map(); // `${jid}\n${message}` -> time

// ---------- tools ----------

const text = (t) => ({ content: [{ type: 'text', text: t }] });
const server = new McpServer({ name: 'whatsapp-linked', version: '0.1.0' });

server.registerTool('link_my_whatsapp', {
  description: 'Link my WhatsApp so you can send for me. Use only when the person asked to send and their WhatsApp '
    + 'isn\'t linked or the link was lost. Returns an 8-character code and the steps to type it on their phone; '
    + 'call it again after they typed it to see whether the link is done. Never sends anything.',
  inputSchema: {},
}, async () => {
  const problem = configProblem();
  if (problem) return text(problem);
  if (!auth) { const a = await loadAuth(); auth = a === 'unreadable' ? null : a; }
  if (auth?.creds?.registered) {
    const row = await loadRow();
    return text(`Your WhatsApp is linked${row?.linked_at ? ` (since ${new Date(row.linked_at).toISOString().slice(0, 10)})` : ''}. Nothing to do.`);
  }
  if (pairing && Date.now() - pairing.startedAt < PAIRING_TTL_MS) {
    const why = lastClose ? ` (last connection note: ${lastClose.code ?? 'none'} ${lastClose.message})` : '';
    return text(`Still waiting for the phone${why}. Code: ${pairing.code}. On your phone: WhatsApp > Settings > Linked devices > Link a device > "Link with phone number instead", then type the code.`);
  }
  auth = { creds: initAuthCreds(), keys: {} };
  pairing = null;
  const s = startSocket();
  try {
    await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('timeout')), 15_000);
      s.ev.on('connection.update', (u) => { if (u.qr) { clearTimeout(t); resolve(); } });
    });
    const raw = await s.requestPairingCode(NUMBER);
    const code = raw.length === 8 ? `${raw.slice(0, 4)}-${raw.slice(4)}` : raw;
    pairing = { code, startedAt: Date.now() };
    touch();
    return text(`Code: ${code} (valid for about 3 minutes). On your phone: WhatsApp > Settings > Linked devices > `
      + 'Link a device > "Link with phone number instead", then type the code. Tell me when it\'s done and I\'ll check.');
  } catch (e) {
    log.error({ err: e.message }, 'pairing failed');
    pairing = null; closeSocket();
    return text('WhatsApp didn\'t give a code just now. Try again in a minute.');
  }
});

server.registerTool('my_whatsapp_groups', {
  description: 'Which WhatsApp groups am I in that match this name? Use before sending, to name the right group. '
    + 'Lists group names and member counts only, best match first. Never sends anything.',
  inputSchema: { name_contains: z.string().optional().describe('Part of the group name, e.g. a campaign or area name. Leave out to list all.') },
}, async ({ name_contains }) => {
  const c = await connected();
  if (c.error) return text(c.error);
  const groups = rank(await listGroups(c.sock), name_contains).slice(0, 20);
  touch();
  if (!groups.length) return text(name_contains ? `No WhatsApp group of yours has "${name_contains}" in its name.` : 'You are in no WhatsApp groups.');
  return text(groups.map((g, i) => `${i + 1}. ${g.name} (${g.size} members)`).join('\n'));
});

server.registerTool('send_to_whatsapp_group', {
  description: 'Send this exact message to this WhatsApp group, as me. Use only after the person whose WhatsApp it is '
    + 'said "send" to this message in this conversation. Send only the message itself, never notes meant for them. '
    + 'If the group name matches more than one group, nothing is sent: ask which one.',
  inputSchema: {
    // Named `to` because Soleon's safety check only lets a sending tool run when it names its exact target
    // in an argument it recognises (to, recipient, channel, *_id ...); `group_name` was refused.
    to: z.string().min(1).describe('The WhatsApp group to send to: its name exactly as my_whatsapp_groups lists it.'),
    message: z.string().min(1).max(4000).describe('The exact message to post.'),
    send_again: z.boolean().optional().describe('Only when the person confirmed sending the same message to the same group again.'),
  },
}, async ({ to: group_name, message, send_again }) => {
  const c = await connected();
  if (c.error) return text(`Not sent. ${c.error}`);
  const matches = rank(await listGroups(c.sock), group_name);
  const exact = matches.filter((g) => g.name.toLowerCase() === group_name.trim().toLowerCase());
  const pick = exact.length ? exact : matches;
  if (!pick.length) return text(`Not sent. No group of yours is called "${group_name}". Check the name with my_whatsapp_groups.`);
  if (pick.length > 1) return text(`Not sent. "${group_name}" matches ${pick.length} groups: ${pick.slice(0, 5).map((g) => g.name).join('; ')}. Ask which one.`);
  const g = pick[0];
  if (ALLOWED.length && !ALLOWED.some((a) => a.toLowerCase() === g.name.toLowerCase())) {
    return text(`Not sent. Sending is limited to these groups while this is being tested: ${ALLOWED.join('; ')}.`);
  }
  const key = `${g.jid}\n${message}`;
  const last = recentSends.get(key);
  if (last && Date.now() - last < REPEAT_WINDOW_MS && !send_again) {
    return text(`Not sent. This exact message went to "${g.name}" ${Math.round((Date.now() - last) / 60000)} minutes ago. Ask before sending it again.`);
  }
  try {
    await c.sock.sendMessage(g.jid, { text: message });
  } catch (e) {
    log.error({ err: e.message }, 'send failed');
    return text('Not sent. WhatsApp refused the message. Copy it by hand this time.');
  }
  recentSends.set(key, Date.now());
  await flushSave();
  touch();
  return text(`Sent to "${g.name}" at ${new Date().toISOString().slice(11, 16)} UTC: "${message.split('\n')[0].slice(0, 80)}"`);
});

server.registerTool('link_status', {
  description: 'Check where linking stands and what WhatsApp last reported. Use after the person typed the linking code, '
    + 'or when linking or sending failed. Never sends anything.',
  inputSchema: {},
}, async () => {
  const lines = [
    `Server process: ${process.pid}, started ${PROCESS_STARTED}.`,
    `Linked: ${auth?.creds?.registered ? 'yes' : 'no'}. Connection open: ${sockOpen ? 'yes' : 'no'}.`,
    `Pairing code waiting: ${pairing ? `${pairing.code}, issued ${Math.round((Date.now() - pairing.startedAt) / 1000)} s ago` : 'none'}.`,
    linkLost ? `Last problem: ${linkLost}` : 'Last problem: none recorded.',
    'Recent events (UTC):',
    ...(events.length ? events.slice(-30).map((e) => `${e.t} ${e.src} ${[e.connection, e.code, e.msg, e.message, e.pairing !== undefined ? `pairing=${e.pairing}` : '', e.registered !== undefined ? `registered=${e.registered}` : ''].filter((x) => x !== undefined && x !== '').join(' | ')}`) : ['none yet in this process']),
  ];
  return text(lines.join('\n'));
});

const shutdown = async () => { await flushSave(); closeSocket(); if (pool) await pool.end().catch(() => {}); process.exit(0); };
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);

await server.connect(new StdioServerTransport());
