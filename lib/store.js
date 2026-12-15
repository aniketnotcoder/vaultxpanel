import fs from 'node:fs';
import path from 'node:path';
import { encryptText, decryptText, shortId, randomToken } from './crypto.js';
import { deriveLabelFromUrl } from './security.js';

const DEFAULT_SETTINGS = {
  alerts_enabled: true,
  high_online_threshold: Number(process.env.HIGH_ONLINE_THRESHOLD) || 10,
  include_key_in_alert: true,
  include_panel_link: true,
  notify_on_apk: true,
  custom_bot_token: '',
  custom_chat_id: '',
  custom_high_chat_id: '',
  admin_password_hash: ''
};

let dbEngine = 'json';
let sqliteDb = null;
let dataDirPath = './data';
let jsonStorePath = '';

let mem = {
  firebases: [],
  shares: [],
  logs: [],
  sessions: {},
  adminSessions: {},
  settings: { ...DEFAULT_SETTINGS }
};

let _flushTimer = null;

function flushJsonSoon() {
  if (dbEngine !== 'json') return;
  if (_flushTimer) return;
  _flushTimer = setTimeout(() => {
    _flushTimer = null;
    flushJsonNow();
  }, 150);
}

export function flushJsonNow() {
  if (dbEngine !== 'json' || !jsonStorePath) return;
  try {
    const tmp = `${jsonStorePath}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(mem, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, jsonStorePath);
  } catch (err) {
    console.error('[VaultX] Failed to flush JSON store:', err instanceof Error ? err.message : 'unknown');
  }
}

export async function initStore(dataDir) {
  dataDirPath = path.resolve(dataDir || './data');
  fs.mkdirSync(dataDirPath, { recursive: true });
  jsonStorePath = path.join(dataDirPath, 'vaultx-store.json');

  try {
    const mod = await import('node:sqlite');
    if (mod && typeof mod.DatabaseSync === 'function') {
      const dbPath = path.join(dataDirPath, 'vaultx.db');
      sqliteDb = new mod.DatabaseSync(dbPath);
      sqliteDb.exec('PRAGMA journal_mode = WAL;');
      sqliteDb.exec('PRAGMA foreign_keys = ON;');
      sqliteDb.exec(`
        CREATE TABLE IF NOT EXISTS firebases (
          id TEXT PRIMARY KEY,
          url TEXT UNIQUE NOT NULL,
          auth_enc TEXT NOT NULL,
          label TEXT NOT NULL DEFAULT '',
          note TEXT NOT NULL DEFAULT '',
          source TEXT NOT NULL DEFAULT 'manual',
          status TEXT NOT NULL DEFAULT 'active',
          total_devices INTEGER NOT NULL DEFAULT 0,
          online_devices INTEGER NOT NULL DEFAULT 0,
          offline_devices INTEGER NOT NULL DEFAULT 0,
          hit_count INTEGER NOT NULL DEFAULT 1,
          notified_primary INTEGER NOT NULL DEFAULT 0,
          notified_high_online INTEGER NOT NULL DEFAULT 0,
          last_ip TEXT NOT NULL DEFAULT '',
          last_error TEXT NOT NULL DEFAULT '',
          created_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL,
          last_checked_at INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS shares (
          token TEXT PRIMARY KEY,
          label TEXT NOT NULL DEFAULT '',
          mode TEXT NOT NULL DEFAULT 'single',
          firebase_ids_json TEXT NOT NULL DEFAULT '[]',
          device_id TEXT NOT NULL DEFAULT '',
          expires_at INTEGER NOT NULL DEFAULT 0,
          revoked INTEGER NOT NULL DEFAULT 0,
          uses INTEGER NOT NULL DEFAULT 0,
          last_used_at INTEGER NOT NULL DEFAULT 0,
          created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS gateway_sessions (
          sid TEXT PRIMARY KEY,
          targets_enc TEXT NOT NULL,
          share_token TEXT NOT NULL DEFAULT '',
          expires_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS admin_sessions (
          sid TEXT PRIMARY KEY,
          ip TEXT NOT NULL DEFAULT '',
          ua TEXT NOT NULL DEFAULT '',
          expires_at INTEGER NOT NULL,
          created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS settings (
          key TEXT PRIMARY KEY,
          value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS logs (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          type TEXT NOT NULL,
          target TEXT NOT NULL DEFAULT '',
          message TEXT NOT NULL DEFAULT '',
          ip TEXT NOT NULL DEFAULT '',
          meta_json TEXT NOT NULL DEFAULT '{}',
          created_at INTEGER NOT NULL
        );
      `);
      dbEngine = 'sqlite';
      console.log(`[VaultX] Storage initialized: SQLite (${dbPath})`);
      return { engine: dbEngine, path: dbPath };
    }
  } catch (err) {
    console.log(`[VaultX] node:sqlite unavailable (${err instanceof Error ? err.message : 'old Node'}), using atomic JSON store.`);
  }

  dbEngine = 'json';
  try {
    if (fs.existsSync(jsonStorePath)) {
      const parsed = JSON.parse(fs.readFileSync(jsonStorePath, 'utf8'));
      if (parsed && typeof parsed === 'object') {
        mem = {
          firebases: Array.isArray(parsed.firebases) ? parsed.firebases : [],
          shares: Array.isArray(parsed.shares) ? parsed.shares : [],
          logs: Array.isArray(parsed.logs) ? parsed.logs : [],
          sessions: parsed.sessions && typeof parsed.sessions === 'object' ? parsed.sessions : {},
          adminSessions: parsed.adminSessions && typeof parsed.adminSessions === 'object' ? parsed.adminSessions : {},
          settings: { ...DEFAULT_SETTINGS, ...(parsed.settings || {}) }
        };
      }
    }
  } catch (err) {
    console.warn('[VaultX] Could not read existing JSON store, starting fresh:', err instanceof Error ? err.message : 'unknown');
  }
  flushJsonNow();
  console.log(`[VaultX] Storage initialized: Atomic JSON (${jsonStorePath})`);
  return { engine: dbEngine, path: jsonStorePath };
}

export function getStoreInfo() {
  return { engine: dbEngine, dataDir: dataDirPath };
}

// =============================================================================
// SETTINGS
// =============================================================================
export function getSettings() {
  if (dbEngine === 'sqlite') {
    const rows = sqliteDb.prepare('SELECT key, value FROM settings').all();
    const out = { ...DEFAULT_SETTINGS };
    for (const row of rows) {
      try {
        const val = JSON.parse(row.value);
        if (row.key === 'custom_bot_token' && typeof val === 'string' && val.startsWith('v1:')) {
          out[row.key] = decryptText(val);
        } else {
          out[row.key] = val;
        }
      } catch {}
    }
    return out;
  }
  const out = { ...DEFAULT_SETTINGS, ...mem.settings };
  if (typeof out.custom_bot_token === 'string' && out.custom_bot_token.startsWith('v1:')) {
    out.custom_bot_token = decryptText(out.custom_bot_token);
  }
  return out;
}

export function updateSettings(patch) {
  const allowed = Object.keys(DEFAULT_SETTINGS);
  if (dbEngine === 'sqlite') {
    const stmt = sqliteDb.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
    for (const k of allowed) {
      if (patch[k] === undefined) continue;
      let val = patch[k];
      if (k === 'custom_bot_token' && typeof val === 'string' && val.trim()) {
        val = encryptText(val.trim());
      }
      stmt.run(k, JSON.stringify(val));
    }
  } else {
    const stored = { ...mem.settings };
    for (const k of allowed) {
      if (patch[k] === undefined) continue;
      let val = patch[k];
      if (k === 'custom_bot_token' && typeof val === 'string' && val.trim()) {
        val = encryptText(val.trim());
      }
      stored[k] = val;
    }
    mem.settings = stored;
    flushJsonSoon();
  }
  return getSettings();
}

// =============================================================================
// FIREBASES
// =============================================================================
function hydrateFirebaseRow(row) {
  if (!row) return null;
  return {
    id: row.id,
    url: row.url,
    auth: decryptText(row.auth_enc),
    label: row.label || deriveLabelFromUrl(row.url),
    note: row.note || '',
    source: row.source || 'manual',
    status: row.status || 'active',
    total_devices: Number(row.total_devices) || 0,
    online_devices: Number(row.online_devices) || 0,
    offline_devices: Number(row.offline_devices) || 0,
    hit_count: Number(row.hit_count) || 1,
    notified_primary: Boolean(row.notified_primary),
    notified_high_online: Boolean(row.notified_high_online),
    last_ip: row.last_ip || '',
    last_error: row.last_error || '',
    created_at: Number(row.created_at) || Date.now(),
    updated_at: Number(row.updated_at) || Date.now(),
    last_checked_at: Number(row.last_checked_at) || 0
  };
}

export function listFirebases() {
  if (dbEngine === 'sqlite') {
    return sqliteDb.prepare('SELECT * FROM firebases ORDER BY updated_at DESC').all().map(hydrateFirebaseRow);
  }
  return mem.firebases
    .slice()
    .sort((a, b) => (b.updated_at || 0) - (a.updated_at || 0))
    .map(hydrateFirebaseRow);
}

export function getFirebaseById(id) {
  if (!id) return null;
  if (dbEngine === 'sqlite') {
    return hydrateFirebaseRow(sqliteDb.prepare('SELECT * FROM firebases WHERE id = ?').get(String(id)));
  }
  return hydrateFirebaseRow(mem.firebases.find((f) => f.id === id));
}

export function getFirebaseByUrl(cleanUrl) {
  if (!cleanUrl) return null;
  const norm = String(cleanUrl).toLowerCase().replace(/\/+$/, '');
  if (dbEngine === 'sqlite') {
    return hydrateFirebaseRow(sqliteDb.prepare('SELECT * FROM firebases WHERE LOWER(url) = ?').get(norm));
  }
  return hydrateFirebaseRow(mem.firebases.find((f) => String(f.url).toLowerCase() === norm));
}

export function upsertFirebase({ url, auth, label, note, source = 'manual', ip = '', stats = null, status = 'active', lastError = '' }) {
  const now = Date.now();
  const cleanUrl = String(url).trim().replace(/\/+$/, '').toLowerCase();
  const existing = getFirebaseByUrl(cleanUrl);
  const authEnc = encryptText(auth || (existing ? existing.auth : ''));

  if (existing) {
    const nextLabel = label !== undefined && String(label).trim() ? String(label).trim() : existing.label;
    const nextNote = note !== undefined ? String(note) : existing.note;
    const nextSource = source && source !== 'saved' ? source : existing.source;
    const total = stats ? Number(stats.total) || 0 : existing.total_devices;
    const online = stats ? Number(stats.online) || 0 : existing.online_devices;
    const offline = stats ? Number(stats.offline) || 0 : existing.offline_devices;
    const lastChecked = stats ? now : existing.last_checked_at;
    const nextIp = ip || existing.last_ip;
    const nextHits = (existing.hit_count || 1) + 1;

    if (dbEngine === 'sqlite') {
      sqliteDb.prepare(`
        UPDATE firebases
        SET auth_enc = ?, label = ?, note = ?, source = ?, status = ?,
            total_devices = ?, online_devices = ?, offline_devices = ?,
            hit_count = ?, last_ip = ?, last_error = ?, updated_at = ?, last_checked_at = ?
        WHERE id = ?
      `).run(
        authEnc, nextLabel, nextNote, nextSource, status,
        total, online, offline,
        nextHits, nextIp, lastError || '', now, lastChecked,
        existing.id
      );
    } else {
      const idx = mem.firebases.findIndex((f) => f.id === existing.id);
      if (idx >= 0) {
        mem.firebases[idx] = {
          ...mem.firebases[idx],
          auth_enc: authEnc,
          label: nextLabel,
          note: nextNote,
          source: nextSource,
          status,
          total_devices: total,
          online_devices: online,
          offline_devices: offline,
          hit_count: nextHits,
          last_ip: nextIp,
          last_error: lastError || '',
          updated_at: now,
          last_checked_at: lastChecked
        };
        flushJsonSoon();
      }
    }
    return { record: getFirebaseById(existing.id), isNew: false };
  }

  const id = shortId('fb');
  const finalLabel = (label && String(label).trim()) || deriveLabelFromUrl(cleanUrl);
  const total = stats ? Number(stats.total) || 0 : 0;
  const online = stats ? Number(stats.online) || 0 : 0;
  const offline = stats ? Number(stats.offline) || 0 : 0;
  const lastChecked = stats ? now : 0;

  if (dbEngine === 'sqlite') {
    sqliteDb.prepare(`
      INSERT INTO firebases (
        id, url, auth_enc, label, note, source, status,
        total_devices, online_devices, offline_devices,
        hit_count, notified_primary, notified_high_online,
        last_ip, last_error, created_at, updated_at, last_checked_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, 0, ?, ?, ?, ?, ?)
    `).run(
      id, cleanUrl, authEnc, finalLabel, note || '', source || 'manual', status,
      total, online, offline,
      ip || '', lastError || '', now, now, lastChecked
    );
  } else {
    mem.firebases.unshift({
      id,
      url: cleanUrl,
      auth_enc: authEnc,
      label: finalLabel,
      note: note || '',
      source: source || 'manual',
      status,
      total_devices: total,
      online_devices: online,
      offline_devices: offline,
      hit_count: 1,
      notified_primary: 0,
      notified_high_online: 0,
      last_ip: ip || '',
      last_error: lastError || '',
      created_at: now,
      updated_at: now,
      last_checked_at: lastChecked
    });
    flushJsonSoon();
  }
  return { record: getFirebaseById(id), isNew: true };
}

export function updateFirebaseMeta(id, patch) {
  const existing = getFirebaseById(id);
  if (!existing) return null;
  const now = Date.now();
  const label = patch.label !== undefined ? String(patch.label).trim() || deriveLabelFromUrl(existing.url) : existing.label;
  const note = patch.note !== undefined ? String(patch.note) : existing.note;
  const authEnc = patch.auth !== undefined && String(patch.auth).trim()
    ? encryptText(String(patch.auth).trim())
    : encryptText(existing.auth);
  const status = patch.status !== undefined ? String(patch.status) : existing.status;
  const lastError = patch.last_error !== undefined ? String(patch.last_error) : existing.last_error;
  const total = patch.total_devices !== undefined ? Number(patch.total_devices) : existing.total_devices;
  const online = patch.online_devices !== undefined ? Number(patch.online_devices) : existing.online_devices;
  const offline = patch.offline_devices !== undefined ? Number(patch.offline_devices) : existing.offline_devices;
  const notifiedPrimary = patch.notified_primary !== undefined ? (patch.notified_primary ? 1 : 0) : (existing.notified_primary ? 1 : 0);
  const notifiedHigh = patch.notified_high_online !== undefined ? (patch.notified_high_online ? 1 : 0) : (existing.notified_high_online ? 1 : 0);
  const lastChecked = patch.last_checked_at !== undefined ? Number(patch.last_checked_at) : existing.last_checked_at;

  if (dbEngine === 'sqlite') {
    sqliteDb.prepare(`
      UPDATE firebases
      SET label = ?, note = ?, auth_enc = ?, status = ?, last_error = ?,
          total_devices = ?, online_devices = ?, offline_devices = ?,
          notified_primary = ?, notified_high_online = ?, last_checked_at = ?, updated_at = ?
      WHERE id = ?
    `).run(label, note, authEnc, status, lastError, total, online, offline, notifiedPrimary, notifiedHigh, lastChecked, now, id);
  } else {
    const idx = mem.firebases.findIndex((f) => f.id === id);
    if (idx >= 0) {
      mem.firebases[idx] = {
        ...mem.firebases[idx],
        label,
        note,
        auth_enc: authEnc,
        status,
        last_error: lastError,
        total_devices: total,
        online_devices: online,
        offline_devices: offline,
        notified_primary: notifiedPrimary,
        notified_high_online: notifiedHigh,
        last_checked_at: lastChecked,
        updated_at: now
      };
      flushJsonSoon();
    }
  }
  return getFirebaseById(id);
}

export function deleteFirebase(id) {
  if (dbEngine === 'sqlite') {
    const info = sqliteDb.prepare('DELETE FROM firebases WHERE id = ?').run(String(id));
    return (info.changes || 0) > 0;
  }
  const before = mem.firebases.length;
  mem.firebases = mem.firebases.filter((f) => f.id !== id);
  if (mem.firebases.length !== before) {
    flushJsonSoon();
    return true;
  }
  return false;
}

// =============================================================================
// REVOCABLE CLOUD SHARE LINKS
// =============================================================================
function hydrateShareRow(row) {
  if (!row) return null;
  let fbIds = [];
  try {
    fbIds = Array.isArray(row.firebase_ids) ? row.firebase_ids : JSON.parse(row.firebase_ids_json || '[]');
  } catch {}
  return {
    token: row.token,
    label: row.label || '',
    mode: row.mode || (fbIds.length > 1 ? 'multi' : 'single'),
    firebase_ids: fbIds,
    device_id: row.device_id || '',
    expires_at: Number(row.expires_at) || 0,
    revoked: Boolean(row.revoked),
    uses: Number(row.uses) || 0,
    last_used_at: Number(row.last_used_at) || 0,
    created_at: Number(row.created_at) || Date.now()
  };
}

export function createShareLink({ label = '', firebaseIds = [], deviceId = '', expiresInHours = 0 }) {
  const token = randomToken(18);
  const now = Date.now();
  const hrs = Number(expiresInHours) || 0;
  const expiresAt = hrs > 0 ? Math.round(now + Math.min(8760, Math.max(0.05, hrs)) * 3600 * 1000) : 0;
  const ids = [...new Set((firebaseIds || []).map(String).filter(Boolean))];
  const mode = deviceId ? 'device' : ids.length > 1 ? 'multi' : 'single';

  if (dbEngine === 'sqlite') {
    sqliteDb.prepare(`
      INSERT INTO shares (token, label, mode, firebase_ids_json, device_id, expires_at, revoked, uses, last_used_at, created_at)
      VALUES (?, ?, ?, ?, ?, ?, 0, 0, 0, ?)
    `).run(token, String(label || '').trim(), mode, JSON.stringify(ids), String(deviceId || '').trim(), expiresAt, now);
  } else {
    mem.shares.unshift({
      token,
      label: String(label || '').trim(),
      mode,
      firebase_ids_json: JSON.stringify(ids),
      device_id: String(deviceId || '').trim(),
      expires_at: expiresAt,
      revoked: 0,
      uses: 0,
      last_used_at: 0,
      created_at: now
    });
    flushJsonSoon();
  }
  return getShareLink(token);
}

export function getShareLink(token) {
  if (!token) return null;
  if (dbEngine === 'sqlite') {
    return hydrateShareRow(sqliteDb.prepare('SELECT * FROM shares WHERE token = ?').get(String(token)));
  }
  return hydrateShareRow(mem.shares.find((s) => s.token === token));
}

export function listShareLinks() {
  if (dbEngine === 'sqlite') {
    return sqliteDb.prepare('SELECT * FROM shares ORDER BY created_at DESC LIMIT 200').all().map(hydrateShareRow);
  }
  return mem.shares.slice(0, 200).map(hydrateShareRow);
}

export function recordShareUse(token) {
  const now = Date.now();
  if (dbEngine === 'sqlite') {
    sqliteDb.prepare('UPDATE shares SET uses = uses + 1, last_used_at = ? WHERE token = ?').run(now, String(token));
  } else {
    const item = mem.shares.find((s) => s.token === token);
    if (item) {
      item.uses = (item.uses || 0) + 1;
      item.last_used_at = now;
      flushJsonSoon();
    }
  }
}

export function revokeShareLink(token) {
  if (dbEngine === 'sqlite') {
    const info = sqliteDb.prepare('UPDATE shares SET revoked = 1 WHERE token = ?').run(String(token));
    sqliteDb.prepare('DELETE FROM gateway_sessions WHERE share_token = ?').run(String(token));
    return (info.changes || 0) > 0;
  }
  const item = mem.shares.find((s) => s.token === token);
  if (!item) return false;
  item.revoked = 1;
  for (const [sid, sess] of Object.entries(mem.sessions)) {
    if (sess && sess.share_token === token) delete mem.sessions[sid];
  }
  flushJsonSoon();
  return true;
}

export function deleteShareLink(token) {
  if (dbEngine === 'sqlite') {
    const info = sqliteDb.prepare('DELETE FROM shares WHERE token = ?').run(String(token));
    sqliteDb.prepare('DELETE FROM gateway_sessions WHERE share_token = ?').run(String(token));
    return (info.changes || 0) > 0;
  }
  const before = mem.shares.length;
  mem.shares = mem.shares.filter((s) => s.token !== token);
  for (const [sid, sess] of Object.entries(mem.sessions)) {
    if (sess && sess.share_token === token) delete mem.sessions[sid];
  }
  if (mem.shares.length !== before) {
    flushJsonSoon();
    return true;
  }
  return false;
}

// =============================================================================
// GATEWAY SESSIONS (PERSISTENT MULTI-TARGET POOLS)
// =============================================================================
export function getGatewaySession(sid) {
  if (!sid || !/^[a-f0-9]{64}$/.test(sid)) return null;
  const now = Date.now();
  if (dbEngine === 'sqlite') {
    const row = sqliteDb.prepare('SELECT * FROM gateway_sessions WHERE sid = ?').get(sid);
    if (!row) return null;
    if (row.expires_at <= now) {
      sqliteDb.prepare('DELETE FROM gateway_sessions WHERE sid = ?').run(sid);
      return null;
    }
    let targets = {};
    try { targets = JSON.parse(decryptText(row.targets_enc) || '{}'); } catch {}
    return { sid: row.sid, targets, shareToken: row.share_token || '', expiresAt: row.expires_at };
  }
  const row = mem.sessions[sid];
  if (!row) return null;
  if (row.expires_at <= now) {
    delete mem.sessions[sid];
    flushJsonSoon();
    return null;
  }
  let targets = {};
  try { targets = JSON.parse(decryptText(row.targets_enc) || '{}'); } catch {}
  return { sid, targets, shareToken: row.share_token || '', expiresAt: row.expires_at };
}

export function saveGatewaySession(sid, targets, expiresAt, shareToken = '') {
  const now = Date.now();
  const enc = encryptText(JSON.stringify(targets || {}));
  if (dbEngine === 'sqlite') {
    sqliteDb.prepare(`
      INSERT INTO gateway_sessions (sid, targets_enc, share_token, expires_at, updated_at)
      VALUES (?, ?, ?, ?, ?)
      ON CONFLICT(sid) DO UPDATE SET
        targets_enc = excluded.targets_enc,
        share_token = CASE WHEN excluded.share_token != '' THEN excluded.share_token ELSE gateway_sessions.share_token END,
        expires_at = excluded.expires_at,
        updated_at = excluded.updated_at
    `).run(sid, enc, shareToken || '', expiresAt, now);
  } else {
    const prev = mem.sessions[sid];
    mem.sessions[sid] = {
      targets_enc: enc,
      share_token: shareToken || (prev ? prev.share_token : ''),
      expires_at: expiresAt,
      updated_at: now
    };
    flushJsonSoon();
  }
}

export function deleteGatewaySession(sid) {
  if (!sid) return;
  if (dbEngine === 'sqlite') {
    sqliteDb.prepare('DELETE FROM gateway_sessions WHERE sid = ?').run(sid);
  } else if (mem.sessions[sid]) {
    delete mem.sessions[sid];
    flushJsonSoon();
  }
}

export function purgeExpiredSessions() {
  const now = Date.now();
  if (dbEngine === 'sqlite') {
    sqliteDb.prepare('DELETE FROM gateway_sessions WHERE expires_at <= ?').run(now);
    sqliteDb.prepare('DELETE FROM admin_sessions WHERE expires_at <= ?').run(now);
  } else {
    let changed = false;
    for (const [k, v] of Object.entries(mem.sessions)) {
      if (!v || v.expires_at <= now) { delete mem.sessions[k]; changed = true; }
    }
    for (const [k, v] of Object.entries(mem.adminSessions)) {
      if (!v || v.expires_at <= now) { delete mem.adminSessions[k]; changed = true; }
    }
    if (changed) flushJsonSoon();
  }
}

// =============================================================================
// ADMIN SESSIONS
// =============================================================================
export function createAdminSession(ip = '', ua = '', ttlMs = 24 * 60 * 60 * 1000) {
  const sid = randomToken(32);
  const now = Date.now();
  const expiresAt = now + ttlMs;
  if (dbEngine === 'sqlite') {
    sqliteDb.prepare('INSERT INTO admin_sessions (sid, ip, ua, expires_at, created_at) VALUES (?, ?, ?, ?, ?)')
      .run(sid, ip, String(ua || '').slice(0, 200), expiresAt, now);
  } else {
    mem.adminSessions[sid] = { ip, ua: String(ua || '').slice(0, 200), expires_at: expiresAt, created_at: now };
    flushJsonSoon();
  }
  return { sid, expiresAt };
}

export function getAdminSession(sid) {
  if (!sid || !/^[a-f0-9]{64}$/.test(sid)) return null;
  const now = Date.now();
  if (dbEngine === 'sqlite') {
    const row = sqliteDb.prepare('SELECT * FROM admin_sessions WHERE sid = ?').get(sid);
    if (!row) return null;
    if (row.expires_at <= now) {
      sqliteDb.prepare('DELETE FROM admin_sessions WHERE sid = ?').run(sid);
      return null;
    }
    return row;
  }
  const row = mem.adminSessions[sid];
  if (!row) return null;
  if (row.expires_at <= now) {
    delete mem.adminSessions[sid];
    flushJsonSoon();
    return null;
  }
  return { sid, ...row };
}

export function deleteAdminSession(sid) {
  if (!sid) return;
  if (dbEngine === 'sqlite') {
    sqliteDb.prepare('DELETE FROM admin_sessions WHERE sid = ?').run(sid);
  } else if (mem.adminSessions[sid]) {
    delete mem.adminSessions[sid];
    flushJsonSoon();
  }
}

// =============================================================================
// ACTIVITY LOGS
// =============================================================================
export function addLog(type, { target = '', message = '', ip = '', meta = {} } = {}) {
  const now = Date.now();
  if (dbEngine === 'sqlite') {
    sqliteDb.prepare('INSERT INTO logs (type, target, message, ip, meta_json, created_at) VALUES (?, ?, ?, ?, ?, ?)')
      .run(String(type), String(target || ''), String(message || ''), String(ip || ''), JSON.stringify(meta || {}), now);
    sqliteDb.prepare('DELETE FROM logs WHERE id NOT IN (SELECT id FROM logs ORDER BY id DESC LIMIT 600)').run();
  } else {
    const id = (mem.logs[0]?.id || 0) + 1;
    mem.logs.unshift({
      id,
      type: String(type),
      target: String(target || ''),
      message: String(message || ''),
      ip: String(ip || ''),
      meta_json: JSON.stringify(meta || {}),
      created_at: now
    });
    if (mem.logs.length > 600) mem.logs.length = 600;
    flushJsonSoon();
  }
}

export function listLogs(limit = 120) {
  const lim = Math.min(500, Math.max(10, Number(limit) || 120));
  const parse = (row) => {
    let meta = {};
    try { meta = JSON.parse(row.meta_json || '{}'); } catch {}
    return {
      id: row.id,
      type: row.type,
      target: row.target,
      message: row.message,
      ip: row.ip,
      meta,
      created_at: Number(row.created_at) || 0
    };
  };
  if (dbEngine === 'sqlite') {
    return sqliteDb.prepare('SELECT * FROM logs ORDER BY id DESC LIMIT ?').all(lim).map(parse);
  }
  return mem.logs.slice(0, lim).map(parse);
}

export function clearLogs() {
  if (dbEngine === 'sqlite') {
    sqliteDb.prepare('DELETE FROM logs').run();
  } else {
    mem.logs = [];
    flushJsonSoon();
  }
}
