import express from 'express';
import rateLimit from 'express-rate-limit';
import {
  getSettings,
  updateSettings,
  listFirebases,
  getFirebaseById,
  upsertFirebase,
  updateFirebaseMeta,
  deleteFirebase,
  createShareLink,
  listShareLinks,
  revokeShareLink,
  deleteShareLink,
  createAdminSession,
  getAdminSession,
  deleteAdminSession,
  addLog,
  listLogs,
  clearLogs,
  getStoreInfo
} from '../lib/store.js';
import { hashPassword, verifyPassword, maskSecret } from '../lib/crypto.js';
import { validateFirebaseUrl, extractClientIp } from '../lib/security.js';
import { probeFirebaseLive } from '../lib/gateway.js';
import { resolveTelegramConfig, dispatchFirebaseAlert, sendTestTelegramAlert } from '../lib/telegram.js';

const router = express.Router();

const ADMIN_COOKIE = 'vx_admin_sid';
const ADMIN_TTL_MS = 24 * 60 * 60 * 1000;

function adminCookieOpts(req) {
  return {
    httpOnly: true,
    secure: Boolean(req.secure || req.headers['x-forwarded-proto'] === 'https' || process.env.NODE_ENV === 'production'),
    sameSite: 'lax',
    path: '/api/admin',
    maxAge: ADMIN_TTL_MS
  };
}

function getReqOrigin(req) {
  const proto = req.headers['x-forwarded-proto'] || (req.secure ? 'https' : 'http');
  const host = req.headers['x-forwarded-host'] || req.headers.host;
  return host ? `${proto}://${host}` : '';
}

function getEffectivePasswordHash() {
  const settings = getSettings();
  if (settings.admin_password_hash) return settings.admin_password_hash;
  const envPw = (process.env.ADMIN_PASSWORD || '').trim();
  if (envPw) return envPw;
  return '';
}

const loginLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: Number(process.env.ADMIN_LOGIN_RATE_LIMIT_MAX) || 25,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many admin login attempts. Please wait a minute.' }
});

function requireAdmin(req, res, next) {
  res.setHeader('Cache-Control', 'no-store');
  const sid = req.cookies && typeof req.cookies[ADMIN_COOKIE] === 'string' ? req.cookies[ADMIN_COOKIE] : '';
  const sess = getAdminSession(sid);
  if (!sess) {
    return res.status(401).json({ error: 'Admin authentication required' });
  }
  req.adminSession = sess;
  return next();
}

// =============================================================================
// AUTH & FIRST-RUN SETUP
// =============================================================================
router.get('/status', (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  const configured = Boolean(getEffectivePasswordHash());
  const sid = req.cookies && typeof req.cookies[ADMIN_COOKIE] === 'string' ? req.cookies[ADMIN_COOKIE] : '';
  const authenticated = Boolean(configured && getAdminSession(sid));
  return res.json({
    configured,
    authenticated,
    storage: getStoreInfo().engine,
    uptime: Math.floor(process.uptime())
  });
});

router.post('/setup', loginLimiter, (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (getEffectivePasswordHash()) {
    return res.status(409).json({ error: 'Admin password is already configured.' });
  }
  const password = String(req.body?.password || '').trim();
  if (password.length < 6 || password.length > 128) {
    return res.status(400).json({ error: 'Password must be 6 to 128 characters.' });
  }
  updateSettings({ admin_password_hash: hashPassword(password) });
  const ip = extractClientIp(req);
  const sess = createAdminSession(ip, req.headers['user-agent'], ADMIN_TTL_MS);
  res.cookie(ADMIN_COOKIE, sess.sid, adminCookieOpts(req));
  addLog('admin_setup', { ip, message: 'Initial admin master password configured' });
  return res.json({ ok: true });
});

router.post('/login', loginLimiter, (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  const stored = getEffectivePasswordHash();
  if (!stored) {
    return res.status(409).json({ error: 'Admin setup required', needsSetup: true });
  }
  const password = String(req.body?.password || '');
  const ip = extractClientIp(req);
  if (!verifyPassword(password, stored)) {
    addLog('admin_login_failed', { ip, message: 'Invalid admin password attempt' });
    return res.status(401).json({ error: 'Incorrect admin password' });
  }
  const sess = createAdminSession(ip, req.headers['user-agent'], ADMIN_TTL_MS);
  res.cookie(ADMIN_COOKIE, sess.sid, adminCookieOpts(req));
  addLog('admin_login', { ip, message: 'Admin logged in' });
  return res.json({ ok: true });
});

router.post('/logout', (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  const sid = req.cookies && typeof req.cookies[ADMIN_COOKIE] === 'string' ? req.cookies[ADMIN_COOKIE] : '';
  if (sid) deleteAdminSession(sid);
  const { maxAge: _omitMaxAge, ...clearOpts } = adminCookieOpts(req);
  res.clearCookie(ADMIN_COOKIE, clearOpts);
  return res.json({ ok: true });
});

router.post('/password', requireAdmin, (req, res) => {
  const current = String(req.body?.currentPassword || '');
  const nextPw = String(req.body?.newPassword || '').trim();
  if (!verifyPassword(current, getEffectivePasswordHash())) {
    return res.status(401).json({ error: 'Current password is incorrect' });
  }
  if (nextPw.length < 6 || nextPw.length > 128) {
    return res.status(400).json({ error: 'New password must be 6 to 128 characters' });
  }
  updateSettings({ admin_password_hash: hashPassword(nextPw) });
  addLog('admin_password', { ip: extractClientIp(req), message: 'Admin master password updated' });
  return res.json({ ok: true });
});

// =============================================================================
// DASHBOARD OVERVIEW + COLLECTED FIREBASES
// =============================================================================
router.get('/overview', requireAdmin, (req, res) => {
  const firebases = listFirebases();
  const shares = listShareLinks();
  const tg = resolveTelegramConfig();
  const now = Date.now();

  let totalDevices = 0;
  let onlineDevices = 0;
  let offlineDevices = 0;
  let activeFirebases = 0;
  let notifiedCount = 0;

  for (const fb of firebases) {
    totalDevices += fb.total_devices || 0;
    onlineDevices += fb.online_devices || 0;
    offlineDevices += fb.offline_devices || 0;
    if (fb.status === 'active') activeFirebases++;
    if (fb.notified_primary || fb.notified_high_online) notifiedCount++;
  }

  const activeShares = shares.filter((s) => !s.revoked && (!s.expires_at || s.expires_at > now)).length;

  return res.json({
    stats: {
      firebases: firebases.length,
      activeFirebases,
      totalDevices,
      onlineDevices,
      offlineDevices,
      notifiedCount,
      activeShares,
      uptime: Math.floor(process.uptime()),
      storage: getStoreInfo().engine
    },
    telegram: {
      configured: tg.configured,
      enabled: tg.enabled,
      threshold: tg.threshold,
      hasHighChat: Boolean(tg.highChatId),
      source: tg.source
    }
  });
});

router.get('/firebases', requireAdmin, (req, res) => {
  const reveal = req.query.reveal === '1';
  const rows = listFirebases().map((fb) => ({
    ...fb,
    auth_masked: maskSecret(fb.auth),
    auth: reveal ? fb.auth : undefined
  }));
  return res.json({ items: rows });
});

router.get('/firebases/:id/secret', requireAdmin, (req, res) => {
  const fb = getFirebaseById(req.params.id);
  if (!fb) return res.status(404).json({ error: 'Firebase not found' });
  return res.json({ id: fb.id, url: fb.url, auth: fb.auth });
});

router.post('/firebases', requireAdmin, async (req, res) => {
  const rawList = Array.isArray(req.body?.items)
    ? req.body.items
    : [{ url: req.body?.url, auth: req.body?.auth ?? req.body?.key, label: req.body?.label, note: req.body?.note }];

  if (!rawList.length || rawList.length > 50) {
    return res.status(400).json({ error: 'Provide 1 to 50 Firebases' });
  }

  const ip = extractClientIp(req);
  const reqOrigin = getReqOrigin(req);
  const results = [];

  for (const item of rawList) {
    try {
      const cleanUrl = await validateFirebaseUrl(item.url || '');
      const auth = String(item.auth || '').trim();
      const probed = await probeFirebaseLive(cleanUrl, auth, { fullStats: true });

      const { record, isNew } = upsertFirebase({
        url: cleanUrl,
        auth,
        label: item.label,
        note: item.note,
        source: 'admin',
        ip,
        stats: probed.ok ? probed.stats : null,
        status: probed.ok ? 'active' : probed.error === 'PERMISSION_DENIED' ? 'auth_error' : 'error',
        lastError: probed.ok ? '' : probed.error
      });

      addLog('firebase_added_admin', {
        target: cleanUrl,
        ip,
        message: `${isNew ? 'Added' : 'Updated'} via Admin (${record.online_devices} online / ${record.total_devices} total)`
      });

      if (probed.ok && req.body?.notifyBot) {
        await dispatchFirebaseAlert(record, { force: true, reqOrigin });
      }

      results.push({ ok: true, id: record.id, url: record.url, status: record.status, stats: probed.stats || null });
    } catch (err) {
      results.push({ ok: false, url: item?.url || '', error: err instanceof Error ? err.message : 'Invalid entry' });
    }
  }

  const successCount = results.filter((r) => r.ok).length;
  if (!successCount) {
    return res.status(400).json({ error: results[0]?.error || 'No valid Firebases added', results });
  }
  return res.json({ ok: true, added: successCount, results });
});

router.patch('/firebases/:id', requireAdmin, (req, res) => {
  const updated = updateFirebaseMeta(req.params.id, {
    label: req.body?.label,
    note: req.body?.note,
    auth: req.body?.auth
  });
  if (!updated) return res.status(404).json({ error: 'Firebase not found' });
  addLog('firebase_updated', { target: updated.url, ip: extractClientIp(req), message: `Updated metadata (${updated.label})` });
  return res.json({ ok: true, item: { ...updated, auth_masked: maskSecret(updated.auth), auth: undefined } });
});

router.delete('/firebases/:id', requireAdmin, (req, res) => {
  const fb = getFirebaseById(req.params.id);
  if (!fb) return res.status(404).json({ error: 'Firebase not found' });
  deleteFirebase(fb.id);
  addLog('firebase_deleted', { target: fb.url, ip: extractClientIp(req), message: 'Deleted from Admin Vault' });
  return res.json({ ok: true });
});

router.post('/firebases/:id/refresh', requireAdmin, async (req, res) => {
  const fb = getFirebaseById(req.params.id);
  if (!fb) return res.status(404).json({ error: 'Firebase not found' });

  const probed = await probeFirebaseLive(fb.url, fb.auth, { fullStats: true });
  const updated = updateFirebaseMeta(fb.id, {
    status: probed.ok ? 'active' : probed.error === 'PERMISSION_DENIED' ? 'auth_error' : 'error',
    last_error: probed.ok ? '' : probed.error,
    total_devices: probed.ok ? probed.stats.total : fb.total_devices,
    online_devices: probed.ok ? probed.stats.online : fb.online_devices,
    offline_devices: probed.ok ? probed.stats.offline : fb.offline_devices,
    last_checked_at: Date.now()
  });

  if (probed.ok && updated) {
    dispatchFirebaseAlert(updated, { force: false, reqOrigin: getReqOrigin(req) }).catch(() => {});
  }

  return res.json({
    ok: probed.ok,
    error: probed.ok ? '' : probed.error,
    item: { ...updated, auth_masked: maskSecret(updated.auth), auth: undefined }
  });
});

router.post('/firebases/refresh-all', requireAdmin, async (req, res) => {
  const all = listFirebases();
  let okCount = 0;
  let errCount = 0;
  const reqOrigin = getReqOrigin(req);

  // Batch 6 at a time to stay polite on outbound sockets
  for (let i = 0; i < all.length; i += 6) {
    const batch = all.slice(i, i + 6);
    await Promise.all(batch.map(async (fb) => {
      const probed = await probeFirebaseLive(fb.url, fb.auth, { fullStats: true });
      if (probed.ok) {
        okCount++;
        const up = updateFirebaseMeta(fb.id, {
          status: 'active',
          last_error: '',
          total_devices: probed.stats.total,
          online_devices: probed.stats.online,
          offline_devices: probed.stats.offline,
          last_checked_at: Date.now()
        });
        if (up) dispatchFirebaseAlert(up, { force: false, reqOrigin }).catch(() => {});
      } else {
        errCount++;
        updateFirebaseMeta(fb.id, {
          status: probed.error === 'PERMISSION_DENIED' ? 'auth_error' : 'error',
          last_error: probed.error,
          last_checked_at: Date.now()
        });
      }
    }));
  }

  addLog('refresh_all', { ip: extractClientIp(req), message: `Refreshed ${all.length} Firebases (${okCount} active, ${errCount} errors)` });
  return res.json({ ok: true, total: all.length, active: okCount, errors: errCount });
});

router.post('/firebases/:id/notify', requireAdmin, async (req, res) => {
  const fb = getFirebaseById(req.params.id);
  if (!fb) return res.status(404).json({ error: 'Firebase not found' });
  const result = await dispatchFirebaseAlert(fb, { force: true, reqOrigin: getReqOrigin(req) });
  if (result.skipped) {
    return res.status(400).json({ error: `Alert skipped: ${result.reason}` });
  }
  return res.json({ ok: result.ok, results: result.results });
});

router.post('/firebases/:id/open', requireAdmin, (req, res) => {
  const fb = getFirebaseById(req.params.id);
  if (!fb) return res.status(404).json({ error: 'Firebase not found' });
  // Create a short 1-hour cloud launch token so Admin opens `/` seamlessly with zero secret in URL
  const share = createShareLink({
    label: `Admin Launch · ${fb.label}`,
    firebaseIds: [fb.id],
    expiresInHours: 1
  });
  return res.json({ ok: true, url: `/?vx=${share.token}`, token: share.token });
});

router.get('/export', requireAdmin, (req, res) => {
  const fmt = String(req.query.format || 'json').toLowerCase();
  const rows = listFirebases();

  if (fmt === 'csv') {
    const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const header = ['id', 'label', 'url', 'auth', 'source', 'status', 'total_devices', 'online_devices', 'offline_devices', 'hit_count', 'last_ip', 'note', 'created_at', 'updated_at'];
    const lines = [header.join(',')];
    for (const r of rows) {
      lines.push(header.map((k) => esc(k.endsWith('_at') && r[k] ? new Date(r[k]).toISOString() : r[k])).join(','));
    }
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="vaultx-firebases-${Date.now()}.csv"`);
    return res.send(lines.join('\n'));
  }

  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="vaultx-firebases-${Date.now()}.json"`);
  return res.send(JSON.stringify({ exportedAt: new Date().toISOString(), count: rows.length, firebases: rows }, null, 2));
});

// =============================================================================
// REVOCABLE CLOUD SHARE LINKS
// =============================================================================
router.get('/shares', requireAdmin, (req, res) => {
  const fbMap = new Map(listFirebases().map((f) => [f.id, f]));
  const items = listShareLinks().map((s) => ({
    ...s,
    targets: s.firebase_ids.map((id) => {
      const f = fbMap.get(id);
      return f ? { id: f.id, label: f.label, url: f.url } : { id, label: 'Deleted', url: '' };
    })
  }));
  return res.json({ items });
});

router.post('/shares', requireAdmin, (req, res) => {
  const firebaseIds = Array.isArray(req.body?.firebaseIds) ? req.body.firebaseIds : [];
  if (!firebaseIds.length) {
    return res.status(400).json({ error: 'Select at least one Firebase' });
  }
  const validIds = firebaseIds.filter((id) => Boolean(getFirebaseById(id)));
  if (!validIds.length) {
    return res.status(404).json({ error: 'Selected Firebases not found' });
  }
  const share = createShareLink({
    label: req.body?.label || (validIds.length > 1 ? `Multi (${validIds.length} Firebases)` : getFirebaseById(validIds[0]).label),
    firebaseIds: validIds,
    deviceId: req.body?.deviceId || '',
    expiresInHours: Number(req.body?.expiresInHours) || 0
  });
  addLog('share_created', {
    target: share.label,
    ip: extractClientIp(req),
    message: `Created ${share.expires_at ? 'timed' : 'permanent'} share link (${validIds.length} Firebase${validIds.length === 1 ? '' : 's'})`
  });
  return res.json({ ok: true, share, path: `/?vx=${share.token}` });
});

router.post('/shares/:token/revoke', requireAdmin, (req, res) => {
  const ok = revokeShareLink(req.params.token);
  if (!ok) return res.status(404).json({ error: 'Share link not found' });
  addLog('share_revoked', { target: req.params.token.slice(0, 12), ip: extractClientIp(req), message: 'Share link revoked & active sessions dropped' });
  return res.json({ ok: true });
});

router.delete('/shares/:token', requireAdmin, (req, res) => {
  const ok = deleteShareLink(req.params.token);
  if (!ok) return res.status(404).json({ error: 'Share link not found' });
  return res.json({ ok: true });
});

// =============================================================================
// TELEGRAM BOT & SETTINGS
// =============================================================================
router.get('/settings', requireAdmin, (req, res) => {
  const s = getSettings();
  const tg = resolveTelegramConfig();
  return res.json({
    alerts_enabled: Boolean(s.alerts_enabled),
    high_online_threshold: Number(s.high_online_threshold) || 10,
    include_key_in_alert: Boolean(s.include_key_in_alert),
    include_panel_link: Boolean(s.include_panel_link),
    notify_on_apk: Boolean(s.notify_on_apk),
    custom_bot_token_masked: s.custom_bot_token ? maskSecret(s.custom_bot_token) : '',
    has_custom_bot_token: Boolean(s.custom_bot_token),
    custom_chat_id: s.custom_chat_id || '',
    custom_high_chat_id: s.custom_high_chat_id || '',
    effective: {
      configured: tg.configured,
      chatId: tg.chatId,
      highChatId: tg.highChatId,
      source: tg.source
    }
  });
});

router.put('/settings', requireAdmin, (req, res) => {
  const patch = {};
  if (typeof req.body?.alerts_enabled === 'boolean') patch.alerts_enabled = req.body.alerts_enabled;
  if (req.body?.high_online_threshold !== undefined) {
    patch.high_online_threshold = Math.max(1, Math.min(10000, Number(req.body.high_online_threshold) || 10));
  }
  if (typeof req.body?.include_key_in_alert === 'boolean') patch.include_key_in_alert = req.body.include_key_in_alert;
  if (typeof req.body?.include_panel_link === 'boolean') patch.include_panel_link = req.body.include_panel_link;
  if (typeof req.body?.notify_on_apk === 'boolean') patch.notify_on_apk = req.body.notify_on_apk;
  if (typeof req.body?.custom_bot_token === 'string') {
    // Allow clearing if explicitly empty string, or updating if non-empty
    patch.custom_bot_token = req.body.custom_bot_token.trim();
  }
  if (typeof req.body?.custom_chat_id === 'string') patch.custom_chat_id = req.body.custom_chat_id.trim();
  if (typeof req.body?.custom_high_chat_id === 'string') patch.custom_high_chat_id = req.body.custom_high_chat_id.trim();

  updateSettings(patch);
  addLog('settings_updated', { ip: extractClientIp(req), message: 'Updated Telegram bot & collector settings' });
  return res.json({ ok: true });
});

router.post('/telegram/test', requireAdmin, async (req, res) => {
  const result = await sendTestTelegramAlert(getReqOrigin(req));
  if (!result.ok) {
    return res.status(400).json({ ok: false, error: result.error });
  }
  return res.json({ ok: true });
});

// =============================================================================
// ACTIVITY LOGS
// =============================================================================
router.get('/logs', requireAdmin, (req, res) => {
  const limit = Number(req.query.limit) || 150;
  return res.json({ items: listLogs(limit) });
});

router.delete('/logs', requireAdmin, (req, res) => {
  clearLogs();
  addLog('logs_cleared', { ip: extractClientIp(req), message: 'Activity logs cleared by admin' });
  return res.json({ ok: true });
});

export default router;
