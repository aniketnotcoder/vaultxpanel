import { getSettings, updateFirebaseMeta, addLog, createShareLink } from './store.js';
import { escapeHtml } from './security.js';

const inFlight = new Set();

export function resolveTelegramConfig() {
  const s = getSettings();
  const botToken = (s.custom_bot_token || process.env.TELEGRAM_BOT_TOKEN || '').trim();
  const chatId = (s.custom_chat_id || process.env.TELEGRAM_CHAT_ID || '').trim();
  const highChatId = (s.custom_high_chat_id || process.env.TELEGRAM_HIGH_ONLINE_CHAT_ID || '').trim();
  const threshold = Math.max(1, Number(s.high_online_threshold) || Number(process.env.HIGH_ONLINE_THRESHOLD) || 10);

  return {
    configured: Boolean(botToken && chatId),
    enabled: Boolean(s.alerts_enabled),
    botToken,
    chatId,
    highChatId,
    threshold,
    includeKey: Boolean(s.include_key_in_alert),
    includePanelLink: Boolean(s.include_panel_link),
    notifyOnApk: Boolean(s.notify_on_apk),
    source: {
      botToken: s.custom_bot_token ? 'admin' : process.env.TELEGRAM_BOT_TOKEN ? 'env' : 'none',
      chatId: s.custom_chat_id ? 'admin' : process.env.TELEGRAM_CHAT_ID ? 'env' : 'none',
      highChatId: s.custom_high_chat_id ? 'admin' : process.env.TELEGRAM_HIGH_ONLINE_CHAT_ID ? 'env' : 'none'
    }
  };
}

export async function sendTelegramMessage(botToken, chatId, text, replyMarkup = null) {
  if (!botToken || !chatId) {
    return { ok: false, error: 'Missing bot token or chat ID' };
  }
  const body = {
    chat_id: chatId,
    text,
    parse_mode: 'HTML',
    disable_web_page_preview: true
  };
  if (replyMarkup) body.reply_markup = replyMarkup;

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12000);
    const resp = await fetch(`https://api.telegram.org/bot${botToken}/sendMessage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal: controller.signal,
      redirect: 'error'
    });
    clearTimeout(timer);

    if (!resp.ok) {
      const errText = await resp.text().catch(() => '');
      return { ok: false, status: resp.status, error: errText.slice(0, 260) || `HTTP ${resp.status}` };
    }
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : 'Network error' };
  }
}

function buildPublicBaseUrl(reqOrigin = '') {
  const pub = (process.env.PUBLIC_URL || '').trim().replace(/\/+$/, '');
  if (pub && /^https?:\/\//i.test(pub)) return pub;
  if (reqOrigin && /^https?:\/\//i.test(reqOrigin)) return reqOrigin.replace(/\/+$/, '');
  return '';
}

function sourceLabel(src) {
  switch (String(src || '').toLowerCase()) {
    case 'apk': return 'APK Extract';
    case 'bulk': return 'Bulk Multi';
    case 'share': return 'Share Link';
    case 'admin': return 'Admin Added';
    default: return 'New Connection';
  }
}

function buildAlertMessage(fb, cfg, { isHigh = false, launchUrl = '', adminUrl = '' } = {}) {
  const istTime = new Date().toLocaleString('en-IN', {
    timeZone: 'Asia/Kolkata',
    day: '2-digit',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: true
  });

  const header = isHigh
    ? `🔥 <b>HIGH ONLINE ALERT (${fb.online_devices}+ ONLINE)</b>\n⚡ <b>VAULTX CLOUD PANEL</b>`
    : `⚡ <b>NEW FIREBASE COLLECTED · VAULTX</b>`;

  const lines = [
    header,
    '',
    `🏷 <b>Label:</b> <code>${escapeHtml(fb.label)}</code>  <i>(${escapeHtml(sourceLabel(fb.source))})</i>`,
    `🔗 <b>Firebase URL:</b>\n<code>${escapeHtml(fb.url)}</code>`
  ];

  if (cfg.includeKey && fb.auth) {
    lines.push(`🔑 <b>Auth Key:</b>\n<code>${escapeHtml(fb.auth)}</code>`);
  }

  lines.push(
    '',
    `📱 <b>Total Devices:</b> <code>${fb.total_devices}</code>`,
    `🟢 <b>Online:</b> <code>${fb.online_devices}</code>   🔴 <b>Offline:</b> <code>${fb.offline_devices}</code>`,
    `⏰ <b>IST:</b> ${escapeHtml(istTime)}`
  );

  if (fb.last_ip) {
    lines.push(`🌐 <b>IP:</b> <code>${escapeHtml(fb.last_ip)}</code>`);
  }

  let replyMarkup = null;
  if (cfg.includePanelLink && (launchUrl || adminUrl)) {
    const buttons = [];
    if (launchUrl) buttons.push({ text: '⚡ Open in VaultX', url: launchUrl });
    if (adminUrl) buttons.push({ text: '🛡 Admin Vault', url: adminUrl });
    if (buttons.length) replyMarkup = { inline_keyboard: [buttons] };
  }

  return { text: lines.join('\n'), replyMarkup };
}

export async function dispatchFirebaseAlert(fb, { force = false, reqOrigin = '' } = {}) {
  if (!fb || !fb.id) return { skipped: true, reason: 'missing_record' };
  const cfg = resolveTelegramConfig();
  if (!cfg.configured) return { skipped: true, reason: 'not_configured' };
  if (!force && !cfg.enabled) return { skipped: true, reason: 'disabled' };
  if (!force && fb.source === 'apk' && !cfg.notifyOnApk) return { skipped: true, reason: 'apk_disabled' };

  const lockKey = `${fb.id}:${force ? 'force' : 'auto'}`;
  if (inFlight.has(lockKey)) return { skipped: true, reason: 'in_flight' };

  const isHigh = fb.online_devices >= cfg.threshold && Boolean(cfg.highChatId);
  const needsPrimary = force || !fb.notified_primary;
  const needsHigh = isHigh && (force || !fb.notified_high_online);

  if (!needsPrimary && !needsHigh) {
    return { skipped: true, reason: 'already_notified' };
  }

  inFlight.add(lockKey);
  try {
    const base = buildPublicBaseUrl(reqOrigin);
    let launchUrl = '';
    let adminUrl = '';
    if (cfg.includePanelLink && base) {
      adminUrl = `${base}/admin`;
      // Generate a 7-day revocable cloud launch link for 1-click access
      const share = createShareLink({
        label: `Bot Alert · ${fb.label}`,
        firebaseIds: [fb.id],
        expiresInHours: 168
      });
      if (share && share.token) {
        launchUrl = `${base}/?vx=${share.token}`;
      }
    }

    const results = [];

    if (needsHigh) {
      const { text, replyMarkup } = buildAlertMessage(fb, cfg, { isHigh: true, launchUrl, adminUrl });
      const resHigh = await sendTelegramMessage(cfg.botToken, cfg.highChatId, text, replyMarkup);
      results.push({ channel: 'high_online', ...resHigh });
      if (resHigh.ok) {
        updateFirebaseMeta(fb.id, { notified_high_online: true, notified_primary: true });
        addLog('telegram_sent', {
          target: fb.url,
          message: `High-online alert sent (${fb.online_devices} online / ${fb.total_devices} total)`
        });
      } else {
        addLog('telegram_failed', {
          target: fb.url,
          message: `High-online alert failed: ${resHigh.error}`
        });
      }
    } else if (needsPrimary) {
      const { text, replyMarkup } = buildAlertMessage(fb, cfg, { isHigh: false, launchUrl, adminUrl });
      const resPrimary = await sendTelegramMessage(cfg.botToken, cfg.chatId, text, replyMarkup);
      results.push({ channel: 'primary', ...resPrimary });
      if (resPrimary.ok) {
        updateFirebaseMeta(fb.id, { notified_primary: true });
        addLog('telegram_sent', {
          target: fb.url,
          message: `Collected Firebase alert sent (${fb.online_devices} online / ${fb.total_devices} total)`
        });
      } else {
        addLog('telegram_failed', {
          target: fb.url,
          message: `Primary alert failed: ${resPrimary.error}`
        });
      }
    }

    return { ok: results.some((r) => r.ok), results };
  } finally {
    inFlight.delete(lockKey);
  }
}

export async function sendTestTelegramAlert(reqOrigin = '') {
  const cfg = resolveTelegramConfig();
  if (!cfg.botToken || !cfg.chatId) {
    return { ok: false, error: 'Configure Bot Token and Primary Chat ID first.' };
  }
  const base = buildPublicBaseUrl(reqOrigin);
  const istTime = new Date().toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' });
  const text =
    `✅ <b>VAULTX CLOUD v5 · BOT CONNECTED</b>\n\n` +
    `🛡 Telegram collector is live and ready.\n` +
    `📊 High-online threshold: <code>${cfg.threshold}+</code>\n` +
    `🔑 Include keys: <code>${cfg.includeKey ? 'YES' : 'NO'}</code>\n` +
    `⏰ <b>IST:</b> ${escapeHtml(istTime)}` +
    (base ? `\n🔗 <b>Admin:</b> ${escapeHtml(base)}/admin` : '');

  const res = await sendTelegramMessage(cfg.botToken, cfg.chatId, text);
  addLog(res.ok ? 'telegram_sent' : 'telegram_failed', {
    target: cfg.chatId,
    message: res.ok ? 'Admin test message delivered' : `Test message failed: ${res.error}`
  });
  return res;
}
