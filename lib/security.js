import dns from 'node:dns/promises';
import net from 'node:net';

const ALLOWED_FIREBASE_HOST_RE = /^[a-z0-9][a-z0-9-]*\.(firebaseio\.com|([a-z0-9-]+\.)?firebasedatabase\.app)$/i;

export const ALLOWED_QUERY_PARAMS = new Set([
  'orderBy',
  'limitToFirst',
  'limitToLast',
  'startAt',
  'endAt',
  'equalTo',
  'shallow',
  'print',
  'format'
]);

export function isPrivateOrDisallowedIp(ip) {
  if (!ip) return true;
  let addr = ip.toLowerCase();
  if (addr.startsWith('::ffff:')) {
    addr = addr.slice(7);
  }
  const version = net.isIP(addr);
  if (version === 4) {
    const parts = addr.split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  if (version === 6) {
    if (addr === '::' || addr === '::1') return true;
    if (addr.startsWith('fc') || addr.startsWith('fd')) return true;
    if (addr.startsWith('fe8') || addr.startsWith('fe9') || addr.startsWith('fea') || addr.startsWith('feb')) return true;
    if (addr.startsWith('ff')) return true;
    return false;
  }
  return true;
}

export function normalizeFirebaseUrlSync(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') {
    throw new Error('Missing Firebase URL');
  }
  let candidate = rawUrl.trim();
  if (candidate.includes('|||')) {
    candidate = candidate.split('|||')[0].trim();
  }
  const consoleMatch = candidate.match(/\/database\/([a-zA-Z0-9_-]+)/i);
  if (consoleMatch && consoleMatch[1]) {
    candidate = `https://${consoleMatch[1]}.firebaseio.com`;
  } else if (/^[a-z0-9-]+$/i.test(candidate)) {
    candidate = `https://${candidate}.firebaseio.com`;
  } else if (!/^https?:\/\//i.test(candidate)) {
    candidate = `https://${candidate}`;
  }

  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error('Invalid Firebase URL format');
  }

  if (parsed.protocol !== 'https:') {
    throw new Error('Only HTTPS Firebase URLs are allowed');
  }
  if (parsed.username || parsed.password || parsed.port) {
    throw new Error('Credentials and custom ports are not allowed in Firebase URL');
  }
  if (!ALLOWED_FIREBASE_HOST_RE.test(parsed.hostname)) {
    throw new Error('Host must be a valid firebaseio.com or firebasedatabase.app domain');
  }
  if (net.isIP(parsed.hostname)) {
    throw new Error('Direct IP addresses are not allowed');
  }
  return `https://${parsed.hostname.toLowerCase()}`;
}

export async function validateFirebaseUrl(rawUrl) {
  const cleanUrl = normalizeFirebaseUrlSync(rawUrl);
  const hostname = new URL(cleanUrl).hostname;
  const records = await dns.lookup(hostname, { all: true });
  if (!records || records.length === 0) {
    throw new Error('Unable to resolve Firebase host');
  }
  for (const rec of records) {
    if (isPrivateOrDisallowedIp(rec.address)) {
      throw new Error('Target host resolves to a disallowed IP address');
    }
  }
  return cleanUrl;
}

export function sanitizeTargetPath(rawPath) {
  if (!rawPath) return '';
  const cleaned = String(rawPath).trim().replace(/^\/+|\/+$/g, '');
  if (!cleaned) return '';
  if (cleaned.includes('..') || cleaned.includes('\\') || cleaned.includes('?') || cleaned.includes('#')) {
    throw new Error('Invalid target path');
  }
  if (!/^[a-zA-Z0-9/_.@:+%-]+$/.test(cleaned)) {
    throw new Error('Invalid characters in target path');
  }
  return cleaned;
}

export function extractClientIp(req) {
  const xff = req.headers['x-forwarded-for'];
  if (typeof xff === 'string' && xff.trim()) {
    return xff.split(',')[0].trim();
  }
  return (req.ip || req.socket?.remoteAddress || 'unknown').replace(/^::ffff:/, '');
}

export function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function deriveLabelFromUrl(cleanUrl) {
  try {
    const host = new URL(cleanUrl).hostname;
    return host
      .replace(/-default-rtdb.*$/i, '')
      .replace(/\.(firebaseio\.com|firebasedatabase\.app)$/i, '');
  } catch {
    return cleanUrl;
  }
}

export function countClientDevices(clientsData) {
  let total = 0;
  let online = 0;
  let offline = 0;
  if (clientsData && typeof clientsData === 'object' && !Array.isArray(clientsData)) {
    const list = Object.values(clientsData);
    for (const dev of list) {
      if (!dev || typeof dev !== 'object') continue;
      total++;
      const st = dev.status;
      if (st === true || st === 1 || String(st).toLowerCase() === 'true' || String(st).toLowerCase() === 'online') {
        online++;
      } else {
        offline++;
      }
    }
  }
  return { total, online, offline };
}
