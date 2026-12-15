import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

let _masterKey = null;

export function initMasterKey(dataDir) {
  const envKey = (process.env.ENCRYPTION_KEY || '').trim();
  if (envKey) {
    _masterKey = crypto.createHash('sha256').update(envKey).digest();
    return _masterKey;
  }

  fs.mkdirSync(dataDir, { recursive: true });
  const keyFile = path.join(dataDir, '.master.key');
  try {
    if (fs.existsSync(keyFile)) {
      const hex = fs.readFileSync(keyFile, 'utf8').trim();
      if (/^[a-f0-9]{64}$/i.test(hex)) {
        _masterKey = Buffer.from(hex, 'hex');
        return _masterKey;
      }
    }
  } catch {}

  _masterKey = crypto.randomBytes(32);
  try {
    fs.writeFileSync(keyFile, _masterKey.toString('hex'), { mode: 0o600 });
  } catch (err) {
    console.warn('[VaultX] Could not persist .master.key:', err instanceof Error ? err.message : 'unknown');
  }
  return _masterKey;
}

function getKey() {
  if (!_masterKey) {
    _masterKey = crypto.createHash('sha256').update(process.env.ENCRYPTION_KEY || 'vaultx-ephemeral-fallback').digest();
  }
  return _masterKey;
}

export function encryptText(plain) {
  const text = String(plain ?? '');
  if (!text) return '';
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', getKey(), iv);
  const enc = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `v1:${iv.toString('base64')}:${tag.toString('base64')}:${enc.toString('base64')}`;
}

export function decryptText(blob) {
  if (!blob || typeof blob !== 'string') return '';
  if (!blob.startsWith('v1:')) return blob;
  try {
    const parts = blob.split(':');
    if (parts.length !== 4) return '';
    const iv = Buffer.from(parts[1], 'base64');
    const tag = Buffer.from(parts[2], 'base64');
    const data = Buffer.from(parts[3], 'base64');
    const decipher = crypto.createDecipheriv('aes-256-gcm', getKey(), iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
  } catch {
    return '';
  }
}

export function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `scrypt:${salt}:${derived}`;
}

export function verifyPassword(password, storedHash) {
  if (!storedHash || typeof storedHash !== 'string') return false;
  if (storedHash.startsWith('scrypt:')) {
    const parts = storedHash.split(':');
    if (parts.length !== 3) return false;
    const [, salt, hex] = parts;
    const derived = crypto.scryptSync(String(password), salt, 64);
    const expected = Buffer.from(hex, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  }
  const a = crypto.createHash('sha256').update(String(password)).digest();
  const b = crypto.createHash('sha256').update(String(storedHash)).digest();
  return crypto.timingSafeEqual(a, b);
}

export function randomToken(bytes = 24) {
  return crypto.randomBytes(bytes).toString('hex');
}

export function shortId(prefix = 'vx') {
  return `${prefix}_${crypto.randomBytes(8).toString('hex')}`;
}

export function maskSecret(secret) {
  const s = String(secret || '').trim();
  if (!s) return '—';
  if (s.length <= 8) return '••••••••';
  return `${s.slice(0, 4)}••••••${s.slice(-4)}`;
}
