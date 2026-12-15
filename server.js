import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import cookieParser from 'cookie-parser';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { initMasterKey } from './lib/crypto.js';
import { initStore, getStoreInfo, flushJsonNow, purgeExpiredSessions } from './lib/store.js';
import {
  createSessionHandler,
  destroySessionHandler,
  redeemShareHandler,
  gatewayHandler
} from './lib/gateway.js';
import { resolveTelegramConfig } from './lib/telegram.js';
import adminRouter from './routes/admin.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Load .env if present (Node 20.12+ native support)
try {
  process.loadEnvFile?.(path.join(__dirname, '.env'));
} catch {}

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '0.0.0.0';
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(__dirname, 'data'));

// Initialize encryption key & persistent storage (SQLite on Node 22+, atomic JSON fallback on Node 20)
initMasterKey(DATA_DIR);
await initStore(DATA_DIR);

// Periodic expired session cleanup (every 15 mins)
setInterval(() => {
  try { purgeExpiredSessions(); } catch {}
}, 15 * 60 * 1000).unref?.();

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

const ALLOWED_ORIGINS = new Set(
  (process.env.ALLOWED_ORIGINS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
);

app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'unsafe-inline'", 'https://cdn.jsdelivr.net'],
        scriptSrcAttr: ["'none'"],
        styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
        fontSrc: ["'self'", 'https://fonts.gstatic.com', 'data:'],
        imgSrc: ["'self'", 'data:', 'blob:'],
        connectSrc: ["'self'"],
        frameAncestors: ["'none'"],
        objectSrc: ["'none'"],
        baseUri: ["'self'"]
      }
    },
    crossOriginEmbedderPolicy: false
  })
);

app.use(
  cors({
    origin(origin, callback) {
      if (!origin || ALLOWED_ORIGINS.size === 0 || ALLOWED_ORIGINS.has(origin)) {
        return callback(null, true);
      }
      const err = new Error('Origin not allowed by CORS');
      err.status = 403;
      return callback(err);
    },
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type'],
    credentials: true
  })
);

app.use(cookieParser());
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));

const sessionLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: Number(process.env.SESSION_RATE_LIMIT_MAX) || 180,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many connection attempts. Please wait a moment.' }
});

const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: Number(process.env.API_RATE_LIMIT_MAX) || 1200,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Rate limit exceeded. Slow down slightly.' }
});

const wrap = (fn) => async (req, res, next) => {
  try {
    await fn(req, res, next);
  } catch (err) {
    console.error('[VaultX] Route error:', err instanceof Error ? err.message : 'unknown');
    if (!res.headersSent) {
      res.status(500).json({ error: 'Server internal error' });
    }
  }
};

// Healthcheck endpoint for Railway / Docker / Load balancers
app.get('/api/health', (req, res) => {
  return res.json({
    status: 'ok',
    service: 'vaultx-cloud-v5',
    storage: getStoreInfo().engine,
    uptime: Math.floor(process.uptime())
  });
});

// Public Gateway & Cloud Share APIs
app.use('/api', apiLimiter);
app.post('/api/session', sessionLimiter, wrap(createSessionHandler));
app.post('/api/logout', wrap(destroySessionHandler));
app.post('/api/share/redeem', sessionLimiter, wrap(redeemShareHandler));
app.all('/api/gateway', wrap(gatewayHandler));

// Admin Control Panel APIs
app.use('/api/admin', adminRouter);

// Serve static assets from public/
const publicDir = path.join(__dirname, 'public');
app.use(express.static(publicDir, { dotfiles: 'deny', index: false }));

app.get('/admin', (req, res) => {
  res.sendFile(path.join(publicDir, 'admin.html'));
});
app.get('/admin/*', (req, res) => {
  res.sendFile(path.join(publicDir, 'admin.html'));
});

app.get('/', (req, res) => {
  res.sendFile(path.join(publicDir, 'index.html'));
});

app.get('*', (req, res) => {
  const acceptsHtml = typeof req.headers.accept === 'string' && req.headers.accept.includes('text/html');
  if (!req.path.startsWith('/api/') && !path.extname(req.path) && acceptsHtml) {
    return res.sendFile(path.join(publicDir, 'index.html'));
  }
  return res.status(404).json({ error: 'Not found' });
});

app.use((err, req, res, next) => {
  if (!res.headersSent) {
    const status = err && typeof err.status === 'number' ? err.status : 400;
    res.status(status).json({ error: status === 403 ? 'Forbidden' : 'Bad request' });
  }
});

const server = app.listen(PORT, HOST, () => {
  const tg = resolveTelegramConfig();
  console.log(`\n⚡ VAULTX CLOUD v5 running on http://${HOST}:${PORT}`);
  console.log(`   ├─ Main Panel:  http://${HOST}:${PORT}/`);
  console.log(`   ├─ Admin Vault: http://${HOST}:${PORT}/admin`);
  console.log(`   ├─ Storage:     ${getStoreInfo().engine.toUpperCase()} (${DATA_DIR})`);
  console.log(`   └─ Telegram:    ${tg.configured ? 'CONFIGURED' : 'Not configured yet (set in .env or /admin)'}\n`);
});

function gracefulShutdown(sig) {
  console.log(`[VaultX] Received ${sig}, shutting down cleanly...`);
  flushJsonNow();
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 5000).unref?.();
}
process.on('SIGINT', () => gracefulShutdown('SIGINT'));
process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
