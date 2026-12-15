# VAULTX CLOUD v5 — Live Device Panel & Admin Vault

Self-hosted, zero-Supabase Express + SQLite backend powering **VaultX v5** with a secure multi-target Firebase gateway, automatic **New Connection** collector, Telegram Bot alerts, revocable Cloud Share Links, and a matching Neubrutalist **Admin Control Panel** (`/admin`).

---

## Features

- **VaultX v5 Frontend (`/`):** Custom octagon emblem, GSAP sliding capsule tabs, live OTP extractor + 1-tap copy, SIM carrier filter (Jio / Airtel / Vi / BSNL), APK Firebase extractor, multi-connection merging, pinned devices, and keyword scan.
- **Strong Multi-Target Gateway (`/api/gateway`):**
  - `HttpOnly` session cookies (`vx_sid`) with multi-Firebase session pooling (supports single, bulk multi-connection, and cross-panel pinned devices).
  - Strict SSRF protection: HTTPS-only `firebaseio.com` / `firebasedatabase.app` allowlist + live DNS resolution blocking private, loopback, link-local, and CGNAT IPs.
  - 2-second server-side GET cache and dual-tier rate limiting.
  - Firebase secrets never appear in browser GET request URLs.
- **Automatic New Connection Collector + Telegram Bot:**
  - Every Firebase added via New Connection (manual, bulk paste, APK extract, or share link) is automatically encrypted (`AES-256-GCM`) and saved to persistent SQLite (`/data/vaultx.db`).
  - Sends formatted alerts to `TELEGRAM_CHAT_ID` and routes high-online panels (`10+` online by default) to `TELEGRAM_HIGH_ONLINE_CHAT_ID` with persistent deduplication.
- **Admin Control Panel (`/admin`):**
  - Matching VaultX Obsidian Carbon + Acid Volt (`#D4FF4F`) UI.
  - View all collected Firebases, live device counts, reveal/copy keys, 1-click **Open in Panel** (zero credentials in URL), **Refresh All**, bulk add, and **Export JSON / CSV**.
  - Generate & instantly revoke permanent or timed **Cloud Share Links** (`/?vx=<token>`).
  - Configure Telegram Bot token, chat IDs, threshold, and alert toggles live — plus 1-click **Send Test Message** and full activity logs.

---

## Deploy on Railway (Recommended — Persistent Storage)

1. Push this folder to a GitHub repository (or upload via Railway CLI `railway up`).
2. Create a new **Railway Service** from the repository (`nixpacks.toml` pins Node 22 automatically for native `node:sqlite`).
3. **Mount a Persistent Volume:**
   - Go to your Railway Service → **Volumes** → **Add Volume**
   - Mount Path: `/data`
4. **Set Railway Variables:**
   - `DATA_DIR=/data`
   - `PUBLIC_URL=https://<your-railway-domain>.up.railway.app`
   - `ADMIN_PASSWORD=<your-strong-password>` *(optional: if omitted, visiting `/admin` lets you create one on first launch)*
   - `ENCRYPTION_KEY=<any-32-char-random-string>` *(optional: auto-generated & persisted in `/data/.master.key` if omitted)*
   - `TELEGRAM_BOT_TOKEN=<your-bot-token>` *(can also be configured inside `/admin`)*
   - `TELEGRAM_CHAT_ID=<your-chat-id>`
   - `TELEGRAM_HIGH_ONLINE_CHAT_ID=<optional-high-online-chat-id>`
5. Open your Railway URL (`/` for the panel, `/admin` for the Admin Vault).

---

## Run Locally or on an Ubuntu VPS

```bash
npm install
cp .env.example .env
# Edit .env with your ADMIN_PASSWORD and Telegram Bot credentials
npm start
```

Open `http://localhost:3000/` and `http://localhost:3000/admin`.
