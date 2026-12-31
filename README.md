<div align="center">
  <img src="./assets/logo.jpg" alt="OpenWA-OTP Logo" width="80" height="80" />
  <h1>OpenWA-OTP</h1>
  <p>
    <strong>Self-hosted, open-source WhatsApp OTP API &amp; React Console.</strong>
  </p>
  <p>
    <img src="https://img.shields.io/badge/license-MIT-16a34a?style=flat-square" alt="MIT License" />
    <img src="https://img.shields.io/badge/React-19-0f172a?style=flat-square&logo=react&logoColor=61DAFB" alt="React 19" />
    <img src="https://img.shields.io/badge/TypeScript-Ready-0f172a?style=flat-square&logo=typescript&logoColor=3178C6" alt="TypeScript" />
    <img src="https://img.shields.io/badge/Node.js-20+-0f172a?style=flat-square&logo=node.js&logoColor=22c55e" alt="Node.js" />
  </p>
</div>

<p align="center">
  <img src="./assets/poster-1-hero.jpg" alt="OpenWA-OTP Hero Banner" width="100%" />
</p>

> [!WARNING]
> **Baileys** uses the unofficial WhatsApp Web protocol — use a **dedicated secondary number** to avoid bans. For production, switch to `WHATSAPP_PROVIDER=meta` (Official Meta Cloud API). Never expose `wa_live_...` keys in frontend apps or APKs.

---

## Features

- **8-Digit Pairing Auth** — link WhatsApp directly in the dashboard (no QR scan)
- **Custom Endpoints** — isolated `/api/v1/apps/<slug>` routes per app
- **SHA-256 API Keys** — shown once, timing-safe OTP verification, rate limited
- **Live Message Designer** — custom spacing, bold OTP & real-time WhatsApp preview
- **Built-in API Docs** — copyable snippets for cURL, JavaScript, Node.js & Python
- **Dual Provider** — Baileys (free/self-hosted) or Official Meta Cloud API

<p align="center">
  <img src="./assets/poster-2-dashboard.jpg" alt="React Dashboard" width="100%" />
</p>

<p align="center">
  <img src="./assets/poster-3-pairing.jpg" alt="8-Digit Pairing Auth" width="100%" />
</p>

<p align="center">
  <img src="./assets/poster-4-security.jpg" alt="API Key Protection" width="100%" />
</p>

<p align="center">
  <img src="./assets/poster-5-templates.jpg" alt="Custom Templates" width="100%" />
</p>

---

## Quick Start

Requires **Node.js 20+** and **`pnpm`**.

```bash
git clone https://github.com/UmangSattawan/OpenWA-OTP.git
cd OpenWA-OTP
pnpm install
cp .env.example .env
pnpm build && pnpm start
```

Open **`http://localhost:3000`**, link a sender in **Auth**, create an app in **Apps**, and test in **Test**.

---

## API Usage

Pass your app key in `x-api-key: wa_live_...` (or `Authorization: Bearer ...`).

```bash
# Send OTP
curl -X POST "http://localhost:3000/api/v1/apps/my-app/send-otp" \
  -H "Content-Type: application/json" \
  -H "x-api-key: wa_live_YOUR_KEY" \
  -d '{"phone": "919876543210"}'

# Verify OTP
curl -X POST "http://localhost:3000/api/v1/apps/my-app/verify-otp" \
  -H "Content-Type: application/json" \
  -H "x-api-key: wa_live_YOUR_KEY" \
  -d '{"phone": "919876543210", "otp": "482915"}'
```

Full **JavaScript**, **Node.js**, and **Python** examples are built right into the dashboard's **Docs** tab.

---

## Deploy

<p align="center">
  <img src="./assets/poster-6-deploy.jpg" alt="Deploy Anywhere" width="100%" />
</p>

- **Render:** `render.yaml` included (`pnpm install && pnpm build` → `pnpm start`). Set `ADMIN_PASSWORD` and attach a Persistent Disk for `auth_info/` & `data/`.
- **Meta Cloud API:** Set `WHATSAPP_PROVIDER=meta`, `WHATSAPP_PHONE_NUMBER_ID`, and `WHATSAPP_ACCESS_TOKEN` in `.env`.
- **Hybrid Failover (Recommended for Production):** Set `WHATSAPP_PROVIDER=hybrid` alongside Meta Cloud API credentials to use healthy Baileys senders first and automatically fall back to Meta when no Baileys sender is connected or all have hit their hourly/daily caps.

---

## Hardening & Production Configuration

- **Pre-send WhatsApp existence check:** Calls `sock.onWhatsApp(jid)` before delivery; unregistered numbers return HTTP `404` `{ "ok": false, "error": "not_on_whatsapp" }` without penalizing the sender or falling back to Meta.
- **Anti-ban queue & circuit breaker:** Enforces `SENDER_MAX_PER_HOUR` (`25`), `SENDER_MAX_PER_DAY` (`150`), random pacing (`QUEUE_MIN_DELAY_MS`–`QUEUE_MAX_DELAY_MS`, default `1500–4000ms`), optional brief `composing` presence (`BAILEYS_COMPOSING_PRESENCE`), and safe OTP message variation (`BAILEYS_SPINTAX`). Auth/ban errors (`loggedOut`, `401`, `403`) or `SENDER_CIRCUIT_BREAKER_THRESHOLD` (`3`) consecutive failures open the sender circuit, rotate to the next healthy sender, and POST a sanitized alert to `ALERT_WEBHOOK_URL`.
- **OTP security & anti-bombing:** Generates codes with `crypto.randomInt`, stores only `SHA-256(pepper + appId + phone + otp)` (`OTP_PEPPER`), verifies with `crypto.timingSafeEqual`, enforces `OTP_TTL_SECONDS` (`300`), burns OTPs on success or after `MAX_VERIFY_ATTEMPTS` (`5`), supports `Idempotency-Key` on `POST /api/v1/apps/:slug/send-otp`, and enforces `RECIPIENT_COOLDOWN_SECONDS` (`60`) + `MAX_OTPS_PER_PHONE_PER_HOUR` (`5`) returning `429` with `Retry-After`.
- **Crash-safe auth state & redaction:** Stores Baileys credentials atomically with `.tmp` + `fsync` + `.bak` recovery under `OPENWA_DATA_DIR` (default `data/auth_info/`). Masks phones (`+prefix****last3`) and redacts `wa_live_...` keys / Bearer tokens across logs, alerts, and responses.
- **Readiness probe:** `GET /health/ready` returns `200` (or `503` if no delivery path is ready) with `{ ok, provider, connectedSenders, totalSenders, queueDepth, metaConfigured }`.

### Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `WHATSAPP_PROVIDER` | `hybrid` | `baileys`, `meta`, or `hybrid` |
| `ADMIN_PASSWORD` | *(required)* | Admin password (`>= 12` chars in production); all admin routes fail closed without it |
| `DISABLE_WEB_UI` | `false` | Set `true` for API-only deployment managed via an external console |
| `TRUST_PROXY` | `0` | Reverse proxy hops (`1` behind AletCloud/Render; `0` when exposed directly) |
| `QUEUE_MAX_DEPTH` | `50` | Max queued Baileys sends before returning `503 queue_full` |
| `SENDER_MAX_PER_HOUR` | `25` | Per-sender hourly send cap |
| `SENDER_MAX_PER_DAY` | `150` | Per-sender daily send cap |
| `QUEUE_MIN_DELAY_MS` / `QUEUE_MAX_DELAY_MS` | `1500` / `4000` | Random anti-ban pacing between Baileys sends |
| `BAILEYS_COMPOSING_PRESENCE` | `true` | Brief `composing` presence before delivery |
| `SENDER_CIRCUIT_BREAKER_THRESHOLD` | `3` | Consecutive failures before marking sender `unhealthy` |
| `SENDER_COOLDOWN_MINUTES` | `15` | Circuit-breaker cooldown duration |
| `ALERT_WEBHOOK_URL` | *(empty)* | Optional webhook for circuit-open alerts |
| `OTP_PEPPER` | *(auto-generated)* | Secret pepper for hashed OTP storage |
| `OTP_TTL_SECONDS` | `300` | OTP expiration TTL |
| `MAX_VERIFY_ATTEMPTS` | `5` | Wrong attempts before burning OTP |
| `RECIPIENT_COOLDOWN_SECONDS` | `60` | Minimum seconds between sends to one phone |
| `MAX_OTPS_PER_PHONE_PER_HOUR` | `5` | Rolling hourly send cap per phone |
| `OPENWA_DATA_DIR` | `./data` | Persistent storage for DB, secrets, and atomic auth state |

### Tests

```bash
npm run typecheck
npm run build
npm test
```

---

## License

[MIT](./LICENSE)
