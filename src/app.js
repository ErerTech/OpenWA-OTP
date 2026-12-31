import express from 'express';
import rateLimit from 'express-rate-limit';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  isProductionMissingPassword,
  isAdminPasswordConfigured,
  verifyAdminPassword,
  signAdminToken,
  revokeAdminToken,
  extractAdminToken,
  setSessionCookie,
  clearSessionCookie,
  getAuthStatusForRequest,
  requireAdminAuth,
  checkLoginLockout,
  recordFailedLogin,
  clearFailedLogins,
  corsMiddleware,
  isIpAllowed,
  normalizeClientIp,
  securityHeadersMiddleware,
} from './auth.js';
import { maskPhone, sanitizeForLog } from './redact.js';
import {
  DEFAULT_TEMPLATE,
  listApps,
  getAppById,
  getAppBySlug,
  findAppByApiKey,
  verifyAppApiKey,
  createApp as createStoreApp,
  updateApp,
  createApiKeyForApp,
  revokeApiKeyForApp,
  rotateApiKey,
  deleteApp,
  recordAppStat,
  addLog,
  listLogs,
  getSummaryStats,
  getSettings,
  updateSettings,
} from './store.js';
import {
  normalizePhone,
  normalizeOtpLang,
  generateOtp,
  renderOtpMessage,
  saveOtp,
  verifyOtp,
  reserveRecipientSendSlot,
  commitRecipientSendSlot,
  releaseRecipientSendSlot,
  getIdempotentSend,
  saveIdempotentSend,
} from './otp.js';
import {
  getWhatsAppStatus,
  getReadinessStatus,
  getSenderPoolSnapshot,
  addAndPairSender,
  pairExistingSender,
  toggleSenderPause,
  updateSenderLabel,
  removeSender,
  sendWhatsAppMessage,
} from './whatsapp.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const DIST_DIR = path.join(ROOT_DIR, 'dist');

const PUBLIC_BASE_URL = (process.env.PUBLIC_BASE_URL || '').replace(/\/+$/, '');

function extractApiKey(req) {
  const direct = req.get('x-api-key');
  if (direct) return direct.trim();
  const auth = req.get('authorization') || '';
  if (auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice(7).trim();
  }
  return '';
}

function extractIdempotencyKey(req) {
  const raw = req.get('idempotency-key') || '';
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed.slice(0, 128) : '';
}

function getBaseUrl(req) {
  if (PUBLIC_BASE_URL) return PUBLIC_BASE_URL;
  return `${req.protocol}://${req.get('host')}`;
}

// Optional IP allowlist check for public API endpoints
function enforceApiIpAllowlist(req, res, next) {
  const settings = getSettings();
  if (!settings.ipAllowlistEnabled || settings.ipAllowlist.length === 0) {
    return next();
  }
  const clientIp = normalizeClientIp(req.ip || req.socket?.remoteAddress);
  if (!isIpAllowed(clientIp, settings.ipAllowlist)) {
    addLog({
      appName: 'Firewall',
      event: 'ip_blocked',
      status: 'err',
      detail: `Blocked IP ${clientIp}`,
    });
    return res.status(403).json({
      ok: false,
      error: 'Forbidden: client IP is not in the gateway allowlist.',
    });
  }
  return next();
}

async function handleSendOtpForApp(
  targetApp,
  rawPhone,
  res,
  { isAdminTest = false, idempotencyKey = '', lang = 'en' } = {}
) {
  const phone = normalizePhone(rawPhone);
  if (phone.length < 10 || phone.length > 15) {
    return res.status(400).json({
      ok: false,
      error: 'Provide a valid mobile number with country code (e.g. 251911223344).',
    });
  }

  // 1. Deduplicate retries carrying Idempotency-Key for the OTP TTL window
  if (idempotencyKey) {
    const idem = getIdempotentSend(targetApp.id, idempotencyKey, phone);
    if (idem.conflict) {
      return res.status(409).json({
        ok: false,
        error: 'idempotency_key_conflict',
        message: 'This Idempotency-Key was already used for a different phone number.',
      });
    }
    if (idem.hit) {
      return res.json({
        ...idem.response,
        idempotentReplay: true,
      });
    }
  }

  // 2. Atomically reserve per-phone cooldown + rolling hourly slot (prevents concurrent race bypass)
  const settings = getSettings();
  const reservation = reserveRecipientSendSlot(phone, {
    cooldownSeconds: settings.recipientCooldownSeconds,
    maxPerHour: settings.maxOtpsPerPhonePerHour,
  });
  if (reservation.limited) {
    res.setHeader('Retry-After', String(reservation.retryAfter));
    return res.status(429).json({
      ok: false,
      error: reservation.message,
      reason: reservation.reason,
      retryAfter: reservation.retryAfter,
    });
  }

  const otp = generateOtp(targetApp.otpLength);
  const text = renderOtpMessage({
    template: targetApp.messageTemplate,
    appName: targetApp.name,
    otp,
    ttlSeconds: targetApp.otpTtlSeconds,
    otpStyle: targetApp.otpStyle,
    boldOtp: targetApp.boldOtp,
    spintaxEnabled: settings.spintaxEnabled,
    lang: normalizeOtpLang(lang),
  });

  try {
    const result = await sendWhatsAppMessage({ to: phone, text, otp });
    saveOtp(targetApp.id, phone, otp, targetApp.otpTtlSeconds);
    commitRecipientSendSlot(phone, reservation.token, settings.recipientCooldownSeconds);
    recordAppStat(targetApp.id, 'sent');
    addLog({
      appId: targetApp.id,
      appName: targetApp.name,
      senderLabel: result.senderLabel || '',
      event: 'otp_sent',
      status: 'ok',
      phone,
      detail: `Expires in ${Math.round(targetApp.otpTtlSeconds / 60)}m${result.fallbackUsed ? ' (Meta failover)' : ''}`,
    });

    // Security: NEVER expose the OTP, API key, or unmasked phone number in responses
    const payload = {
      ok: true,
      app: targetApp.slug,
      message: `OTP sent to ${maskPhone(phone)} on WhatsApp.`,
      expiresIn: targetApp.otpTtlSeconds,
      messageId: result.id,
      ...(isAdminTest && result.senderLabel ? { sender: result.senderLabel } : {}),
    };

    if (idempotencyKey) {
      saveIdempotentSend(targetApp.id, idempotencyKey, phone, payload, targetApp.otpTtlSeconds);
    }

    return res.json(payload);
  } catch (err) {
    releaseRecipientSendSlot(phone, reservation.token);
    if (err?.code === 'not_on_whatsapp') {
      recordAppStat(targetApp.id, 'failed');
      addLog({
        appId: targetApp.id,
        appName: targetApp.name,
        event: 'not_on_whatsapp',
        status: 'warn',
        phone,
        detail: 'Recipient not registered on WhatsApp',
      });
      return res.status(404).json({
        ok: false,
        error: 'not_on_whatsapp',
        message: 'This phone number is not registered on WhatsApp.',
      });
    }

    const status = err?.status || 502;
    const safeError = sanitizeForLog(err?.message || 'Failed to send WhatsApp OTP.');
    recordAppStat(targetApp.id, 'failed');
    addLog({
      appId: targetApp.id,
      appName: targetApp.name,
      event: 'send_failed',
      status: 'err',
      phone,
      detail: safeError,
    });
    return res.status(status).json({
      ok: false,
      error: safeError,
    });
  }
}

function handleVerifyOtpForApp(targetApp, rawPhone, rawOtp, res) {
  const phone = normalizePhone(rawPhone);
  const otp = String(rawOtp ?? '').replace(/\s+/g, '');

  if (!phone || !otp) {
    return res.status(400).json({ ok: false, error: 'Phone number and OTP are required.' });
  }

  const check = verifyOtp(targetApp.id, phone, otp);
  if (!check.ok) {
    recordAppStat(targetApp.id, 'failed');
    addLog({
      appId: targetApp.id,
      appName: targetApp.name,
      event: 'verify_failed',
      status: 'warn',
      phone,
      detail: sanitizeForLog(check.error),
    });
    return res.status(check.status).json({
      ok: false,
      verified: false,
      error: check.error,
      ...(check.attemptsLeft !== undefined ? { attemptsLeft: check.attemptsLeft } : {}),
    });
  }

  recordAppStat(targetApp.id, 'verified');
  addLog({
    appId: targetApp.id,
    appName: targetApp.name,
    event: 'otp_verified',
    status: 'ok',
    phone,
    detail: 'Verified successfully',
  });
  return res.json({
    ok: true,
    app: targetApp.slug,
    verified: true,
    message: 'OTP verified successfully.',
  });
}

function parseTrustProxySetting() {
  const raw = String(process.env.TRUST_PROXY || '').trim().toLowerCase();
  if (!raw || raw === 'false' || raw === '0') return false;
  if (raw === 'true') return true;
  if (/^\d+$/.test(raw)) return Number(raw);
  return process.env.TRUST_PROXY.trim();
}

export function createApp() {
  const app = express();
  app.set('trust proxy', parseTrustProxySetting());
  app.disable('x-powered-by');
  app.use(securityHeadersMiddleware);
  app.use(corsMiddleware);
  app.use(express.json({ limit: '128kb' }));
  const disableWebUi = process.env.DISABLE_WEB_UI === 'true';
  if (!disableWebUi) {
    app.use(express.static(DIST_DIR, { dotfiles: 'deny' }));
  }

  // Rate limiters
  const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 10,
    standardHeaders: true,
    legacyHeaders: false,
    message: { ok: false, error: 'Too many login attempts. Please wait 15 minutes.' },
  });

  const sendLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 120,
    standardHeaders: true,
    legacyHeaders: false,
    message: { ok: false, error: 'Too many OTP requests. Please try again later.' },
  });

  const verifyLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 180,
    standardHeaders: true,
    legacyHeaders: false,
    message: { ok: false, error: 'Too many verification attempts. Please try again later.' },
  });

  const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 15,
    standardHeaders: true,
    legacyHeaders: false,
    message: { ok: false, error: 'Too many pairing requests. Wait a moment and try again.' },
  });

  // ---------- Health & Readiness Endpoints ----------
  function healthHandler(_req, res) {
    const wa = getWhatsAppStatus();
    res.json({
      ok: true,
      service: 'openwa-otp',
      provider: wa.provider,
      whatsappReady: wa.ready,
      activeSenders: wa.activeCount,
      totalSenders: wa.totalCount,
      queueDepth: wa.queueDepth,
      metaConfigured: wa.metaConfigured,
      status: wa.status,
    });
  }

  function readyHandler(_req, res) {
    const readiness = getReadinessStatus();
    res.status(readiness.ok ? 200 : 503).json(readiness);
  }

  app.get('/health', healthHandler);
  app.get('/api/health', healthHandler);
  app.get('/health/ready', readyHandler);
  app.get('/api/health/ready', readyHandler);

  // ---------- Admin Auth Endpoints (Public) ----------
  app.get('/api/admin/auth/status', (req, res) => {
    res.json({ ok: true, ...getAuthStatusForRequest(req) });
  });

  app.post('/api/admin/auth/login', loginLimiter, (req, res) => {
    if (isProductionMissingPassword() || !isAdminPasswordConfigured()) {
      return res.status(503).json({
        ok: false,
        authRequired: true,
        productionMissingPassword: true,
        error: 'Server misconfigured: ADMIN_PASSWORD must be configured.',
      });
    }

    const clientIp = normalizeClientIp(req.ip || req.socket?.remoteAddress);
    const lock = checkLoginLockout(clientIp);
    if (lock.locked) {
      res.setHeader('Retry-After', String(lock.retryAfterSeconds));
      return res.status(429).json({
        ok: false,
        error: `Account temporarily locked due to failed attempts. Retry in ${lock.retryAfterSeconds}s.`,
        retryAfter: lock.retryAfterSeconds,
      });
    }

    const password = req.body?.password || '';
    if (!verifyAdminPassword(password)) {
      recordFailedLogin(clientIp);
      addLog({
        appName: 'Admin Auth',
        event: 'admin_login_failed',
        status: 'err',
        detail: `Failed login from ${clientIp}`,
      });
      return res.status(401).json({ ok: false, error: 'Invalid admin password.' });
    }

    clearFailedLogins(clientIp);
    const session = signAdminToken();
    setSessionCookie(res, session.token, session.maxAgeMs);
    addLog({
      appName: 'Admin Auth',
      event: 'admin_login',
      status: 'ok',
      detail: `Signed in from ${clientIp}`,
    });

    return res.json({
      ok: true,
      authenticated: true,
      token: session.token,
      expiresAt: session.expiresAt,
    });
  });

  app.post('/api/admin/auth/logout', (req, res) => {
    const token = extractAdminToken(req);
    if (token) revokeAdminToken(token);
    clearSessionCookie(res);
    res.json({ ok: true });
  });

  // ---------- Public Protected API v1 (Strictly requires x-api-key) ----------
  function authenticateAppSlug(req, res, next) {
    const providedKey = extractApiKey(req);
    const targetApp = getAppBySlug(req.params.slug);
    const matchedKey = providedKey && targetApp ? verifyAppApiKey(targetApp, providedKey) : null;

    if (!matchedKey) {
      addLog({
        appId: targetApp?.id || null,
        appName: targetApp?.name || req.params.slug || 'Unknown',
        event: 'invalid_key',
        status: 'err',
        detail: providedKey ? 'Invalid API key' : 'Missing API key',
      });
      return res.status(401).json({
        ok: false,
        error: 'Unauthorized: invalid or missing API key for this endpoint.',
      });
    }

    req.targetApp = targetApp;
    req.matchedApiKey = matchedKey;
    return next();
  }

  function authenticateByKeyOnly(req, res, next) {
    const providedKey = extractApiKey(req);
    const targetApp = findAppByApiKey(providedKey);

    if (!targetApp) {
      addLog({
        appName: 'Gateway',
        event: 'invalid_key',
        status: 'err',
        detail: providedKey ? 'Invalid API key' : 'Missing API key',
      });
      return res.status(401).json({
        ok: false,
        error: 'Unauthorized: invalid or missing x-api-key.',
      });
    }

    req.targetApp = targetApp;
    return next();
  }

  app.post(
    '/api/v1/apps/:slug/send-otp',
    enforceApiIpAllowlist,
    sendLimiter,
    authenticateAppSlug,
    (req, res) => {
      void handleSendOtpForApp(req.targetApp, req.body?.phone, res, {
        idempotencyKey: extractIdempotencyKey(req),
        lang: req.body?.lang,
      });
    }
  );

  app.post(
    '/api/v1/apps/:slug/verify-otp',
    enforceApiIpAllowlist,
    verifyLimiter,
    authenticateAppSlug,
    (req, res) => {
      handleVerifyOtpForApp(req.targetApp, req.body?.phone, req.body?.otp, res);
    }
  );

  app.post(
    '/api/v1/send-otp',
    enforceApiIpAllowlist,
    sendLimiter,
    authenticateByKeyOnly,
    (req, res) => {
      void handleSendOtpForApp(req.targetApp, req.body?.phone, res, {
        idempotencyKey: extractIdempotencyKey(req),
        lang: req.body?.lang,
      });
    }
  );

  app.post(
    '/api/v1/verify-otp',
    enforceApiIpAllowlist,
    verifyLimiter,
    authenticateByKeyOnly,
    (req, res) => {
      handleVerifyOtpForApp(req.targetApp, req.body?.phone, req.body?.otp, res);
    }
  );

  // ---------- Protected Admin Dashboard API ----------
  app.get('/api/admin/overview', requireAdminAuth, (req, res) => {
    res.json({
      ok: true,
      baseUrl: getBaseUrl(req),
      passwordProtected: isAdminPasswordConfigured(),
      defaultTemplate: DEFAULT_TEMPLATE,
      whatsapp: getWhatsAppStatus(),
      pool: getSenderPoolSnapshot(),
      settings: getSettings(),
      stats: getSummaryStats(),
      apps: listApps(),
      logs: listLogs(50),
    });
  });

  // Multi-Sender Pool Management
  app.get('/api/admin/senders', requireAdminAuth, (_req, res) => {
    res.json({ ok: true, pool: getSenderPoolSnapshot(), whatsapp: getWhatsAppStatus() });
  });

  app.post('/api/admin/senders', requireAdminAuth, authLimiter, async (req, res) => {
    try {
      const result = await addAndPairSender({
        label: req.body?.label,
        phone: req.body?.phone,
      });
      res.status(201).json({ ok: true, ...result, whatsapp: getWhatsAppStatus() });
    } catch (err) {
      res.status(err.status || 500).json({
        ok: false,
        error: sanitizeForLog(err?.message || 'Failed to add and pair sender.'),
      });
    }
  });

  app.post('/api/admin/senders/:id/pair', requireAdminAuth, authLimiter, async (req, res) => {
    try {
      const result = await pairExistingSender(req.params.id, req.body?.phone);
      res.json({ ok: true, ...result, whatsapp: getWhatsAppStatus() });
    } catch (err) {
      res.status(err.status || 500).json({
        ok: false,
        error: sanitizeForLog(err?.message || 'Failed to generate pairing code.'),
      });
    }
  });

  app.patch('/api/admin/senders/:id', requireAdminAuth, async (req, res) => {
    try {
      let pool = null;
      if (typeof req.body?.paused === 'boolean') {
        pool = await toggleSenderPause(req.params.id, req.body.paused);
      }
      if (req.body?.label !== undefined) {
        pool = await updateSenderLabel(req.params.id, req.body.label);
      }
      res.json({ ok: true, pool: pool || getSenderPoolSnapshot(), whatsapp: getWhatsAppStatus() });
    } catch (err) {
      res.status(err.status || 400).json({
        ok: false,
        error: sanitizeForLog(err?.message || 'Update failed.'),
      });
    }
  });

  app.delete('/api/admin/senders/:id', requireAdminAuth, async (req, res) => {
    try {
      const pool = await removeSender(req.params.id);
      res.json({ ok: true, pool, whatsapp: getWhatsAppStatus() });
    } catch (err) {
      res.status(err.status || 400).json({
        ok: false,
        error: sanitizeForLog(err?.message || 'Delete failed.'),
      });
    }
  });

  // Settings (Anti-ban & Security)
  app.get('/api/admin/settings', requireAdminAuth, (_req, res) => {
    res.json({ ok: true, settings: getSettings() });
  });

  app.patch('/api/admin/settings', requireAdminAuth, (req, res) => {
    const settings = updateSettings(req.body || {});
    addLog({
      appName: 'Security',
      event: 'settings_updated',
      status: 'ok',
      detail: 'Updated anti-ban / security settings',
    });
    res.json({ ok: true, settings });
  });

  // Apps Management
  app.get('/api/admin/apps', requireAdminAuth, (_req, res) => {
    res.json({ ok: true, apps: listApps() });
  });

  app.post('/api/admin/apps', requireAdminAuth, (req, res) => {
    try {
      const result = createStoreApp(req.body);
      addLog({
        appId: result.app.id,
        appName: result.app.name,
        event: 'app_created',
        status: 'ok',
        detail: `Endpoint /api/v1/apps/${result.app.slug}`,
      });
      res.status(201).json({ ok: true, ...result });
    } catch (err) {
      res.status(err.status || 400).json({ ok: false, error: sanitizeForLog(err.message) });
    }
  });

  app.patch('/api/admin/apps/:id', requireAdminAuth, (req, res) => {
    try {
      const updated = updateApp(req.params.id, req.body);
      addLog({
        appId: updated.id,
        appName: updated.name,
        event: 'app_updated',
        status: 'ok',
        detail: 'Updated settings or message template',
      });
      res.json({ ok: true, app: updated });
    } catch (err) {
      res.status(err.status || 400).json({ ok: false, error: sanitizeForLog(err.message) });
    }
  });

  app.post('/api/admin/apps/:id/keys', requireAdminAuth, (req, res) => {
    try {
      const result = createApiKeyForApp(req.params.id, req.body?.name);
      addLog({
        appId: result.app.id,
        appName: result.app.name,
        event: 'key_created',
        status: 'ok',
        detail: `Created key "${result.key.name}"`,
      });
      res.status(201).json({ ok: true, ...result });
    } catch (err) {
      res.status(err.status || 400).json({ ok: false, error: sanitizeForLog(err.message) });
    }
  });

  app.delete('/api/admin/apps/:id/keys/:keyId', requireAdminAuth, (req, res) => {
    try {
      const result = revokeApiKeyForApp(req.params.id, req.params.keyId);
      addLog({
        appId: result.app.id,
        appName: result.app.name,
        event: 'key_revoked',
        status: 'warn',
        detail: `Revoked key "${result.removedKey.name}"`,
      });
      res.json({ ok: true, ...result });
    } catch (err) {
      res.status(err.status || 400).json({ ok: false, error: sanitizeForLog(err.message) });
    }
  });

  app.post('/api/admin/apps/:id/rotate-key', requireAdminAuth, (req, res) => {
    try {
      const result = rotateApiKey(req.params.id);
      addLog({
        appId: result.app.id,
        appName: result.app.name,
        event: 'key_rotated',
        status: 'warn',
        detail: 'Previous API key revoked',
      });
      res.json({ ok: true, ...result });
    } catch (err) {
      res.status(err.status || 400).json({ ok: false, error: sanitizeForLog(err.message) });
    }
  });

  app.delete('/api/admin/apps/:id', requireAdminAuth, (req, res) => {
    try {
      const removed = deleteApp(req.params.id);
      addLog({
        appName: removed.name,
        event: 'app_deleted',
        status: 'warn',
        detail: `Removed /api/v1/apps/${removed.slug}`,
      });
      res.json({ ok: true, app: removed });
    } catch (err) {
      res.status(err.status || 400).json({ ok: false, error: sanitizeForLog(err.message) });
    }
  });

  // Dashboard Test Console endpoints
  app.post('/api/admin/apps/:id/test-send-otp', requireAdminAuth, sendLimiter, (req, res) => {
    const targetApp = getAppById(req.params.id);
    if (!targetApp) {
      return res.status(404).json({ ok: false, error: 'App not found.' });
    }
    void handleSendOtpForApp(targetApp, req.body?.phone, res, {
      isAdminTest: true,
      idempotencyKey: extractIdempotencyKey(req),
      lang: req.body?.lang,
    });
  });

  app.post('/api/admin/apps/:id/test-verify-otp', requireAdminAuth, verifyLimiter, (req, res) => {
    const targetApp = getAppById(req.params.id);
    if (!targetApp) {
      return res.status(404).json({ ok: false, error: 'App not found.' });
    }
    handleVerifyOtpForApp(targetApp, req.body?.phone, req.body?.otp, res);
  });

  app.get('/api/admin/logs', requireAdminAuth, (_req, res) => {
    res.json({ ok: true, logs: listLogs(50), stats: getSummaryStats() });
  });

  app.use('/api', (_req, res) => {
    res.status(404).json({ ok: false, error: 'API route not found.' });
  });

  if (disableWebUi) {
    app.use((_req, res) => {
      res.status(404).json({ ok: false, error: 'Not found.' });
    });
  } else {
    const indexHtmlPath = path.join(DIST_DIR, 'index.html');
    app.get('*', (_req, res) => {
      if (!fs.existsSync(indexHtmlPath)) {
        return res.status(404).json({ ok: false, error: 'Web UI build not found.' });
      }
      return res.sendFile(indexHtmlPath);
    });
  }

  return app;
}
