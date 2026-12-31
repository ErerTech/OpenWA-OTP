import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import makeWASocket, {
  DisconnectReason,
  fetchLatestBaileysVersion,
} from '@whiskeysockets/baileys';
import pino from 'pino';
import { useAtomicFileAuthState } from './atomic-auth-state.js';
import { maskPhone, sanitizeForLog } from './redact.js';
import {
  migrateLegacySingleSenderIfNeeded,
  getAuthRootDir,
  listRawSenders,
  getSenderById,
  createSenderRecord,
  updateSenderRecord,
  deleteSenderRecord,
  recordSenderSendSuccess,
  recordSenderSendFailure,
  getLastUsedSenderId,
  getSettings,
  sanitizeSender,
  addLog,
} from './store.js';

let testOverrides = {
  provider: null,
  fetchImpl: null,
  metaConfig: null,
  alertWebhookUrl: null,
  presenceMinMs: null,
  presenceMaxMs: null,
};

export function getProvider() {
  if (testOverrides.provider) return testOverrides.provider;
  if (process.env.DEV_MODE === 'true') return 'dev';
  const raw = String(process.env.WHATSAPP_PROVIDER || 'baileys').toLowerCase().trim();
  if (raw === 'meta') return 'meta';
  if (raw === 'hybrid') return 'hybrid';
  return 'baileys';
}

export const PROVIDER = getProvider();

function getMetaConfig() {
  if (testOverrides.metaConfig) return testOverrides.metaConfig;
  return {
    apiVersion: process.env.WHATSAPP_API_VERSION || 'v21.0',
    phoneNumberId: process.env.WHATSAPP_PHONE_NUMBER_ID || '',
    accessToken: process.env.WHATSAPP_ACCESS_TOKEN || '',
    templateName: process.env.WHATSAPP_TEMPLATE_NAME || 'otp_verification',
    templateLang: process.env.WHATSAPP_TEMPLATE_LANG || 'en_US',
  };
}

export function isMetaConfigured() {
  const cfg = getMetaConfig();
  return Boolean(cfg.phoneNumberId && cfg.accessToken);
}

function getAlertWebhookUrl() {
  if (testOverrides.alertWebhookUrl !== null) return testOverrides.alertWebhookUrl;
  return (process.env.ALERT_WEBHOOK_URL || '').trim();
}

function getFetch() {
  return testOverrides.fetchImpl || globalThis.fetch;
}

// Runtime map: senderId -> { sock, ready, status, pairingCode, pairingPhone, pairingRequestedAt, gen, reconnectTimer, retries }
const runtimes = new Map();

// Sequential FIFO send queue for Baileys anti-ban jitter
let sendQueueChain = Promise.resolve();
let lastSendFinishedAt = 0;
let queueDepth = 0;

function sleep(ms) {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function randomBetween(min, max) {
  const safeMin = Math.max(0, Math.round(min));
  const safeMax = Math.max(safeMin, Math.round(max));
  if (safeMax <= safeMin) return safeMin;
  return crypto.randomInt(safeMin, safeMax + 1);
}

const SENDER_ID_REGEX = /^[a-zA-Z0-9_-]{1,64}$/;
const BAILEYS_VERSION_CACHE_MS = 6 * 60 * 60 * 1000;
let cachedBaileysVersion = null;
let cachedBaileysVersionAt = 0;

function getMaxQueueDepth() {
  const val = Number(process.env.QUEUE_MAX_DEPTH ?? 50);
  if (!Number.isFinite(val)) return 50;
  return Math.max(1, Math.min(500, Math.round(val)));
}

async function getCachedBaileysVersion() {
  const now = Date.now();
  if (cachedBaileysVersion && now - cachedBaileysVersionAt < BAILEYS_VERSION_CACHE_MS) {
    return cachedBaileysVersion;
  }
  try {
    const res = await Promise.race([
      fetchLatestBaileysVersion(),
      new Promise((_, reject) => setTimeout(() => reject(new Error('version fetch timeout')), 10_000)),
    ]);
    if (res?.version) {
      cachedBaileysVersion = res.version;
      cachedBaileysVersionAt = now;
      return res.version;
    }
  } catch {
    if (cachedBaileysVersion) return cachedBaileysVersion;
  }
  // Fallback tuple if GitHub/WhatsApp version check times out
  return cachedBaileysVersion || [2, 3000, 1020608496];
}

function assertValidSenderId(senderId) {
  const id = String(senderId || '');
  if (!SENDER_ID_REGEX.test(id)) {
    const err = new Error('Invalid sender ID format.');
    err.status = 400;
    throw err;
  }
  return id;
}

function senderAuthDir(senderId) {
  const validId = assertValidSenderId(senderId);
  const root = path.resolve(getAuthRootDir());
  const target = path.resolve(root, validId);
  if (!target.startsWith(root + path.sep)) {
    throw new Error('Path traversal attempt blocked in sender auth dir.');
  }
  return target;
}

function hasSavedSession(senderId) {
  const dir = senderAuthDir(senderId);
  return fs.existsSync(path.join(dir, 'creds.json')) || fs.existsSync(path.join(dir, 'creds.json.bak'));
}

function clearSenderAuthDir(senderId) {
  const dir = senderAuthDir(senderId);
  if (fs.existsSync(dir)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function formatJidPhone(jid) {
  if (!jid) return null;
  const digits = String(jid).split('@')[0].split(':')[0].replace(/\D/g, '');
  if (!digits) return null;
  return `+${digits}`;
}

function getOrCreateRuntime(senderId) {
  let rt = runtimes.get(senderId);
  if (!rt) {
    rt = {
      sock: null,
      ready: false,
      status: 'disconnected',
      pairingCode: null,
      pairingPhone: null,
      pairingRequestedAt: null,
      gen: 0,
      reconnectTimer: null,
      stableTimer: null,
      retries: 0,
    };
    runtimes.set(senderId, rt);
  }
  return rt;
}

function stopRuntimeSocket(senderId) {
  const rt = runtimes.get(senderId);
  if (!rt) return;
  if (rt.reconnectTimer) {
    clearTimeout(rt.reconnectTimer);
    rt.reconnectTimer = null;
  }
  if (rt.stableTimer) {
    clearTimeout(rt.stableTimer);
    rt.stableTimer = null;
  }
  rt.gen += 1;
  rt.ready = false;
  if (rt.sock) {
    try {
      rt.sock.ev?.removeAllListeners?.();
      rt.sock.end?.(undefined);
    } catch {
      // ignore close errors
    }
    rt.sock = null;
  }
}

export function shutdownWhatsApp() {
  for (const senderId of runtimes.keys()) {
    stopRuntimeSocket(senderId);
  }
}

function isBanOrLogoutError(code, errMsg = '') {
  const lower = String(errMsg).toLowerCase();
  if (code === DisconnectReason?.loggedOut || code === 401 || code === 403) return true;
  if (lower.includes('banned') || lower.includes('forbidden') || lower.includes('blocked')) return true;
  if (lower.includes('logged out') || lower.includes('loggedout') || lower.includes('device_removed')) return true;
  return false;
}

async function fireAlertWebhook(payload) {
  const webhookUrl = getAlertWebhookUrl();
  if (!webhookUrl) return;
  const fetchFn = getFetch();
  if (typeof fetchFn !== 'function') return;

  const safePayload = {
    service: 'openwa-otp',
    timestamp: new Date().toISOString(),
    event: sanitizeForLog(payload.event || 'sender_alert'),
    senderId: sanitizeForLog(payload.senderId || ''),
    senderLabel: sanitizeForLog(payload.senderLabel || ''),
    status: sanitizeForLog(payload.status || ''),
    reason: sanitizeForLog(payload.reason || ''),
    consecutiveFailures: Number(payload.consecutiveFailures || 0),
  };

  try {
    await fetchFn(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(safePayload),
      signal: AbortSignal.timeout(5000),
    });
  } catch (err) {
    console.warn(`[ALERT_WEBHOOK] Failed to deliver alert: ${sanitizeForLog(err)}`);
  }
}

function usesBaileys(provider = getProvider()) {
  return provider === 'baileys' || provider === 'hybrid';
}

async function createBaileysSocketForSender(senderId, { onQrReady } = {}) {
  const sender = getSenderById(senderId);
  if (!sender) return null;

  stopRuntimeSocket(senderId);
  const rt = getOrCreateRuntime(senderId);
  const gen = rt.gen;

  const dir = senderAuthDir(senderId);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }

  rt.status = 'connecting';
  rt.ready = false;
  if (!sender.paused && sender.status !== 'banned') {
    updateSenderRecord(senderId, { status: 'connecting', lastError: null });
  }

  const { state: authState, saveCreds } = await useAtomicFileAuthState(dir);
  const version = await getCachedBaileysVersion();

  if (gen !== rt.gen) return null;

  const nextSock = makeWASocket({
    version,
    auth: authState,
    logger: pino({ level: 'silent' }),
    printQRInTerminal: false,
    browser: ['OpenWA-OTP', 'Chrome', '1.0.0'],
  });
  rt.sock = nextSock;

  let qrNotified = false;
  nextSock.ev.on('creds.update', () => {
    if (gen === rt.gen) {
      saveCreds().catch(() => {});
    }
  });

  nextSock.ev.on('connection.update', (update) => {
    if (gen !== rt.gen) return;
    const { connection, lastDisconnect, qr } = update;

    if (qr && !qrNotified) {
      qrNotified = true;
      onQrReady?.(nextSock);
    }

    if (connection === 'open') {
      rt.ready = true;
      rt.status = 'active';
      rt.pairingCode = null;
      rt.pairingPhone = null;
      rt.pairingRequestedAt = null;
      // Only reset retry backoff after staying connected for 30s (prevents flapping reconnect storms)
      if (rt.stableTimer) clearTimeout(rt.stableTimer);
      rt.stableTimer = setTimeout(() => {
        if (gen === rt.gen && rt.ready) {
          rt.retries = 0;
        }
      }, 30_000);
      rt.stableTimer.unref?.();
      const phone = formatJidPhone(nextSock.user?.id);
      const current = getSenderById(senderId);
      updateSenderRecord(senderId, {
        phone: phone || current?.phone || null,
        jid: nextSock.user?.id || null,
        status: current?.paused ? 'paused' : 'active',
        cooldownUntil: null,
        consecutiveFailures: 0,
        lastError: null,
      });
      console.log(`Sender connected [${senderId}]: ${sanitizeForLog(current?.label || senderId)}`);
    } else if (connection === 'close') {
      if (rt.stableTimer) {
        clearTimeout(rt.stableTimer);
        rt.stableTimer = null;
      }
      rt.ready = false;
      try {
        nextSock.ev?.removeAllListeners?.();
        nextSock.end?.(undefined);
      } catch {
        // ignore close errors
      }
      if (rt.sock === nextSock) {
        rt.sock = null;
      }
      const code = lastDisconnect?.error?.output?.statusCode;
      const reasonMsg = sanitizeForLog(lastDisconnect?.error?.message || `Disconnected (code ${code})`);
      const bannedOrLoggedOut = isBanOrLogoutError(code, reasonMsg);

      if (bannedOrLoggedOut) {
        const isBan = code === 403 || reasonMsg.toLowerCase().includes('ban');
        const nextStatus = isBan ? 'banned' : 'unhealthy';
        rt.status = nextStatus;
        rt.pairingCode = null;
        rt.pairingPhone = null;
        const senderLabel = getSenderById(senderId)?.label || senderId;

        if (isBan) {
          updateSenderRecord(senderId, {
            status: 'banned',
            lastError: `WhatsApp restricted/banned this session (${code || '403'}).`,
          });
        } else {
          clearSenderAuthDir(senderId);
          updateSenderRecord(senderId, {
            status: 'unhealthy',
            lastError: 'Session logged out or unauthorized. Re-pair with a new code.',
          });
        }

        addLog({
          appName: 'Sender Pool',
          senderLabel,
          event: 'sender_circuit_open',
          status: 'err',
          detail: isBan
            ? `Auto-removed from rotation (${code || '403'})`
            : `Logged out/unauthorized (${code || '401'}) — re-pair required`,
        });
        void fireAlertWebhook({
          event: 'sender_circuit_open',
          senderId,
          senderLabel,
          status: nextStatus,
          reason: reasonMsg,
        });
        return;
      }

      if (hasSavedSession(senderId) || rt.pairingCode) {
        rt.status = rt.pairingCode ? 'awaiting_code' : 'connecting';
        if (rt.retries >= 6) {
          rt.status = 'disconnected';
          updateSenderRecord(senderId, {
            status: 'disconnected',
            lastError: 'Max reconnect attempts reached. Re-link or restart.',
          });
          return;
        }
        rt.retries += 1;
        const backoffMs = Math.min(2000 * rt.retries, 15_000);
        rt.reconnectTimer = setTimeout(() => {
          if (gen === rt.gen) {
            createBaileysSocketForSender(senderId).catch((err) => {
              rt.status = 'disconnected';
              updateSenderRecord(senderId, {
                status: 'disconnected',
                lastError: sanitizeForLog(err?.message || 'Reconnect failed'),
              });
            });
          }
        }, backoffMs);
      } else {
        rt.status = 'disconnected';
        updateSenderRecord(senderId, { status: 'disconnected' });
      }
    }
  });

  return nextSock;
}

export async function initWhatsApp() {
  if (!usesBaileys()) return;
  migrateLegacySingleSenderIfNeeded();

  const senders = listRawSenders();
  for (const sender of senders) {
    if (sender.status === 'banned') continue;
    if (hasSavedSession(sender.id)) {
      createBaileysSocketForSender(sender.id).catch((err) => {
        updateSenderRecord(sender.id, {
          status: 'disconnected',
          lastError: sanitizeForLog(err?.message || 'Failed to restore session.'),
        });
      });
    } else if (sender.status === 'active' || sender.status === 'connecting') {
      updateSenderRecord(sender.id, { status: 'disconnected' });
    }
  }
}

export function getSenderPoolSnapshot() {
  const provider = getProvider();
  const settings = getSettings();
  const metaConfigured = isMetaConfigured();

  const senders = listRawSenders().map((s) => {
    const rt = runtimes.get(s.id);
    const clean = sanitizeSender(s);
    let effectiveStatus = clean.status;
    if (rt?.pairingCode && !rt.ready) {
      effectiveStatus = 'awaiting_code';
    } else if (clean.status === 'active' && !rt?.ready) {
      effectiveStatus = rt?.status === 'connecting' ? 'connecting' : 'disconnected';
    }
    const isReady = Boolean(
      rt?.ready &&
        !s.paused &&
        s.status !== 'banned' &&
        s.status !== 'unhealthy' &&
        s.status !== 'cooldown'
    );
    return {
      ...clean,
      status: effectiveStatus,
      ready: isReady,
      hasSession: hasSavedSession(s.id),
      pairingCode: rt?.pairingCode || null,
      pairingPhone: rt?.pairingPhone ? maskPhone(rt.pairingPhone) : null,
      maxPerHour: settings.maxPerHour,
      dailyCap: settings.dailyCap,
    };
  });

  const activeCount = senders.filter((s) => s.status === 'active' && s.ready).length;
  const cooldownCount = senders.filter((s) => s.status === 'cooldown').length;
  const unhealthyCount = senders.filter((s) => s.status === 'unhealthy').length;
  const bannedCount = senders.filter((s) => s.status === 'banned').length;
  const ready =
    provider === 'dev'
      ? true
      : provider === 'meta'
        ? metaConfigured
        : provider === 'hybrid'
          ? activeCount > 0 || metaConfigured
          : activeCount > 0;

  return {
    provider,
    ready,
    activeCount,
    connectedSenders: activeCount,
    cooldownCount,
    unhealthyCount,
    bannedCount,
    totalCount: senders.length,
    queueDepth,
    metaConfigured,
    rotationMode: 'lru-round-robin',
    senders,
  };
}

// Backwards-compatible summary status for /health
export function getWhatsAppStatus() {
  const pool = getSenderPoolSnapshot();
  const primaryActive = pool.senders.find((s) => s.status === 'active' && s.ready) || pool.senders[0] || null;
  return {
    provider: pool.provider,
    status: pool.ready ? 'connected' : primaryActive?.status || 'disconnected',
    ready: pool.ready,
    activeCount: pool.activeCount,
    totalCount: pool.totalCount,
    cooldownCount: pool.cooldownCount,
    unhealthyCount: pool.unhealthyCount,
    bannedCount: pool.bannedCount,
    queueDepth: pool.queueDepth,
    metaConfigured: pool.metaConfigured,
    rotationMode: pool.rotationMode,
  };
}

export function getReadinessStatus() {
  const pool = getSenderPoolSnapshot();
  return {
    ok: pool.ready,
    provider: pool.provider,
    connectedSenders: pool.activeCount,
    totalSenders: pool.totalCount,
    queueDepth: pool.queueDepth,
    metaConfigured: pool.metaConfigured,
  };
}

export async function addAndPairSender({ label, phone: rawPhone }) {
  if (!usesBaileys()) {
    const err = new Error('Pairing codes are only used when WHATSAPP_PROVIDER is baileys or hybrid.');
    err.status = 400;
    throw err;
  }

  const sender = createSenderRecord({ label });
  try {
    const result = await pairExistingSender(sender.id, rawPhone);
    return result;
  } catch (err) {
    stopRuntimeSocket(sender.id);
    clearSenderAuthDir(sender.id);
    deleteSenderRecord(sender.id);
    throw err;
  }
}

export async function pairExistingSender(senderId, rawPhone) {
  if (!usesBaileys()) {
    const err = new Error('Pairing codes are only used when WHATSAPP_PROVIDER is baileys or hybrid.');
    err.status = 400;
    throw err;
  }

  const sender = getSenderById(senderId);
  if (!sender) {
    const err = new Error('Sender not found.');
    err.status = 404;
    throw err;
  }

  let digits = String(rawPhone || '').replace(/\D/g, '');
  if (digits.startsWith('00') && digits.length >= 12) {
    digits = digits.slice(2);
  }
  const phone = digits;
  if (phone.length < 10 || phone.length > 15) {
    const err = new Error('Enter a valid sender number with country code (e.g. 251911223344).');
    err.status = 400;
    throw err;
  }

  stopRuntimeSocket(senderId);
  clearSenderAuthDir(senderId);
  const rt = getOrCreateRuntime(senderId);
  rt.pairingCode = null;
  rt.pairingPhone = `+${phone}`;
  rt.retries = 0;

  updateSenderRecord(senderId, {
    phone: `+${phone}`,
    status: 'connecting',
    paused: false,
    cooldownUntil: null,
    consecutiveFailures: 0,
    lastError: null,
  });

  const code = await new Promise((resolve, reject) => {
    let settled = false;
    let requested = false;
    let qrTimer = null;
    let fallbackTimer = null;

    const cleanupTimers = () => {
      clearTimeout(timeout);
      if (qrTimer) clearTimeout(qrTimer);
      if (fallbackTimer) clearTimeout(fallbackTimer);
      qrTimer = null;
      fallbackTimer = null;
    };

    const fail = (err) => {
      if (settled) return;
      settled = true;
      cleanupTimers();
      stopRuntimeSocket(senderId);
      reject(err);
    };

    const timeout = setTimeout(() => {
      fail(new Error('Timed out waiting for WhatsApp pairing handshake. Please retry.'));
    }, 28_000);

    const requestCodeFromSocket = async (activeSock) => {
      if (settled || requested) return;
      requested = true;
      try {
        const rawCode = await activeSock.requestPairingCode(phone);
        if (!settled) {
          settled = true;
          cleanupTimers();
          resolve(rawCode);
        }
      } catch (err) {
        fail(err);
      }
    };

    createBaileysSocketForSender(senderId, {
      onQrReady: (activeSock) => {
        if (settled) return;
        qrTimer = setTimeout(() => void requestCodeFromSocket(activeSock), 800);
      },
    })
      .then((activeSock) => {
        if (activeSock && !settled) {
          fallbackTimer = setTimeout(() => void requestCodeFromSocket(activeSock), 4500);
        }
      })
      .catch(fail);
  });

  const formatted = String(code || '').match(/.{1,4}/g)?.join('-') || String(code || '');
  rt.pairingCode = formatted;
  rt.pairingRequestedAt = new Date().toISOString();
  rt.status = 'awaiting_code';

  addLog({
    appName: 'Sender Pool',
    senderLabel: sender.label,
    event: 'pairing_requested',
    status: 'ok',
    phone,
    detail: '8-digit pairing code generated',
  });

  return {
    senderId,
    pairingCode: formatted,
    phone: maskPhone(phone),
    pool: getSenderPoolSnapshot(),
  };
}

export async function toggleSenderPause(senderId, paused) {
  const sender = getSenderById(senderId);
  if (!sender) {
    const err = new Error('Sender not found.');
    err.status = 404;
    throw err;
  }
  const rt = runtimes.get(senderId);
  const nextStatus = paused ? 'paused' : rt?.ready ? 'active' : 'disconnected';

  updateSenderRecord(senderId, {
    paused: Boolean(paused),
    status: sender.status === 'banned' ? 'banned' : nextStatus,
  });

  addLog({
    appName: 'Sender Pool',
    senderLabel: sender.label,
    event: paused ? 'sender_paused' : 'sender_resumed',
    status: paused ? 'warn' : 'ok',
    detail: paused ? 'Paused from rotation' : 'Returned to rotation',
  });

  return getSenderPoolSnapshot();
}

export async function updateSenderLabel(senderId, label) {
  const sender = updateSenderRecord(senderId, { label });
  if (!sender) {
    const err = new Error('Sender not found.');
    err.status = 404;
    throw err;
  }
  return getSenderPoolSnapshot();
}

export async function removeSender(senderId) {
  const sender = getSenderById(senderId);
  if (!sender) {
    const err = new Error('Sender not found.');
    err.status = 404;
    throw err;
  }

  const rt = runtimes.get(senderId);
  const activeSock = rt?.sock;
  stopRuntimeSocket(senderId);
  if (activeSock) {
    try {
      await activeSock.logout();
    } catch {
      // ignore if already closed
    }
  }
  runtimes.delete(senderId);
  clearSenderAuthDir(senderId);
  deleteSenderRecord(senderId);

  addLog({
    appName: 'Sender Pool',
    senderLabel: sender.label,
    event: 'disconnected',
    status: 'warn',
    detail: 'Sender removed & session cleared',
  });

  return getSenderPoolSnapshot();
}

// ---------- LRU Round-Robin Selection ----------
function getOrderedHealthyCandidates() {
  const settings = getSettings();
  const lastId = getLastUsedSenderId();
  const raw = listRawSenders();

  const healthy = [];
  for (const sender of raw) {
    const rt = runtimes.get(sender.id);
    if (sender.paused || sender.status === 'banned') continue;
    if (
      (sender.status === 'cooldown' || sender.status === 'unhealthy') &&
      sender.cooldownUntil &&
      Date.now() < Date.parse(sender.cooldownUntil)
    ) {
      continue;
    }
    if (sender.status === 'unhealthy' && !sender.cooldownUntil) continue;
    if (!rt?.ready || !rt.sock) continue;

    // Enforce warm-up caps before selecting
    if (sender.counters.dayCount >= settings.dailyCap) {
      const tomorrow = new Date();
      tomorrow.setUTCHours(24, 0, 0, 0);
      updateSenderRecord(sender.id, {
        status: 'cooldown',
        cooldownUntil: tomorrow.toISOString(),
        lastError: `Daily cap reached (${settings.dailyCap}/${settings.dailyCap})`,
      });
      continue;
    }
    if (sender.counters.hourCount >= settings.maxPerHour) {
      const nextHour = new Date();
      nextHour.setUTCHours(nextHour.getUTCHours() + 1, 0, 0, 0);
      updateSenderRecord(sender.id, {
        status: 'cooldown',
        cooldownUntil: nextHour.toISOString(),
        lastError: `Hourly cap reached (${settings.maxPerHour}/${settings.maxPerHour})`,
      });
      continue;
    }
    healthy.push({ sender, sock: rt.sock });
  }

  // Sort oldest lastUsedAt first (LRU), placing never-used senders first
  healthy.sort((a, b) => {
    const tA = a.sender.lastUsedAt ? Date.parse(a.sender.lastUsedAt) : 0;
    const tB = b.sender.lastUsedAt ? Date.parse(b.sender.lastUsedAt) : 0;
    return tA - tB;
  });

  // Strict Round-Robin guarantee: never send twice in a row from the same number if another healthy number exists
  if (healthy.length >= 2 && lastId) {
    const lastIdx = healthy.findIndex((x) => x.sender.id === lastId);
    if (lastIdx === 0) {
      const [moved] = healthy.splice(0, 1);
      healthy.push(moved);
    }
  }

  return healthy;
}

function enqueueBaileysSend(taskFn) {
  const maxQueue = getMaxQueueDepth();
  if (queueDepth >= maxQueue) {
    const err = new Error('WhatsApp send queue is temporarily full. Please retry shortly.');
    err.status = 503;
    err.code = 'queue_full';
    return Promise.reject(err);
  }
  queueDepth += 1;
  const resultPromise = sendQueueChain.then(async () => {
    const settings = getSettings();
    const minDelay = settings.minDelayMs;
    const maxDelay = settings.maxDelayMs;

    if (lastSendFinishedAt > 0 && maxDelay > 0) {
      const targetGap = randomBetween(minDelay, maxDelay);
      const elapsed = Date.now() - lastSendFinishedAt;
      if (elapsed < targetGap) {
        await sleep(targetGap - elapsed);
      }
    }

    try {
      return await taskFn();
    } finally {
      lastSendFinishedAt = Date.now();
      queueDepth = Math.max(0, queueDepth - 1);
    }
  });

  // Keep chain alive even if a single send fails
  sendQueueChain = resultPromise.catch(() => {});
  return resultPromise;
}

async function sendViaMetaApi({ to, otp, label = 'Meta Cloud API', fallbackUsed = false }) {
  const cfg = getMetaConfig();
  if (!cfg.phoneNumberId || !cfg.accessToken) {
    const err = new Error('Missing WHATSAPP_PHONE_NUMBER_ID or WHATSAPP_ACCESS_TOKEN');
    err.status = 503;
    throw err;
  }

  const url = `https://graph.facebook.com/${cfg.apiVersion}/${cfg.phoneNumberId}/messages`;
  const fetchFn = getFetch();
  const response = await fetchFn(url, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${cfg.accessToken}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      messaging_product: 'whatsapp',
      to,
      type: 'template',
      template: {
        name: cfg.templateName,
        language: { code: cfg.templateLang },
        components: [
          { type: 'body', parameters: [{ type: 'text', text: otp }] },
          { type: 'button', sub_type: 'url', index: '0', parameters: [{ type: 'text', text: otp }] },
        ],
      },
    }),
    signal: AbortSignal.timeout(10_000),
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const err = new Error(sanitizeForLog(data?.error?.message || `Meta API error (${response.status})`));
    err.status = response.status >= 400 && response.status < 500 ? 502 : 503;
    throw err;
  }
  return {
    id: data?.messages?.[0]?.id ?? null,
    senderId: 'meta',
    senderLabel: label,
    provider: 'meta',
    fallbackUsed,
  };
}

async function deliverViaBaileysPool({ to, text }) {
  return enqueueBaileysSend(async () => {
    const settings = getSettings();
    const candidates = getOrderedHealthyCandidates();
    if (candidates.length === 0) {
      const err = new Error('No active WhatsApp sender available. Link a sender or wait for cooldown to reset.');
      err.status = 503;
      err.code = 'no_healthy_sender';
      throw err;
    }

    const jid = `${to}@s.whatsapp.net`;
    let lastError = null;

    for (let i = 0; i < candidates.length; i += 1) {
      const { sender, sock } = candidates[i];
      try {
        // 1. Pre-send existence check (never penalize sender if recipient isn't on WhatsApp)
        if (typeof sock.onWhatsApp === 'function') {
          const check = await sock.onWhatsApp(jid);
          const match = Array.isArray(check) ? check[0] : null;
          if (!match?.exists) {
            const notOnWaErr = new Error('This phone number is not registered on WhatsApp.');
            notOnWaErr.status = 404;
            notOnWaErr.code = 'not_on_whatsapp';
            notOnWaErr.isRecipientError = true;
            throw notOnWaErr;
          }
        }

        // 2. Optional brief composing presence simulation
        if (settings.composingPresence && typeof sock.sendPresenceUpdate === 'function') {
          const pMin = testOverrides.presenceMinMs ?? Number(process.env.BAILEYS_PRESENCE_MIN_MS ?? 400);
          const pMax = testOverrides.presenceMaxMs ?? Number(process.env.BAILEYS_PRESENCE_MAX_MS ?? 900);
          await sock.sendPresenceUpdate('composing', jid).catch(() => {});
          if (pMax > 0) {
            await sleep(randomBetween(pMin, pMax));
          }
          await sock.sendPresenceUpdate('paused', jid).catch(() => {});
        }

        // 3. Deliver message
        const sent = await sock.sendMessage(jid, { text });
        recordSenderSendSuccess(sender.id);

        return {
          id: sent?.key?.id ?? null,
          senderId: sender.id,
          senderLabel: sender.label,
          provider: 'baileys',
          fallbackUsed: false,
        };
      } catch (err) {
        if (err?.isRecipientError) {
          throw err;
        }
        lastError = err;
        const code = err?.output?.statusCode ?? err?.status;
        const msg = sanitizeForLog(err?.message || 'Failed to send message');
        const bannedOrLoggedOut = isBanOrLogoutError(code, msg);

        if (bannedOrLoggedOut) {
          const isBan = code === 403 || msg.toLowerCase().includes('ban');
          const nextStatus = isBan ? 'banned' : 'unhealthy';
          const { consecutiveFailures } = recordSenderSendFailure(
            sender.id,
            isBan ? `Blocked/banned (${code || '403'})` : `Logged out/unauthorized (${code || '401'})`,
            { markStatus: nextStatus }
          );
          stopRuntimeSocket(sender.id);
          addLog({
            appName: 'Sender Pool',
            senderLabel: sender.label,
            event: 'sender_circuit_open',
            status: 'err',
            detail: `${isBan ? 'Banned' : 'Logged out'} (${code || 'auth'}) — circuit opened`,
          });
          await fireAlertWebhook({
            event: 'sender_circuit_open',
            senderId: sender.id,
            senderLabel: sender.label,
            status: nextStatus,
            reason: msg,
            consecutiveFailures,
          });
        } else {
          const threshold = settings.circuitBreakerThreshold || 3;
          const currentFailures = Number(getSenderById(sender.id)?.consecutiveFailures || 0) + 1;
          const tripped = currentFailures >= threshold;
          const cooldownMins = tripped ? settings.cooldownMinutes : Math.min(5, settings.cooldownMinutes);

          const { consecutiveFailures } = recordSenderSendFailure(sender.id, msg, {
            markStatus: tripped ? 'unhealthy' : 'cooldown',
            cooldownMinutes: cooldownMins,
          });

          if (tripped) {
            addLog({
              appName: 'Sender Pool',
              senderLabel: sender.label,
              event: 'sender_circuit_open',
              status: 'err',
              detail: `${consecutiveFailures} consecutive failures — cooldown ${cooldownMins}m`,
            });
            await fireAlertWebhook({
              event: 'sender_circuit_open',
              senderId: sender.id,
              senderLabel: sender.label,
              status: 'unhealthy',
              reason: msg,
              consecutiveFailures,
            });
          }
        }

        if (i < candidates.length - 1) {
          addLog({
            appName: 'Sender Pool',
            senderLabel: sender.label,
            event: 'sender_failover',
            status: 'warn',
            detail: `${bannedOrLoggedOut ? 'Auth/ban error' : 'Send error'} — failing over to next sender`,
          });
        }
      }
    }

    const finalErr = new Error(sanitizeForLog(lastError?.message || 'All active WhatsApp senders failed to deliver.'));
    finalErr.status = 502;
    throw finalErr;
  });
}

export async function sendWhatsAppMessage({ to, text, otp }) {
  const provider = getProvider();

  if (provider === 'dev') {
    console.log(`[DEV_MODE] Simulated WhatsApp send to ${maskPhone(to)} (OTP hidden)`);
    return { id: 'dev-mode', senderId: 'dev', senderLabel: 'DEV Simulator', provider: 'dev', fallbackUsed: false };
  }

  // Official Meta Cloud API stays direct & fast (no artificial delay queue)
  if (provider === 'meta') {
    return sendViaMetaApi({ to, otp });
  }

  // Hybrid: try healthy Baileys pool first; automatically fall back to Meta Cloud API if unavailable/capped
  if (provider === 'hybrid') {
    try {
      return await deliverViaBaileysPool({ to, text });
    } catch (err) {
      if (err?.code === 'not_on_whatsapp' || err?.isRecipientError) {
        throw err;
      }
      if (!isMetaConfigured()) {
        throw err;
      }
      addLog({
        appName: 'Sender Pool',
        senderLabel: 'Hybrid Router',
        event: 'hybrid_meta_failover',
        status: 'warn',
        phone: to,
        detail: `Baileys unavailable (${sanitizeForLog(err?.code || err?.message)}) — failing over to Meta Cloud API`,
      });
      return sendViaMetaApi({
        to,
        otp,
        label: 'Meta Cloud API (Failover)',
        fallbackUsed: true,
      });
    }
  }

  // Pure Baileys pool
  return deliverViaBaileysPool({ to, text });
}

// ---------- Deterministic Test Helpers ----------
export function configureWhatsAppForTests(overrides = {}) {
  testOverrides = { ...testOverrides, ...overrides };
}

export function registerMockSenderForTests({ id, label, phone = '+251911000001', sock, ready = true }) {
  let sender = getSenderById(id);
  if (!sender) {
    sender = createSenderRecord({ id, label, phone });
  }
  updateSenderRecord(id, {
    phone,
    status: ready ? 'active' : 'disconnected',
    paused: false,
    cooldownUntil: null,
    consecutiveFailures: 0,
    lastError: null,
  });
  const rt = getOrCreateRuntime(id);
  rt.sock = sock;
  rt.ready = ready;
  rt.status = ready ? 'active' : 'disconnected';
  return sender;
}

export function resetWhatsAppForTests() {
  for (const senderId of runtimes.keys()) {
    stopRuntimeSocket(senderId);
  }
  runtimes.clear();
  sendQueueChain = Promise.resolve();
  lastSendFinishedAt = 0;
  queueDepth = 0;
  testOverrides = {
    provider: null,
    fetchImpl: null,
    metaConfig: null,
    alertWebhookUrl: null,
    presenceMinMs: null,
    presenceMaxMs: null,
  };
}
