import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  DEFAULT_TEMPLATE,
  LEGACY_DEFAULT_TEMPLATE,
  getDataDir,
  getDbOtpState,
  persistDbOtpState,
} from './store.js';

const HOUR_MS = 60 * 60 * 1000;
const LAST_USED_IN_FLIGHT_TTL_MS = 60 * 1000;

let cachedPepper = null;
let cachedPepperDir = null;
// In-flight per-phone send reservations prevent concurrent race bypasses of cooldown & hourly caps
const inFlightReservations = new Map();

function getOtpPepper() {
  if (process.env.OTP_PEPPER && process.env.OTP_PEPPER.length >= 16) {
    return process.env.OTP_PEPPER;
  }
  const dataDir = getDataDir();
  if (cachedPepper && cachedPepperDir === dataDir) {
    return cachedPepper;
  }
  const pepperPath = path.join(dataDir, '.otp-pepper');
  try {
    if (!fs.existsSync(dataDir)) {
      fs.mkdirSync(dataDir, { recursive: true });
    }
    if (fs.existsSync(pepperPath)) {
      const saved = fs.readFileSync(pepperPath, 'utf8').trim();
      if (saved.length >= 32) {
        cachedPepper = saved;
        cachedPepperDir = dataDir;
        return cachedPepper;
      }
    }
    const generated = crypto.randomBytes(32).toString('base64url');
    fs.writeFileSync(pepperPath, generated, { encoding: 'utf8', mode: 0o600 });
    cachedPepper = generated;
    cachedPepperDir = dataDir;
    return cachedPepper;
  } catch {
    if (!cachedPepper) {
      cachedPepper = crypto.randomBytes(32).toString('base64url');
      cachedPepperDir = dataDir;
    }
    return cachedPepper;
  }
}

export function getMaxVerifyAttempts() {
  return Math.max(
    1,
    Number(process.env.MAX_VERIFY_ATTEMPTS || process.env.OTP_MAX_ATTEMPTS || 5)
  );
}

export function getDefaultOtpTtlSeconds() {
  const ttl = Number(process.env.OTP_TTL_SECONDS || 300);
  if (!Number.isFinite(ttl)) return 300;
  return Math.min(Math.max(Math.round(ttl), 30), 1800);
}

export function normalizeOtpLang(rawLang) {
  const value = String(rawLang || '').trim().toLowerCase();
  if (value === 'am' || value.startsWith('am-') || value.startsWith('am_')) {
    return 'am';
  }
  return 'en';
}

// 3 clean, professional anti-ban phrasing variants per language (preserving unspaced bold OTP)
const BAILEYS_VARIANTS_EN = [
  [
    '*{{appName}} Verification*',
    '',
    'Your verification code is: {{otp}}',
    '',
    'Valid for {{expiry}} minutes. Never share this code with anyone.',
  ].join('\n'),
  [
    '*{{appName}} Security Code*',
    '',
    'Use this one-time code to continue: {{otp}}',
    '',
    'Expires in {{expiry}} minutes. Keep this code private.',
  ].join('\n'),
  [
    '*{{appName}} One-Time Password*',
    '',
    'Enter this code to verify your account: {{otp}}',
    '',
    'Valid for {{expiry}} minutes. If you did not request this, ignore this message.',
  ].join('\n'),
];

const BAILEYS_VARIANTS_AM = [
  [
    '*የ{{appName}} የማረጋገጫ ኮድ*',
    '',
    'የማረጋገጫ ኮድዎ፡ {{otp}}',
    '',
    'ኮዱ ለ{{expiry}} ደቂቃ ብቻ ያገለግላል። ይህን ኮድ ለማንም አያጋሩ።',
  ].join('\n'),
  [
    '*የ{{appName}} ደህንነት ኮድ*',
    '',
    'ለመቀጠል ይህን የአንድ ጊዜ ኮድ ይጠቀሙ፡ {{otp}}',
    '',
    'ለ{{expiry}} ደቂቃ ያገለግላል። ኮድዎን በሚስጥር ይያዙ።',
  ].join('\n'),
  [
    '*የ{{appName}} የአንድ ጊዜ ኮድ*',
    '',
    'መለያዎን ለማረጋገጥ ይህን ኮድ ያስገቡ፡ {{otp}}',
    '',
    'ለ{{expiry}} ደቂቃ ብቻ የሚሰራ ነው። ይህን ካልጠየቁ መልዕክቱን ችላ ይበሉት።',
  ].join('\n'),
];

const FOOTNOTE_VARIATIONS = [
  'Do not share this code with anyone.',
  'Please keep this verification code private.',
  'For your security, never share this OTP.',
  'If you did not request this, you can safely ignore this message.',
];

const INTRO_VARIATIONS = [
  'Your one-time password (OTP) is:',
  'Here is your verification code:',
  'Use this one-time code to continue:',
  'Enter the following code to verify your phone number:',
];

function pruneExpiredState() {
  const now = Date.now();
  const state = getDbOtpState();
  let dirty = false;

  for (const [key, record] of Object.entries(state.otps)) {
    if (!record || record.expiresAt <= now) {
      delete state.otps[key];
      dirty = true;
    }
  }
  for (const [key, entry] of Object.entries(state.idempotency)) {
    if (!entry || entry.expiresAt <= now) {
      delete state.idempotency[key];
      dirty = true;
    }
  }
  for (const [phone, timestamps] of Object.entries(state.recipientHistory)) {
    const kept = Array.isArray(timestamps) ? timestamps.filter((ts) => now - ts < HOUR_MS) : [];
    if (kept.length === 0) {
      delete state.recipientHistory[phone];
      dirty = true;
    } else if (kept.length !== timestamps.length) {
      state.recipientHistory[phone] = kept;
      dirty = true;
    }
  }

  if (dirty) {
    persistDbOtpState();
  }
}

setInterval(pruneExpiredState, 60_000).unref();

export function resetOtpStateForTests() {
  cachedPepper = null;
  cachedPepperDir = null;
  inFlightReservations.clear();
  const state = getDbOtpState();
  for (const k of Object.keys(state.otps)) delete state.otps[k];
  for (const k of Object.keys(state.idempotency)) delete state.idempotency[k];
  for (const k of Object.keys(state.recipientHistory)) delete state.recipientHistory[k];
  persistDbOtpState();
}

export function normalizePhone(raw) {
  if (typeof raw !== 'string') return '';
  let digits = raw.replace(/\D/g, '');
  if (!digits) return '';
  // Normalize 00-prefixed international dialing (e.g. 00251911223344 -> 251911223344)
  if (digits.startsWith('00') && digits.length >= 12) {
    digits = digits.slice(2);
  }
  const defaultCc = (process.env.DEFAULT_COUNTRY_CODE || '').replace(/\D/g, '');
  if (defaultCc) {
    if (digits.length === 10 && digits.startsWith('0')) {
      return `${defaultCc}${digits.slice(1)}`;
    }
    if (digits.length === 9 && !digits.startsWith('0')) {
      return `${defaultCc}${digits}`;
    }
    if (digits.length === 10 && !digits.startsWith('0') && defaultCc === '91') {
      return `${defaultCc}${digits}`;
    }
  }
  return digits;
}

export function generateOtp(length = 6) {
  const len = Number(length) === 4 ? 4 : 6;
  const max = 10 ** len;
  const min = 10 ** (len - 1);
  return String(crypto.randomInt(min, max));
}

export function formatOtpValue(otp, style = 'spaced_grouped', bold = true) {
  const clean = String(otp || '');
  let formatted = clean;

  if (style === 'spaced_grouped') {
    if (clean.length === 6) {
      formatted = `${clean.slice(0, 3).split('').join(' ')}  ${clean.slice(3).split('').join(' ')}`;
    } else if (clean.length === 4) {
      formatted = `${clean.slice(0, 2).split('').join(' ')}  ${clean.slice(2).split('').join(' ')}`;
    } else {
      formatted = clean.split('').join(' ');
    }
  } else if (style === 'spaced') {
    formatted = clean.split('').join(' ');
  } else {
    formatted = clean;
  }

  return bold ? `*${formatted}*` : formatted;
}

function pickRandom(items) {
  return items[crypto.randomInt(0, items.length)];
}

// Resolve inline {opt1|opt2|opt3} spin-tax blocks
function applyInlineSpintax(text) {
  return text.replace(/\{([^{}]+)\}/g, (match, group) => {
    if (!group.includes('|')) return match;
    const options = group.split('|').map((s) => s.trim()).filter(Boolean);
    if (options.length === 0) return match;
    return pickRandom(options);
  });
}

export function renderOtpMessage({
  template,
  appName,
  otp,
  ttlSeconds = 300,
  otpStyle = 'compact',
  boldOtp = true,
  spintaxEnabled = false,
  lang = 'en',
}) {
  const effectiveLang = normalizeOtpLang(lang);
  const rawTemplate = (template || DEFAULT_TEMPLATE).trim();
  const isDefaultTemplate =
    !template ||
    rawTemplate === DEFAULT_TEMPLATE.trim() ||
    rawTemplate === LEGACY_DEFAULT_TEMPLATE.trim();
  const expiryMinutes = Math.max(1, Math.round(ttlSeconds / 60));

  let body = rawTemplate;
  let formattedOtp;

  if (isDefaultTemplate) {
    // Always use unspaced bold *{code}* for default bilingual templates (even for legacy DB records)
    formattedOtp = formatOtpValue(otp, 'compact', true);
    const variants = effectiveLang === 'am' ? BAILEYS_VARIANTS_AM : BAILEYS_VARIANTS_EN;
    body = spintaxEnabled ? pickRandom(variants) : variants[0];
  } else {
    formattedOtp = formatOtpValue(otp, otpStyle, boldOtp);
    if (spintaxEnabled) {
      body = applyInlineSpintax(body);
      if (body.includes('Your one-time password (OTP) is:')) {
        body = body.replace('Your one-time password (OTP) is:', pickRandom(INTRO_VARIATIONS));
      }
      if (body.includes('Do not share this code with anyone.')) {
        body = body.replace('Do not share this code with anyone.', pickRandom(FOOTNOTE_VARIATIONS));
      }
    }
  }

  return body
    .replaceAll('{{appName}}', String(appName || 'App'))
    .replaceAll('{{otp}}', formattedOtp)
    .replaceAll('{{expiry}}', String(expiryMinutes));
}

function pruneInFlightForPhone(phone) {
  const now = Date.now();
  const list = inFlightReservations.get(phone);
  if (!list) return [];
  const active = list.filter((entry) => now - entry.ts < LAST_USED_IN_FLIGHT_TTL_MS);
  if (active.length === 0) {
    inFlightReservations.delete(phone);
  } else if (active.length !== list.length) {
    inFlightReservations.set(phone, active);
  }
  return active;
}

export function reserveRecipientSendSlot(phone, { cooldownSeconds = 60, maxPerHour = 5 } = {}) {
  const now = Date.now();
  const state = getDbOtpState();
  const rawHistory = Array.isArray(state.recipientHistory[phone]) ? state.recipientHistory[phone] : [];
  const recentHour = rawHistory.filter((ts) => now - ts < HOUR_MS).sort((a, b) => a - b);

  if (recentHour.length !== rawHistory.length) {
    if (recentHour.length === 0) {
      delete state.recipientHistory[phone];
    } else {
      state.recipientHistory[phone] = recentHour;
    }
    persistDbOtpState();
  }

  const inFlight = pruneInFlightForPhone(phone);
  const effectiveTimestamps = [...recentHour, ...inFlight.map((e) => e.ts)].sort((a, b) => a - b);

  if (cooldownSeconds > 0 && effectiveTimestamps.length > 0) {
    const lastTs = effectiveTimestamps[effectiveTimestamps.length - 1];
    const cooldownUntil = lastTs + cooldownSeconds * 1000;
    if (cooldownUntil > now) {
      const retryAfter = Math.max(1, Math.ceil((cooldownUntil - now) / 1000));
      return {
        limited: true,
        reason: 'cooldown',
        retryAfter,
        message: `Please wait ${retryAfter}s before requesting another OTP for this number.`,
      };
    }
  }

  if (maxPerHour > 0 && effectiveTimestamps.length >= maxPerHour) {
    const oldestTs = effectiveTimestamps[0];
    const retryAfter = Math.max(1, Math.ceil((oldestTs + HOUR_MS - now) / 1000));
    return {
      limited: true,
      reason: 'hourly_limit',
      retryAfter,
      message: `Hourly OTP limit reached for this number. Retry in ${retryAfter}s.`,
    };
  }

  const token = crypto.randomUUID();
  const nextList = [...inFlight, { token, ts: now }];
  inFlightReservations.set(phone, nextList);
  return { limited: false, reason: null, retryAfter: 0, message: null, token };
}

export function commitRecipientSendSlot(phone, token, cooldownSeconds = 60) {
  releaseRecipientSendSlot(phone, token);
  recordRecipientSend(phone, cooldownSeconds);
}

export function releaseRecipientSendSlot(phone, token) {
  if (!token) return;
  const list = inFlightReservations.get(phone);
  if (!list) return;
  const remaining = list.filter((entry) => entry.token !== token);
  if (remaining.length === 0) {
    inFlightReservations.delete(phone);
  } else {
    inFlightReservations.set(phone, remaining);
  }
}

export function checkRecipientRateLimits(phone, { cooldownSeconds = 60, maxPerHour = 5 } = {}) {
  const now = Date.now();
  const state = getDbOtpState();
  const rawHistory = Array.isArray(state.recipientHistory[phone]) ? state.recipientHistory[phone] : [];
  const recentHour = rawHistory.filter((ts) => now - ts < HOUR_MS).sort((a, b) => a - b);

  if (recentHour.length !== rawHistory.length) {
    if (recentHour.length === 0) {
      delete state.recipientHistory[phone];
    } else {
      state.recipientHistory[phone] = recentHour;
    }
    persistDbOtpState();
  }

  const inFlight = pruneInFlightForPhone(phone);
  const effectiveTimestamps = [...recentHour, ...inFlight.map((e) => e.ts)].sort((a, b) => a - b);

  // 1. Check short per-phone resend cooldown (default 60s)
  if (cooldownSeconds > 0 && effectiveTimestamps.length > 0) {
    const lastSentAt = effectiveTimestamps[effectiveTimestamps.length - 1];
    const cooldownUntil = lastSentAt + cooldownSeconds * 1000;
    if (cooldownUntil > now) {
      const retryAfter = Math.max(1, Math.ceil((cooldownUntil - now) / 1000));
      return {
        limited: true,
        reason: 'cooldown',
        retryAfter,
        message: `Please wait ${retryAfter}s before requesting another OTP for this number.`,
      };
    }
  }

  // 2. Check rolling hourly cap per phone (default 5/hour)
  if (maxPerHour > 0 && effectiveTimestamps.length >= maxPerHour) {
    const oldestInWindow = effectiveTimestamps[0];
    const retryAfter = Math.max(1, Math.ceil((oldestInWindow + HOUR_MS - now) / 1000));
    return {
      limited: true,
      reason: 'hourly_limit',
      retryAfter,
      message: `Hourly OTP limit reached for this number. Retry in ${retryAfter}s.`,
    };
  }

  return { limited: false, reason: null, retryAfter: 0, message: null };
}

export function checkRecipientCooldown(phone, cooldownSeconds = 60) {
  return checkRecipientRateLimits(phone, { cooldownSeconds, maxPerHour: 0 });
}

export function recordRecipientSend(phone, cooldownSeconds = 60) {
  const now = Date.now();
  const state = getDbOtpState();
  const recent = (Array.isArray(state.recipientHistory[phone]) ? state.recipientHistory[phone] : []).filter(
    (ts) => now - ts < HOUR_MS
  );
  if (cooldownSeconds >= 0) {
    recent.push(now);
  }
  state.recipientHistory[phone] = recent;
  persistDbOtpState();
}

export function startRecipientCooldown(phone, cooldownSeconds = 60) {
  recordRecipientSend(phone, cooldownSeconds);
}

// ---------- Idempotency ----------
function idempotencyStoreKey(appId, idempotencyKey) {
  const keyHash = crypto.createHash('sha256').update(String(idempotencyKey)).digest('hex');
  return `${appId}:${keyHash}`;
}

export function getIdempotentSend(appId, idempotencyKey, phone) {
  const cleanKey = String(idempotencyKey || '').trim();
  if (!cleanKey) return { hit: false, conflict: false };

  pruneExpiredState();
  const state = getDbOtpState();
  const entry = state.idempotency[idempotencyStoreKey(appId, cleanKey)];
  if (!entry) return { hit: false, conflict: false };

  const phoneHash = hashOtp('idem', appId, phone);
  if (!verifyHash(entry.phoneHash, phoneHash)) {
    return { hit: false, conflict: true };
  }

  return { hit: true, conflict: false, response: entry.response };
}

export function saveIdempotentSend(appId, idempotencyKey, phone, response, ttlSeconds = 300) {
  const cleanKey = String(idempotencyKey || '').trim();
  if (!cleanKey) return;

  const state = getDbOtpState();
  state.idempotency[idempotencyStoreKey(appId, cleanKey)] = {
    phoneHash: hashOtp('idem', appId, phone),
    response,
    expiresAt: Date.now() + ttlSeconds * 1000,
  };
  persistDbOtpState();
}

// ---------- Hashed OTP Storage (SHA-256(pepper + phone + otp)) ----------
export function hashOtp(appId, phone, otp) {
  const pepper = getOtpPepper();
  return crypto
    .createHash('sha256')
    .update(`${pepper}:${appId}:${phone}:${otp}`)
    .digest('hex');
}

function verifyHash(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'hex');
  const bufB = Buffer.from(b, 'hex');
  if (bufA.length === 0 || bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function saveOtp(appId, phone, otp, ttlSeconds = getDefaultOtpTtlSeconds()) {
  const state = getDbOtpState();
  const key = `${appId}:${phone}`;
  const expiresAt = Date.now() + ttlSeconds * 1000;
  state.otps[key] = {
    hash: hashOtp(appId, phone, otp),
    expiresAt,
    attempts: 0,
  };
  persistDbOtpState();
  return expiresAt;
}

export function verifyOtp(appId, phone, otp, maxAttempts = getMaxVerifyAttempts()) {
  const state = getDbOtpState();
  const key = `${appId}:${phone}`;
  const record = state.otps[key];

  if (!record) {
    return { ok: false, status: 400, error: 'OTP not found or already used.' };
  }
  if (Date.now() > record.expiresAt) {
    delete state.otps[key];
    persistDbOtpState();
    return { ok: false, status: 400, error: 'OTP expired. Request a new one.' };
  }
  if (record.attempts >= maxAttempts) {
    delete state.otps[key];
    persistDbOtpState();
    return {
      ok: false,
      status: 429,
      error: 'Too many invalid attempts. Request a new OTP.',
      attemptsLeft: 0,
    };
  }

  record.attempts += 1;
  const candidate = hashOtp(appId, phone, otp);
  if (!verifyHash(record.hash, candidate)) {
    const attemptsLeft = Math.max(0, maxAttempts - record.attempts);
    if (attemptsLeft === 0) {
      delete state.otps[key];
      persistDbOtpState();
      return {
        ok: false,
        status: 429,
        error: 'Too many invalid attempts. Request a new OTP.',
        attemptsLeft: 0,
      };
    }
    persistDbOtpState();
    return {
      ok: false,
      status: 400,
      error: 'Invalid OTP.',
      attemptsLeft,
    };
  }

  // Burn OTP immediately on success
  delete state.otps[key];
  persistDbOtpState();
  return { ok: true };
}
