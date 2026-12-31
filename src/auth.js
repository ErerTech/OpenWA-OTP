import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

function getDataDir() {
  return process.env.OPENWA_DATA_DIR
    ? path.resolve(process.env.OPENWA_DATA_DIR)
    : path.join(ROOT_DIR, 'data');
}

function getSecretPath() {
  return path.join(getDataDir(), '.jwt-secret');
}

function isProduction() {
  return process.env.NODE_ENV === 'production';
}

export function getAdminPassword() {
  return process.env.ADMIN_PASSWORD || '';
}

export function getMinAdminPasswordLength() {
  return isProduction() ? 12 : 1;
}

const SESSION_COOKIE_NAME = 'openwa_session';
const TOKEN_TTL_SECONDS = Math.max(300, Number(process.env.ADMIN_SESSION_TTL_SECONDS || 60 * 60 * 12));

// In-memory revoked token IDs (cleaned periodically)
const revokedJtis = new Map();
const MAX_REVOKED_JTIS = 10_000;

// Brute-force tracking (pruned & bounded)
const failedLogins = new Map();
const MAX_FAILED_LOGIN_ENTRIES = 5_000;
const MAX_FAILED_BEFORE_LOCK = 6;
const LOCK_DURATION_MS = 15 * 60 * 1000;

setInterval(() => {
  const nowSec = Math.floor(Date.now() / 1000);
  for (const [jti, exp] of revokedJtis.entries()) {
    if (exp <= nowSec) revokedJtis.delete(jti);
  }
  const nowMs = Date.now();
  for (const [ip, rec] of failedLogins.entries()) {
    const expiredLock = rec.lockedUntil && nowMs >= rec.lockedUntil;
    const staleEntry = !rec.lockedUntil && rec.lastAttemptAt && nowMs - rec.lastAttemptAt > LOCK_DURATION_MS;
    if (expiredLock || staleEntry) {
      failedLogins.delete(ip);
    }
  }
}, 60_000).unref();

function loadOrCreateJwtSecret() {
  const envSecret = (process.env.JWT_SECRET || '').trim();
  if (envSecret.length >= 32) {
    return envSecret;
  }
  if (envSecret.length > 0 && envSecret.length < 32 && isProduction()) {
    throw new Error('FATAL: JWT_SECRET must be at least 32 characters in production.');
  }

  const dataDir = getDataDir();
  const secretPath = getSecretPath();
  try {
    if (!fs.existsSync(dataDir)) {
      fs.mkdirSync(dataDir, { recursive: true });
    }
    if (fs.existsSync(secretPath)) {
      const saved = fs.readFileSync(secretPath, 'utf8').trim();
      if (saved.length >= 32) return saved;
    }
    const generated = crypto.randomBytes(48).toString('base64url');
    fs.writeFileSync(secretPath, generated, { encoding: 'utf8', mode: 0o600 });
    return generated;
  } catch (err) {
    if (isProduction()) {
      throw new Error(
        `FATAL: Cannot persist JWT secret at ${secretPath} and JWT_SECRET env var (>=32 chars) is unset: ${err?.message || err}`
      );
    }
    return crypto.randomBytes(48).toString('base64url');
  }
}

const JWT_SECRET = loadOrCreateJwtSecret();

function base64UrlEncode(input) {
  return Buffer.from(input)
    .toString('base64')
    .replaceAll('+', '-')
    .replaceAll('/', '_')
    .replace(/=+$/, '');
}

function base64UrlDecode(str) {
  const pad = str.length % 4 === 0 ? '' : '='.repeat(4 - (str.length % 4));
  const normalized = str.replaceAll('-', '+').replaceAll('_', '/') + pad;
  return Buffer.from(normalized, 'base64').toString('utf8');
}

export function safeCompare(a, b) {
  const hashA = crypto.createHash('sha256').update(String(a ?? '')).digest();
  const hashB = crypto.createHash('sha256').update(String(b ?? '')).digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

export function isAdminPasswordConfigured() {
  return getAdminPassword().length >= getMinAdminPasswordLength();
}

export function isProductionMissingPassword() {
  return isProduction() && getAdminPassword().length < 12;
}

export function verifyAdminPassword(candidate) {
  if (!isAdminPasswordConfigured()) return false;
  if (typeof candidate !== 'string' || !candidate) return false;
  return safeCompare(candidate, getAdminPassword());
}

export function signAdminToken() {
  const now = Math.floor(Date.now() / 1000);
  const exp = now + TOKEN_TTL_SECONDS;
  const header = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payload = base64UrlEncode(
    JSON.stringify({
      sub: 'admin',
      jti: crypto.randomBytes(12).toString('hex'),
      iat: now,
      exp,
    })
  );
  const signature = base64UrlEncode(
    crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${payload}`).digest()
  );
  return {
    token: `${header}.${payload}.${signature}`,
    expiresAt: new Date(exp * 1000).toISOString(),
    maxAgeMs: TOKEN_TTL_SECONDS * 1000,
  };
}

export function verifyAdminToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;

  const [header, payload, signature] = parts;
  const expectedSig = base64UrlEncode(
    crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${payload}`).digest()
  );
  if (!safeCompare(signature, expectedSig)) return null;

  try {
    const parsedHeader = JSON.parse(base64UrlDecode(header));
    if (parsedHeader.alg !== 'HS256') return null;
    const claims = JSON.parse(base64UrlDecode(payload));
    const now = Math.floor(Date.now() / 1000);
    if (claims.sub !== 'admin') return null;
    if (typeof claims.exp !== 'number' || claims.exp <= now) return null;
    if (claims.jti && revokedJtis.has(claims.jti)) return null;
    return claims;
  } catch {
    return null;
  }
}

export function revokeAdminToken(token) {
  const claims = verifyAdminToken(token);
  if (claims?.jti && claims?.exp) {
    if (revokedJtis.size >= MAX_REVOKED_JTIS) {
      const oldest = revokedJtis.keys().next().value;
      if (oldest) revokedJtis.delete(oldest);
    }
    revokedJtis.set(claims.jti, claims.exp);
  }
}

export function parseCookies(cookieHeader) {
  const cookies = {};
  if (!cookieHeader || typeof cookieHeader !== 'string') return cookies;
  for (const part of cookieHeader.split(';')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const key = part.slice(0, eq).trim();
    const rawValue = part.slice(eq + 1).trim();
    if (!key) continue;
    try {
      cookies[key] = decodeURIComponent(rawValue);
    } catch {
      // Ignore malformed percent-encoding instead of throwing URIError
    }
  }
  return cookies;
}

export function extractAdminToken(req) {
  const auth = req.get('authorization') || '';
  if (auth.toLowerCase().startsWith('bearer ')) {
    const bearer = auth.slice(7).trim();
    if (bearer && !bearer.startsWith('wa_live_')) return bearer;
  }
  const cookies = parseCookies(req.headers?.cookie || '');
  return cookies[SESSION_COOKIE_NAME] || '';
}

export function setSessionCookie(res, token, maxAgeMs) {
  const secure = isProduction() || res.req?.secure ? '; Secure' : '';
  const maxAge = Math.floor(maxAgeMs / 1000);
  res.setHeader(
    'Set-Cookie',
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure}`
  );
}

export function clearSessionCookie(res) {
  const secure = isProduction() || res.req?.secure ? '; Secure' : '';
  res.setHeader(
    'Set-Cookie',
    `${SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secure}`
  );
}

export function getAuthStatusForRequest(req) {
  if (!isAdminPasswordConfigured()) {
    return {
      required: true,
      authenticated: false,
      productionMissingPassword: true,
    };
  }
  const token = extractAdminToken(req);
  const claims = verifyAdminToken(token);
  return {
    required: true,
    authenticated: Boolean(claims),
    productionMissingPassword: false,
  };
}

export function requireAdminAuth(req, res, next) {
  // Strictly fail closed: never bypass admin auth when ADMIN_PASSWORD is unset
  if (!isAdminPasswordConfigured()) {
    return res.status(503).json({
      ok: false,
      authRequired: true,
      productionMissingPassword: true,
      error: 'Server misconfigured: ADMIN_PASSWORD must be configured.',
    });
  }

  const token = extractAdminToken(req);
  const claims = verifyAdminToken(token);
  if (claims) {
    req.admin = claims;
    return next();
  }

  return res.status(401).json({
    ok: false,
    authRequired: true,
    error: 'Authentication required. Please sign in to the admin panel.',
  });
}

export function checkLoginLockout(ip) {
  const rec = failedLogins.get(ip);
  if (!rec) return { locked: false };
  if (rec.lockedUntil && Date.now() < rec.lockedUntil) {
    const retryAfterSeconds = Math.ceil((rec.lockedUntil - Date.now()) / 1000);
    return { locked: true, retryAfterSeconds };
  }
  if (rec.lockedUntil && Date.now() >= rec.lockedUntil) {
    failedLogins.delete(ip);
  }
  return { locked: false };
}

export function recordFailedLogin(ip) {
  const now = Date.now();
  if (!failedLogins.has(ip) && failedLogins.size >= MAX_FAILED_LOGIN_ENTRIES) {
    const oldestKey = failedLogins.keys().next().value;
    if (oldestKey) failedLogins.delete(oldestKey);
  }
  const rec = failedLogins.get(ip) || { count: 0, lockedUntil: null, lastAttemptAt: now };
  rec.count += 1;
  rec.lastAttemptAt = now;
  if (rec.count >= MAX_FAILED_BEFORE_LOCK) {
    rec.lockedUntil = now + LOCK_DURATION_MS;
  }
  failedLogins.set(ip, rec);
  return rec;
}

export function clearFailedLogins(ip) {
  failedLogins.delete(ip);
}

// Strict CORS allowlist driven by ALLOWED_ORIGINS env var (rejects wildcards)
function parseValidOrigin(raw) {
  const trimmed = String(raw || '').trim().replace(/\/+$/, '');
  if (!trimmed || trimmed === '*') return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

function getAllowedOrigins() {
  return (process.env.ALLOWED_ORIGINS || '')
    .split(',')
    .map(parseValidOrigin)
    .filter(Boolean);
}

function getPublicBaseOrigin() {
  return parseValidOrigin(process.env.PUBLIC_BASE_URL || '');
}

export function corsMiddleware(req, res, next) {
  const origin = parseValidOrigin(req.get('origin') || '');
  const rawOrigin = (req.get('origin') || '').trim();
  if (!rawOrigin) return next();
  if (!origin) {
    return res.status(403).json({ ok: false, error: 'CORS origin not allowed.' });
  }

  const publicOrigin = getPublicBaseOrigin();
  const requestHostOrigin = publicOrigin || `${req.protocol}://${req.get('host')}`;
  const isSameOrigin = origin === requestHostOrigin;
  const isExplicitlyAllowed = getAllowedOrigins().includes(origin);

  if (isSameOrigin || isExplicitlyAllowed) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, x-api-key, Idempotency-Key');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE, OPTIONS');
    if (req.method === 'OPTIONS') {
      return res.sendStatus(204);
    }
    return next();
  }

  if (req.method === 'OPTIONS') {
    return res.status(403).json({ ok: false, error: 'CORS origin not allowed.' });
  }
  if (req.path.startsWith('/api/')) {
    return res.status(403).json({ ok: false, error: 'CORS origin not allowed.' });
  }
  return next();
}

export function normalizeClientIp(rawIp) {
  const ip = String(rawIp || '').trim();
  if (ip.startsWith('::ffff:')) return ip.slice(7);
  return ip;
}

function ipv4ToInt(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    num = (num << 8) + n;
  }
  return num >>> 0;
}

export function ipMatchesRule(clientIp, rule) {
  const ip = normalizeClientIp(clientIp);
  const cleanRule = String(rule || '').trim();
  if (!cleanRule) return false;
  if (cleanRule === ip) return true;

  // IPv4 CIDR support e.g. 203.0.113.0/24
  if (cleanRule.includes('/')) {
    const [base, prefixStr] = cleanRule.split('/');
    const prefix = Number(prefixStr);
    const ipInt = ipv4ToInt(ip);
    const baseInt = ipv4ToInt(base);
    if (ipInt !== null && baseInt !== null && Number.isInteger(prefix) && prefix >= 0 && prefix <= 32) {
      const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
      return (ipInt & mask) === (baseInt & mask);
    }
  }
  return false;
}

export function isIpAllowed(clientIp, allowlist) {
  if (!Array.isArray(allowlist) || allowlist.length === 0) return true;
  return allowlist.some((rule) => ipMatchesRule(clientIp, rule));
}

export function securityHeadersMiddleware(_req, res, next) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
  );
  next();
}
