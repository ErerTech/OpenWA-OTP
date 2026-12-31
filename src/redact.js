export function maskPhone(phone) {
  const digits = String(phone ?? '').replace(/\D/g, '');
  if (digits.length <= 4) return '****';
  const last3 = digits.slice(-3);
  let prefixLen;
  if (digits.length >= 12 && digits.startsWith('251')) {
    prefixLen = 3;
  } else if (digits.length >= 11 && digits.startsWith('91')) {
    prefixLen = 2;
  } else {
    prefixLen = Math.min(3, Math.max(1, digits.length - 4));
  }
  const prefix = digits.slice(0, prefixLen);
  return `+${prefix}****${last3}`;
}

export function sanitizeForLog(value) {
  if (value === null || value === undefined) return '';
  let str = typeof value === 'string' ? value : value instanceof Error ? value.message : String(value);

  // Redact OpenWA API keys (wa_live_...)
  str = str.replace(/wa_live_[A-Za-z0-9_-]+/g, 'wa_live_[REDACTED]');

  // Redact Bearer tokens
  str = str.replace(/Bearer\s+[A-Za-z0-9._\-+/=]+/gi, 'Bearer [REDACTED]');

  // Redact x-api-key header values if echoed
  str = str.replace(/(x-api-key["']?\s*[:=]\s*["']?)[A-Za-z0-9._-]+/gi, '$1[REDACTED]');

  // Redact raw 10-15 digit phone numbers (avoid matching timestamps or hex hashes)
  str = str.replace(/(?<![A-Za-z0-9])(\+?\d{10,15})(?![A-Za-z0-9])/g, (match) => maskPhone(match));

  return str;
}
