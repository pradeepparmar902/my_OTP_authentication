const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const PHONE_REGEX = /^\+[1-9]\d{6,14}$/;

export const VALID_CHANNELS = new Set(['email', 'sms', 'whatsapp']);
export const VALID_AUTH_MODES = new Set(['password_only', 'otp_only', 'both', 'either']);

export function normalizeAuthMode(mode, fallback = 'both') {
  if (mode === undefined || mode === null || String(mode).trim() === '') {
    return fallback;
  }
  const normalized = String(mode).trim().toLowerCase();
  if (!VALID_AUTH_MODES.has(normalized)) {
    throw new Error('Invalid authMode. Allowed: password_only, otp_only, both, either');
  }
  return normalized;
}

/**
 * Normalizes and validates an identifier based on the selected channel.
 */
export function normalizeIdentifier(identifier, channel) {
  if (!VALID_CHANNELS.has(channel)) {
    throw new Error(`Invalid channel. Allowed: email, sms, whatsapp`);
  }

  if (typeof identifier !== 'string' || !identifier.trim()) {
    throw new Error('Identifier (email or phone) is required');
  }

  if (channel === 'email') {
    const normalized = identifier.trim().toLowerCase();
    if (!EMAIL_REGEX.test(normalized) || normalized.length > 254) {
      throw new Error('Invalid email address');
    }
    return normalized;
  }

  // Phone number for sms / whatsapp (E.164 format, e.g. +919876543210)
  const cleaned = identifier.replace(/[\s\-()]/g, '');
  if (!PHONE_REGEX.test(cleaned)) {
    throw new Error('Phone number must be in E.164 format (e.g. +919876543210)');
  }
  return cleaned;
}

export function validateOtpCode(otp) {
  const cleaned = String(otp ?? '').trim();
  if (!/^\d{6}$/.test(cleaned)) {
    throw new Error('OTP must be a 6-digit number');
  }
  return cleaned;
}

/**
 * Validates password strength (min 8 chars, max 128 chars, at least 1 letter and 1 number).
 */
export function validatePassword(password) {
  if (typeof password !== 'string') {
    throw new Error('Password is required');
  }
  if (password.length < 8) {
    throw new Error('Password must be at least 8 characters long');
  }
  if (password.length > 128) {
    throw new Error('Password must be at most 128 characters long');
  }
  if (!/[A-Za-z]/.test(password) || !/\d/.test(password)) {
    throw new Error('Password must include at least one letter and one number');
  }
  return password;
}

/**
 * Normalizes and validates an optional username (3-32 chars: letters, numbers, ., _, -).
 */
export function normalizeUsername(username) {
  if (username === undefined || username === null || String(username).trim() === '') {
    return null;
  }
  const normalized = String(username).trim().toLowerCase();
  if (!/^[a-z0-9._-]{3,32}$/.test(normalized)) {
    throw new Error('Username must be 3-32 characters (letters, numbers, ".", "_", "-")');
  }
  return normalized;
}

/**
 * Normalizes a website URL or origin to strict "protocol://host[:port]" (http/https only).
 */
export function normalizeOrigin(input) {
  if (typeof input !== 'string' || !input.trim()) {
    throw new Error('Website URL is required');
  }
  let raw = input.trim();
  if (!/^https?:\/\//i.test(raw)) {
    raw = `https://${raw}`;
  }
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error(`Invalid website URL: "${input}"`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Website URL must use http:// or https://');
  }
  if (!parsed.hostname) {
    throw new Error(`Invalid website hostname in "${input}"`);
  }
  return parsed.origin.toLowerCase();
}

/**
 * Enforces strictly ONE website origin (no commas, newlines, spaces, or wildcards).
 * Used for 1-website-per-app registration so per-app OTP usage tracking is exact.
 */
export function normalizeSingleWebsiteOrigin(input) {
  if (typeof input !== 'string' || !input.trim()) {
    throw new Error('Website address is required (e.g. http://localhost:4000 or https://example.com)');
  }
  const trimmed = input.trim();
  if (trimmed === '*') {
    throw new Error('Wildcard "*" is not allowed. Enter one specific website address.');
  }
  if (/[\n,\s]/.test(trimmed)) {
    throw new Error('Only one website address is allowed per app registration. Register a separate app for each website.');
  }
  return normalizeOrigin(trimmed);
}

/**
 * Normalizes a string (comma/newline-separated) or array of allowed website URLs into unique origins.
 */
export function normalizeAllowedOrigins(input, { allowWildcard = false } = {}) {
  const rawList = Array.isArray(input)
    ? input
    : typeof input === 'string'
      ? input.split(/[\n,]+/)
      : [];

  const cleaned = rawList.map((s) => String(s || '').trim()).filter(Boolean);
  if (cleaned.length === 0) {
    throw new Error('At least one website address (e.g. http://localhost:4000 or https://example.com) is required');
  }

  const origins = [];
  for (const item of cleaned) {
    if (item === '*') {
      if (!allowWildcard) {
        throw new Error('Wildcard "*" is not allowed. Provide specific website URL(s).');
      }
      if (!origins.includes('*')) origins.push('*');
      continue;
    }
    const normalized = normalizeOrigin(item);
    if (!origins.includes(normalized)) {
      origins.push(normalized);
    }
  }
  return origins;
}
