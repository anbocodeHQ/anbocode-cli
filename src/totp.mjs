import { createHmac, timingSafeEqual } from "node:crypto";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const ALLOWED_ALGORITHMS = new Set(["SHA1", "SHA256", "SHA512"]);

/**
 * Decode an RFC 4648 Base32 secret (whitespace and padding tolerated).
 */
export function decodeBase32(input) {
  const cleaned = String(input ?? "")
    .toUpperCase()
    .replace(/[\s-]+/g, "")
    .replace(/=+$/, "");

  if (!cleaned) {
    throw new Error("TOTP secret is empty.");
  }

  let bits = 0;
  let value = 0;
  const bytes = [];

  for (let i = 0; i < cleaned.length; i += 1) {
    const idx = BASE32_ALPHABET.indexOf(cleaned[i]);
    if (idx === -1) {
      throw new Error(`Invalid Base32 character "${cleaned[i]}" at index ${i}.`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  return Buffer.from(bytes);
}

function computeHotp(keyBuffer, counter, digits, algorithm) {
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(counter));
  const hmac = createHmac(algorithm.toLowerCase(), keyBuffer).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  const mod = 10 ** digits;
  return String(binary % mod).padStart(digits, "0");
}

/**
 * Parse an `otpauth://totp/...` URI.
 */
export function parseOtpAuthUri(uri) {
  let parsed;
  try {
    parsed = new URL(String(uri ?? "").trim());
  } catch {
    throw new Error("Invalid otpauth URI.");
  }

  if (parsed.protocol !== "otpauth:") {
    throw new Error(`Expected otpauth: scheme, got "${parsed.protocol}".`);
  }

  const type = parsed.hostname.toLowerCase();
  if (type !== "totp") {
    throw new Error(`Only otpauth://totp URIs are supported (got "${type}").`);
  }

  const label = decodeURIComponent(parsed.pathname.replace(/^\/+/, ""));
  const colonIdx = label.indexOf(":");
  const labelIssuer = colonIdx >= 0 ? label.slice(0, colonIdx).trim() : "";
  const account = colonIdx >= 0 ? label.slice(colonIdx + 1).trim() : label.trim();

  const secret = parsed.searchParams.get("secret");
  if (!secret) throw new Error("otpauth URI is missing required 'secret' parameter.");

  const issuer = parsed.searchParams.get("issuer") || labelIssuer || null;
  const digits = Number(parsed.searchParams.get("digits") || 6);
  const period = Number(parsed.searchParams.get("period") || 30);
  const algorithm = String(parsed.searchParams.get("algorithm") || "SHA1").toUpperCase();

  if (!Number.isInteger(digits) || digits < 6 || digits > 8) {
    throw new Error(`Unsupported TOTP digits value: ${digits} (expected 6-8).`);
  }
  if (!Number.isInteger(period) || period <= 0) {
    throw new Error(`Invalid TOTP period: ${period}.`);
  }
  if (!ALLOWED_ALGORITHMS.has(algorithm)) {
    throw new Error(`Unsupported TOTP algorithm: ${algorithm} (expected SHA1, SHA256, or SHA512).`);
  }

  return { type, label, issuer, account, secret, digits, period, algorithm };
}

/**
 * Generate an RFC 6238 TOTP code from a Base32 secret or `otpauth://` URI.
 */
export function generateTotp({
  secret,
  digits = 6,
  period = 30,
  algorithm = "SHA1",
  timestamp = Date.now(),
} = {}) {
  let effectiveSecret = secret;
  let effectiveDigits = digits;
  let effectivePeriod = period;
  let effectiveAlgorithm = String(algorithm || "SHA1").toUpperCase();
  let issuer = null;
  let account = null;

  if (String(secret ?? "").trim().toLowerCase().startsWith("otpauth://")) {
    const uriData = parseOtpAuthUri(secret);
    effectiveSecret = uriData.secret;
    effectiveDigits = uriData.digits;
    effectivePeriod = uriData.period;
    effectiveAlgorithm = uriData.algorithm;
    issuer = uriData.issuer;
    account = uriData.account;
  }

  if (!Number.isInteger(effectiveDigits) || effectiveDigits < 6 || effectiveDigits > 8) {
    throw new Error(`Unsupported TOTP digits value: ${effectiveDigits} (expected 6-8).`);
  }
  if (!Number.isInteger(effectivePeriod) || effectivePeriod <= 0) {
    throw new Error(`Invalid TOTP period: ${effectivePeriod}.`);
  }
  if (!ALLOWED_ALGORITHMS.has(effectiveAlgorithm)) {
    throw new Error(`Unsupported TOTP algorithm: ${effectiveAlgorithm}.`);
  }

  const key = decodeBase32(effectiveSecret);
  const epochSec = Math.floor(Number(timestamp) / 1000);
  const counter = Math.floor(epochSec / effectivePeriod);
  const remainingSec = effectivePeriod - (epochSec % effectivePeriod);
  const code = computeHotp(key, counter, effectiveDigits, effectiveAlgorithm);

  return {
    code,
    digits: effectiveDigits,
    period: effectivePeriod,
    algorithm: effectiveAlgorithm,
    remainingSec,
    counter,
    expiresAt: new Date((counter + 1) * effectivePeriod * 1000).toISOString(),
    ...(issuer ? { issuer } : {}),
    ...(account ? { account } : {}),
  };
}

/**
 * Verify a candidate TOTP code against a secret with symmetric drift window.
 */
export function verifyTotp({
  secret,
  token,
  window = 1,
  digits = 6,
  period = 30,
  algorithm = "SHA1",
  timestamp = Date.now(),
} = {}) {
  const candidate = String(token ?? "").trim();
  const base = generateTotp({ secret, digits, period, algorithm, timestamp });

  let effectiveSecret = secret;
  if (String(secret ?? "").trim().toLowerCase().startsWith("otpauth://")) {
    effectiveSecret = parseOtpAuthUri(secret).secret;
  }
  const key = decodeBase32(effectiveSecret);
  const candidateBuf = Buffer.from(candidate);

  for (let delta = -Math.abs(window); delta <= Math.abs(window); delta += 1) {
    const expected = computeHotp(key, base.counter + delta, base.digits, base.algorithm);
    const expectedBuf = Buffer.from(expected);
    if (candidateBuf.length === expectedBuf.length && timingSafeEqual(candidateBuf, expectedBuf)) {
      return { valid: true, delta, expected };
    }
  }

  return { valid: false, delta: null, expected: base.code };
}
