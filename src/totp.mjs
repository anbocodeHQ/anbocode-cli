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
    throw new Error("OTP secret is empty.");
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
 * Parse an `otpauth://totp/...` or `otpauth://hotp/...` URI.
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
  if (type !== "totp" && type !== "hotp") {
    throw new Error(`Only otpauth://totp and otpauth://hotp URIs are supported (got "${type}").`);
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
  const counterRaw = parsed.searchParams.get("counter");
  const counter = counterRaw !== null ? Number(counterRaw) : 0;
  const algorithm = String(parsed.searchParams.get("algorithm") || "SHA1").toUpperCase();

  if (!Number.isInteger(digits) || digits < 6 || digits > 8) {
    throw new Error(`Unsupported OTP digits value: ${digits} (expected 6-8).`);
  }
  if (type === "totp" && (!Number.isInteger(period) || period <= 0)) {
    throw new Error(`Invalid TOTP period: ${period}.`);
  }
  if (type === "hotp" && (!Number.isInteger(counter) || counter < 0)) {
    throw new Error(`Invalid HOTP counter: ${counter}.`);
  }
  if (!ALLOWED_ALGORITHMS.has(algorithm)) {
    throw new Error(`Unsupported OTP algorithm: ${algorithm} (expected SHA1, SHA256, or SHA512).`);
  }

  return { type, label, issuer, account, secret, digits, period, counter, algorithm };
}

/**
 * Build a compliant `otpauth://totp/...` or `otpauth://hotp/...` URI.
 */
export function buildOtpAuthUri({
  type = "totp",
  issuer = "",
  account = "user",
  secret,
  digits = 6,
  period = 30,
  counter = 0,
  algorithm = "SHA1",
} = {}) {
  const kind = String(type || "totp").toLowerCase();
  if (kind !== "totp" && kind !== "hotp") {
    throw new Error(`Unsupported otpauth type: ${kind}`);
  }
  const cleanSecret = String(secret ?? "")
    .toUpperCase()
    .replace(/[\s-]+/g, "")
    .replace(/=+$/, "");
  decodeBase32(cleanSecret); // validate

  const algo = String(algorithm || "SHA1").toUpperCase();
  if (!ALLOWED_ALGORITHMS.has(algo)) {
    throw new Error(`Unsupported OTP algorithm: ${algo}`);
  }
  if (!Number.isInteger(digits) || digits < 6 || digits > 8) {
    throw new Error(`Unsupported OTP digits value: ${digits}`);
  }

  const label = issuer ? `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}` : encodeURIComponent(account);
  const params = new URLSearchParams();
  params.set("secret", cleanSecret);
  if (issuer) params.set("issuer", issuer);
  params.set("algorithm", algo);
  params.set("digits", String(digits));
  if (kind === "totp") {
    params.set("period", String(period));
  } else {
    params.set("counter", String(counter));
  }
  return `otpauth://${kind}/${label}?${params.toString()}`;
}

/**
 * Audit an OTP secret or otpauth URI for RFC 4226/6238 key entropy & config hygiene.
 */
export function auditTotpSecret(secretOrUri) {
  let rawSecret = secretOrUri;
  let algorithm = "SHA1";
  let digits = 6;
  let period = 30;
  let type = "totp";

  if (String(secretOrUri ?? "").trim().toLowerCase().startsWith("otpauth://")) {
    const uri = parseOtpAuthUri(secretOrUri);
    rawSecret = uri.secret;
    algorithm = uri.algorithm;
    digits = uri.digits;
    period = uri.period;
    type = uri.type;
  }

  const key = decodeBase32(rawSecret);
  const keyBits = key.length * 8;
  const warnings = [];
  let grade = "strong";

  if (keyBits < 128) {
    grade = "weak";
    warnings.push(`Secret entropy is ${keyBits} bits (< 128 bits minimum recommended by RFC 4226 Section 4).`);
  } else if (keyBits < 160) {
    grade = "acceptable";
    warnings.push(`Secret entropy is ${keyBits} bits; RFC 4226 recommends 160+ bits for SHA1.`);
  }

  if (type === "totp" && period > 60) {
    warnings.push(`TOTP period (${period}s) is unusually long; 30s is standard.`);
  }

  return {
    type,
    keyBytes: key.length,
    keyBits,
    algorithm,
    digits,
    period,
    grade,
    warnings,
  };
}

/**
 * Generate an RFC 4226 HOTP counter-based code.
 */
export function generateHotp({
  secret,
  counter = 0,
  digits = 6,
  algorithm = "SHA1",
} = {}) {
  let effectiveSecret = secret;
  let effectiveCounter = counter;
  let effectiveDigits = digits;
  let effectiveAlgorithm = String(algorithm || "SHA1").toUpperCase();
  let issuer = null;
  let account = null;

  if (String(secret ?? "").trim().toLowerCase().startsWith("otpauth://")) {
    const uriData = parseOtpAuthUri(secret);
    effectiveSecret = uriData.secret;
    if (uriData.type === "hotp" && counter === 0) effectiveCounter = uriData.counter;
    effectiveDigits = uriData.digits;
    effectiveAlgorithm = uriData.algorithm;
    issuer = uriData.issuer;
    account = uriData.account;
  }

  if (!Number.isInteger(effectiveCounter) || effectiveCounter < 0) {
    throw new Error(`Invalid HOTP counter: ${effectiveCounter}`);
  }
  if (!Number.isInteger(effectiveDigits) || effectiveDigits < 6 || effectiveDigits > 8) {
    throw new Error(`Unsupported HOTP digits value: ${effectiveDigits} (expected 6-8).`);
  }
  if (!ALLOWED_ALGORITHMS.has(effectiveAlgorithm)) {
    throw new Error(`Unsupported HOTP algorithm: ${effectiveAlgorithm}.`);
  }

  const key = decodeBase32(effectiveSecret);
  const code = computeHotp(key, effectiveCounter, effectiveDigits, effectiveAlgorithm);

  return {
    code,
    counter: effectiveCounter,
    digits: effectiveDigits,
    algorithm: effectiveAlgorithm,
    ...(issuer ? { issuer } : {}),
    ...(account ? { account } : {}),
  };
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
