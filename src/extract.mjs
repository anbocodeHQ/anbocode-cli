const OTP_KEYWORD_PATTERN =
  /(?:\b(?:code|otp|pin|passcode|verification|verify|verif|security|token|auth|login|sign[\s-]?in|one[\s-]?time|2fa|mfa|código|codigo|verificación|verificacion|claves?|codice|verifica|bestätigungscode|sicherheitscode|code\s+de\s+vérification|код|пароль|подтверждения)\b|验证码|动态码|校验码|安全码|確認コード|認証コード|인증번호|확인\s*코드|コード)/i;

const NEGATIVE_PREFIX_PATTERN =
  /(?:\b(?:order|invoice|inv|ref|reference|ticket|tracking|track|receipt|tx|txn|transaction|account|acct|case|booking|reservation|amount|total|price|paid|charged|payment|balance|usd|eur|gbp|jpy|cad|aud|rs|inr|ext|tel|phone|call)\b|订单号?|单号|运单号|账单|金额|消费|扣款|余额|付款|注文番号|領収書|주문번호|결제|заказ|счет|номер\s+заказа)\s*[:：#№]?\s*$/i;

const NEGATIVE_SUFFIX_PATTERN =
  /^\s*(?:min(?:utes?|s)?|sec(?:onds?|s)?|hours?|hrs?|days?|usd|eur|gbp|jpy|cad|aud|cny|rmb|inr|€|£|¥|\$|分钟|秒钟?|小时|天|元|円|원|руб)/i;

const CURRENCY_BEFORE_PATTERN = /[$€£¥₹]\s*$/;
const DATE_OR_TIME_CONTEXT = /\b\d{4}[-/.]\d{1,2}[-/.]\d{1,2}\b|\b\d{1,2}[:]\d{2}(?::\d{2})?\b|\b\d{1,2}[/.]\d{1,2}[/.]\d{2,4}\b/g;
const URL_PATTERN = /https?:\/\/\S+/gi;
const EMAIL_PATTERN = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
const PHONE_PATTERN = /\+\d[\d\s()-]{6,}\d/g;

const WEB_OTP_LINE_PATTERN = /^@([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)(?::\d{1,5})?\s+#([a-z0-9-]{3,16})(?:\s+.*)?$/i;
const STRICT_WEB_OTP_LINE = /^@([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)\s+#([a-z0-9-]{3,16})$/i;

function buildMaskedSpans(text) {
  const spans = [];
  for (const regex of [URL_PATTERN, EMAIL_PATTERN, PHONE_PATTERN, DATE_OR_TIME_CONTEXT]) {
    regex.lastIndex = 0;
    let m;
    while ((m = regex.exec(text)) !== null) {
      spans.push([m.index, m.index + m[0].length]);
    }
  }
  return spans;
}

function overlapsSpan(start, end, spans) {
  return spans.some(([s, e]) => start < e && end > s);
}

function normalizeDomain(domain) {
  if (!domain) return "";
  return String(domain)
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/\/.*$/, "")
    .replace(/^@/, "");
}

/**
 * Validate WICG WebOTP last non-empty line format (`@domain.com #123456`).
 */
export function validateWebOtp(text, expectedDomain = "") {
  const raw = String(text ?? "");
  const lines = raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  if (lines.length === 0) {
    return {
      present: false,
      valid: false,
      domain: null,
      code: null,
      domainMatch: null,
      issues: ["SMS text is empty."],
    };
  }

  const lastLine = lines[lines.length - 1];
  const anyWebOtpLineIndex = lines.findIndex((line) => /^@[^\s]+\s+#[^\s]+/.test(line));
  const strictMatch = lastLine.match(STRICT_WEB_OTP_LINE);
  const looseMatch = lastLine.match(WEB_OTP_LINE_PATTERN);
  const issues = [];

  if (!looseMatch) {
    if (anyWebOtpLineIndex >= 0 && anyWebOtpLineIndex !== lines.length - 1) {
      issues.push("WebOTP origin line (@domain #code) must be the final non-empty line of the SMS.");
      return {
        present: true,
        valid: false,
        domain: null,
        code: null,
        domainMatch: null,
        issues,
      };
    }
    return {
      present: false,
      valid: false,
      domain: null,
      code: null,
      domainMatch: null,
      issues: [],
    };
  }

  const domain = looseMatch[1].toLowerCase();
  const code = looseMatch[2];
  let valid = true;

  if (!strictMatch) {
    valid = false;
    issues.push("WebOTP line must contain only `@domain #code` without a port number or trailing text.");
  }

  if (code.length < 4 || code.length > 10) {
    issues.push(`WebOTP code length (${code.length}) is outside the recommended 4-10 character range.`);
  }

  let domainMatch = null;
  const target = normalizeDomain(expectedDomain);
  if (target) {
    domainMatch = domain === target;
    if (!domainMatch) {
      valid = false;
      issues.push(`WebOTP domain mismatch: expected "${target}", got "${domain}".`);
    }
  }

  return {
    present: true,
    valid,
    domain,
    code,
    domainMatch,
    issues,
  };
}

function keywordDistanceScore(text, start, end) {
  const before = text.slice(Math.max(0, start - 36), start);
  const after = text.slice(end, Math.min(text.length, end + 28));
  let boost = 0;

  if (OTP_KEYWORD_PATTERN.test(before)) {
    const match = before.match(new RegExp(OTP_KEYWORD_PATTERN.source, "gi"));
    if (match) {
      const last = before.lastIndexOf(match[match.length - 1]);
      const dist = before.length - (last + match[match.length - 1].length);
      boost = Math.max(boost, dist <= 12 ? 0.28 : 0.2);
    }
  }

  if (OTP_KEYWORD_PATTERN.test(after)) {
    boost = Math.max(boost, 0.14);
  }

  return boost;
}

function negativeContextPenalty(text, start, end, token) {
  const before = text.slice(Math.max(0, start - 20), start);
  const after = text.slice(end, Math.min(text.length, end + 16));
  let penalty = 0;

  if (CURRENCY_BEFORE_PATTERN.test(before)) penalty += 0.65;
  if (NEGATIVE_PREFIX_PATTERN.test(before)) penalty += 0.55;
  if (NEGATIVE_SUFFIX_PATTERN.test(after)) penalty += 0.5;
  if (/\d+\.\d{2}/.test(text.slice(Math.max(0, start - 3), Math.min(text.length, end + 3)))) {
    if (text[end] === "." || text[start - 1] === ".") penalty += 0.45;
  }

  // Penalize bare years 2020-2039 unless directly preceded by an OTP keyword
  if (/^20[23]\d$/.test(token) && !OTP_KEYWORD_PATTERN.test(before.slice(-18))) {
    penalty += 0.45;
  }

  return penalty;
}

/**
 * Extract verification codes (OTP) from SMS/email text with multi-language
 * keyword boosting and false-positive suppression.
 */
export function extractOtp(text, { expectedDomain } = {}) {
  const raw = String(text ?? "");
  const warnings = [];
  const webOtp = validateWebOtp(raw, expectedDomain);
  const maskedSpans = buildMaskedSpans(raw);
  const candidateMap = new Map();

  function addCandidate({ code, rawMatch, start, end, format, baseConfidence, reason }) {
    const clean = String(code).trim();
    if (!clean) return;
    if (format !== "webotp" && overlapsSpan(start, end, maskedSpans)) return;

    let score = baseConfidence;
    if (format !== "webotp") {
      score += keywordDistanceScore(raw, start, end);
      score -= negativeContextPenalty(raw, start, end, clean);
      if (clean.length === 6 && /^\d{6}$/.test(clean)) score += 0.08;
      else if (clean.length === 4 && /^\d{4}$/.test(clean)) score += 0.02;
    }

    const confidence = Number(Math.max(0, Math.min(0.99, score)).toFixed(2));
    const existing = candidateMap.get(clean);
    if (!existing || confidence > existing.confidence) {
      candidateMap.set(clean, {
        code: clean,
        rawMatch,
        format,
        confidence,
        index: start,
        reason,
      });
    }
  }

  // 1. WebOTP last line
  if (webOtp.present && webOtp.code) {
    const idx = raw.lastIndexOf(`#${webOtp.code}`);
    addCandidate({
      code: webOtp.code,
      rawMatch: `@${webOtp.domain || ""} #${webOtp.code}`.trim(),
      start: idx >= 0 ? idx : 0,
      end: idx >= 0 ? idx + webOtp.code.length + 1 : 0,
      format: "webotp",
      baseConfidence: webOtp.valid ? 0.99 : 0.9,
      reason: "webotp-line",
    });
    if (webOtp.issues.length > 0) warnings.push(...webOtp.issues);
  }

  // 2. Prefixed codes (e.g. G-849201, FB-12345, WA-123456)
  const prefixedRe = /\b([A-Z]{1,4})-(\d{4,8})\b/g;
  let m;
  while ((m = prefixedRe.exec(raw)) !== null) {
    addCandidate({
      code: m[0],
      rawMatch: m[0],
      start: m.index,
      end: m.index + m[0].length,
      format: "prefixed",
      baseConfidence: 0.78,
      reason: "prefixed-token",
    });
  }

  // 3. Grouped numeric codes (e.g. 123-456, 123 456, 1234 5678)
  const groupedRe = /(?<![A-Za-z0-9])(\d{3})[-\s](\d{3})(?![A-Za-z0-9])|(?<![A-Za-z0-9])(\d{4})[-\s](\d{4})(?![A-Za-z0-9])/g;
  while ((m = groupedRe.exec(raw)) !== null) {
    const normalized = (m[1] && m[2] ? m[1] + m[2] : m[3] + m[4]);
    addCandidate({
      code: normalized,
      rawMatch: m[0],
      start: m.index,
      end: m.index + m[0].length,
      format: "grouped",
      baseConfidence: 0.68,
      reason: "grouped-digits",
    });
  }

  // 4. Plain 4-8 digit numeric codes (skip decimals like 49.00, allow sentence-ending period like "482910.")
  const numericRe = /(?<![A-Za-z0-9])(?<!\d\.)\d{4,8}(?![A-Za-z0-9])(?!\.\d)/g;
  while ((m = numericRe.exec(raw)) !== null) {
    const beforeChar = m.index > 0 ? raw[m.index - 1] : "";
    const afterChar = raw[m.index + m[0].length] || "";
    if (beforeChar === "#" && webOtp.present && webOtp.code === m[0]) continue;
    // Skip part of hyphenated prefixed code (already captured as G-849201)
    if (beforeChar === "-" && m.index >= 2 && /[A-Z]/.test(raw[m.index - 2])) continue;
    // Skip grouped code halves
    if ((beforeChar === "-" || beforeChar === " ") && m.index >= 4 && /^\d{3,4}$/.test(raw.slice(Math.max(0, m.index - 5), m.index - 1))) {
      continue;
    }
    if ((afterChar === "-" || afterChar === " ") && /^\d{3,4}(?!\d)/.test(raw.slice(m.index + m[0].length + 1))) {
      continue;
    }

    addCandidate({
      code: m[0],
      rawMatch: m[0],
      start: m.index,
      end: m.index + m[0].length,
      format: "numeric",
      baseConfidence: 0.56,
      reason: "numeric-token",
    });
  }

  // 5. Contextual alphanumeric OTPs (5-8 chars containing both letter and digit)
  const alphaNumRe = /\b(?=[A-Z0-9]{5,8}\b)(?=[A-Z0-9]*[A-Z])(?=[A-Z0-9]*\d)[A-Z0-9]+\b/g;
  while ((m = alphaNumRe.exec(raw)) !== null) {
    const before = raw.slice(Math.max(0, m.index - 32), m.index);
    const after = raw.slice(m.index + m[0].length, Math.min(raw.length, m.index + m[0].length + 24));
    if (!OTP_KEYWORD_PATTERN.test(before) && !OTP_KEYWORD_PATTERN.test(after)) continue;
    addCandidate({
      code: m[0],
      rawMatch: m[0],
      start: m.index,
      end: m.index + m[0].length,
      format: "alphanumeric",
      baseConfidence: 0.62,
      reason: "alphanumeric-near-keyword",
    });
  }

  const candidates = [...candidateMap.values()]
    .filter((c) => c.confidence >= 0.35)
    .sort((a, b) => b.confidence - a.confidence || b.code.length - a.code.length || a.index - b.index);

  if (candidates.length === 0) {
    return {
      found: false,
      code: null,
      rawMatch: null,
      confidence: 0,
      format: null,
      webOtp,
      candidates: [],
      warnings,
    };
  }

  const best = candidates[0];
  if (candidates.length > 1 && best.confidence - candidates[1].confidence < 0.08) {
    warnings.push(`Multiple plausible OTP candidates found (${best.code}, ${candidates[1].code}); inspect candidates array.`);
  }

  return {
    found: true,
    code: best.code,
    rawMatch: best.rawMatch,
    confidence: best.confidence,
    format: best.format,
    webOtp,
    candidates,
    warnings,
  };
}
