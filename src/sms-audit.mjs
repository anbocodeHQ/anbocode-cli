import { extractOtp, validateWebOtp } from "./extract.mjs";

// GSM 03.38 basic character set (1 septet each)
const GSM_BASIC_CHARS = new Set(
  "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà"
);

// GSM 03.38 extension table (2 septets each: ESC + code)
const GSM_EXT_CHARS = new Set(["\f", "^", "{", "}", "\\", "[", "~", "]", "|", "€"]);

const SMART_REPLACEMENTS = new Map([
  ["\u201C", '"'], // “
  ["\u201D", '"'], // ”
  ["\u201E", '"'], // „
  ["\u201F", '"'], // ‟
  ["\u2018", "'"], // ‘
  ["\u2019", "'"], // ’
  ["\u201A", "'"], // ‚
  ["\u201B", "'"], // ‛
  ["\u2014", "-"], // —
  ["\u2013", "-"], // –
  ["\u2212", "-"], // −
  ["\u2026", "..."], // …
  ["\u00A0", " "], // NBSP
  ["\u2002", " "],
  ["\u2003", " "],
  ["\u2007", " "],
  ["\u202F", " "],
  ["\u200B", ""], // Zero-width space
  ["\u200C", ""],
  ["\u200D", ""],
  ["\uFEFF", ""], // BOM
]);

function suggestAsciiReplacement(char) {
  if (SMART_REPLACEMENTS.has(char)) return SMART_REPLACEMENTS.get(char);
  const cp = char.codePointAt(0);
  // Full-width ASCII variants (！..～ -> !..~)
  if (cp >= 0xff01 && cp <= 0xff5e) {
    return String.fromCharCode(cp - 0xfee0);
  }
  if (cp === 0x3000) return " "; // Full-width space
  return null;
}

function measureSegments(text) {
  let septets = 0;
  let isGsm = true;
  const nonGsmChars = [];
  const normalizedChars = [];

  for (let i = 0; i < text.length; ) {
    const cp = text.codePointAt(i);
    const char = String.fromCodePoint(cp);
    const charLen = char.length;

    if (GSM_BASIC_CHARS.has(char)) {
      septets += 1;
      normalizedChars.push(char);
    } else if (GSM_EXT_CHARS.has(char)) {
      septets += 2;
      normalizedChars.push(char);
    } else {
      isGsm = false;
      const suggestion = suggestAsciiReplacement(char);
      nonGsmChars.push({
        char,
        index: i,
        codePoint: `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`,
        replacement: suggestion,
      });
      normalizedChars.push(suggestion !== null ? suggestion : char);
    }

    i += charLen;
  }

  const units = isGsm ? septets : text.length;
  const singleLimit = isGsm ? 160 : 70;
  const concatLimit = isGsm ? 153 : 67;
  const segments = units === 0 ? 0 : units <= singleLimit ? 1 : Math.ceil(units / concatLimit);
  const maxPerSegment = segments <= 1 ? singleLimit : concatLimit;
  const capacity = segments === 0 ? singleLimit : segments === 1 ? singleLimit : segments * concatLimit;
  const remainingInLastSegment = capacity - units;

  return {
    encoding: isGsm ? "GSM-7" : "UCS-2",
    units,
    segments,
    maxPerSegment,
    remainingInLastSegment,
    nonGsmChars,
    normalizedText: normalizedChars.join(""),
  };
}

/**
 * Audit SMS template encoding (GSM-7 vs UCS-2), segment count, hidden Unicode
 * characters that inflate billing, plus OTP extraction and WebOTP validation.
 */
export function auditSmsText(text, { expectedDomain } = {}) {
  const raw = String(text ?? "");
  const primary = measureSegments(raw);
  const hasReplacements =
    !primary.encoding.startsWith("GSM") &&
    primary.nonGsmChars.length > 0 &&
    primary.normalizedText !== raw;

  let normalizedPreview = null;
  let normalizedEncoding = null;
  let normalizedSegments = null;
  let segmentsSavedIfNormalized = 0;

  if (hasReplacements) {
    const after = measureSegments(primary.normalizedText);
    normalizedPreview = primary.normalizedText;
    normalizedEncoding = after.encoding;
    normalizedSegments = after.segments;
    segmentsSavedIfNormalized = Math.max(0, primary.segments - after.segments);
  }

  const warnings = [];
  if (primary.encoding === "UCS-2") {
    const replaceableCount = primary.nonGsmChars.filter((c) => c.replacement !== null).length;
    if (replaceableCount > 0 && normalizedEncoding === "GSM-7") {
      warnings.push(
        `${replaceableCount} hidden/smart non-GSM character(s) forced UCS-2 encoding (${primary.segments} segment(s) vs ${normalizedSegments} in GSM-7).`
      );
    } else {
      warnings.push("Message contains non-GSM characters and uses UCS-2 encoding (70/67 UTF-16 units per segment).");
    }
  }
  if (primary.segments > 1) {
    warnings.push(`Message spans ${primary.segments} SMS segments.`);
  }

  const webOtp = validateWebOtp(raw, expectedDomain);
  const otp = extractOtp(raw, { expectedDomain });

  return {
    lengthChars: [...raw].length,
    encoding: primary.encoding,
    units: primary.units,
    segments: primary.segments,
    maxPerSegment: primary.maxPerSegment,
    remainingInLastSegment: primary.remainingInLastSegment,
    nonGsmChars: primary.nonGsmChars,
    normalizedPreview,
    normalizedEncoding,
    normalizedSegments,
    segmentsSavedIfNormalized,
    warnings,
    webOtp,
    otp,
  };
}

/**
 * Evaluate CI/CD policy gates against an SMS audit result.
 */
export function evaluateSmsGate(
  auditResult,
  { maxSegments, requireGsm7 = false, requireWebOtp, minConfidence } = {}
) {
  const violations = [];

  if (maxSegments !== undefined && maxSegments !== null && Number.isFinite(Number(maxSegments))) {
    const limit = Number(maxSegments);
    if (auditResult.segments > limit) {
      violations.push(`Segment count ${auditResult.segments} exceeds --max-segments ${limit}.`);
    }
  }

  if (requireGsm7 && auditResult.encoding !== "GSM-7") {
    violations.push(
      `Encoding is ${auditResult.encoding} (expected GSM-7; ${auditResult.nonGsmChars.length} non-GSM char(s) found).`
    );
  }

  if (requireWebOtp) {
    const expected = typeof requireWebOtp === "string" && requireWebOtp !== "true" ? requireWebOtp : "";
    if (!auditResult.webOtp?.present) {
      violations.push("Missing required WICG WebOTP line (@domain #code).");
    } else if (!auditResult.webOtp.valid) {
      violations.push(`Invalid WebOTP line: ${(auditResult.webOtp.issues || []).join(" ")}`);
    } else if (expected && auditResult.webOtp.domain !== expected.toLowerCase().replace(/^@/, "")) {
      violations.push(`WebOTP domain mismatch: expected "${expected}", got "${auditResult.webOtp.domain}".`);
    }
  }

  if (minConfidence !== undefined && minConfidence !== null && Number.isFinite(Number(minConfidence))) {
    const floor = Number(minConfidence);
    const actual = auditResult.otp?.found ? auditResult.otp.confidence : 0;
    if (actual < floor) {
      violations.push(`OTP extraction confidence ${actual} is below --min-confidence ${floor}.`);
    }
  }

  return {
    passed: violations.length === 0,
    violations,
  };
}

/**
 * Batch-audit multiple SMS templates with optional CI policy gates.
 */
export function auditSmsBatch(items, gateOptions = {}) {
  const list = Array.isArray(items) ? items : [];
  const results = list.map((item, idx) => {
    const id = item?.id ?? `template-${idx + 1}`;
    const text = typeof item === "string" ? item : String(item?.text ?? "");
    const expectedDomain =
      typeof item === "object" && item?.expectedDomain
        ? item.expectedDomain
        : typeof gateOptions.requireWebOtp === "string"
        ? gateOptions.requireWebOtp
        : undefined;
    const audit = auditSmsText(text, { expectedDomain });
    const gate = evaluateSmsGate(audit, gateOptions);
    return { id, text, audit, gate };
  });

  const passed = results.filter((r) => r.gate.passed).length;
  const failed = results.length - passed;
  const totalSegments = results.reduce((sum, r) => sum + r.audit.segments, 0);
  const totalSegmentsSaved = results.reduce((sum, r) => sum + r.audit.segmentsSavedIfNormalized, 0);

  return {
    total: results.length,
    passed,
    failed,
    totalSegments,
    totalSegmentsSaved,
    results,
  };
}

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function renderSingleCard(id, text, audit, gate) {
  const statusColor = gate ? (gate.passed ? "#059669" : "#DC2626") : audit.encoding === "GSM-7" ? "#059669" : "#D97706";
  const statusLabel = gate ? (gate.passed ? "PASS" : "FAIL") : audit.encoding;
  const pct = audit.maxPerSegment > 0 ? Math.min(100, Math.round(((audit.units % audit.maxPerSegment || audit.units) / audit.maxPerSegment) * 100)) : 0;

  const nonGsmBadges = audit.nonGsmChars
    .map(
      (c) =>
        `<span class="chip">${escapeHtml(c.char === "\u00A0" ? "NBSP" : c.char)} <small>${escapeHtml(c.codePoint)}${c.replacement !== null ? ` &rarr; ${escapeHtml(JSON.stringify(c.replacement))}` : ""}</small></span>`
    )
    .join(" ");

  const violationsHtml =
    gate && gate.violations.length > 0
      ? `<div class="violations">${gate.violations.map((v) => `<div>&bull; ${escapeHtml(v)}</div>`).join("")}</div>`
      : "";

  const normalizedHtml =
    audit.normalizedPreview && audit.segmentsSavedIfNormalized > 0
      ? `<div class="box"><strong>Normalized Preview (${escapeHtml(audit.normalizedEncoding)}, ${audit.normalizedSegments} seg &mdash; saves ${audit.segmentsSavedIfNormalized} seg):</strong><pre>${escapeHtml(audit.normalizedPreview)}</pre></div>`
      : "";

  return `<section class="card">
    <div class="card-head">
      <h2>${escapeHtml(id)}</h2>
      <span class="badge" style="background:${statusColor}18;color:${statusColor};border:1px solid ${statusColor}44">${escapeHtml(statusLabel)}</span>
    </div>
    <pre class="sms-text">${escapeHtml(text)}</pre>
    <div class="metrics">
      <div><span>Encoding</span><strong>${escapeHtml(audit.encoding)}</strong></div>
      <div><span>Segments</span><strong>${audit.segments}</strong></div>
      <div><span>Units</span><strong>${audit.units} / ${audit.maxPerSegment}</strong></div>
      <div><span>Extracted OTP</span><strong>${escapeHtml(audit.otp?.found ? `${audit.otp.code} (${audit.otp.confidence})` : "None")}</strong></div>
      <div><span>WebOTP</span><strong>${audit.webOtp?.present ? (audit.webOtp.valid ? "Valid" : "Invalid") : "Absent"}</strong></div>
    </div>
    <div class="bar"><div class="bar-fill" style="width:${pct}%;background:${statusColor}"></div></div>
    ${nonGsmBadges ? `<div class="chips"><strong>Non-GSM Characters:</strong> ${nonGsmBadges}</div>` : ""}
    ${normalizedHtml}
    ${violationsHtml}
  </section>`;
}

/**
 * Render a zero-CDN, flat light-mode standalone HTML QA report for a single or batch audit.
 */
export function renderSmsAuditHtml(auditOrBatch, { title = "AnBoCode SMS & OTP QA Report", text = "", gate = null } = {}) {
  const isBatch = Array.isArray(auditOrBatch?.results);
  const summaryHtml = isBatch
    ? `<div class="summary">
        <div><span>Templates</span><strong>${auditOrBatch.total}</strong></div>
        <div><span>Passed</span><strong style="color:#059669">${auditOrBatch.passed}</strong></div>
        <div><span>Failed</span><strong style="color:${auditOrBatch.failed > 0 ? "#DC2626" : "#0F172A"}">${auditOrBatch.failed}</strong></div>
        <div><span>Total Segments</span><strong>${auditOrBatch.totalSegments}</strong></div>
        <div><span>Potential Savings</span><strong style="color:#0958D9">${auditOrBatch.totalSegmentsSaved} seg</strong></div>
      </div>`
    : "";

  const bodyHtml = isBatch
    ? auditOrBatch.results.map((r) => renderSingleCard(r.id, r.text, r.audit, r.gate)).join("\n")
    : renderSingleCard("SMS Template Audit", text, auditOrBatch, gate);

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>${escapeHtml(title)}</title>
  <style>
    *{box-sizing:border-box}
    body{margin:0;padding:32px 20px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#F8FAFC;color:#0F172A;line-height:1.5}
    .wrap{max-width:920px;margin:0 auto}
    header{display:flex;justify-content:space-between;align-items:baseline;margin-bottom:20px;border-bottom:1px solid #E2E8F0;padding-bottom:14px}
    header h1{font-size:22px;margin:0;font-weight:700;color:#0F172A}
    header a{color:#0958D9;text-decoration:none;font-size:13px;font-weight:600}
    .summary,.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px;margin:16px 0}
    .summary div,.metrics div{background:#FFFFFF;border:1px solid #E2E8F0;border-radius:10px;padding:12px}
    .summary span,.metrics span{display:block;font-size:11px;text-transform:uppercase;letter-spacing:.04em;color:#64748B;margin-bottom:4px}
    .summary strong,.metrics strong{font-size:17px;color:#0F172A}
    .card{background:#FFFFFF;border:1px solid #E2E8F0;border-radius:12px;padding:20px;margin-bottom:16px}
    .card-head{display:flex;justify-content:space-between;align-items:center;margin-bottom:12px}
    .card-head h2{margin:0;font-size:16px}
    .badge{font-size:12px;font-weight:700;padding:3px 10px;border-radius:999px}
    pre{margin:0;background:#F1F5F9;border:1px solid #E2E8F0;border-radius:8px;padding:12px;white-space:pre-wrap;word-break:break-word;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:13px}
    .bar{height:6px;background:#E2E8F0;border-radius:999px;overflow:hidden;margin:10px 0 14px}
    .bar-fill{height:100%;border-radius:999px}
    .chips{font-size:13px;margin:10px 0;display:flex;flex-wrap:wrap;gap:6px;align-items:center}
    .chip{background:#FEF3C7;color:#92400E;border:1px solid #FDE68A;padding:2px 8px;border-radius:6px;font-family:ui-monospace,monospace;font-size:12px}
    .box{margin-top:12px;font-size:13px;color:#334155}
    .box pre{margin-top:6px;background:#EFF6FF;border-color:#BFDBFE}
    .violations{margin-top:12px;background:#FEF2F2;border:1px solid #FECACA;color:#991B1B;border-radius:8px;padding:10px 12px;font-size:13px}
    footer{text-align:center;color:#64748B;font-size:12px;margin-top:28px}
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <h1>${escapeHtml(title)}</h1>
      <a href="https://www.anbocode.com/">anbocode.com</a>
    </header>
    ${summaryHtml}
    ${bodyHtml}
    <footer>Generated offline by anbocode-cli v0.2.0 &middot; ${new Date().toISOString()}</footer>
  </div>
</body>
</html>`;
}
