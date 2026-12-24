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
