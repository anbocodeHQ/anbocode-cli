// Compact ITU-T E.164 calling code table with national significant number (NSN) bounds.
const CALLING_CODES = [
  { cc: "1", iso: "US", min: 10, max: 10 },
  { cc: "7", iso: "RU", min: 10, max: 10 },
  { cc: "20", iso: "EG", min: 9, max: 10 },
  { cc: "27", iso: "ZA", min: 9, max: 9 },
  { cc: "30", iso: "GR", min: 10, max: 10 },
  { cc: "31", iso: "NL", min: 9, max: 9 },
  { cc: "32", iso: "BE", min: 8, max: 9 },
  { cc: "33", iso: "FR", min: 9, max: 9 },
  { cc: "34", iso: "ES", min: 9, max: 9 },
  { cc: "36", iso: "HU", min: 8, max: 9 },
  { cc: "39", iso: "IT", min: 6, max: 11 },
  { cc: "40", iso: "RO", min: 9, max: 9 },
  { cc: "41", iso: "CH", min: 9, max: 9 },
  { cc: "43", iso: "AT", min: 4, max: 13 },
  { cc: "44", iso: "GB", min: 9, max: 10 },
  { cc: "45", iso: "DK", min: 8, max: 8 },
  { cc: "46", iso: "SE", min: 7, max: 13 },
  { cc: "47", iso: "NO", min: 8, max: 8 },
  { cc: "48", iso: "PL", min: 9, max: 9 },
  { cc: "49", iso: "DE", min: 6, max: 13 },
  { cc: "51", iso: "PE", min: 8, max: 9 },
  { cc: "52", iso: "MX", min: 10, max: 10 },
  { cc: "53", iso: "CU", min: 8, max: 8 },
  { cc: "54", iso: "AR", min: 10, max: 11 },
  { cc: "55", iso: "BR", min: 10, max: 11 },
  { cc: "56", iso: "CL", min: 8, max: 9 },
  { cc: "57", iso: "CO", min: 10, max: 10 },
  { cc: "58", iso: "VE", min: 10, max: 10 },
  { cc: "60", iso: "MY", min: 7, max: 10 },
  { cc: "61", iso: "AU", min: 9, max: 9 },
  { cc: "62", iso: "ID", min: 8, max: 12 },
  { cc: "63", iso: "PH", min: 10, max: 10 },
  { cc: "64", iso: "NZ", min: 8, max: 10 },
  { cc: "65", iso: "SG", min: 8, max: 8 },
  { cc: "66", iso: "TH", min: 8, max: 9 },
  { cc: "81", iso: "JP", min: 9, max: 10 },
  { cc: "82", iso: "KR", min: 8, max: 11 },
  { cc: "84", iso: "VN", min: 9, max: 10 },
  { cc: "86", iso: "CN", min: 11, max: 11 },
  { cc: "90", iso: "TR", min: 10, max: 10 },
  { cc: "91", iso: "IN", min: 10, max: 10 },
  { cc: "92", iso: "PK", min: 9, max: 10 },
  { cc: "93", iso: "AF", min: 9, max: 9 },
  { cc: "94", iso: "LK", min: 9, max: 9 },
  { cc: "95", iso: "MM", min: 7, max: 10 },
  { cc: "98", iso: "IR", min: 10, max: 10 },
  { cc: "212", iso: "MA", min: 9, max: 9 },
  { cc: "213", iso: "DZ", min: 9, max: 9 },
  { cc: "216", iso: "TN", min: 8, max: 8 },
  { cc: "234", iso: "NG", min: 7, max: 10 },
  { cc: "254", iso: "KE", min: 9, max: 9 },
  { cc: "351", iso: "PT", min: 9, max: 9 },
  { cc: "352", iso: "LU", min: 4, max: 11 },
  { cc: "353", iso: "IE", min: 7, max: 10 },
  { cc: "354", iso: "IS", min: 7, max: 9 },
  { cc: "358", iso: "FI", min: 5, max: 12 },
  { cc: "359", iso: "BG", min: 7, max: 9 },
  { cc: "370", iso: "LT", min: 8, max: 8 },
  { cc: "371", iso: "LV", min: 8, max: 8 },
  { cc: "372", iso: "EE", min: 7, max: 8 },
  { cc: "380", iso: "UA", min: 9, max: 9 },
  { cc: "420", iso: "CZ", min: 9, max: 9 },
  { cc: "421", iso: "SK", min: 9, max: 9 },
  { cc: "852", iso: "HK", min: 8, max: 8 },
  { cc: "853", iso: "MO", min: 8, max: 8 },
  { cc: "855", iso: "KH", min: 8, max: 9 },
  { cc: "880", iso: "BD", min: 10, max: 10 },
  { cc: "886", iso: "TW", min: 8, max: 9 },
  { cc: "966", iso: "SA", min: 9, max: 9 },
  { cc: "971", iso: "AE", min: 8, max: 9 },
  { cc: "972", iso: "IL", min: 8, max: 9 },
  { cc: "974", iso: "QA", min: 8, max: 8 },
  { cc: "994", iso: "AZ", min: 9, max: 9 },
  { cc: "995", iso: "GE", min: 9, max: 9 },
  { cc: "998", iso: "UZ", min: 9, max: 9 },
];

const BY_ISO = new Map(CALLING_CODES.map((entry) => [entry.iso, entry]));
BY_ISO.set("CA", { cc: "1", iso: "CA", min: 10, max: 10 });
BY_ISO.set("KZ", { cc: "7", iso: "KZ", min: 10, max: 10 });

const BY_CC_DESC = [...CALLING_CODES].sort((a, b) => b.cc.length - a.cc.length);

function maskDigits(callingCode, nationalNumber) {
  if (nationalNumber.length <= 4) return `+${callingCode}${"*".repeat(nationalNumber.length)}`;
  const prefix = nationalNumber.slice(0, 2);
  const suffix = nationalNumber.slice(-2);
  const stars = "*".repeat(Math.max(2, nationalNumber.length - 4));
  return `+${callingCode}${prefix}${stars}${suffix}`;
}

/**
 * Parse, normalize, and validate a phone number against ITU-T E.164 rules.
 */
export function parsePhone(input, defaultCountry = "") {
  const raw = String(input ?? "").trim();
  const issues = [];

  if (!raw) {
    return {
      valid: false,
      input: raw,
      e164: null,
      countryCode: null,
      callingCode: null,
      nationalNumber: null,
      masked: null,
      issues: ["Phone number is empty."],
    };
  }

  let cleaned = raw.replace(/[\s().-]+/g, "");
  if (cleaned.startsWith("00")) {
    cleaned = `+${cleaned.slice(2)}`;
  }

  if (!/^\+?\d+$/.test(cleaned)) {
    return {
      valid: false,
      input: raw,
      e164: null,
      countryCode: null,
      callingCode: null,
      nationalNumber: null,
      masked: null,
      issues: ["Phone number contains invalid characters."],
    };
  }

  let digits = "";
  let matched = null;
  const isoHint = String(defaultCountry || "").trim().toUpperCase();

  if (cleaned.startsWith("+")) {
    digits = cleaned.slice(1);
    if (digits.startsWith("0")) {
      issues.push("E.164 calling code cannot start with 0.");
    }
    matched = BY_CC_DESC.find((entry) => digits.startsWith(entry.cc)) || null;
  } else if (isoHint && BY_ISO.has(isoHint)) {
    const hintEntry = BY_ISO.get(isoHint);
    const localDigits = cleaned.replace(/^0+/, "");
    if (cleaned.startsWith(hintEntry.cc) && cleaned.length >= hintEntry.cc.length + hintEntry.min && cleaned.length <= hintEntry.cc.length + hintEntry.max) {
      digits = cleaned;
    } else {
      digits = `${hintEntry.cc}${localDigits}`;
    }
    matched = hintEntry;
  } else {
    digits = cleaned;
    issues.push("Missing '+' country code prefix (pass --country <ISO> for local numbers).");
    matched = BY_CC_DESC.find((entry) => digits.startsWith(entry.cc)) || null;
  }

  if (digits.length < 7 || digits.length > 15) {
    issues.push(`E.164 digit length must be 7-15 digits (got ${digits.length}).`);
  }

  let callingCode = null;
  let countryCode = null;
  let nationalNumber = null;

  if (matched) {
    callingCode = matched.cc;
    countryCode = matched.iso;
    nationalNumber = digits.slice(matched.cc.length);
    if (nationalNumber.length < matched.min || nationalNumber.length > matched.max) {
      issues.push(
        `National number length for ${countryCode} (+${callingCode}) should be ${matched.min}-${matched.max} digits (got ${nationalNumber.length}).`
      );
    }
  } else if (digits.length >= 7 && digits.length <= 15) {
    nationalNumber = digits;
  }

  const valid = issues.length === 0;
  const e164 = digits.length >= 7 && digits.length <= 15 && !digits.startsWith("0") ? `+${digits}` : null;
  const masked = callingCode && nationalNumber ? maskDigits(callingCode, nationalNumber) : null;

  return {
    valid,
    input: raw,
    e164,
    countryCode,
    callingCode,
    nationalNumber,
    masked,
    issues,
  };
}
