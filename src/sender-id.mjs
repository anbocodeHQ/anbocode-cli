// Alphanumeric Sender ID regional compliance rules (47 markets, curated QA reference).
const SENDER_ID_RULES = {
  // Original 15 markets
  US: {
    status: "unsupported_fallback_numeric",
    note: "Alphanumeric Sender IDs are not supported; use a registered 10DLC, toll-free, or short code number.",
  },
  CA: {
    status: "unsupported_fallback_numeric",
    note: "Alphanumeric Sender IDs are not supported; use a registered toll-free or short code number.",
  },
  BR: {
    status: "unsupported_fallback_numeric",
    note: "Alphanumeric Sender IDs are rewritten to random short/long codes; use a local numeric sender.",
  },
  GB: {
    status: "supported",
    note: "Supported for transactional SMS. Pre-registration is recommended to prevent carrier filtering.",
  },
  DE: {
    status: "supported",
    note: "Supported across major carriers with no mandatory pre-registration for standard testing.",
  },
  FR: {
    status: "preRegistrationRequired",
    note: "Alphanumeric Sender IDs require sender registration and are restricted during quiet hours for promotional traffic.",
  },
  ES: {
    status: "supported",
    note: "Supported on major carriers; brand registration recommended for high-volume delivery.",
  },
  NL: {
    status: "supported",
    note: "Supported for transactional and OTP traffic.",
  },
  SG: {
    status: "preRegistrationRequired",
    note: "Must be registered with the national SMS Sender ID Registry (SSIR) or messages will be labeled Likely-SCAM.",
  },
  AU: {
    status: "preRegistrationRequired",
    note: "Pre-registration is strongly enforced by major carriers to prevent spoofing and blocks.",
  },
  JP: {
    status: "supported",
    note: "Supported on select routes; some carriers may rewrite dynamic sender IDs to numeric codes.",
  },
  IN: {
    status: "preRegistrationRequired",
    note: "Strict DLT entity, header, and template registration is required before sending.",
  },
  MX: {
    status: "unsupported_fallback_numeric",
    note: "Most carriers overwrite alphanumeric Sender IDs with shared numeric short codes.",
  },
  AE: {
    status: "preRegistrationRequired",
    note: "Advance Sender ID registration with local operators is mandatory.",
  },
  SA: {
    status: "preRegistrationRequired",
    note: "Advance Sender ID registration and local compliance approval are mandatory.",
  },
  // Europe (16)
  IT: {
    status: "supported",
    note: "Supported; AGCOM alias registration is recommended for enterprise transactional delivery.",
  },
  CH: {
    status: "supported",
    note: "Supported across major carriers for transactional and OTP traffic.",
  },
  AT: {
    status: "supported",
    note: "Supported across Austrian mobile networks with no mandatory pre-registration.",
  },
  SE: {
    status: "supported",
    note: "Supported on major carriers; register branded headers for spoofing protection.",
  },
  NO: {
    status: "supported",
    note: "Supported for OTP and transactional traffic; brand whitelist recommended.",
  },
  DK: {
    status: "supported",
    note: "Supported across Danish operators for transactional SMS.",
  },
  FI: {
    status: "supported",
    note: "Supported; Traficom Sender ID protection is available for brands.",
  },
  IE: {
    status: "supported",
    note: "Supported; ComReg sender ID registry applies to protect brand names.",
  },
  PT: {
    status: "supported",
    note: "Supported on major carriers for transactional and verification traffic.",
  },
  BE: {
    status: "unsupported_fallback_numeric",
    note: "Alphanumeric Sender IDs are generally blocked or rewritten to random numeric codes; use a local numeric sender.",
  },
  PL: {
    status: "preRegistrationRequired",
    note: "Pre-registration with operators is required to prevent blocking under anti-smishing filters.",
  },
  CZ: {
    status: "preRegistrationRequired",
    note: "Dynamic alphanumeric Sender IDs are frequently blocked unless registered with local carriers.",
  },
  RO: {
    status: "preRegistrationRequired",
    note: "Carrier sender registration is required for reliable brand display and delivery.",
  },
  GR: {
    status: "supported",
    note: "Supported for transactional SMS across major Greek networks.",
  },
  TR: {
    status: "preRegistrationRequired",
    note: "IYS consent and operator sender ID registration with local business docs are mandatory.",
  },
  UA: {
    status: "preRegistrationRequired",
    note: "Pre-registration with Ukrainian mobile operators is mandatory for branded headers.",
  },
  // Asia-Pacific (9)
  KR: {
    status: "preRegistrationRequired",
    note: "KISA sender number/ID registration is mandatory; international routes may prepend warning tags.",
  },
  HK: {
    status: "preRegistrationRequired",
    note: "OFCA Registered SMS Sender ID Scheme requires '#' prefix registration for verified senders.",
  },
  TW: {
    status: "unsupported_fallback_numeric",
    note: "Carriers overwrite alphanumeric Sender IDs with local numeric short/long codes.",
  },
  MY: {
    status: "unsupported_fallback_numeric",
    note: "MCMC rules restrict unregistered alphanumeric headers and URLs; use registered numeric routes.",
  },
  ID: {
    status: "preRegistrationRequired",
    note: "Mandatory carrier Sender ID registration with business entity documentation.",
  },
  TH: {
    status: "preRegistrationRequired",
    note: "NBTC Sender ID whitelist registration is required before sending branded traffic.",
  },
  PH: {
    status: "preRegistrationRequired",
    note: "NTC and operator pre-registration required; unregistered links/headers are filtered.",
  },
  VN: {
    status: "preRegistrationRequired",
    note: "Mandatory Brandname registration with local carriers prior to OTP/transactional delivery.",
  },
  NZ: {
    status: "unsupported_fallback_numeric",
    note: "Alphanumeric Sender IDs are rewritten to numeric short codes unless a dedicated short code is provisioned.",
  },
  // Americas, Middle East & Africa (7)
  CO: {
    status: "unsupported_fallback_numeric",
    note: "Alphanumeric Sender IDs are overwritten with local short/long codes.",
  },
  CL: {
    status: "unsupported_fallback_numeric",
    note: "Carriers rewrite alphanumeric Sender IDs to numeric senders.",
  },
  AR: {
    status: "unsupported_fallback_numeric",
    note: "Alphanumeric Sender IDs are not preserved; use local numeric long/short codes.",
  },
  ZA: {
    status: "unsupported_fallback_numeric",
    note: "Alphanumeric Sender IDs are overwritten with random numeric senders.",
  },
  NG: {
    status: "preRegistrationRequired",
    note: "NCC/operator sender ID pre-registration is required (DND rules apply).",
  },
  EG: {
    status: "preRegistrationRequired",
    note: "NTRA and operator Sender ID registration is mandatory for international SMS.",
  },
  IL: {
    status: "supported",
    note: "Supported for transactional SMS across major carriers.",
  },
};

const DEFAULT_COUNTRIES = ["US", "GB", "DE", "SG", "AU", "JP"];

/**
 * Audit an SMS Alphanumeric Sender ID against GSM/ITU formatting rules
 * and return a per-country delivery compliance matrix across up to 47 markets.
 */
export function auditSenderId(senderId, { countries = DEFAULT_COUNTRIES } = {}) {
  const raw = String(senderId ?? "");
  const trimmed = raw.trim();
  const issues = [];
  const warnings = [];

  if (!trimmed) {
    return {
      senderId: raw,
      valid: false,
      length: 0,
      kind: "empty",
      issues: ["Sender ID is empty."],
      warnings: [],
      matrix: [],
      summary: { total: 0, supported: 0, preRegistrationRequired: 0, unsupportedFallbackNumeric: 0, other: 0 },
    };
  }

  if (raw !== trimmed) {
    warnings.push("Sender ID has leading or trailing whitespace that carriers may strip or reject.");
  }

  const allDigits = /^\d+$/.test(trimmed);
  const kind = allDigits ? "numeric" : "alphanumeric";

  if (kind === "alphanumeric") {
    if (trimmed.length > 11) {
      issues.push(`Alphanumeric Sender ID exceeds the GSM maximum of 11 characters (got ${trimmed.length}).`);
    }
    if (!/[A-Za-z]/.test(trimmed)) {
      issues.push("Alphanumeric Sender ID must contain at least one ASCII letter (A-Z / a-z).");
    }
    if (/[^A-Za-z0-9 _-]/.test(trimmed)) {
      issues.push("Alphanumeric Sender ID contains unsupported characters (allowed: A-Z, a-z, 0-9, space, '_', '-').");
    } else if (/[-_]/.test(trimmed)) {
      warnings.push("Some mobile carriers strip hyphens or underscores from alphanumeric Sender IDs.");
    }
  } else {
    warnings.push("All-numeric Sender ID is treated as a short/long code rather than an alphanumeric brand header.");
    if (trimmed.length < 3 || trimmed.length > 15) {
      issues.push(`Numeric Sender ID length should be 3-15 digits (got ${trimmed.length}).`);
    }
  }

  let list;
  if (typeof countries === "string" && countries.trim().toLowerCase() === "all") {
    list = Object.keys(SENDER_ID_RULES);
  } else if (Array.isArray(countries) && countries.length === 1 && String(countries[0]).trim().toLowerCase() === "all") {
    list = Object.keys(SENDER_ID_RULES);
  } else {
    list = (Array.isArray(countries) && countries.length > 0 ? countries : DEFAULT_COUNTRIES)
      .flatMap((c) => String(c).split(","))
      .map((c) => c.trim().toUpperCase())
      .filter(Boolean);
    if (list.includes("ALL")) {
      list = Object.keys(SENDER_ID_RULES);
    }
  }

  const uniqueList = [...new Set(list)];
  const matrix = uniqueList.map((country) => {
    const rule = SENDER_ID_RULES[country];
    if (kind === "numeric") {
      return {
        country,
        status: "numeric_sender",
        note: "Numeric sender used (short/long code rules apply in this destination).",
      };
    }
    if (!rule) {
      return {
        country,
        status: "unknown",
        note: "No curated rule on file; verify carrier registration requirements before launch.",
      };
    }
    return {
      country,
      status: rule.status,
      note: rule.note,
    };
  });

  const summary = {
    total: matrix.length,
    supported: matrix.filter((m) => m.status === "supported").length,
    preRegistrationRequired: matrix.filter((m) => m.status === "preRegistrationRequired").length,
    unsupportedFallbackNumeric: matrix.filter((m) => m.status === "unsupported_fallback_numeric").length,
    other: matrix.filter((m) => !["supported", "preRegistrationRequired", "unsupported_fallback_numeric"].includes(m.status)).length,
  };

  return {
    senderId: trimmed,
    valid: issues.length === 0,
    length: trimmed.length,
    kind,
    issues,
    warnings,
    matrix,
    summary,
  };
}

export const SUPPORTED_SENDER_ID_COUNTRIES = Object.keys(SENDER_ID_RULES);
