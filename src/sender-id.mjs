// Alphanumeric Sender ID regional compliance rules (curated QA reference).
const SENDER_ID_RULES = {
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
};

const DEFAULT_COUNTRIES = ["US", "GB", "DE", "SG", "AU", "JP"];

/**
 * Audit an SMS Alphanumeric Sender ID against GSM/ITU formatting rules
 * and return a per-country delivery compliance matrix.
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

  const list = (Array.isArray(countries) && countries.length > 0 ? countries : DEFAULT_COUNTRIES)
    .map((c) => String(c).trim().toUpperCase())
    .filter(Boolean);

  const matrix = list.map((country) => {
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

  return {
    senderId: trimmed,
    valid: issues.length === 0,
    length: trimmed.length,
    kind,
    issues,
    warnings,
    matrix,
  };
}

export const SUPPORTED_SENDER_ID_COUNTRIES = Object.keys(SENDER_ID_RULES);
