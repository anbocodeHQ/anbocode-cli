import { extractOtp } from "./extract.mjs";

const NOISE_LINK_RE = /(?:unsubscribe|opt[-_]?out|preferences|privacy|terms|legal|support@|mailto:)/i;
const STATIC_ASSET_RE = /\.(?:png|jpe?g|gif|svg|webp|ico|css|js|woff2?|ttf|eot)(?:\?|$)/i;
const MAGIC_PATH_RE = /(?:verify|confirm|activate|magic|token=|code=|otp=|auth|login|sign[-_]?in|callback|reset|invite)/i;
const MAGIC_TEXT_RE = /(?:verify|confirm|activate|sign\s*in|log\s*in|open\s*app|continue|accept|验证|确认|激活|登录|繼續)/i;

function decodeHtmlEntities(str) {
  return String(str ?? "")
    .replaceAll("&amp;", "&")
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&quot;", '"')
    .replaceAll("&#39;", "'")
    .replaceAll("&nbsp;", " ")
    .replace(/&#(\d+);/g, (_, dec) => String.fromCodePoint(Number(dec)))
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => String.fromCodePoint(parseInt(hex, 16)));
}

function decodeQuotedPrintable(input) {
  const unfolded = String(input ?? "").replace(/=\r?\n/g, "");
  const bytes = [];
  for (let i = 0; i < unfolded.length; i += 1) {
    const ch = unfolded[i];
    if (ch === "=" && i + 2 < unfolded.length && /^[0-9A-Fa-f]{2}$/.test(unfolded.slice(i + 1, i + 3))) {
      bytes.push(parseInt(unfolded.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      bytes.push(unfolded.charCodeAt(i));
    }
  }
  return Buffer.from(bytes).toString("utf8");
}

function decodeRfc2047(value) {
  return String(value ?? "").replace(
    /=\?([^?]+)\?([BbQq])\?([^?]*)\?=/g,
    (match, _charset, enc, payload) => {
      try {
        if (enc.toUpperCase() === "B") {
          return Buffer.from(payload, "base64").toString("utf8");
        }
        return decodeQuotedPrintable(payload.replaceAll("_", " "));
      } catch {
        return match;
      }
    }
  );
}

function decodeTransferEncoding(body, encoding) {
  const enc = String(encoding || "").trim().toLowerCase();
  if (enc === "quoted-printable") return decodeQuotedPrintable(body);
  if (enc === "base64") {
    try {
      return Buffer.from(String(body).replace(/\s+/g, ""), "base64").toString("utf8");
    } catch {
      return body;
    }
  }
  return body;
}

function parseHeadersAndBody(raw) {
  const text = String(raw ?? "");
  const sepMatch = /\r?\n\r?\n/.exec(text);
  if (!sepMatch) return { headers: {}, body: text, hasHeaders: false };

  const headerBlock = text.slice(0, sepMatch.index);
  if (!/^(?:Subject|From|To|Date|Content-Type|MIME-Version|Message-ID|Return-Path):/im.test(headerBlock)) {
    return { headers: {}, body: text, hasHeaders: false };
  }

  // Unfold continuation lines
  const unfolded = headerBlock.replace(/\r?\n[ \t]+/g, " ");
  const headers = {};
  for (const line of unfolded.split(/\r?\n/)) {
    const colon = line.indexOf(":");
    if (colon === -1) continue;
    const key = line.slice(0, colon).trim().toLowerCase();
    const val = decodeRfc2047(line.slice(colon + 1).trim());
    if (key) headers[key] = val;
  }
  return { headers, body: text.slice(sepMatch.index + sepMatch[0].length), hasHeaders: true };
}

function collectMimeParts(headers, body, out = { plain: [], html: [] }) {
  const ct = String(headers["content-type"] || "text/plain");
  const boundaryMatch = /boundary=(?:"([^"]+)"|([^\s;]+))/i.exec(ct);
  if (/multipart\//i.test(ct) && boundaryMatch) {
    const boundary = boundaryMatch[1] || boundaryMatch[2];
    const chunks = String(body).split(`--${boundary}`);
    for (let i = 1; i < chunks.length; i += 1) {
      const part = chunks[i];
      if (part.startsWith("--")) break;
      const trimmed = part.replace(/^\r?\n/, "").replace(/\r?\n$/, "");
      if (!trimmed) continue;
      const parsed = parseHeadersAndBody(trimmed);
      collectMimeParts(parsed.headers, parsed.body, out);
    }
    return out;
  }

  const decoded = decodeTransferEncoding(body, headers["content-transfer-encoding"]);
  if (/text\/html/i.test(ct) || /<(?:html|body|a|div|p|table)\b/i.test(decoded)) {
    out.html.push(decoded);
  } else {
    out.plain.push(decoded);
  }
  return out;
}

function stripHtmlToText(html) {
  return decodeHtmlEntities(
    String(html ?? "")
      .replace(/<style[\s\S]*?<\/style>/gi, " ")
      .replace(/<script[\s\S]*?<\/script>/gi, " ")
      .replace(/<br\s*\/?>/gi, "\n")
      .replace(/<\/(?:p|div|tr|li|h[1-6])>/gi, "\n")
      .replace(/<[^>]+>/g, " ")
  )
    .replace(/[ \t]+/g, " ")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

function normalizeDomain(domain) {
  return String(domain || "")
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/\/.*$/, "");
}

function scoreLink(urlStr, label, expectedDomain) {
  const cleanUrl = urlStr.replace(/[),.;'">]+$/, "");
  if (!/^https?:\/\//i.test(cleanUrl)) return null;
  if (STATIC_ASSET_RE.test(cleanUrl)) return null;
  if (NOISE_LINK_RE.test(cleanUrl) || NOISE_LINK_RE.test(label)) return null;

  let parsed;
  try {
    parsed = new URL(cleanUrl);
  } catch {
    return null;
  }

  let score = 0.35;
  const pathAndQuery = `${parsed.pathname}${parsed.search}`;
  if (MAGIC_PATH_RE.test(pathAndQuery)) score += 0.4;
  if (MAGIC_TEXT_RE.test(label)) score += 0.2;
  if (parsed.searchParams.has("token") || parsed.searchParams.has("code") || parsed.searchParams.has("otp")) {
    score += 0.15;
  }

  let domainMatch = null;
  const target = normalizeDomain(expectedDomain);
  if (target) {
    const host = parsed.hostname.toLowerCase();
    domainMatch = host === target || host.endsWith(`.${target}`);
    score += domainMatch ? 0.1 : -0.25;
  }

  return {
    url: cleanUrl,
    label: label.trim() || null,
    host: parsed.hostname.toLowerCase(),
    domainMatch,
    confidence: Number(Math.max(0, Math.min(0.99, score)).toFixed(2)),
  };
}

/**
 * Extract verification OTP codes and Magic / Activation links from raw `.eml`,
 * MIME multipart, HTML, or plain-text emails completely offline.
 */
export function extractEmailVerification(rawInput, { expectedDomain = "" } = {}) {
  const { headers, body } = parseHeadersAndBody(rawInput);
  const parts = collectMimeParts(headers, body);
  const warnings = [];

  const linkMap = new Map();
  const addLink = (href, label = "") => {
    const decodedHref = decodeHtmlEntities(String(href || "").trim());
    const scored = scoreLink(decodedHref, decodeHtmlEntities(label), expectedDomain);
    if (!scored) return;
    const existing = linkMap.get(scored.url);
    if (!existing || scored.confidence > existing.confidence) {
      linkMap.set(scored.url, scored);
    }
  };

  for (const html of parts.html) {
    const anchorRe = /<a\b[^>]*\bhref\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))[^>]*>([\s\S]*?)<\/a>/gi;
    let m;
    while ((m = anchorRe.exec(html)) !== null) {
      const href = m[1] || m[2] || m[3] || "";
      const label = String(m[4] || "").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");
      addLink(href, label);
    }
  }

  const plainTexts = [
    ...parts.plain,
    ...parts.html.map((h) => stripHtmlToText(h)),
  ].filter(Boolean);

  for (const txt of plainTexts) {
    const urlRe = /https?:\/\/[^\s<>"']+/gi;
    let m;
    while ((m = urlRe.exec(txt)) !== null) {
      addLink(m[0], "");
    }
  }

  const magicLinks = [...linkMap.values()]
    .filter((l) => l.confidence >= 0.5)
    .sort((a, b) => b.confidence - a.confidence || b.url.length - a.url.length);

  const combinedText = [headers.subject || "", ...plainTexts].filter(Boolean).join("\n\n");
  const otp = extractOtp(combinedText, { expectedDomain: expectedDomain || undefined });
  const bestLink = magicLinks[0] || null;

  let primaryAction = "none";
  if (otp.found && bestLink) primaryAction = "both";
  else if (otp.found) primaryAction = "otp";
  else if (bestLink) primaryAction = "magic_link";

  if (expectedDomain && bestLink && bestLink.domainMatch === false) {
    warnings.push(`Top magic link host (${bestLink.host}) does not match expected domain "${expectedDomain}".`);
  }

  return {
    found: primaryAction !== "none",
    primaryAction,
    code: otp.found ? otp.code : null,
    otp,
    bestLink,
    magicLinks: magicLinks.slice(0, 10),
    headers: {
      subject: headers.subject || null,
      from: headers.from || null,
      to: headers.to || null,
      date: headers.date || null,
    },
    warnings,
  };
}
