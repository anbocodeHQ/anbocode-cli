import { readFileSync, writeFileSync } from "node:fs";
import { extractOtp } from "./extract.mjs";
import { extractEmailVerification } from "./email-extract.mjs";
import { auditSmsBatch, auditSmsText, evaluateSmsGate, renderSmsAuditHtml } from "./sms-audit.mjs";
import { parsePhone } from "./phone.mjs";
import { auditSenderId } from "./sender-id.mjs";
import { auditTotpSecret, buildOtpAuthUri, generateHotp, generateTotp, verifyTotp } from "./totp.mjs";
import { renderQrSvg, renderQrTerminal } from "./qr.mjs";
import { generateSenderIdPdf, generateSmsAuditPdf, writeQaPdfFile } from "./report.mjs";
import { AnBoCodeClient, DEFAULT_BASE_URL, maskApiKey } from "./client.mjs";
import { startMcpServer } from "./mcp.mjs";
import { startWorkbenchServer } from "./server.mjs";

const PKG = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));

const VALUE_FLAGS = new Set([
  "domain",
  "country",
  "countries",
  "keyword",
  "project",
  "channel",
  "type",
  "operator",
  "exclude-prefixes",
  "max-coins",
  "max-segments",
  "min-confidence",
  "require-webotp",
  "file",
  "html",
  "pdf",
  "qr-svg",
  "issuer",
  "account",
  "port",
  "site",
  "timeout",
  "interval",
  "verify",
  "counter",
  "digits",
  "period",
  "algorithm",
  "window",
  "status",
  "page",
  "page-size",
  "api-key",
  "base-url",
  "kind",
]);

function parseArgs(argv) {
  const flags = {};
  const positionals = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--") {
      positionals.push(...argv.slice(i + 1));
      break;
    }
    if (arg === "-h" || arg === "--help") {
      flags.help = true;
      continue;
    }
    if (arg === "-v" || arg === "--version") {
      flags.version = true;
      continue;
    }
    if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      if (eq !== -1) {
        const key = arg.slice(2, eq);
        flags[key] = arg.slice(eq + 1);
      } else {
        const key = arg.slice(2);
        if (VALUE_FLAGS.has(key) && i + 1 < argv.length && !argv[i + 1].startsWith("--")) {
          flags[key] = argv[i + 1];
          i += 1;
        } else {
          flags[key] = true;
        }
      }
      continue;
    }
    positionals.push(arg);
  }

  return { flags, positionals };
}

async function readStdinText() {
  if (process.stdin.isTTY) return "";
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8").trim();
}

function printHelp() {
  console.log(`anbocode-cli v${PKG.version} — Zero-dependency OTP/SMS QA Toolkit, Webhook Catcher & AnBoCode OpenAPI v1 Client

For lawful, authorized development, QA, E2E testing, and SMS delivery checks only.
Website: https://www.anbocode.com/

USAGE
  anbocode-cli <command> [args] [options]

OFFLINE QA TOOLS (no API key required)
  serve [--port 0] [--open]
      Launch zero-dep local QA Workbench + SMS Webhook Catcher (POST /webhook/sms) on 127.0.0.1.

  extract [text] [--domain <host>] [--code-only] [--json]
      Extract OTP code with multi-language hints, WebOTP validation & false-positive filtering.

  extract-email [text] [--file <email.eml>] [--domain <host>] [--code-only | --link-only] [--json]
      Parse .eml / MIME / HTML emails offline to extract OTP codes and magic / activation links.

  sms-audit [text] [--file <path>] [--max-segments <n>] [--require-gsm7] [--require-webotp [domain]]
            [--min-confidence <0..1>] [--html <out.html>] [--pdf <out.pdf>] [--json]
      Audit GSM-7 vs UCS-2 segments, hidden Unicode & batch templates. Exits with code 2 on CI gate failure.

  phone <number> [--country <ISO>] [--json]
      Validate and normalize phone numbers to ITU-T E.164 format.

  sender-id <name> [--countries all|US,GB,DE,SG,AU,JP] [--pdf <out.pdf>] [--json]
      Validate Alphanumeric Sender ID formatting across up to 47 markets.

  totp <base32-or-otpauth-uri> [--verify <code>] [--audit] [--qr] [--qr-svg <out.svg>]
       [--issuer <name>] [--account <user>] [--digits 6] [--period 30] [--algorithm SHA1] [--json]
      Generate, verify, audit RFC 6238 TOTP codes, and render scannable terminal/SVG QR codes.

  hotp <base32-or-otpauth-uri> [--counter 0] [--digits 6] [--algorithm SHA1] [--json]
      Generate RFC 4226 counter-based HOTP codes.

  doctor [--json]
      Check Node.js runtime, OpenAPI spec reachability, and optional API key status.

LIVE ANBOCODE OPENAPI v1 (requires ANBOCODE_API_KEY or --api-key)
  status [--json]
      Check service status, order TTL/limits, and available countries.

  balance [--json]
      Check account USD/coin balance (1000 coins = $1.00).

  countries [--json]
      List available countries with ISO and numeric IDs.

  catalog [--country <ISO>] [--keyword <kw>] [--json]
      List priced QA testing services and real-time stock.

  offers --project <id> [--country <ISO>] [--channel <code>] [--json]
      Get verification offers (sms/call/voice) and operators.

  order --project <id> [--country <ISO>] [--wait] [--code-only] [--timeout 120] [--interval 5] [--auto-release] [--json]
      Reserve a QA test phone number (optionally poll until code arrives).

  orders [--status <s>] [--page 1] [--page-size 20] [--json]
      List phone verification orders.

  wait <orderId> [--code-only] [--timeout 120] [--interval 5] [--auto-release] [--json]
      Poll an order until a verification code arrives or timeout occurs.

  release <orderId> [--kind sms|email] [--json]
      Release a waiting order and refund reserved coins.

  email <create|get|wait|list> [orderId] [--site <domain>] [--code-only] [--timeout 120] [--auto-release] [--json]
      Manage temporary QA email verification orders.

MCP SERVER
  mcp
      Start zero-dependency stdio MCP server (14 tools: 8 offline + 6 live OpenAPI v1).

GLOBAL OPTIONS
  --code-only     Print only the bare OTP code (ideal for shell/CI piping without jq)
  --json          Emit structured JSON output
  --api-key       Override ANBOCODE_API_KEY environment variable
  --base-url      Override API base URL (default: ${DEFAULT_BASE_URL})
  -v, --version   Show version
  -h, --help      Show this help message
`);
}

function outputJson(data) {
  console.log(JSON.stringify(data, null, 2));
}

function buildClient(flags) {
  return new AnBoCodeClient({
    apiKey: typeof flags["api-key"] === "string" ? flags["api-key"] : process.env.ANBOCODE_API_KEY,
    baseUrl: typeof flags["base-url"] === "string" ? flags["base-url"] : process.env.ANBOCODE_API_BASE,
  });
}

function printExtractHuman(res) {
  if (!res.found) {
    console.log("No OTP code detected.");
  } else {
    console.log(`Code:       ${res.code}`);
    console.log(`Format:     ${res.format}`);
    console.log(`Confidence: ${res.confidence}`);
    if (res.rawMatch && res.rawMatch !== res.code) console.log(`Raw Match:  ${res.rawMatch}`);
  }
  if (res.webOtp?.present) {
    console.log(`WebOTP:     ${res.webOtp.valid ? "valid" : "invalid"} (@${res.webOtp.domain || "?"} #${res.webOtp.code || "?"})`);
  }
  for (const w of res.warnings || []) console.log(`Warning:    ${w}`);
}

function printSmsAuditHuman(res, gate) {
  console.log(`Encoding:   ${res.encoding}`);
  console.log(`Length:     ${res.lengthChars} chars / ${res.units} ${res.encoding === "GSM-7" ? "septets" : "UTF-16 units"}`);
  console.log(`Segments:   ${res.segments} (max ${res.maxPerSegment}/segment, ${res.remainingInLastSegment} remaining)`);
  if (res.nonGsmChars.length > 0) {
    console.log(
      `Non-GSM:    ${res.nonGsmChars.map((c) => `${JSON.stringify(c.char)} (${c.codePoint}${c.replacement !== null ? ` -> ${JSON.stringify(c.replacement)}` : ""})`).join(", ")}`
    );
  }
  if (res.segmentsSavedIfNormalized > 0) {
    console.log(`Savings:    ${res.segmentsSavedIfNormalized} segment(s) saved if normalized to ${res.normalizedEncoding}`);
  }
  if (res.otp?.found) {
    console.log(`OTP Code:   ${res.otp.code} (${res.otp.format}, confidence ${res.otp.confidence})`);
  }
  if (res.webOtp?.present) {
    console.log(`WebOTP:     ${res.webOtp.valid ? "valid" : "invalid"}`);
  }
  for (const w of res.warnings || []) console.log(`Warning:    ${w}`);
  if (gate && !gate.passed) {
    for (const v of gate.violations) console.log(`CI FAIL:    ${v}`);
  }
}

function printPhoneHuman(res) {
  console.log(`Valid:      ${res.valid ? "yes" : "no"}`);
  if (res.e164) console.log(`E.164:      ${res.e164}`);
  if (res.countryCode) console.log(`Country:    ${res.countryCode} (+${res.callingCode})`);
  if (res.nationalNumber) console.log(`National:   ${res.nationalNumber}`);
  if (res.masked) console.log(`Masked:     ${res.masked}`);
  for (const issue of res.issues || []) console.log(`Issue:      ${issue}`);
}

function printSenderIdHuman(res) {
  console.log(`Sender ID:  ${res.senderId} (${res.kind}, ${res.length} chars)`);
  console.log(`Valid:      ${res.valid ? "yes" : "no"}`);
  for (const issue of res.issues || []) console.log(`Issue:      ${issue}`);
  for (const w of res.warnings || []) console.log(`Warning:    ${w}`);
  for (const row of res.matrix || []) {
    console.log(`  ${row.country.padEnd(3)} ${row.status.padEnd(28)} ${row.note}`);
  }
}

export async function runCli(argv = process.argv.slice(2)) {
  if (argv.length === 0 && (process.env.GLAMA_VERSION || process.env.MCP_SERVER === "1")) {
    startMcpServer();
    return null;
  }
  const { flags, positionals } = parseArgs(argv);
  const asJson = Boolean(flags.json);
  const codeOnly = Boolean(flags["code-only"]);

  if (flags.version) {
    console.log(PKG.version);
    return 0;
  }

  const cmd = positionals[0];
  if (flags.help || !cmd || cmd === "help") {
    printHelp();
    return 0;
  }

  if (cmd === "mcp") {
    startMcpServer();
    return null;
  }

  if (cmd === "serve") {
    const port = flags.port !== undefined ? Number(flags.port) : 0;
    const instance = await startWorkbenchServer({ port, open: Boolean(flags.open) });
    console.log(`AnBoCode QA Workbench running at ${instance.url}`);
    console.log(`Local SMS Webhook Catcher: POST ${instance.url}/webhook/sms`);
    console.log("Press Ctrl+C to stop.");
    return null;
  }

  if (cmd === "doctor") {
    const baseUrl = typeof flags["base-url"] === "string" ? flags["base-url"] : process.env.ANBOCODE_API_BASE || DEFAULT_BASE_URL;
    const apiKey = typeof flags["api-key"] === "string" ? flags["api-key"] : process.env.ANBOCODE_API_KEY || "";
    const report = {
      cliVersion: PKG.version,
      nodeVersion: process.version,
      nodeOk: Number(process.versions.node.split(".")[0]) >= 20,
      baseUrl,
      openApiSpec: { reachable: false, status: 0 },
      apiKey: { configured: Boolean(apiKey), masked: apiKey ? maskApiKey(apiKey) : null },
      liveCheck: null,
    };

    try {
      const res = await fetch(`${baseUrl.replace(/\/+$/, "")}/openapi.json`, { method: "GET" });
      report.openApiSpec = { reachable: res.ok, status: res.status };
    } catch (err) {
      report.openApiSpec = { reachable: false, status: 0, error: err.message };
    }

    if (apiKey) {
      try {
        const client = new AnBoCodeClient({ apiKey, baseUrl });
        const [status, balance] = await Promise.all([client.getStatus(), client.getBalance()]);
        report.liveCheck = { ok: true, enabled: status.enabled, balanceUsd: balance.balance_usd };
      } catch (err) {
        report.liveCheck = { ok: false, error: err.message };
      }
    }

    if (asJson) {
      outputJson(report);
    } else {
      console.log(`CLI:          anbocode-cli v${report.cliVersion}`);
      console.log(`Node.js:      ${report.nodeVersion} (${report.nodeOk ? "ok" : "requires >=20"})`);
      console.log(`OpenAPI Spec: ${report.openApiSpec.reachable ? `reachable (HTTP ${report.openApiSpec.status})` : `unreachable (${report.openApiSpec.error || report.openApiSpec.status})`}`);
      console.log(`API Key:      ${report.apiKey.configured ? `configured (${report.apiKey.masked})` : "not set (offline tools still ready)"}`);
      if (report.liveCheck) {
        console.log(`Live Check:   ${report.liveCheck.ok ? `ok ($${report.liveCheck.balanceUsd} USD)` : `failed (${report.liveCheck.error})`}`);
      }
    }
    return report.nodeOk ? 0 : 1;
  }

  if (cmd === "extract") {
    const text = positionals.slice(1).join(" ") || (await readStdinText());
    if (!text) throw new Error("Provide SMS text as an argument or pipe it via stdin.");
    const res = extractOtp(text, { expectedDomain: typeof flags.domain === "string" ? flags.domain : undefined });
    if (codeOnly) {
      if (res.found) console.log(res.code);
      return res.found ? 0 : 1;
    }
    if (asJson) outputJson(res);
    else printExtractHuman(res);
    return res.found ? 0 : 1;
  }

  if (cmd === "extract-email") {
    const raw =
      typeof flags.file === "string"
        ? readFileSync(flags.file, "utf8")
        : positionals.slice(1).join(" ") || (await readStdinText());
    if (!raw) throw new Error("Provide raw email content as an argument, use --file <path.eml>, or pipe via stdin.");
    const res = extractEmailVerification(raw, {
      expectedDomain: typeof flags.domain === "string" ? flags.domain : "",
    });
    if (codeOnly) {
      if (res.code) console.log(res.code);
      return res.code ? 0 : 1;
    }
    if (flags["link-only"]) {
      if (res.bestLink?.url) console.log(res.bestLink.url);
      return res.bestLink?.url ? 0 : 1;
    }
    if (asJson) outputJson(res);
    else {
      console.log(`Found:      ${res.found ? res.primaryAction : "no"}`);
      if (res.headers.subject) console.log(`Subject:    ${res.headers.subject}`);
      if (res.code) console.log(`OTP Code:   ${res.code} (confidence ${res.otp.confidence})`);
      if (res.bestLink) console.log(`Magic Link: ${res.bestLink.url} (confidence ${res.bestLink.confidence})`);
      for (const w of res.warnings || []) console.log(`Warning:    ${w}`);
    }
    return res.found ? 0 : 1;
  }

  if (cmd === "sms-audit") {
    const gateOpts = {
      maxSegments: flags["max-segments"] !== undefined ? Number(flags["max-segments"]) : undefined,
      requireGsm7: Boolean(flags["require-gsm7"]),
      requireWebOtp: flags["require-webotp"],
      minConfidence: flags["min-confidence"] !== undefined ? Number(flags["min-confidence"]) : undefined,
    };
    const hasGate =
      gateOpts.maxSegments !== undefined ||
      gateOpts.requireGsm7 ||
      Boolean(gateOpts.requireWebOtp) ||
      gateOpts.minConfidence !== undefined;

    if (typeof flags.file === "string") {
      const content = readFileSync(flags.file, "utf8");
      let items;
      if (flags.file.toLowerCase().endsWith(".json")) {
        items = JSON.parse(content);
      } else {
        items = content
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter(Boolean)
          .map((line, i) => ({ id: `line-${i + 1}`, text: line }));
      }
      const batch = auditSmsBatch(items, gateOpts);
      if (typeof flags.html === "string") {
        writeFileSync(flags.html, renderSmsAuditHtml(batch), "utf8");
      }
      if (flags.pdf) {
        const pdfPath = typeof flags.pdf === "string" ? flags.pdf : "anbocode-sms-report.pdf";
        writeQaPdfFile(pdfPath, generateSmsAuditPdf(batch));
        if (!asJson) console.error(`Saved PDF report: ${pdfPath}`);
      }
      if (asJson) outputJson(batch);
      else {
        console.log(`Batch Audit: ${batch.passed}/${batch.total} passed, ${batch.failed} failed, ${batch.totalSegments} total segment(s), ${batch.totalSegmentsSaved} potential savings.`);
        for (const r of batch.results) {
          if (!r.gate.passed) console.log(`  FAIL ${r.id}: ${r.gate.violations.join(" ")}`);
        }
      }
      return batch.failed > 0 ? 2 : 0;
    }

    const text = positionals.slice(1).join(" ") || (await readStdinText());
    if (!text) throw new Error("Provide SMS template text as an argument, use --file <path>, or pipe via stdin.");
    const expectedDomain =
      typeof flags.domain === "string"
        ? flags.domain
        : typeof flags["require-webotp"] === "string"
        ? flags["require-webotp"]
        : undefined;
    const res = auditSmsText(text, { expectedDomain });
    const gate = hasGate ? evaluateSmsGate(res, gateOpts) : null;
    if (typeof flags.html === "string") {
      writeFileSync(flags.html, renderSmsAuditHtml(res, { text, gate }), "utf8");
    }
    if (flags.pdf) {
      const pdfPath = typeof flags.pdf === "string" ? flags.pdf : "anbocode-sms-report.pdf";
      writeQaPdfFile(pdfPath, generateSmsAuditPdf(res, { text, gate }));
      if (!asJson) console.error(`Saved PDF report: ${pdfPath}`);
    }
    if (asJson) outputJson(gate ? { ...res, gate } : res);
    else printSmsAuditHuman(res, gate);
    return gate && !gate.passed ? 2 : 0;
  }

  if (cmd === "phone") {
    const raw = positionals[1];
    if (!raw) throw new Error("Usage: anbocode-cli phone <number> [--country <ISO>]");
    const res = parsePhone(raw, typeof flags.country === "string" ? flags.country : "");
    if (asJson) outputJson(res);
    else printPhoneHuman(res);
    return res.valid ? 0 : 1;
  }

  if (cmd === "sender-id") {
    const name = positionals[1];
    if (!name) throw new Error("Usage: anbocode-cli sender-id <name> [--countries all|US,GB,DE] [--pdf out.pdf]");
    const countries =
      typeof flags.countries === "string"
        ? flags.countries.trim().toLowerCase() === "all"
          ? "all"
          : flags.countries.split(",").map((s) => s.trim()).filter(Boolean)
        : undefined;
    const res = auditSenderId(name, { countries });
    if (flags.pdf) {
      const pdfPath = typeof flags.pdf === "string" ? flags.pdf : "anbocode-sender-id-report.pdf";
      writeQaPdfFile(pdfPath, generateSenderIdPdf(res));
      if (!asJson) console.error(`Saved PDF report: ${pdfPath}`);
    }
    if (asJson) outputJson(res);
    else printSenderIdHuman(res);
    return res.valid ? 0 : 1;
  }

  if (cmd === "hotp") {
    const secret = positionals[1];
    if (!secret) throw new Error("Usage: anbocode-cli hotp <base32-or-otpauth-uri> [--counter 0]");
    const res = generateHotp({
      secret,
      counter: flags.counter !== undefined ? Number(flags.counter) : 0,
      digits: flags.digits ? Number(flags.digits) : 6,
      algorithm: typeof flags.algorithm === "string" ? flags.algorithm : "SHA1",
    });
    if (codeOnly) {
      console.log(res.code);
      return 0;
    }
    if (asJson) outputJson(res);
    else console.log(`${res.code}  (counter=${res.counter}, ${res.algorithm}/${res.digits} digits)`);
    return 0;
  }

  if (cmd === "totp") {
    const secret = positionals[1];
    if (!secret) throw new Error("Usage: anbocode-cli totp <base32-or-otpauth-uri> [--verify <code>] [--audit]");
    const opts = {
      secret,
      digits: flags.digits ? Number(flags.digits) : 6,
      period: flags.period ? Number(flags.period) : 30,
      algorithm: typeof flags.algorithm === "string" ? flags.algorithm : "SHA1",
    };
    const securityAudit = flags.audit ? auditTotpSecret(secret) : null;
    if (typeof flags.verify === "string") {
      const res = verifyTotp({
        ...opts,
        token: flags.verify,
        window: flags.window ? Number(flags.window) : 1,
      });
      if (asJson) outputJson(securityAudit ? { ...res, securityAudit } : res);
      else console.log(res.valid ? `Valid (delta=${res.delta})` : `Invalid (expected ${res.expected})`);
      return res.valid ? 0 : 1;
    }
    const res = generateTotp(opts);
    const wantsQr = Boolean(flags.qr) || typeof flags["qr-svg"] === "string";
    const otpauthUri = wantsQr
      ? String(secret).trim().toLowerCase().startsWith("otpauth://")
        ? String(secret).trim()
        : buildOtpAuthUri({
            type: "totp",
            issuer: typeof flags.issuer === "string" ? flags.issuer : "AnBoCode",
            account: typeof flags.account === "string" ? flags.account : "qa@example.com",
            secret,
            digits: opts.digits,
            period: opts.period,
            algorithm: opts.algorithm,
          })
      : null;
    if (typeof flags["qr-svg"] === "string") {
      writeFileSync(flags["qr-svg"], renderQrSvg(otpauthUri), "utf8");
      if (!asJson) console.error(`Saved QR SVG: ${flags["qr-svg"]}`);
    }
    if (codeOnly) {
      console.log(res.code);
      return 0;
    }
    if (asJson) {
      const payload = securityAudit ? { ...res, securityAudit } : { ...res };
      if (otpauthUri) payload.otpauthUri = otpauthUri;
      outputJson(payload);
    } else {
      console.log(`${res.code}  (expires in ${res.remainingSec}s, ${res.algorithm}/${res.digits} digits)`);
      if (securityAudit) {
        console.log(`Security:   ${securityAudit.grade} (${securityAudit.keyBits} bits)`);
        for (const w of securityAudit.warnings) console.log(`Warning:    ${w}`);
      }
      if (flags.qr && otpauthUri) {
        console.log("");
        console.log(renderQrTerminal(otpauthUri));
      }
    }
    return 0;
  }

  // Live OpenAPI v1 commands
  const client = buildClient(flags);

  if (cmd === "status") {
    outputJson(await client.getStatus());
    return 0;
  }

  if (cmd === "balance") {
    const data = await client.getBalance();
    if (asJson) outputJson(data);
    else console.log(`Balance: $${Number(data.balance_usd ?? 0).toFixed(3)} ${data.currency || "USD"} (${data.balance_coins} coins)`);
    return 0;
  }

  if (cmd === "countries") {
    outputJson(await client.listCountries());
    return 0;
  }

  if (cmd === "catalog") {
    outputJson(
      await client.listCatalog({
        country: typeof flags.country === "string" ? flags.country : undefined,
        keyword: typeof flags.keyword === "string" ? flags.keyword : undefined,
      })
    );
    return 0;
  }

  if (cmd === "offers") {
    if (typeof flags.project !== "string") throw new Error("Missing required option: --project <id>");
    outputJson(
      await client.getOffers({
        projectId: flags.project,
        country: typeof flags.country === "string" ? flags.country : undefined,
        channel: typeof flags.channel === "string" ? flags.channel : undefined,
      })
    );
    return 0;
  }

  if (cmd === "order") {
    if (typeof flags.project !== "string") throw new Error("Missing required option: --project <id>");
    const created = await client.createOrder({
      projectId: flags.project,
      country: typeof flags.country === "string" ? flags.country : undefined,
      channel: typeof flags.channel === "string" ? flags.channel : undefined,
      verificationType: typeof flags.type === "string" ? flags.type : undefined,
      operator: typeof flags.operator === "string" ? flags.operator : undefined,
      excludePrefixes: typeof flags["exclude-prefixes"] === "string" ? flags["exclude-prefixes"] : undefined,
      maxPriceCoins: flags["max-coins"] !== undefined ? Number(flags["max-coins"]) : undefined,
    });
    if (flags.wait) {
      const final = await client.waitForOrder(created.id, {
        timeoutSec: flags.timeout ? Number(flags.timeout) : 120,
        intervalSec: flags.interval ? Number(flags.interval) : 5,
        autoRelease: Boolean(flags["auto-release"]),
      });
      if (codeOnly) {
        if (final.extractedOtp) console.log(final.extractedOtp);
        return final.status === "received" && final.extractedOtp ? 0 : 1;
      }
      outputJson(final);
      return final.status === "received" ? 0 : 1;
    }
    outputJson(created);
    return 0;
  }

  if (cmd === "orders") {
    outputJson(
      await client.listOrders({
        status: typeof flags.status === "string" ? flags.status : undefined,
        page: flags.page ? Number(flags.page) : undefined,
        pageSize: flags["page-size"] ? Number(flags["page-size"]) : undefined,
      })
    );
    return 0;
  }

  if (cmd === "wait") {
    const orderId = positionals[1];
    if (!orderId) throw new Error("Usage: anbocode-cli wait <orderId> [--timeout 120] [--auto-release]");
    const res = await client.waitForOrder(orderId, {
      timeoutSec: flags.timeout ? Number(flags.timeout) : 120,
      intervalSec: flags.interval ? Number(flags.interval) : 5,
      autoRelease: Boolean(flags["auto-release"]),
    });
    if (codeOnly) {
      if (res.extractedOtp) console.log(res.extractedOtp);
      return res.status === "received" && res.extractedOtp ? 0 : 1;
    }
    outputJson(res);
    return res.status === "received" ? 0 : 1;
  }

  if (cmd === "release") {
    const orderId = positionals[1];
    if (!orderId) throw new Error("Usage: anbocode-cli release <orderId> [--kind sms|email]");
    const res =
      flags.kind === "email" ? await client.releaseEmailOrder(orderId) : await client.releaseOrder(orderId);
    outputJson(res);
    return 0;
  }

  if (cmd === "email") {
    const action = positionals[1];
    if (action === "create") {
      if (typeof flags.site !== "string") throw new Error("Missing required option: --site <domain>");
      outputJson(await client.createEmailOrder({ site: flags.site }));
      return 0;
    }
    if (action === "get") {
      const orderId = positionals[2];
      if (!orderId) throw new Error("Usage: anbocode-cli email get <orderId>");
      outputJson(await client.getEmailOrder(orderId));
      return 0;
    }
    if (action === "wait") {
      const orderId = positionals[2];
      if (!orderId) throw new Error("Usage: anbocode-cli email wait <orderId>");
      const res = await client.waitForEmailOrder(orderId, {
        timeoutSec: flags.timeout ? Number(flags.timeout) : 120,
        intervalSec: flags.interval ? Number(flags.interval) : 5,
        autoRelease: Boolean(flags["auto-release"]),
      });
      if (codeOnly) {
        if (res.extractedOtp) console.log(res.extractedOtp);
        return res.status === "received" && res.extractedOtp ? 0 : 1;
      }
      outputJson(res);
      return res.status === "received" ? 0 : 1;
    }
    if (action === "list") {
      outputJson(
        await client.listEmailOrders({
          status: typeof flags.status === "string" ? flags.status : undefined,
          page: flags.page ? Number(flags.page) : undefined,
          pageSize: flags["page-size"] ? Number(flags["page-size"]) : undefined,
        })
      );
      return 0;
    }
    throw new Error("Usage: anbocode-cli email <create|get|wait|list> [orderId]");
  }

  throw new Error(`Unknown command: ${cmd}. Run \`anbocode-cli --help\` for usage.`);
}
