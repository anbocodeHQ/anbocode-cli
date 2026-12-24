import { readFileSync } from "node:fs";
import { extractOtp } from "./extract.mjs";
import { auditSmsText } from "./sms-audit.mjs";
import { parsePhone } from "./phone.mjs";
import { generateTotp, verifyTotp } from "./totp.mjs";
import { AnBoCodeClient, DEFAULT_BASE_URL } from "./client.mjs";
import { startMcpServer } from "./mcp.mjs";

const PKG = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));

const VALUE_FLAGS = new Set([
  "domain",
  "country",
  "keyword",
  "project",
  "channel",
  "type",
  "operator",
  "exclude-prefixes",
  "max-coins",
  "site",
  "timeout",
  "interval",
  "verify",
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
        if (VALUE_FLAGS.has(key) && i + 1 < argv.length) {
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
  console.log(`anbocode-cli v${PKG.version} — Zero-dependency OTP/SMS QA Toolkit & AnBoCode OpenAPI v1 Client

For lawful, authorized development, QA, E2E testing, and SMS delivery checks only.
Website: https://www.anbocode.com/

USAGE
  anbocode-cli <command> [args] [options]

OFFLINE TOOLS (no API key required)
  extract [text] [--domain <host>] [--json]
      Extract OTP code with multi-language hints, WebOTP validation & false-positive filtering.
      Reads from stdin when [text] is omitted.

  sms-audit [text] [--domain <host>] [--json]
      Audit SMS encoding (GSM-7 vs UCS-2), segments, hidden characters, and cost savings.
      Reads from stdin when [text] is omitted.

  phone <number> [--country <ISO>] [--json]
      Validate and normalize phone numbers to ITU-T E.164 format.

  totp <base32-or-otpauth-uri> [--verify <code>] [--digits 6] [--period 30] [--algorithm SHA1] [--json]
      Generate or verify RFC 6238 TOTP codes for 2FA QA testing.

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

  order --project <id> [--country <ISO>] [--wait] [--timeout 120] [--interval 5] [--auto-release] [--json]
      Reserve a QA test phone number (optionally poll until code arrives).

  orders [--status <s>] [--page 1] [--page-size 20] [--json]
      List phone verification orders.

  wait <orderId> [--timeout 120] [--interval 5] [--auto-release] [--json]
      Poll an order until a verification code arrives or timeout occurs.

  release <orderId> [--kind sms|email] [--json]
      Release a waiting order and refund reserved coins.

  email <create|get|wait|list> [orderId] [--site <domain>] [--timeout 120] [--auto-release] [--json]
      Manage temporary QA email verification orders.

MCP SERVER
  mcp
      Start zero-dependency stdio MCP server (10 tools: 4 offline + 6 live OpenAPI v1).

GLOBAL OPTIONS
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

function printSmsAuditHuman(res) {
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
}

function printPhoneHuman(res) {
  console.log(`Valid:      ${res.valid ? "yes" : "no"}`);
  if (res.e164) console.log(`E.164:      ${res.e164}`);
  if (res.countryCode) console.log(`Country:    ${res.countryCode} (+${res.callingCode})`);
  if (res.nationalNumber) console.log(`National:   ${res.nationalNumber}`);
  if (res.masked) console.log(`Masked:     ${res.masked}`);
  for (const issue of res.issues || []) console.log(`Issue:      ${issue}`);
}

export async function runCli(argv = process.argv.slice(2)) {
  const { flags, positionals } = parseArgs(argv);
  const asJson = Boolean(flags.json);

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
    return null; // Keep process alive reading stdin
  }

  if (cmd === "extract") {
    const text = positionals.slice(1).join(" ") || (await readStdinText());
    if (!text) throw new Error("Provide SMS text as an argument or pipe it via stdin.");
    const res = extractOtp(text, { expectedDomain: typeof flags.domain === "string" ? flags.domain : undefined });
    if (asJson) outputJson(res);
    else printExtractHuman(res);
    return res.found ? 0 : 1;
  }

  if (cmd === "sms-audit") {
    const text = positionals.slice(1).join(" ") || (await readStdinText());
    if (!text) throw new Error("Provide SMS template text as an argument or pipe it via stdin.");
    const res = auditSmsText(text, { expectedDomain: typeof flags.domain === "string" ? flags.domain : undefined });
    if (asJson) outputJson(res);
    else printSmsAuditHuman(res);
    return 0;
  }

  if (cmd === "phone") {
    const raw = positionals[1];
    if (!raw) throw new Error("Usage: anbocode-cli phone <number> [--country <ISO>]");
    const res = parsePhone(raw, typeof flags.country === "string" ? flags.country : "");
    if (asJson) outputJson(res);
    else printPhoneHuman(res);
    return res.valid ? 0 : 1;
  }

  if (cmd === "totp") {
    const secret = positionals[1];
    if (!secret) throw new Error("Usage: anbocode-cli totp <base32-or-otpauth-uri> [--verify <code>]");
    const opts = {
      secret,
      digits: flags.digits ? Number(flags.digits) : 6,
      period: flags.period ? Number(flags.period) : 30,
      algorithm: typeof flags.algorithm === "string" ? flags.algorithm : "SHA1",
    };
    if (typeof flags.verify === "string") {
      const res = verifyTotp({
        ...opts,
        token: flags.verify,
        window: flags.window ? Number(flags.window) : 1,
      });
      if (asJson) outputJson(res);
      else console.log(res.valid ? `Valid (delta=${res.delta})` : `Invalid (expected ${res.expected})`);
      return res.valid ? 0 : 1;
    }
    const res = generateTotp(opts);
    if (asJson) outputJson(res);
    else console.log(`${res.code}  (expires in ${res.remainingSec}s, ${res.algorithm}/${res.digits} digits)`);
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
