import { createRequire } from "node:module";
import { extractOtp } from "./extract.mjs";
import { extractEmailVerification } from "./email-extract.mjs";
import { auditSmsBatch, auditSmsText } from "./sms-audit.mjs";
import { parsePhone } from "./phone.mjs";
import { auditSenderId } from "./sender-id.mjs";
import { auditTotpSecret, buildOtpAuthUri, generateHotp, generateTotp, verifyTotp } from "./totp.mjs";
import { renderQrSvg, renderQrTerminal } from "./qr.mjs";
import { AnBoCodeClient } from "./client.mjs";

const require = createRequire(import.meta.url);
const PKG_VERSION = require("../package.json").version;

const SERVER_INFO = {
  name: "io.github.anbocodeHQ/anbocode-cli",
  version: PKG_VERSION,
};

const TOOLS = [
  {
    name: "extract_otp_code",
    description:
      "Offline, zero-key multi-language OTP extractor (EN/ZH/JA/KO/ES/FR/DE/RU/PT) with WICG WebOTP line validation and false-positive suppression for currency, dates, times, phone numbers, and order IDs.",
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    inputSchema: {
      type: "object",
      required: ["text"],
      properties: {
        text: { type: "string", description: "SMS or verification email body text." },
        expectedDomain: {
          type: "string",
          description: "Optional expected domain to validate against a trailing WebOTP `@domain #code` line.",
        },
      },
    },
  },
  {
    name: "audit_sms_template",
    description:
      "Offline, zero-key SMS template auditor: detects GSM-7 vs UCS-2 encoding, segment counts, hidden Unicode/smart punctuation that inflates cost, ASCII normalization savings, WebOTP formatting, and OTP extraction.",
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    inputSchema: {
      type: "object",
      required: ["text"],
      properties: {
        text: { type: "string", description: "SMS template message text to audit." },
        expectedDomain: {
          type: "string",
          description: "Optional expected domain for WebOTP origin validation.",
        },
      },
    },
  },
  {
    name: "audit_sms_batch",
    description:
      "Offline, zero-key batch SMS template auditor with CI policy gate checks (maxSegments, requireGsm7, requireWebOtp, minConfidence) and total segment savings summary.",
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    inputSchema: {
      type: "object",
      required: ["items"],
      properties: {
        items: {
          type: "array",
          description: "Array of template objects ({ id?, text, expectedDomain? }) or raw strings.",
          items: {
            oneOf: [
              { type: "string" },
              {
                type: "object",
                required: ["text"],
                properties: {
                  id: { type: "string" },
                  text: { type: "string" },
                  expectedDomain: { type: "string" },
                },
              },
            ],
          },
        },
        maxSegments: { type: "integer", description: "Optional max SMS segments allowed per template." },
        requireGsm7: { type: "boolean", description: "Fail templates forced into UCS-2 encoding." },
        requireWebOtp: {
          oneOf: [{ type: "boolean" }, { type: "string" }],
          description: "Require a valid WebOTP line (true or expected domain string).",
        },
        minConfidence: { type: "number", description: "Minimum OTP extraction confidence (0-1)." },
      },
    },
  },
  {
    name: "parse_e164_phone",
    description:
      "Offline, zero-key ITU-T E.164 phone number parser, normalizer, and validator with country calling code detection and privacy masking.",
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    inputSchema: {
      type: "object",
      required: ["phone"],
      properties: {
        phone: { type: "string", description: "Phone number string (e.g. '+1 (415) 555-0199')." },
        defaultCountry: {
          type: "string",
          description: "Optional ISO alpha-2 country code (e.g. 'US', 'GB', 'DE') for local numbers without '+'.",
        },
      },
    },
  },
  {
    name: "audit_sender_id",
    description:
      "Offline, zero-key SMS Alphanumeric Sender ID auditor: validates GSM 11-char rules and returns per-country delivery compliance guidance across up to 47 markets (pass ['all'] for full matrix).",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: "object",
      required: ["senderId"],
      properties: {
        senderId: { type: "string", description: "Alphanumeric or numeric Sender ID (e.g. 'AnBoCode')." },
        countries: {
          type: "array",
          items: { type: "string" },
          description: "Optional ISO alpha-2 destination countries or ['all'] for all 47 markets.",
        },
      },
    },
  },
  {
    name: "extract_email_verification",
    description:
      "Offline, zero-key .eml / MIME / HTML email parser extracting OTP codes and magic/activation links while filtering unsubscribe and noise URLs.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: "object",
      required: ["content"],
      properties: {
        content: { type: "string", description: "Raw .eml, MIME multipart, HTML, or plain-text email content." },
        expectedDomain: { type: "string", description: "Optional expected domain for magic link host verification." },
      },
    },
  },
  {
    name: "render_otpauth_qr",
    description:
      "Offline, zero-key ISO/IEC 18004 QR encoder returning both a compact Unicode terminal QR and crisp vector SVG for any Base32 secret or otpauth:// URI.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: "object",
      required: ["secretOrUri"],
      properties: {
        secretOrUri: { type: "string", description: "Base32 secret or full otpauth://totp|hotp/... URI." },
        issuer: { type: "string", description: "Issuer label when passing a raw Base32 secret (default: AnBoCode)." },
        account: { type: "string", description: "Account label when passing a raw Base32 secret (default: qa@example.com)." },
        digits: { type: "integer", description: "Code digits (6-8, default 6)." },
        period: { type: "integer", description: "TOTP step seconds (default 30)." },
        algorithm: { type: "string", enum: ["SHA1", "SHA256", "SHA512"], description: "HMAC algorithm (default SHA1)." },
      },
    },
  },
  {
    name: "generate_totp_code",
    description:
      "Offline, zero-key RFC 6238 TOTP & RFC 4226 HOTP generator/verifier with secret bit-length security audit (Base32 secrets or `otpauth://` URIs, SHA1/SHA256/SHA512).",
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    inputSchema: {
      type: "object",
      required: ["secret"],
      properties: {
        secret: { type: "string", description: "Base32 secret or full otpauth://totp|hotp/... URI." },
        verifyToken: { type: "string", description: "Optional candidate TOTP code to verify." },
        counter: { type: "integer", description: "Optional non-negative counter to run RFC 4226 HOTP mode." },
        digits: { type: "integer", description: "Code length (6-8, default 6)." },
        period: { type: "integer", description: "TOTP time step in seconds (default 30)." },
        algorithm: { type: "string", enum: ["SHA1", "SHA256", "SHA512"], description: "HMAC algorithm (default SHA1)." },
        window: { type: "integer", description: "Verification clock drift window in steps (default 1)." },
      },
    },
  },
  {
    name: "anbocode_status_balance",
    description:
      "Live AnBoCode OpenAPI v1 check: fetch service status, order TTL/limits, and USD/coin balance for authorized QA testing. Requires ANBOCODE_API_KEY.",
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {},
    },
  },
  {
    name: "anbocode_search_catalog",
    description:
      "Live AnBoCode OpenAPI v1 catalog lookup: list available countries, priced QA testing services, real-time stock, and optional offer quotes. Requires ANBOCODE_API_KEY.",
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        country: { type: "string", description: "Optional ISO alpha-2 country code (e.g. 'US', 'GB', 'DE')." },
        keyword: { type: "string", description: "Optional keyword or service code filter." },
        projectId: { type: "string", description: "Optional service code to also fetch detailed /offers quotes." },
        channel: { type: "string", description: "Optional channel code when fetching offers." },
      },
    },
  },
  {
    name: "anbocode_create_sms_order",
    description:
      "Live AnBoCode OpenAPI v1: reserve a test phone number for authorized QA/E2E sign-up or SMS delivery testing (charges balance only if a code arrives; auto-refunds on timeout or release). Requires ANBOCODE_API_KEY.",
    annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: true },
    inputSchema: {
      type: "object",
      required: ["projectId"],
      properties: {
        projectId: { type: "string", description: "Service code from catalog/offers (e.g. 'tg', 'wa')." },
        country: { type: "string", description: "ISO alpha-2 country code (e.g. 'US', 'GB')." },
        channel: { type: "string", description: "Optional channel code (auto-selected if omitted)." },
        projectName: { type: "string", description: "Optional project display name." },
        projectToken: { type: "string", description: "Optional upstream project token." },
        verificationType: { type: "string", enum: ["sms", "call", "voice"], description: "Verification type (default 'sms')." },
        operator: { type: "string", description: "Optional operator filter code." },
        excludePrefixes: { type: "string", description: "Optional comma-separated number prefixes to exclude." },
        maxPriceCoins: { type: "integer", description: "Optional price ceiling in milli-dollars (1000 coins = $1.00)." },
      },
    },
  },
  {
    name: "anbocode_wait_sms_code",
    description:
      "Live AnBoCode OpenAPI v1: poll an existing QA phone order until an SMS code arrives or timeout is reached, auto-extracting the OTP code and optionally releasing for refund on timeout. Requires ANBOCODE_API_KEY.",
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: true },
    inputSchema: {
      type: "object",
      required: ["orderId"],
      properties: {
        orderId: { type: "integer", description: "Order ID returned by anbocode_create_sms_order." },
        timeoutSec: { type: "integer", description: "Max wait time in seconds (default 120)." },
        intervalSec: { type: "integer", description: "Polling interval in seconds (default 5)." },
        autoRelease: { type: "boolean", description: "Automatically release and refund if timeout is reached." },
      },
    },
  },
  {
    name: "anbocode_release_order",
    description:
      "Live AnBoCode OpenAPI v1: release a waiting QA phone or temporary email order and refund the reserved coins if no verification message has arrived. Requires ANBOCODE_API_KEY.",
    annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: true },
    inputSchema: {
      type: "object",
      required: ["orderId"],
      properties: {
        orderId: { type: "integer", description: "Phone or email order ID." },
        kind: { type: "string", enum: ["sms", "email"], description: "Order kind (default 'sms')." },
      },
    },
  },
  {
    name: "anbocode_email_order",
    description:
      "Live AnBoCode OpenAPI v1: create a temporary QA email verification order, poll an existing email order, or list email orders. Requires ANBOCODE_API_KEY.",
    annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: true },
    inputSchema: {
      type: "object",
      required: ["action"],
      properties: {
        action: { type: "string", enum: ["create", "get", "wait", "list"], description: "Email order action." },
        site: { type: "string", description: "Target site domain for action='create' (e.g. 'example.com')." },
        orderId: { type: "integer", description: "Email order ID for action='get' or 'wait'." },
        timeoutSec: { type: "integer", description: "Max wait seconds for action='wait' (default 120)." },
        intervalSec: { type: "integer", description: "Polling interval for action='wait' (default 5)." },
        autoRelease: { type: "boolean", description: "Release and refund on timeout for action='wait'." },
        status: { type: "string", description: "Optional status filter for action='list'." },
      },
    },
  },
];

function createClient() {
  return new AnBoCodeClient();
}

export async function handleMcpRequest(msg) {
  if (!msg || typeof msg !== "object") {
    return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid JSON-RPC request" } };
  }

  const { id, method, params } = msg;

  // Notifications have no id
  if (id === undefined || id === null) {
    return null;
  }

  if (method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: params?.protocolVersion || "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
      },
    };
  }

  if (method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (method === "tools/list") {
    return { jsonrpc: "2.0", id, result: { tools: TOOLS } };
  }

  if (method === "tools/call") {
    const name = params?.name;
    const args = params?.arguments || {};

    try {
      let data;

      if (name === "extract_otp_code") {
        if (typeof args.text !== "string") throw new Error("Missing required string parameter: text");
        data = extractOtp(args.text, { expectedDomain: args.expectedDomain });
      } else if (name === "audit_sms_template") {
        if (typeof args.text !== "string") throw new Error("Missing required string parameter: text");
        data = auditSmsText(args.text, { expectedDomain: args.expectedDomain });
      } else if (name === "audit_sms_batch") {
        if (!Array.isArray(args.items)) throw new Error("Missing required array parameter: items");
        data = auditSmsBatch(args.items, {
          maxSegments: args.maxSegments,
          requireGsm7: Boolean(args.requireGsm7),
          requireWebOtp: args.requireWebOtp,
          minConfidence: args.minConfidence,
        });
      } else if (name === "parse_e164_phone") {
        if (typeof args.phone !== "string") throw new Error("Missing required string parameter: phone");
        data = parsePhone(args.phone, args.defaultCountry);
      } else if (name === "audit_sender_id") {
        if (typeof args.senderId !== "string") throw new Error("Missing required string parameter: senderId");
        data = auditSenderId(args.senderId, { countries: args.countries });
      } else if (name === "extract_email_verification") {
        if (typeof args.content !== "string") throw new Error("Missing required string parameter: content");
        data = extractEmailVerification(args.content, { expectedDomain: args.expectedDomain || "" });
      } else if (name === "render_otpauth_qr") {
        if (typeof args.secretOrUri !== "string") throw new Error("Missing required string parameter: secretOrUri");
        const uri = args.secretOrUri.trim().toLowerCase().startsWith("otpauth://")
          ? args.secretOrUri.trim()
          : buildOtpAuthUri({
              type: "totp",
              issuer: args.issuer || "AnBoCode",
              account: args.account || "qa@example.com",
              secret: args.secretOrUri,
              digits: args.digits ?? 6,
              period: args.period ?? 30,
              algorithm: args.algorithm ?? "SHA1",
            });
        data = {
          otpauthUri: uri,
          terminalQr: renderQrTerminal(uri),
          svg: renderQrSvg(uri),
        };
      } else if (name === "generate_totp_code") {
        if (typeof args.secret !== "string") throw new Error("Missing required string parameter: secret");
        const securityAudit = auditTotpSecret(args.secret);
        if (args.counter !== undefined && args.counter !== null) {
          data = {
            ...generateHotp({
              secret: args.secret,
              counter: Number(args.counter),
              digits: args.digits ?? 6,
              algorithm: args.algorithm ?? "SHA1",
            }),
            securityAudit,
          };
        } else if (args.verifyToken) {
          data = {
            ...verifyTotp({
              secret: args.secret,
              token: args.verifyToken,
              window: args.window ?? 1,
              digits: args.digits ?? 6,
              period: args.period ?? 30,
              algorithm: args.algorithm ?? "SHA1",
            }),
            securityAudit,
          };
        } else {
          data = {
            ...generateTotp({
              secret: args.secret,
              digits: args.digits ?? 6,
              period: args.period ?? 30,
              algorithm: args.algorithm ?? "SHA1",
            }),
            securityAudit,
          };
        }
      } else if (name === "anbocode_status_balance") {
        const client = createClient();
        const [status, balance] = await Promise.all([client.getStatus(), client.getBalance()]);
        data = { status, balance };
      } else if (name === "anbocode_search_catalog") {
        const client = createClient();
        const catalog = await client.listCatalog({ country: args.country, keyword: args.keyword });
        const result = { catalog };
        if (args.projectId) {
          result.offers = await client.getOffers({
            projectId: args.projectId,
            country: args.country,
            channel: args.channel,
          });
        }
        data = result;
      } else if (name === "anbocode_create_sms_order") {
        if (!args.projectId) throw new Error("Missing required parameter: projectId");
        const client = createClient();
        data = await client.createOrder({
          projectId: args.projectId,
          country: args.country,
          channel: args.channel,
          projectName: args.projectName,
          projectToken: args.projectToken,
          verificationType: args.verificationType,
          operator: args.operator,
          excludePrefixes: args.excludePrefixes,
          maxPriceCoins: args.maxPriceCoins,
        });
      } else if (name === "anbocode_wait_sms_code") {
        if (args.orderId === undefined || args.orderId === null) {
          throw new Error("Missing required parameter: orderId");
        }
        const client = createClient();
        data = await client.waitForOrder(args.orderId, {
          timeoutSec: args.timeoutSec ?? 120,
          intervalSec: args.intervalSec ?? 5,
          autoRelease: Boolean(args.autoRelease),
        });
      } else if (name === "anbocode_release_order") {
        if (args.orderId === undefined || args.orderId === null) {
          throw new Error("Missing required parameter: orderId");
        }
        const client = createClient();
        data =
          args.kind === "email"
            ? await client.releaseEmailOrder(args.orderId)
            : await client.releaseOrder(args.orderId);
      } else if (name === "anbocode_email_order") {
        const client = createClient();
        if (args.action === "create") {
          if (!args.site) throw new Error("Missing required parameter for action='create': site");
          data = await client.createEmailOrder({ site: args.site });
        } else if (args.action === "get") {
          if (args.orderId === undefined) throw new Error("Missing required parameter for action='get': orderId");
          data = await client.getEmailOrder(args.orderId);
        } else if (args.action === "wait") {
          if (args.orderId === undefined) throw new Error("Missing required parameter for action='wait': orderId");
          data = await client.waitForEmailOrder(args.orderId, {
            timeoutSec: args.timeoutSec ?? 120,
            intervalSec: args.intervalSec ?? 5,
            autoRelease: Boolean(args.autoRelease),
          });
        } else if (args.action === "list") {
          data = await client.listEmailOrders({ status: args.status });
        } else {
          throw new Error(`Unsupported action: ${args.action}`);
        }
      } else {
        return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${name}` } };
      }

      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
        },
      };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [{ type: "text", text: `Error: ${err.message}` }],
        },
      };
    }
  }

  return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } };
}

function writeFramed(reply, useContentLength) {
  const payload = JSON.stringify(reply);
  if (useContentLength) {
    const byteLen = Buffer.byteLength(payload, "utf8");
    process.stdout.write(`Content-Length: ${byteLen}\r\n\r\n${payload}`);
  } else {
    process.stdout.write(`${payload}\n`);
  }
}

export function startMcpServer() {
  let buffer = Buffer.alloc(0);

  async function processMessage(rawJson, useContentLength) {
    try {
      const msg = JSON.parse(rawJson);
      const reply = await handleMcpRequest(msg);
      if (reply) writeFramed(reply, useContentLength);
    } catch (err) {
      writeFramed(
        { jsonrpc: "2.0", id: null, error: { code: -32700, message: err.message } },
        useContentLength
      );
    }
  }

  function drain() {
    while (buffer.length > 0) {
      const headerStart = buffer.slice(0, 15).toString("utf8").toLowerCase();
      if (headerStart.startsWith("content-length:")) {
        const sepIdx = buffer.indexOf("\r\n\r\n");
        if (sepIdx === -1) return;
        const headerText = buffer.slice(0, sepIdx).toString("utf8");
        const lenMatch = headerText.match(/content-length:\s*(\d+)/i);
        if (!lenMatch) {
          buffer = buffer.slice(sepIdx + 4);
          continue;
        }
        const contentLen = Number(lenMatch[1]);
        const bodyStart = sepIdx + 4;
        if (buffer.length < bodyStart + contentLen) return;
        const body = buffer.slice(bodyStart, bodyStart + contentLen).toString("utf8");
        buffer = buffer.slice(bodyStart + contentLen);
        void processMessage(body, true);
      } else {
        const nlIdx = buffer.indexOf("\n");
        if (nlIdx === -1) return;
        const line = buffer.slice(0, nlIdx).toString("utf8").trim();
        buffer = buffer.slice(nlIdx + 1);
        if (!line) continue;
        void processMessage(line, false);
      }
    }
  }

  process.stdin.on("data", (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    drain();
  });

  process.stdin.on("end", () => {
    const tail = buffer.toString("utf8").trim();
    if (tail) {
      buffer = Buffer.alloc(0);
      void processMessage(tail, false);
    }
  });
}
