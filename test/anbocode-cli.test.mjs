import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import http from "node:http";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  AnBoCodeClient,
  auditSmsText,
  extractOtp,
  generateTotp,
  maskApiKey,
  parseOtpAuthUri,
  parsePhone,
  validateWebOtp,
  verifyTotp,
} from "../src/index.mjs";

const BIN_PATH = fileURLToPath(new URL("../bin/anbocode.mjs", import.meta.url));

function runCliSubprocess(args) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [BIN_PATH, ...args], {
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
    child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, stdout, stderr }));
    child.stdin.end();
  });
}

describe("extractOtp & validateWebOtp", () => {
  it("extracts codes accurately while suppressing order IDs, amounts, dates, and times", () => {
    const r1 = extractOtp("Order #99102 paid $49.00 on 2026-12-24 at 14:30. Your verification code is 482910. Expires in 5 minutes.");
    assert.equal(r1.found, true);
    assert.equal(r1.code, "482910");
    assert.equal(r1.format, "numeric");
    assert.ok(r1.confidence >= 0.8);

    const r2 = extractOtp("G-849201 is your Google verification code.");
    assert.equal(r2.found, true);
    assert.equal(r2.code, "G-849201");
    assert.equal(r2.format, "prefixed");

    const r3 = extractOtp("您的验证码是 739 204，5分钟内有效。订单号 88123456。");
    assert.equal(r3.found, true);
    assert.equal(r3.code, "739204");
    assert.equal(r3.format, "grouped");

    const r4 = extractOtp("認証コードは 654321 です。10分以内に入力してください。");
    assert.equal(r4.found, true);
    assert.equal(r4.code, "654321");

    const r5 = extractOtp("Seu código de verificação é 246810.");
    assert.equal(r5.found, true);
    assert.equal(r5.code, "246810");
  });

  it("validates WICG WebOTP format and domain matching", () => {
    const sms = "Your verification code is 628419.\n@app.example.com #628419";
    const ok = extractOtp(sms, { expectedDomain: "app.example.com" });
    assert.equal(ok.code, "628419");
    assert.equal(ok.format, "webotp");
    assert.equal(ok.webOtp.valid, true);
    assert.equal(ok.webOtp.domainMatch, true);

    const badDomain = validateWebOtp(sms, "other.example.com");
    assert.equal(badDomain.valid, false);
    assert.equal(badDomain.domainMatch, false);

    const misplaced = validateWebOtp("@app.example.com #123456\nDo not share this code.");
    assert.equal(misplaced.present, true);
    assert.equal(misplaced.valid, false);
  });

  it("returns found=false when only prices and timestamps are present", () => {
    const r = extractOtp("Receipt: paid $1299.00 on 2026-12-24 at 10:25.");
    assert.equal(r.found, false);
    assert.equal(r.code, null);
  });
});

describe("auditSmsText", () => {
  it("handles GSM-7 basic and extended septets accurately", () => {
    const plain = auditSmsText("Your code is 482910.");
    assert.equal(plain.encoding, "GSM-7");
    assert.equal(plain.units, 20);
    assert.equal(plain.segments, 1);
    assert.equal(plain.otp.code, "482910");

    const ext = auditSmsText("Code: [482910] €5");
    assert.equal(ext.encoding, "GSM-7");
    // '[', ']', '€' each count as 2 septets (+3 over string length 17)
    assert.equal(ext.units, 20);
  });

  it("detects smart punctuation forcing UCS-2 and calculates segment savings", () => {
    const smart = "Your verification code is “482910” — please enter it within 5 minutes on your sign-in page.";
    const res = auditSmsText(smart);
    assert.equal(res.encoding, "UCS-2");
    assert.equal(res.segments, 2);
    assert.ok(res.nonGsmChars.length >= 3);
    assert.equal(res.normalizedEncoding, "GSM-7");
    assert.equal(res.normalizedSegments, 1);
    assert.equal(res.segmentsSavedIfNormalized, 1);
  });
});

describe("parsePhone", () => {
  it("parses and validates international and local E.164 phone numbers", () => {
    const us = parsePhone("+1 (415) 555-0199");
    assert.equal(us.valid, true);
    assert.equal(us.e164, "+14155550199");
    assert.equal(us.countryCode, "US");
    assert.equal(us.masked, "+141******99");

    const gb = parsePhone("07700 900123", "GB");
    assert.equal(gb.valid, true);
    assert.equal(gb.e164, "+447700900123");
    assert.equal(gb.countryCode, "GB");

    const de = parsePhone("0049 30 1234567");
    assert.equal(de.valid, true);
    assert.equal(de.e164, "+49301234567");
    assert.equal(de.countryCode, "DE");

    const bad = parsePhone("+1-123");
    assert.equal(bad.valid, false);
    assert.ok(bad.issues.length > 0);
  });
});

describe("TOTP (RFC 6238)", () => {
  const rfcSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // ASCII "12345678901234567890"

  it("matches official RFC 6238 SHA1 test vector", () => {
    const res = generateTotp({
      secret: rfcSecret,
      digits: 8,
      period: 30,
      algorithm: "SHA1",
      timestamp: 59 * 1000,
    });
    assert.equal(res.code, "94287082");

    const v = verifyTotp({
      secret: rfcSecret,
      token: "94287082",
      digits: 8,
      period: 30,
      algorithm: "SHA1",
      timestamp: 59 * 1000,
    });
    assert.equal(v.valid, true);
    assert.equal(v.delta, 0);
  });

  it("parses otpauth URIs and generates matching code", () => {
    const uri = `otpauth://totp/AnBoCode:qa%40example.com?secret=${rfcSecret}&issuer=AnBoCode&digits=8&period=30&algorithm=SHA1`;
    const parsed = parseOtpAuthUri(uri);
    assert.equal(parsed.issuer, "AnBoCode");
    assert.equal(parsed.account, "qa@example.com");
    assert.equal(parsed.digits, 8);

    const res = generateTotp({ secret: uri, timestamp: 59 * 1000 });
    assert.equal(res.code, "94287082");
  });
});

describe("AnBoCodeClient (mock OpenAPI v1 server)", () => {
  it("handles balance, catalog, waitForOrder OTP extraction, autoRelease, and key redaction", async () => {
    const secretKey = "otpk_test_super_secret_9876";
    let pollCount = 0;
    let released = false;

    const server = http.createServer((req, res) => {
      const url = new URL(req.url, "http://127.0.0.1");
      assert.equal(req.headers.authorization, `Bearer ${secretKey}`);
      res.setHeader("Content-Type", "application/json");

      if (url.pathname === "/api/otp/v1/balance") {
        res.end(JSON.stringify({ code: 0, msg: "ok", data: { balance_coins: 2500, balance_usd: 2.5, currency: "USD" } }));
        return;
      }
      if (url.pathname === "/api/otp/v1/catalog") {
        res.end(JSON.stringify({ code: 0, msg: "ok", data: { items: [{ project_id: "tg", country: "US", price_coins: 500 }] } }));
        return;
      }
      if (url.pathname === "/api/otp/v1/orders/101") {
        pollCount += 1;
        if (pollCount < 2) {
          res.end(JSON.stringify({ code: 0, msg: "ok", data: { id: 101, status: "waiting", sms_code: "", sms_content: "" } }));
        } else {
          res.end(JSON.stringify({ code: 0, msg: "ok", data: { id: 101, status: "received", sms_code: "", sms_content: "Your code is 519304." } }));
        }
        return;
      }
      if (url.pathname === "/api/otp/v1/orders/202") {
        res.end(JSON.stringify({ code: 0, msg: "ok", data: { id: 202, status: "waiting", sms_code: "", sms_content: "" } }));
        return;
      }
      if (url.pathname === "/api/otp/v1/orders/202/release" && req.method === "POST") {
        released = true;
        res.end(JSON.stringify({ code: 0, msg: "ok", data: { id: 202, status: "refunded", refund_reason: "manual" } }));
        return;
      }
      if (url.pathname === "/api/otp/v1/leak-test") {
        res.statusCode = 401;
        res.end(JSON.stringify({ code: 401, msg: `Invalid key ${secretKey}` }));
        return;
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ code: 404, msg: "not found" }));
    });

    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = server.address().port;
    const client = new AnBoCodeClient({
      apiKey: secretKey,
      baseUrl: `http://127.0.0.1:${port}/api/otp/v1`,
    });

    try {
      const bal = await client.getBalance();
      assert.equal(bal.balance_usd, 2.5);

      const cat = await client.listCatalog({ country: "US", keyword: "tg" });
      assert.equal(cat.items.length, 1);

      const received = await client.waitForOrder(101, { timeoutSec: 5, intervalSec: 0.05 });
      assert.equal(received.status, "received");
      assert.equal(received.extractedOtp, "519304");
      assert.equal(pollCount, 2);

      const timedOut = await client.waitForOrder(202, { timeoutSec: 0.1, intervalSec: 0.05, autoRelease: true });
      assert.equal(timedOut.timedOut, true);
      assert.equal(timedOut.autoReleased, true);
      assert.equal(timedOut.status, "refunded");
      assert.equal(released, true);

      await assert.rejects(
        () => client.request("GET", "/leak-test"),
        (err) => {
          assert.ok(!err.message.includes(secretKey), "API key must be redacted from errors");
          assert.ok(err.message.includes(maskApiKey(secretKey)));
          return true;
        }
      );
    } finally {
      server.closeAllConnections?.();
      await new Promise((resolve) => server.close(resolve));
    }
  });
});

describe("CLI & MCP subprocess E2E", () => {
  it("runs CLI offline commands cleanly with --json", async () => {
    const ver = await runCliSubprocess(["--version"]);
    assert.equal(ver.code, 0);
    assert.equal(ver.stdout.trim(), "0.1.0");

    const ext = await runCliSubprocess(["extract", "Your login code is 314159.", "--json"]);
    assert.equal(ext.code, 0);
    assert.equal(JSON.parse(ext.stdout).code, "314159");

    const audit = await runCliSubprocess(["sms-audit", "Code: “482910”", "--json"]);
    assert.equal(audit.code, 0);
    assert.equal(JSON.parse(audit.stdout).encoding, "UCS-2");

    const ph = await runCliSubprocess(["phone", "+1 (415) 555-0199", "--json"]);
    assert.equal(ph.code, 0);
    assert.equal(JSON.parse(ph.stdout).e164, "+14155550199");

    const totp = await runCliSubprocess(["totp", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "--json"]);
    assert.equal(totp.code, 0);
    assert.equal(JSON.parse(totp.stdout).code.length, 6);
  });

  it("exposes all 10 MCP tools and executes the 4 offline tools over stdio", async () => {
    const child = spawn(process.execPath, [BIN_PATH, "mcp"], {
      stdio: ["pipe", "pipe", "pipe"],
    });

    const requests = [
      { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05" } },
      { jsonrpc: "2.0", id: 2, method: "tools/list" },
      { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "extract_otp_code", arguments: { text: "Code: 882244" } } },
      { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "audit_sms_template", arguments: { text: "Code: 882244" } } },
      { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "parse_e164_phone", arguments: { phone: "+44 7700 900123" } } },
      { jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "generate_totp_code", arguments: { secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" } } },
    ];

    const responses = new Map();
    const done = new Promise((resolve, reject) => {
      let buf = "";
      child.stdout.on("data", (chunk) => {
        buf += chunk.toString("utf8");
        let idx;
        while ((idx = buf.indexOf("\n")) !== -1) {
          const line = buf.slice(0, idx).trim();
          buf = buf.slice(idx + 1);
          if (!line) continue;
          const msg = JSON.parse(line);
          responses.set(msg.id, msg);
          if (responses.size === requests.length) resolve();
        }
      });
      child.on("error", reject);
      setTimeout(() => reject(new Error("MCP server test timed out")), 5000).unref();
    });

    for (const req of requests) child.stdin.write(`${JSON.stringify(req)}\n`);
    await done;
    child.stdin.end();

    assert.equal(responses.get(1).result.serverInfo.name, "io.github.anbocodeHQ/anbocode-cli");
    const tools = responses.get(2).result.tools;
    assert.equal(tools.length, 10);

    const r3 = JSON.parse(responses.get(3).result.content[0].text);
    assert.equal(r3.code, "882244");
    const r4 = JSON.parse(responses.get(4).result.content[0].text);
    assert.equal(r4.encoding, "GSM-7");
    const r5 = JSON.parse(responses.get(5).result.content[0].text);
    assert.equal(r5.e164, "+447700900123");
    const r6 = JSON.parse(responses.get(6).result.content[0].text);
    assert.equal(r6.code.length, 6);
  });
});
