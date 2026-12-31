import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  AnBoCodeClient,
  SUPPORTED_SENDER_ID_COUNTRIES,
  auditSenderId,
  auditSmsBatch,
  auditSmsText,
  auditTotpSecret,
  buildOtpAuthUri,
  encodeQrMatrix,
  evaluateSmsGate,
  extractEmailVerification,
  extractOtp,
  generateHotp,
  generateSenderIdPdf,
  generateSmsAuditPdf,
  generateTotp,
  maskApiKey,
  parseOtpAuthUri,
  parsePhone,
  renderQrSvg,
  renderQrTerminal,
  renderSmsAuditHtml,
  startWorkbenchServer,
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

describe("auditSmsText, CI gate, batch & HTML report", () => {
  it("handles GSM-7 basic and extended septets accurately", () => {
    const plain = auditSmsText("Your code is 482910.");
    assert.equal(plain.encoding, "GSM-7");
    assert.equal(plain.units, 20);
    assert.equal(plain.segments, 1);
    assert.equal(plain.otp.code, "482910");

    const ext = auditSmsText("Code: [482910] €5");
    assert.equal(ext.encoding, "GSM-7");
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

    const failGate = evaluateSmsGate(res, { requireGsm7: true, maxSegments: 1, requireWebOtp: "app.example.com" });
    assert.equal(failGate.passed, false);
    assert.ok(failGate.violations.length >= 3);
  });

  it("audits batches and renders standalone zero-CDN HTML report", () => {
    const batch = auditSmsBatch(
      [
        { id: "clean", text: "Code: 123456.\n@app.example.com #123456", expectedDomain: "app.example.com" },
        { id: "smart", text: "Your verification code is “482910” — please enter it within 5 minutes on your sign-in page." },
      ],
      { requireGsm7: true, maxSegments: 1 }
    );
    assert.equal(batch.total, 2);
    assert.equal(batch.passed, 1);
    assert.equal(batch.failed, 1);
    assert.equal(batch.totalSegmentsSaved, 1);

    const html = renderSmsAuditHtml(batch);
    assert.ok(html.includes("<!doctype html>"));
    assert.ok(html.includes("clean"));
    assert.ok(html.includes("smart"));
    assert.ok(!html.includes("https://cdn."), "HTML report must be zero-CDN");
  });
});

describe("parsePhone & auditSenderId", () => {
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

  it("validates Alphanumeric Sender IDs and flags regional restrictions", () => {
    const ok = auditSenderId("AnBoCode", { countries: ["US", "GB", "SG"] });
    assert.equal(ok.valid, true);
    assert.equal(ok.kind, "alphanumeric");
    assert.equal(ok.matrix.find((m) => m.country === "US").status, "unsupported_fallback_numeric");
    assert.equal(ok.matrix.find((m) => m.country === "GB").status, "supported");
    assert.equal(ok.matrix.find((m) => m.country === "SG").status, "preRegistrationRequired");

    const tooLong = auditSenderId("VeryLongBrandName");
    assert.equal(tooLong.valid, false);

    const numeric = auditSenderId("889900");
    assert.equal(numeric.kind, "numeric");
    assert.ok(numeric.warnings.length > 0);
  });
});

describe("TOTP & HOTP (RFC 6238 / RFC 4226)", () => {
  const rfcSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // ASCII "12345678901234567890"

  it("matches official RFC 6238 TOTP SHA1 test vector", () => {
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

  it("matches official RFC 4226 HOTP Appendix D test vectors", () => {
    assert.equal(generateHotp({ secret: rfcSecret, counter: 0, digits: 6 }).code, "755224");
    assert.equal(generateHotp({ secret: rfcSecret, counter: 1, digits: 6 }).code, "287082");
  });

  it("builds/parses otpauth URIs and audits secret entropy", () => {
    const uri = buildOtpAuthUri({
      type: "totp",
      issuer: "AnBoCode",
      account: "qa@example.com",
      secret: rfcSecret,
      digits: 8,
      period: 30,
      algorithm: "SHA1",
    });
    const parsed = parseOtpAuthUri(uri);
    assert.equal(parsed.issuer, "AnBoCode");
    assert.equal(parsed.account, "qa@example.com");
    assert.equal(parsed.digits, 8);
    assert.equal(generateTotp({ secret: uri, timestamp: 59 * 1000 }).code, "94287082");

    const strong = auditTotpSecret(rfcSecret);
    assert.equal(strong.grade, "strong");
    assert.equal(strong.keyBits, 160);

    const weak = auditTotpSecret("JBSWY3DPEHPK3PXP"); // 80 bits
    assert.equal(weak.grade, "weak");
    assert.equal(weak.keyBits, 80);
  });
});

describe("Local QA Workbench & Webhook Catcher", () => {
  it("serves HTML UI and captures JSON + Twilio form-encoded SMS webhooks", async () => {
    const wb = await startWorkbenchServer({ port: 0, open: false });
    try {
      const uiRes = await fetch(`${wb.url}/`);
      assert.equal(uiRes.status, 200);
      const html = await uiRes.text();
      assert.ok(html.includes("AnBoCode Local OTP"));

      const jsonHook = await fetch(`${wb.url}/webhook/sms`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ from: "AnBoCode", to: "+14155550199", text: "Your code is 771122." }),
      });
      assert.equal(jsonHook.status, 201);
      const rec1 = await jsonHook.json();
      assert.equal(rec1.extractedOtp, "771122");

      const formHook = await fetch(`${wb.url}/webhook/sms`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: "From=TwilioQA&To=%2B447700900123&Body=Login+code%3A+334455",
      });
      assert.equal(formHook.status, 201);
      const rec2 = await formHook.json();
      assert.equal(rec2.extractedOtp, "334455");

      const inboxRes = await fetch(`${wb.url}/api/inbox`);
      const inbox = await inboxRes.json();
      assert.equal(inbox.total, 2);

      const filtered = await (await fetch(`${wb.url}/api/inbox?to=7700900123`)).json();
      assert.equal(filtered.total, 1);
      assert.equal(filtered.items[0].extractedOtp, "334455");

      const del = await fetch(`${wb.url}/api/inbox`, { method: "DELETE" });
      assert.equal(del.status, 200);
      const afterClear = await (await fetch(`${wb.url}/api/inbox`)).json();
      assert.equal(afterClear.total, 0);
    } finally {
      await wb.close();
    }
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

describe("CLI & MCP subprocess E2E (v0.3.0)", () => {
  it("supports --version, --code-only, CI gate exit code 2, --html, --pdf, sender-id all, and hotp", async () => {
    const ver = await runCliSubprocess(["--version"]);
    assert.equal(ver.code, 0);
    assert.equal(ver.stdout.trim(), "0.3.0");

    const codeOnly = await runCliSubprocess(["extract", "Your login code is 314159.", "--code-only"]);
    assert.equal(codeOnly.code, 0);
    assert.equal(codeOnly.stdout.trim(), "314159");

    const htmlOut = path.join(os.tmpdir(), `anbocode-test-${Date.now()}.html`);
    const pdfOut = path.join(os.tmpdir(), `anbocode-test-${Date.now()}.pdf`);
    const sidPdfOut = path.join(os.tmpdir(), `anbocode-sid-${Date.now()}.pdf`);
    const batchFile = path.join(os.tmpdir(), `anbocode-batch-${Date.now()}.json`);
    const emlFile = path.join(os.tmpdir(), `anbocode-signup-${Date.now()}.eml`);
    const qrSvgFile = path.join(os.tmpdir(), `anbocode-qr-${Date.now()}.svg`);
    try {
      const gateFail = await runCliSubprocess([
        "sms-audit",
        "Your verification code is “482910” — please enter it within 5 minutes on your sign-in page.",
        "--require-gsm7",
        "--max-segments",
        "1",
        "--html",
        htmlOut,
        "--pdf",
        pdfOut,
        "--json",
      ]);
      assert.equal(gateFail.code, 2);
      assert.equal(JSON.parse(gateFail.stdout).gate.passed, false);
      assert.ok(readFileSync(htmlOut, "utf8").includes("<!doctype html>"));
      assert.equal(readFileSync(pdfOut).subarray(0, 8).toString("latin1"), "%PDF-1.4");

      writeFileSync(batchFile, JSON.stringify([{ id: "t1", text: "Code: 123456" }]), "utf8");
      const batchOk = await runCliSubprocess(["sms-audit", "--file", batchFile, "--require-gsm7", "--max-segments", "1", "--json"]);
      assert.equal(batchOk.code, 0);
      assert.equal(JSON.parse(batchOk.stdout).passed, 1);

      const sampleEml = [
        "From: AnBoCode <noreply@app.example.com>",
        "Subject: =?UTF-8?B?WW91ciB2ZXJpZmljYXRpb24gY29kZSBpcyA2Mjg0MTk=?=",
        "MIME-Version: 1.0",
        'Content-Type: multipart/alternative; boundary="b123"',
        "",
        "--b123",
        "Content-Type: text/plain; charset=utf-8",
        "Content-Transfer-Encoding: quoted-printable",
        "",
        "Your verification code is 628419.",
        "Confirm: https://app.example.com/verify?token=3Dabc123",
        "--b123",
        "Content-Type: text/html; charset=utf-8",
        "Content-Transfer-Encoding: quoted-printable",
        "",
        '<html><body><p>Code: <b>628419</b></p><a href=3D"https://app.example.com/verify?token=3Dabc123&amp;src=3Demail">Verify Email</a><a href=3D"https://app.example.com/unsubscribe">Unsubscribe</a></body></html>',
        "--b123--",
      ].join("\r\n");
      writeFileSync(emlFile, sampleEml, "utf8");

      const emailParsed = extractEmailVerification(sampleEml, { expectedDomain: "app.example.com" });
      assert.equal(emailParsed.found, true);
      assert.equal(emailParsed.primaryAction, "both");
      assert.equal(emailParsed.code, "628419");
      assert.ok(emailParsed.bestLink.url.includes("verify?token=abc123"));
      assert.equal(emailParsed.bestLink.domainMatch, true);
      assert.ok(!emailParsed.magicLinks.some((l) => l.url.includes("unsubscribe")));

      const linkCli = await runCliSubprocess(["extract-email", "--file", emlFile, "--domain", "app.example.com", "--link-only"]);
      assert.equal(linkCli.code, 0);
      assert.ok(linkCli.stdout.trim().startsWith("https://app.example.com/verify"));

      const qrRun = await runCliSubprocess(["totp", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "--audit", "--qr", "--qr-svg", qrSvgFile]);
      assert.equal(qrRun.code, 0);
      assert.ok(qrRun.stdout.includes("█") || qrRun.stdout.includes("▀"));
      assert.ok(readFileSync(qrSvgFile, "utf8").startsWith("<svg "));

      const sidAll = await runCliSubprocess(["sender-id", "AnBoCode", "--countries", "all", "--pdf", sidPdfOut, "--json"]);
      assert.equal(sidAll.code, 0);
      const sidJson = JSON.parse(sidAll.stdout);
      assert.equal(SUPPORTED_SENDER_ID_COUNTRIES.length, 47);
      assert.equal(sidJson.summary.total, 47);
      assert.equal(readFileSync(sidPdfOut).subarray(0, 8).toString("latin1"), "%PDF-1.4");
      assert.ok(generateSenderIdPdf(sidJson).toString("latin1").includes("%%EOF"));
      assert.ok(generateSmsAuditPdf(auditSmsText("Code: 123456"), { text: "Code: 123456" }).toString("latin1").includes("%%EOF"));
    } finally {
      rmSync(htmlOut, { force: true });
      rmSync(pdfOut, { force: true });
      rmSync(sidPdfOut, { force: true });
      rmSync(batchFile, { force: true });
      rmSync(emlFile, { force: true });
      rmSync(qrSvgFile, { force: true });
    }

    const sid = await runCliSubprocess(["sender-id", "AnBoCode", "--countries", "US,GB", "--json"]);
    assert.equal(sid.code, 0);
    assert.equal(JSON.parse(sid.stdout).valid, true);

    const hotp = await runCliSubprocess(["hotp", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "--counter", "0", "--json"]);
    assert.equal(hotp.code, 0);
    assert.equal(JSON.parse(hotp.stdout).code, "755224");

    const mat = encodeQrMatrix("otpauth://totp/AnBoCode:qa@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=AnBoCode");
    assert.ok(mat.length >= 25 && mat.length <= 49);
    assert.ok(renderQrTerminal("hello").length > 10);
    assert.ok(renderQrSvg("hello").includes("<rect"));
  });

  it("exposes all 14 MCP tools and executes the 8 offline tools over stdio", async () => {
    const child = spawn(process.execPath, [BIN_PATH, "mcp"], {
      stdio: ["pipe", "pipe", "pipe"],
    });

    const requests = [
      { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05" } },
      { jsonrpc: "2.0", id: 2, method: "tools/list" },
      { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "extract_otp_code", arguments: { text: "Code: 882244" } } },
      { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "audit_sms_template", arguments: { text: "Code: 882244" } } },
      { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "audit_sms_batch", arguments: { items: [{ id: "a", text: "Code: 882244" }], requireGsm7: true } } },
      { jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "parse_e164_phone", arguments: { phone: "+44 7700 900123" } } },
      { jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "audit_sender_id", arguments: { senderId: "AnBoCode", countries: ["all"] } } },
      { jsonrpc: "2.0", id: 8, method: "tools/call", params: { name: "generate_totp_code", arguments: { secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", counter: 1 } } },
      { jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "extract_email_verification", arguments: { content: "Code 445566 or https://app.example.com/verify?token=xyz", expectedDomain: "app.example.com" } } },
      { jsonrpc: "2.0", id: 10, method: "tools/call", params: { name: "render_otpauth_qr", arguments: { secretOrUri: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" } } },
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

    assert.equal(responses.get(1).result.serverInfo.version, "0.3.0");
    assert.equal(responses.get(2).result.tools.length, 14);
    assert.equal(JSON.parse(responses.get(3).result.content[0].text).code, "882244");
    assert.equal(JSON.parse(responses.get(4).result.content[0].text).encoding, "GSM-7");
    assert.equal(JSON.parse(responses.get(5).result.content[0].text).passed, 1);
    assert.equal(JSON.parse(responses.get(6).result.content[0].text).e164, "+447700900123");
    assert.equal(JSON.parse(responses.get(7).result.content[0].text).summary.total, 47);
    assert.equal(JSON.parse(responses.get(8).result.content[0].text).code, "287082");
    assert.equal(JSON.parse(responses.get(9).result.content[0].text).code, "445566");
    assert.ok(JSON.parse(responses.get(10).result.content[0].text).svg.startsWith("<svg "));
  });
});
