import { spawn } from "node:child_process";
import http from "node:http";
import { auditSmsText } from "./sms-audit.mjs";
import { extractOtp } from "./extract.mjs";
import { parsePhone } from "./phone.mjs";
import { auditSenderId } from "./sender-id.mjs";
import { auditTotpSecret, generateHotp, generateTotp } from "./totp.mjs";

const MAX_INBOX = 100;

function readRawBody(req, limitBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > limitBytes) {
        reject(new Error("Request body exceeds 1 MB limit."));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function parseWebhookBody(rawBody, contentType = "") {
  const ct = String(contentType).toLowerCase();
  if (ct.includes("application/x-www-form-urlencoded")) {
    const params = new URLSearchParams(rawBody);
    return {
      text: params.get("Body") || params.get("body") || params.get("text") || params.get("message") || "",
      from: params.get("From") || params.get("from") || "",
      to: params.get("To") || params.get("to") || "",
      source: "form-urlencoded",
    };
  }
  try {
    const json = JSON.parse(rawBody || "{}");
    return {
      text: json.text || json.body || json.Body || json.message || "",
      from: json.from || json.From || json.sender || "",
      to: json.to || json.To || json.recipient || "",
      source: "json",
    };
  } catch {
    return { text: rawBody, from: "", to: "", source: "raw" };
  }
}

function renderWorkbenchHtml() {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>AnBoCode Local OTP &amp; SMS QA Workbench</title>
  <style>
    *{box-sizing:border-box}
    body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#F8FAFC;color:#0F172A}
    header{background:#FFFFFF;border-bottom:1px solid #E2E8F0;padding:14px 24px;display:flex;justify-content:space-between;align-items:center}
    header h1{margin:0;font-size:18px;font-weight:700;color:#0F172A}
    header .sub{font-size:12px;color:#64748B}
    header a{color:#0958D9;text-decoration:none;font-weight:600;font-size:13px}
    .wrap{max-width:980px;margin:24px auto;padding:0 20px}
    .tabs{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:18px}
    .tab{background:#FFFFFF;border:1px solid #CBD5E1;color:#334155;padding:9px 16px;border-radius:8px;font-size:13px;font-weight:600;cursor:pointer}
    .tab.active{background:#0958D9;color:#FFFFFF;border-color:#0958D9}
    .panel{display:none;background:#FFFFFF;border:1px solid #E2E8F0;border-radius:12px;padding:22px}
    .panel.active{display:block}
    label{display:block;font-size:12px;font-weight:600;color:#475569;margin-bottom:6px;text-transform:uppercase;letter-spacing:.03em}
    textarea,input,select{width:100%;padding:10px 12px;border:1px solid #CBD5E1;border-radius:8px;font-size:14px;font-family:inherit;background:#FFFFFF;color:#0F172A}
    textarea{min-height:110px;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;resize:vertical}
    .row{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px;margin-bottom:14px}
    .btn{background:#0958D9;color:#FFFFFF;border:none;border-radius:8px;padding:9px 16px;font-size:13px;font-weight:600;cursor:pointer}
    .btn.secondary{background:#F1F5F9;color:#0F172A;border:1px solid #CBD5E1}
    .btn.danger{background:#FEF2F2;color:#B91C1C;border:1px solid #FECACA}
    .metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin:16px 0}
    .metric{background:#F8FAFC;border:1px solid #E2E8F0;border-radius:8px;padding:10px 12px}
    .metric span{display:block;font-size:11px;color:#64748B;text-transform:uppercase}
    .metric strong{font-size:16px;color:#0F172A}
    pre{background:#F1F5F9;border:1px solid #E2E8F0;border-radius:8px;padding:12px;font-size:13px;overflow:auto;white-space:pre-wrap;margin:10px 0}
    .chip{display:inline-block;background:#FEF3C7;color:#92400E;border:1px solid #FDE68A;padding:2px 7px;border-radius:6px;font-family:ui-monospace,monospace;font-size:12px;margin:2px}
    table{width:100%;border-collapse:collapse;font-size:13px;margin-top:12px}
    th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #E2E8F0}
    th{color:#475569;font-size:11px;text-transform:uppercase;background:#F8FAFC}
    .pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700}
    .ok{background:#DCFCE7;color:#166534}.warn{background:#FEF3C7;color:#92400E}.bad{background:#FEE2E2;color:#991B1B}
    .totp-big{font-size:40px;font-weight:800;letter-spacing:.14em;font-family:ui-monospace,monospace;color:#0958D9;margin:8px 0}
    .inbox-item{border:1px solid #E2E8F0;border-radius:10px;padding:12px;margin-top:10px;background:#F8FAFC}
  </style>
</head>
<body>
  <header>
    <div>
      <h1>AnBoCode Local OTP &amp; SMS QA Workbench</h1>
      <div class="sub">Zero-dependency &middot; 100% local on 127.0.0.1 &middot; Webhook endpoint: POST /webhook/sms</div>
    </div>
    <a href="https://www.anbocode.com/" target="_blank" rel="noopener">anbocode.com</a>
  </header>
  <div class="wrap">
    <div class="tabs">
      <button class="tab active" data-tab="sms">1. SMS &amp; OTP Auditor</button>
      <button class="tab" data-tab="phone">2. E.164 &amp; Sender ID</button>
      <button class="tab" data-tab="totp">3. TOTP / HOTP</button>
      <button class="tab" data-tab="inbox">4. Webhook Catcher (<span id="inbox-count">0</span>)</button>
    </div>

    <div id="tab-sms" class="panel active">
      <div class="row">
        <div>
          <label>Expected WebOTP Domain (optional)</label>
          <input id="sms-domain" placeholder="app.example.com" />
        </div>
      </div>
      <label>SMS Template Text</label>
      <textarea id="sms-input">Your verification code is “482910” — expires in 5 min.&#10;@app.example.com #482910</textarea>
      <div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap">
        <button class="btn" id="btn-audit-sms">Audit Template</button>
        <button class="btn secondary" id="btn-copy-norm" style="display:none">Copy GSM-7 Normalized</button>
      </div>
      <div id="sms-result"></div>
    </div>

    <div id="tab-phone" class="panel">
      <div class="row">
        <div>
          <label>Phone Number (E.164 or Local)</label>
          <input id="phone-input" value="+1 (415) 555-0199" />
        </div>
        <div>
          <label>Default Country ISO (optional)</label>
          <input id="phone-country" placeholder="GB" />
        </div>
      </div>
      <button class="btn" id="btn-check-phone">Validate Phone</button>
      <div id="phone-result"></div>
      <hr style="border:none;border-top:1px solid #E2E8F0;margin:20px 0" />
      <div class="row">
        <div>
          <label>Alphanumeric Sender ID</label>
          <input id="sender-input" value="AnBoCode" />
        </div>
        <div>
          <label>Countries (comma-separated ISO)</label>
          <input id="sender-countries" value="US,GB,DE,SG,AU,JP,FR,BR" />
        </div>
      </div>
      <button class="btn" id="btn-check-sender">Audit Sender ID</button>
      <div id="sender-result"></div>
    </div>

    <div id="tab-totp" class="panel">
      <div class="row">
        <div>
          <label>Base32 Secret or otpauth:// URI</label>
          <input id="totp-secret" value="GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" />
        </div>
        <div>
          <label>Algorithm / Digits / Counter (HOTP)</label>
          <div style="display:flex;gap:8px">
            <select id="totp-algo"><option>SHA1</option><option>SHA256</option><option>SHA512</option></select>
            <input id="totp-digits" type="number" min="6" max="8" value="6" />
            <input id="totp-counter" type="number" placeholder="HOTP" />
          </div>
        </div>
      </div>
      <button class="btn" id="btn-gen-totp">Generate &amp; Audit Secret</button>
      <div id="totp-result"></div>
    </div>

    <div id="tab-inbox" class="panel">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px">
        <div style="font-size:13px;color:#475569">Point your app or test runner to <code>POST ${""}</code><code id="webhook-url">/webhook/sms</code> (JSON or Twilio form-urlencoded).</div>
        <div style="display:flex;gap:8px">
          <button class="btn secondary" id="btn-sim-webhook">Simulate Test SMS</button>
          <button class="btn danger" id="btn-clear-inbox">Clear Inbox</button>
        </div>
      </div>
      <div id="inbox-list"></div>
    </div>
  </div>

  <script>
    const esc = (s) => String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
    document.getElementById('webhook-url').textContent = location.origin + '/webhook/sms';
    document.querySelectorAll('.tab').forEach(btn => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.tab,.panel').forEach(el => el.classList.remove('active'));
        btn.classList.add('active');
        document.getElementById('tab-' + btn.dataset.tab).classList.add('active');
        if (btn.dataset.tab === 'inbox') refreshInbox();
      });
    });

    async function postAudit(type, payload) {
      const r = await fetch('/api/audit', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({type, ...payload}) });
      return r.json();
    }

    let lastNorm = '';
    async function runSmsAudit() {
      const d = await postAudit('sms', { text: document.getElementById('sms-input').value, expectedDomain: document.getElementById('sms-domain').value });
      const normBtn = document.getElementById('btn-copy-norm');
      if (d.normalizedPreview) { lastNorm = d.normalizedPreview; normBtn.style.display = 'inline-block'; } else { normBtn.style.display = 'none'; }
      const chips = (d.nonGsmChars || []).map(c => '<span class="chip">' + esc(c.char === '\\u00A0' ? 'NBSP' : c.char) + ' ' + esc(c.codePoint) + (c.replacement !== null ? ' &rarr; ' + esc(JSON.stringify(c.replacement)) : '') + '</span>').join('');
      document.getElementById('sms-result').innerHTML =
        '<div class="metrics">' +
        '<div class="metric"><span>Encoding</span><strong>' + esc(d.encoding) + '</strong></div>' +
        '<div class="metric"><span>Segments</span><strong>' + d.segments + '</strong></div>' +
        '<div class="metric"><span>Units</span><strong>' + d.units + ' / ' + d.maxPerSegment + '</strong></div>' +
        '<div class="metric"><span>OTP Code</span><strong>' + esc(d.otp && d.otp.found ? d.otp.code + ' (' + d.otp.confidence + ')' : 'None') + '</strong></div>' +
        '<div class="metric"><span>WebOTP</span><strong>' + (d.webOtp && d.webOtp.present ? (d.webOtp.valid ? 'Valid' : 'Invalid') : 'Absent') + '</strong></div>' +
        '</div>' +
        (chips ? '<div><strong>Non-GSM Chars:</strong> ' + chips + '</div>' : '') +
        (d.normalizedPreview ? '<pre>' + esc(d.normalizedPreview) + '</pre>' : '') +
        (d.warnings && d.warnings.length ? '<pre>' + d.warnings.map(esc).join('\\n') + '</pre>' : '');
    }
    document.getElementById('btn-audit-sms').onclick = runSmsAudit;
    document.getElementById('btn-copy-norm').onclick = () => navigator.clipboard?.writeText(lastNorm);

    document.getElementById('btn-check-phone').onclick = async () => {
      const d = await postAudit('phone', { phone: document.getElementById('phone-input').value, defaultCountry: document.getElementById('phone-country').value });
      document.getElementById('phone-result').innerHTML = '<pre>' + esc(JSON.stringify(d, null, 2)) + '</pre>';
    };
    document.getElementById('btn-check-sender').onclick = async () => {
      const d = await postAudit('sender-id', { senderId: document.getElementById('sender-input').value, countries: document.getElementById('sender-countries').value.split(',').map(s=>s.trim()).filter(Boolean) });
      const rows = (d.matrix || []).map(r => {
        const cls = r.status === 'supported' ? 'ok' : r.status.includes('unsupported') ? 'bad' : 'warn';
        return '<tr><td><strong>' + esc(r.country) + '</strong></td><td><span class="pill ' + cls + '">' + esc(r.status) + '</span></td><td>' + esc(r.note) + '</td></tr>';
      }).join('');
      document.getElementById('sender-result').innerHTML = '<table><thead><tr><th>Country</th><th>Status</th><th>Guidance</th></tr></thead><tbody>' + rows + '</tbody></table>';
    };

    async function runTotp() {
      const cRaw = document.getElementById('totp-counter').value.trim();
      const d = await postAudit('totp', {
        secret: document.getElementById('totp-secret').value,
        algorithm: document.getElementById('totp-algo').value,
        digits: Number(document.getElementById('totp-digits').value || 6),
        counter: cRaw !== '' ? Number(cRaw) : null,
      });
      if (d.error) { document.getElementById('totp-result').innerHTML = '<pre>' + esc(d.error) + '</pre>'; return; }
      document.getElementById('totp-result').innerHTML =
        '<div class="totp-big">' + esc(d.code) + '</div>' +
        '<div style="font-size:13px;color:#475569">Key Strength: <strong>' + esc(d.securityAudit.grade) + ' (' + d.securityAudit.keyBits + ' bits)</strong>' +
        (d.remainingSec !== undefined ? ' &middot; Refreshes in <strong>' + d.remainingSec + 's</strong>' : ' &middot; HOTP counter <strong>' + d.counter + '</strong>') + '</div>';
    }
    document.getElementById('btn-gen-totp').onclick = runTotp;

    async function refreshInbox() {
      const r = await fetch('/api/inbox');
      const d = await r.json();
      document.getElementById('inbox-count').textContent = d.items.length;
      if (!d.items.length) {
        document.getElementById('inbox-list').innerHTML = '<p style="color:#64748B;font-size:13px">No webhook SMS captured yet.</p>';
        return;
      }
      document.getElementById('inbox-list').innerHTML = d.items.map(m =>
        '<div class="inbox-item">' +
        '<div style="display:flex;justify-content:space-between;font-size:12px;color:#475569">' +
        '<span>From: <strong>' + esc(m.from || '-') + '</strong> &rarr; To: <strong>' + esc(m.to || '-') + '</strong> (' + esc(m.encoding) + ', ' + m.segments + ' seg)</span>' +
        '<span>' + esc(m.receivedAt) + '</span></div>' +
        '<div style="margin:6px 0;font-family:ui-monospace,monospace;font-size:13px">' + esc(m.text) + '</div>' +
        (m.extractedOtp ? '<div><span class="pill ok">OTP: ' + esc(m.extractedOtp) + '</span></div>' : '') +
        '</div>'
      ).join('');
    }
    document.getElementById('btn-clear-inbox').onclick = async () => { await fetch('/api/inbox', { method:'DELETE' }); refreshInbox(); };
    document.getElementById('btn-sim-webhook').onclick = async () => {
      await fetch('/webhook/sms', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ from:'AnBoCode', to:'+14155550199', text:'Your QA verification code is ' + Math.floor(100000 + Math.random()*899999) + '.' }) });
      refreshInbox();
    };

    runSmsAudit();
    setInterval(refreshInbox, 3000);
  </script>
</body>
</html>`;
}

function openBrowser(url) {
  const platform = process.platform;
  if (platform === "win32") {
    spawn("cmd", ["/c", "start", "", url], { detached: true, stdio: "ignore" }).unref();
  } else if (platform === "darwin") {
    spawn("open", [url], { detached: true, stdio: "ignore" }).unref();
  } else {
    spawn("xdg-open", [url], { detached: true, stdio: "ignore" }).unref();
  }
}

/**
 * Start the zero-dependency local QA Workbench and SMS Webhook Catcher on 127.0.0.1.
 */
export async function startWorkbenchServer({ port = 0, host = "127.0.0.1", open = false } = {}) {
  const inbox = [];
  let nextId = 1;
  const waiters = new Set();

  function matchItems(toFilter) {
    const cleanTo = String(toFilter || "").trim();
    if (!cleanTo) return inbox;
    return inbox.filter((m) => String(m.to || "").includes(cleanTo));
  }

  function notifyWaiters() {
    for (const resolve of [...waiters]) resolve();
  }

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || "/", `http://${host}`);

    if (req.method === "GET" && url.pathname === "/favicon.ico") {
      res.writeHead(204);
      res.end();
      return;
    }

    if (req.method === "GET" && url.pathname === "/") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
      res.end(renderWorkbenchHtml());
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/audit") {
      try {
        const raw = await readRawBody(req);
        const body = JSON.parse(raw || "{}");
        let data;
        if (body.type === "sms") {
          data = auditSmsText(body.text || "", { expectedDomain: body.expectedDomain || undefined });
        } else if (body.type === "phone") {
          data = parsePhone(body.phone || "", body.defaultCountry || "");
        } else if (body.type === "sender-id") {
          data = auditSenderId(body.senderId || "", { countries: body.countries });
        } else if (body.type === "totp") {
          const securityAudit = auditTotpSecret(body.secret || "");
          if (body.counter !== null && body.counter !== undefined && body.counter !== "") {
            data = {
              ...generateHotp({
                secret: body.secret,
                counter: Number(body.counter),
                digits: Number(body.digits || 6),
                algorithm: body.algorithm || "SHA1",
              }),
              securityAudit,
            };
          } else {
            data = {
              ...generateTotp({
                secret: body.secret,
                digits: Number(body.digits || 6),
                algorithm: body.algorithm || "SHA1",
              }),
              securityAudit,
            };
          }
        } else {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: `Unsupported audit type: ${body.type}` }));
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(data));
      } catch (err) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: err.message }));
      }
      return;
    }

    if (req.method === "POST" && url.pathname === "/webhook/sms") {
      try {
        const raw = await readRawBody(req);
        const parsed = parseWebhookBody(raw, req.headers["content-type"]);
        const audit = auditSmsText(parsed.text);
        const otp = extractOtp(parsed.text);
        const record = {
          id: nextId++,
          receivedAt: new Date().toISOString(),
          from: parsed.from,
          to: parsed.to,
          text: parsed.text,
          source: parsed.source,
          extractedOtp: otp.found ? otp.code : null,
          otpConfidence: otp.confidence,
          encoding: audit.encoding,
          segments: audit.segments,
        };
        inbox.unshift(record);
        if (inbox.length > MAX_INBOX) inbox.length = MAX_INBOX;
        notifyWaiters();
        res.writeHead(201, { "Content-Type": "application/json" });
        res.end(JSON.stringify(record));
      } catch (err) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: err.message }));
      }
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/inbox") {
      const toFilter = url.searchParams.get("to") || "";
      const waitSec = Math.min(60, Math.max(0, Number(url.searchParams.get("waitSec") || 0)));
      const afterId = Number(url.searchParams.get("afterId") || 0);

      let items = matchItems(toFilter).filter((m) => m.id > afterId);
      if (items.length === 0 && waitSec > 0) {
        await new Promise((resolve) => {
          const timer = setTimeout(() => {
            waiters.delete(onMsg);
            resolve();
          }, waitSec * 1000);
          const onMsg = () => {
            clearTimeout(timer);
            waiters.delete(onMsg);
            resolve();
          };
          waiters.add(onMsg);
        });
        items = matchItems(toFilter).filter((m) => m.id > afterId);
      }

      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end(JSON.stringify({ total: items.length, items }));
      return;
    }

    if (req.method === "DELETE" && url.pathname === "/api/inbox") {
      inbox.length = 0;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ cleared: true }));
      return;
    }

    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Not found" }));
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(Number(port), host, resolve);
  });

  const addr = server.address();
  const url = `http://${host}:${addr.port}`;
  if (open) openBrowser(url);

  return {
    server,
    port: addr.port,
    host,
    url,
    close: async () => {
      server.closeAllConnections?.();
      await new Promise((resolve) => server.close(resolve));
    },
  };
}
