<div align="center">

# anbocode-cli

**Zero-dependency OTP/SMS QA workbench, local webhook catcher, CI template gate, Sender ID compliance auditor, RFC 4226/6238 HOTP &amp; TOTP debugger, and live AnBoCode OpenAPI v1 client — CLI + 12-tool MCP server.**

<p>
  <img src="https://img.shields.io/badge/node-%3E%3D20-0958D9?style=flat-square&labelColor=0F172A" alt="Node.js >= 20" />
  <img src="https://img.shields.io/badge/dependencies-0-0958D9?style=flat-square&labelColor=0F172A" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/version-0.2.0-0958D9?style=flat-square&labelColor=0F172A" alt="v0.2.0" />
  <img src="https://img.shields.io/badge/mcp%20tools-12-0958D9?style=flat-square&labelColor=0F172A" alt="12 MCP Tools" />
  <img src="https://img.shields.io/badge/license-MIT-0958D9?style=flat-square&labelColor=0F172A" alt="MIT License" />
  <a href="https://www.anbocode.com/"><img src="https://img.shields.io/badge/website-anbocode.com-0958D9?style=flat-square&labelColor=0F172A" alt="AnBoCode" /></a>
  <a href="https://glama.ai/mcp/servers/anbocodeHQ/anbocode-cli"><img src="https://glama.ai/mcp/servers/anbocodeHQ/anbocode-cli/badges/score.svg" alt="Glama MCP Server" /></a>
</p>

<p>
  <strong>English</strong> ·
  <a href="https://github.com/anbocodeHQ/anbocode-cli/blob/main/README.zh-CN.md">简体中文</a> ·
  <a href="https://www.anbocode.com/">AnBoCode Website</a> ·
  <a href="https://api.anbowork.com/api/otp/v1/openapi.json">OpenAPI 3.1 Spec</a>
</p>

```bash
# Launch the zero-dep local QA Workbench + SMS Webhook Catcher (127.0.0.1)
npx anbocode-cli serve --open
```

<p>
  <img src="https://raw.githubusercontent.com/anbocodeHQ/anbocode-cli/main/assets/workbench-preview.png?v=1" alt="anbocode-cli local 4-tab QA workbench preview" width="860" />
</p>

</div>

> **Compliance &amp; Intended Use:** Strictly for lawful, authorized development, QA, E2E sign-up/login flow testing, 2FA debugging, and SMS delivery checks. API keys (`otpk_...`) are redacted in all errors and never logged.

---

## How `anbocode-cli` Compares

<p align="center">
  <img src="https://raw.githubusercontent.com/anbocodeHQ/anbocode-cli/main/assets/vs-mainstream.png?v=1" alt="anbocode-cli vs mainstream OTP and SMS QA tools" width="860" />
</p>

| Capability | Plain Regex | Twilio Calc (Web) | `oathtool` | SMS-Activate Scripts | Mailosaur ($99+/mo) | **`anbocode-cli` v0.2.0** |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Multi-language OTP + WebOTP + Anti-FP Filtering | No | No | No | No | Partial | **Yes** (Offline) |
| GSM-7 / UCS-2 Audit + Hidden Char Normalization | No | Yes | No | No | No | **Yes** (Offline) |
| Batch Template CI Gate (`--max-segments`, Exit `2`) | No | No | No | No | No | **Yes** |
| Standalone Flat HTML QA Report (`--html`) | No | No | No | No | Paid | **Yes** (Zero-CDN) |
| E.164 Phone + Alphanumeric Sender ID Matrix | No | No | No | No | No | **Yes** (15 countries) |
| RFC 6238 TOTP + RFC 4226 HOTP + Secret Audit | No | No | Partial | No | No | **Yes** |
| Local Webhook Catcher (`POST /webhook/sms`) | No | No | No | No | Paid Cloud | **Yes** (`serve` mode) |
| Live Real-Number &amp; Temp-Email QA API | No | No | No | Fragile | Yes ($$$) | **Yes** (Auto-refund) |
| Zero-Dep Local MCP Server for AI Agents | No | No | No | No | No | **Yes** (12 Tools) |

---

## Quick Start (CLI)

### 1. Local QA Workbench &amp; SMS Webhook Catcher (No Key Required)

```bash
# Start interactive 4-tab Workbench + local webhook catcher on 127.0.0.1
npx anbocode-cli serve --port 4010 --open

# Send JSON or Twilio form-encoded SMS webhooks to test your app offline
curl -X POST http://127.0.0.1:4010/webhook/sms \
  -H "Content-Type: application/json" \
  -d '{"from":"AnBoCode","to":"+14155550199","text":"Your login code is 482910."}'

# Long-poll the captured inbox from Playwright / CI tests
curl "http://127.0.0.1:4010/api/inbox?to=+14155550199&waitSec=10"
```

### 2. Offline QA Utilities &amp; CI Gates (No Key Required)

```bash
# Bare OTP code piping without jq (--code-only)
CODE=$(npx anbocode-cli extract "Order #99102 total \$49.00. Code: G-849201." --code-only)

# CI Policy Gate: fail with exit code 2 on UCS-2 or >1 segment & export flat HTML report
npx anbocode-cli sms-audit "Your code is “482910” — valid for 5 min." \
  --require-gsm7 --max-segments 1 --html sms-report.html

# Batch-audit templates from JSON or TXT
npx anbocode-cli sms-audit --file templates.json --require-gsm7 --max-segments 1 --html batch-report.html

# E.164 phone parsing & Alphanumeric Sender ID regional compliance matrix
npx anbocode-cli phone "07700 900123" --country GB
npx anbocode-cli sender-id "AnBoCode" --countries US,GB,DE,SG,AU,JP

# RFC 6238 TOTP (with secret bit-strength audit) & RFC 4226 HOTP
npx anbocode-cli totp GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ --audit
npx anbocode-cli hotp GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ --counter 0 --digits 6

# Runtime & API reachability diagnostics
npx anbocode-cli doctor
```

### 3. Live AnBoCode OpenAPI v1 (Optional Key)

Get an API key (`otpk_...`) from [www.anbocode.com](https://www.anbocode.com/) and export it:

```bash
export ANBOCODE_API_KEY="otpk_your_key_here"

npx anbocode-cli status
npx anbocode-cli balance
npx anbocode-cli catalog --country US --keyword tg

# Reserve a test phone number, poll for SMS, print bare OTP, auto-refund on timeout
CODE=$(npx anbocode-cli order --project tg --country US --wait --timeout 120 --auto-release --code-only)

# Temporary QA email verification orders
npx anbocode-cli email create --site example.com --json
npx anbocode-cli email wait 12345 --timeout 120 --auto-release --json
```

---

## MCP Server Setup (Claude Code / Cursor / Windsurf / Claude Desktop)

All 6 offline tools work immediately even when `ANBOCODE_API_KEY` is omitted:

```json
{
  "mcpServers": {
    "anbocode-cli": {
      "command": "npx",
      "args": ["-y", "anbocode-cli", "mcp"],
      "env": {
        "ANBOCODE_API_KEY": ""
      }
    }
  }
}
```

### Exposed MCP Tools (12)

| Tool | Mode | Read-Only | Purpose |
| :--- | :---: | :---: | :--- |
| `extract_otp_code` | Offline | Yes | Multi-language OTP extractor + WebOTP check + false-positive suppression |
| `audit_sms_template` | Offline | Yes | GSM-7 vs UCS-2 segment count, hidden Unicode detection &amp; ASCII savings |
| `audit_sms_batch` | Offline | Yes | Batch template audit with CI policy gates &amp; total savings summary |
| `parse_e164_phone` | Offline | Yes | E.164 normalization, country calling code detection &amp; masking |
| `audit_sender_id` | Offline | Yes | Alphanumeric Sender ID GSM check &amp; 15-country compliance matrix |
| `generate_totp_code` | Offline | Yes | RFC 6238 TOTP &amp; RFC 4226 HOTP generation/verification + entropy audit |
| `anbocode_status_balance` | Live API | Yes | Service status, TTL limits &amp; USD/coin balance |
| `anbocode_search_catalog` | Live API | Yes | Priced QA services, stock &amp; optional `/offers` quotes |
| `anbocode_create_sms_order` | Live API | No | Reserve a test phone number (auto-refunds if no code arrives) |
| `anbocode_wait_sms_code` | Live API | Yes | Poll order, auto-extract OTP, optional timeout auto-release |
| `anbocode_release_order` | Live API | No | Release a waiting phone/email order and refund coins |
| `anbocode_email_order` | Live API | No | Create, inspect, wait on, or list temporary QA email orders |

---

## Development

```bash
npm test
```

## License

MIT © [AnBoCode](https://www.anbocode.com/)
