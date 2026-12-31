<div align="center">

# anbocode-cli

**Zero-dependency OTP/SMS &amp; Email QA workbench, `.eml` magic-link extractor, webhook catcher, CI template gate, 47-country Sender ID compliance auditor, QR/HOTP/TOTP debugger, vector PDF reports, and live AnBoCode OpenAPI v1 client — CLI + 14-tool MCP server.**

<p>
  <a href="https://www.npmjs.com/package/anbocode-cli"><img src="https://img.shields.io/npm/v/anbocode-cli?style=flat-square&color=0958D9&labelColor=0F172A" alt="npm version" /></a>
  <a href="https://www.npmjs.com/package/anbocode-cli"><img src="https://img.shields.io/npm/dm/anbocode-cli?style=flat-square&color=0958D9&labelColor=0F172A" alt="npm downloads" /></a>
  <img src="https://img.shields.io/badge/node-%3E%3D20-0958D9?style=flat-square&labelColor=0F172A" alt="Node.js >= 20" />
  <img src="https://img.shields.io/badge/dependencies-0-0958D9?style=flat-square&labelColor=0F172A" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/mcp%20tools-14-0958D9?style=flat-square&labelColor=0F172A" alt="14 MCP Tools" />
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
  <img src="https://raw.githubusercontent.com/anbocodeHQ/anbocode-cli/main/assets/demo.gif?v=3" alt="anbocode-cli v0.3.0 terminal QA workflow demo" width="860" />
</p>

</div>

> **Compliance &amp; Intended Use:** Strictly for lawful, authorized development, QA, E2E sign-up/login flow testing, 2FA debugging, and SMS/email delivery checks. API keys (`otpk_...`) are redacted in all errors and never logged.

---

## How `anbocode-cli` Compares

<p align="center">
  <img src="https://raw.githubusercontent.com/anbocodeHQ/anbocode-cli/main/assets/vs-mainstream.png?v=3" alt="anbocode-cli v0.3.0 vs mainstream OTP and SMS QA tools" width="860" />
</p>

---

## Quick Start (CLI)

### 1. Offline QA Utilities, Email Extractor, QR &amp; Vector PDF (No Key Required)

```bash
# Interactive 4-tab Workbench + local SMS webhook catcher on 127.0.0.1
npx anbocode-cli serve --port 4010 --open

# CI Policy Gate: fail with exit code 2 on UCS-2 or >1 segment & export PDF + HTML
npx anbocode-cli sms-audit "Your code is “482910” — valid for 5 min." \
  --require-gsm7 --max-segments 1 --pdf sms-report.pdf --html sms-report.html

# Parse raw .eml / MIME / HTML verification emails for OTP codes & Magic Links
npx anbocode-cli extract-email --file signup.eml --domain app.example.com
LINK=$(npx anbocode-cli extract-email --file signup.eml --link-only)

# Bare OTP code piping without jq (--code-only)
CODE=$(npx anbocode-cli extract "Order #99102 total \$49.00. Code: G-849201." --code-only)

# E.164 parsing & 47-market Alphanumeric Sender ID compliance matrix PDF
npx anbocode-cli phone "07700 900123" --country GB
npx anbocode-cli sender-id "AnBoCode" --countries all --pdf sender-matrix.pdf

# RFC 6238 TOTP (with entropy audit, terminal QR & vector SVG QR) + RFC 4226 HOTP
npx anbocode-cli totp GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ --audit --qr --qr-svg 2fa.svg
npx anbocode-cli hotp GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ --counter 0 --digits 6

# Runtime & API reachability diagnostics
npx anbocode-cli doctor
```

<details>
<summary><strong>Preview local 4-tab QA Workbench UI</strong></summary>

<p align="center">
  <img src="https://raw.githubusercontent.com/anbocodeHQ/anbocode-cli/main/assets/workbench-preview.png?v=1" alt="anbocode-cli local 4-tab QA workbench preview" width="860" />
</p>

</details>

### 2. Live AnBoCode OpenAPI v1 (Optional Key)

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

## AI Agent Setup (Skills &amp; 14-Tool MCP Server)

```bash
npx skills add anbocodeHQ/anbocode-cli
```

All **8 offline tools** work immediately even when `ANBOCODE_API_KEY` is omitted:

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

Or run via Docker (default `CMD ["mcp"]`, zero local Node.js required):

```json
{
  "mcpServers": {
    "anbocode-cli": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "anbohq/anbocode-cli"]
    }
  }
}
```

### Exposed MCP Tools (14)

| Tool | Mode | Read-Only | Purpose |
| :--- | :---: | :---: | :--- |
| `extract_otp_code` | Offline | Yes | Multi-language OTP extractor + WebOTP check + false-positive suppression |
| `extract_email_verification` | Offline | Yes | `.eml` / MIME / HTML parser extracting OTP codes &amp; Magic / Activation links |
| `audit_sms_template` | Offline | Yes | GSM-7 vs UCS-2 segment count, hidden Unicode detection &amp; ASCII savings |
| `audit_sms_batch` | Offline | Yes | Batch template audit with CI policy gates &amp; total savings summary |
| `parse_e164_phone` | Offline | Yes | E.164 normalization, country calling code detection &amp; masking |
| `audit_sender_id` | Offline | Yes | Alphanumeric Sender ID GSM check &amp; **47-market** compliance matrix |
| `generate_totp_code` | Offline | Yes | RFC 6238 TOTP &amp; RFC 4226 HOTP generation/verification + entropy audit |
| `render_otpauth_qr` | Offline | Yes | ISO/IEC 18004 QR encoder returning Unicode terminal QR &amp; vector SVG |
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
