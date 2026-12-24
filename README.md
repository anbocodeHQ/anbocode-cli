<div align="center">

# anbocode-cli

**Zero-dependency dual-mode CLI &amp; MCP server for QA and E2E verification testing — offline multi-language OTP extraction, WebOTP validation, GSM-7 / UCS-2 SMS segment auditing, E.164 phone parsing, RFC 6238 TOTP debugging, and the live AnBoCode OpenAPI v1 client.**

<p>
  <img src="https://img.shields.io/badge/node-%3E%3D20-0958D9?style=flat-square&labelColor=0F172A" alt="Node.js >= 20" />
  <img src="https://img.shields.io/badge/dependencies-0-0958D9?style=flat-square&labelColor=0F172A" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/version-0.1.0-0958D9?style=flat-square&labelColor=0F172A" alt="v0.1.0" />
  <img src="https://img.shields.io/badge/mcp%20tools-10-0958D9?style=flat-square&labelColor=0F172A" alt="10 MCP Tools" />
  <img src="https://img.shields.io/badge/license-MIT-0958D9?style=flat-square&labelColor=0F172A" alt="MIT License" />
  <a href="https://www.anbocode.com/"><img src="https://img.shields.io/badge/website-anbocode.com-0958D9?style=flat-square&labelColor=0F172A" alt="AnBoCode" /></a>
</p>

<p>
  <strong>English</strong> ·
  <a href="https://github.com/anbocodeHQ/anbocode-cli/blob/main/README.zh-CN.md">简体中文</a> ·
  <a href="https://www.anbocode.com/">AnBoCode Website</a> ·
  <a href="https://api.anbowork.com/api/otp/v1/openapi.json">OpenAPI 3.1 Spec</a>
</p>

```bash
# Works instantly offline with zero API key
npx anbocode-cli extract "Your verification code is 482910. Expires in 5 minutes."
```

</div>

> **Compliance &amp; Intended Use:** Strictly for lawful, authorized development, QA, E2E sign-up/login flow testing, 2FA debugging, and SMS delivery checks. API keys (`otpk_...`) are redacted in all errors and never logged.

---

## Dual-Mode Architecture

| Mode | Auth Required | Capabilities |
| :--- | :---: | :--- |
| **Offline QA Utilities** | None | Multi-language OTP extractor (EN/ZH/JA/KO/ES/FR/DE/RU/PT), WICG WebOTP line validator, GSM-7 / UCS-2 SMS segment &amp; cost auditor, ITU-T E.164 phone parser, RFC 6238 TOTP &amp; `otpauth://` debugger |
| **Live AnBoCode OpenAPI v1** | `ANBOCODE_API_KEY` | Service status &amp; balance, 180+ countries &amp; regions catalog/offers, QA test phone &amp; temporary email orders, polling with automatic OTP extraction, timeout auto-release with refund |

---

## Quick Start (CLI)

### 1. Offline Tools (No Key Required)

```bash
# Extract OTP code while suppressing prices, dates, times, and order IDs
npx anbocode-cli extract "Order #99102 total \$49.00. Your login code is G-849201." --json

# Validate a WICG WebOTP SMS template
npx anbocode-cli extract $'Your code is 628419.\n@app.example.com #628419' --domain app.example.com

# Audit GSM-7 vs UCS-2 encoding & catch hidden smart punctuation that doubles SMS cost
npx anbocode-cli sms-audit "Your code is “482910” — valid for 5 min."

# Parse & validate an ITU-T E.164 phone number
npx anbocode-cli phone "+1 (415) 555-0199"
npx anbocode-cli phone "07700 900123" --country GB

# Generate or verify RFC 6238 TOTP codes for 2FA QA testing
npx anbocode-cli totp GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
npx anbocode-cli totp "otpauth://totp/Example:qa@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example" --json
```

### 2. Live AnBoCode OpenAPI v1 (Optional Key)

Get an API key (`otpk_...`) from [www.anbocode.com](https://www.anbocode.com/) and export it:

```bash
export ANBOCODE_API_KEY="otpk_your_key_here"

# Check service status & balance (1000 coins = $1.00 USD)
npx anbocode-cli status
npx anbocode-cli balance

# Browse priced QA services & real-time stock
npx anbocode-cli catalog --country US --keyword tg

# Reserve a test phone number, poll for the SMS code, and auto-refund on timeout
npx anbocode-cli order --project tg --country US --wait --timeout 120 --auto-release --json

# Manage temporary QA email verification orders
npx anbocode-cli email create --site example.com --json
npx anbocode-cli email wait 12345 --timeout 120 --auto-release --json
```

---

## MCP Server Setup (Claude Code / Cursor / Windsurf / Claude Desktop)

Add `anbocode-cli` to your MCP client configuration (the 4 offline tools work immediately even if `ANBOCODE_API_KEY` is omitted):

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

### Exposed MCP Tools (10)

| Tool | Mode | Read-Only | Purpose |
| :--- | :---: | :---: | :--- |
| `extract_otp_code` | Offline | Yes | Multi-language OTP extractor + WebOTP check + false-positive suppression |
| `audit_sms_template` | Offline | Yes | GSM-7 vs UCS-2 segment count, hidden Unicode detection &amp; ASCII savings |
| `parse_e164_phone` | Offline | Yes | E.164 normalization, country calling code detection &amp; masking |
| `generate_totp_code` | Offline | Yes | RFC 6238 TOTP generation &amp; verification (`otpauth://` supported) |
| `anbocode_status_balance` | Live API | Yes | Service status, TTL limits &amp; USD/coin balance |
| `anbocode_search_catalog` | Live API | Yes | Priced QA services, stock &amp; optional `/offers` quotes |
| `anbocode_create_sms_order` | Live API | No | Reserve a test phone number (auto-refunds if no code arrives) |
| `anbocode_wait_sms_code` | Live API | Yes | Poll order, auto-extract OTP, optional timeout auto-release |
| `anbocode_release_order` | Live API | No | Release a waiting phone/email order and refund coins |
| `anbocode_email_order` | Live API | No | Create, inspect, wait on, or list temporary QA email orders |

---

## Programmatic Usage (Node.js &gt;= 20)

```js
import {
  extractOtp,
  auditSmsText,
  parsePhone,
  generateTotp,
  AnBoCodeClient,
} from "anbocode-cli";

const otp = extractOtp("Your verification code is 482910. Expires in 5 min.");
const sms = auditSmsText("Your code is “482910” — do not share.");
const num = parsePhone("+44 7700 900123");
const totp = generateTotp({ secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" });
```

## Development

```bash
npm test
```

## License

MIT © [AnBoCode](https://www.anbocode.com/)
