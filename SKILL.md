---
name: anbocode-cli
description: Offline OTP extraction, WICG WebOTP validation, GSM-7/UCS-2 SMS template cost auditing, E.164 phone parsing, RFC 6238 TOTP debugging, and live AnBoCode OpenAPI v1 QA verification testing via CLI or MCP.
---

# anbocode-cli Skill

Use this tool for lawful, authorized development, QA, E2E sign-up/login flow testing, and SMS delivery checks.

## Offline Commands (no API key required)
- `npx anbocode-cli extract "<sms text>" [--domain host] [--json]`
- `npx anbocode-cli sms-audit "<sms template>" [--domain host] [--json]`
- `npx anbocode-cli phone "<number>" [--country ISO] [--json]`
- `npx anbocode-cli totp "<base32-or-otpauth-uri>" [--verify code] [--json]`

## Live AnBoCode OpenAPI v1 Commands (requires `ANBOCODE_API_KEY`)
- `npx anbocode-cli status --json`
- `npx anbocode-cli balance --json`
- `npx anbocode-cli catalog [--country ISO] [--keyword kw] --json`
- `npx anbocode-cli order --project <id> [--country ISO] --wait --auto-release --json`
- `npx anbocode-cli release <orderId> [--kind sms|email] --json`
- `npx anbocode-cli email <create|get|wait|list> [orderId] [--site domain] --json`

## MCP Server
Run `npx -y anbocode-cli mcp` over stdio to expose 10 tools (`extract_otp_code`, `audit_sms_template`, `parse_e164_phone`, `generate_totp_code`, `anbocode_status_balance`, `anbocode_search_catalog`, `anbocode_create_sms_order`, `anbocode_wait_sms_code`, `anbocode_release_order`, `anbocode_email_order`).
