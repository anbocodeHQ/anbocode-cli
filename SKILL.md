---
name: anbocode-cli
description: Zero-dependency OTP/SMS & Email QA workbench, .eml magic-link extractor, local webhook catcher, CI template gate, 47-country Sender ID compliance auditor, QR/HOTP/TOTP debugger, vector PDF reports, and live AnBoCode OpenAPI v1 QA client via CLI or 14-tool MCP server.
---

# anbocode-cli Skill (v0.3.0)

Use this tool for lawful, authorized development, QA, E2E sign-up/login flow testing, and SMS/email delivery checks.

## Offline Commands (no API key required)
- `npx anbocode-cli serve [--port 0] [--open]` — interactive 4-tab QA workbench + `POST /webhook/sms` local webhook catcher.
- `npx anbocode-cli extract "<sms text>" [--domain host] [--code-only] [--json]`
- `npx anbocode-cli extract-email --file signup.eml [--domain host] [--code-only | --link-only] [--json]`
- `npx anbocode-cli sms-audit "<template>" [--file path] [--max-segments N] [--require-gsm7] [--require-webotp domain] [--html out.html] [--pdf out.pdf] [--json]` (exit code `2` on CI gate failure)
- `npx anbocode-cli phone "<number>" [--country ISO] [--json]`
- `npx anbocode-cli sender-id "<name>" [--countries all|US,GB,DE,SG,AU,JP] [--pdf out.pdf] [--json]`
- `npx anbocode-cli totp "<base32-or-otpauth-uri>" [--verify code] [--audit] [--qr] [--qr-svg out.svg] [--code-only] [--json]`
- `npx anbocode-cli hotp "<base32-or-otpauth-uri>" [--counter 0] [--digits 6] [--code-only] [--json]`
- `npx anbocode-cli doctor [--json]`

## Live AnBoCode OpenAPI v1 Commands (requires `ANBOCODE_API_KEY`)
- `npx anbocode-cli status --json`
- `npx anbocode-cli balance --json`
- `npx anbocode-cli catalog [--country ISO] [--keyword kw] --json`
- `npx anbocode-cli order --project <id> [--country ISO] --wait --auto-release [--code-only] --json`
- `npx anbocode-cli release <orderId> [--kind sms|email] --json`
- `npx anbocode-cli email <create|get|wait|list> [orderId] [--site domain] [--code-only] --json`

## MCP Server (14 tools)
Run `npx -y anbocode-cli mcp` over stdio to expose:
- Offline (8): `extract_otp_code`, `extract_email_verification`, `audit_sms_template`, `audit_sms_batch`, `parse_e164_phone`, `audit_sender_id`, `generate_totp_code`, `render_otpauth_qr`
- Live OpenAPI v1 (6): `anbocode_status_balance`, `anbocode_search_catalog`, `anbocode_create_sms_order`, `anbocode_wait_sms_code`, `anbocode_release_order`, `anbocode_email_order`
