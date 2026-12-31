<div align="center">

# anbocode-cli

**零依赖 OTP/SMS 与邮件 QA 工作台、`.eml` 激活链接提取器、本地 Webhook 捕获收件箱、CI 模板门禁、47 国 Sender ID 合规审计、QR/HOTP/TOTP 调试器、矢量 PDF 报告与 AnBoCode OpenAPI v1 官方客户端 —— CLI + 14 工具 MCP Server。**

<p>
  <a href="https://www.npmjs.com/package/anbocode-cli"><img src="https://img.shields.io/npm/v/anbocode-cli?style=flat-square&color=0958D9&labelColor=0F172A" alt="npm version" /></a>
  <a href="https://www.npmjs.com/package/anbocode-cli"><img src="https://img.shields.io/npm/dm/anbocode-cli?style=flat-square&color=0958D9&labelColor=0F172A" alt="npm downloads" /></a>
  <img src="https://img.shields.io/badge/node-%3E%3D20-0958D9?style=flat-square&labelColor=0F172A" alt="Node.js >= 20" />
  <img src="https://img.shields.io/badge/dependencies-0-0958D9?style=flat-square&labelColor=0F172A" alt="零依赖" />
  <img src="https://img.shields.io/badge/mcp%20tools-14-0958D9?style=flat-square&labelColor=0F172A" alt="14 个 MCP 工具" />
  <img src="https://img.shields.io/badge/license-MIT-0958D9?style=flat-square&labelColor=0F172A" alt="MIT 许可证" />
  <a href="https://www.anbocode.com/"><img src="https://img.shields.io/badge/website-anbocode.com-0958D9?style=flat-square&labelColor=0F172A" alt="AnBoCode" /></a>
  <a href="https://glama.ai/mcp/servers/anbocodeHQ/anbocode-cli"><img src="https://glama.ai/mcp/servers/anbocodeHQ/anbocode-cli/badges/score.svg" alt="Glama MCP Server" /></a>
</p>

<p>
  <a href="https://github.com/anbocodeHQ/anbocode-cli/blob/main/README.md">English</a> ·
  <strong>简体中文</strong> ·
  <a href="https://www.anbocode.com/">AnBoCode 官网</a> ·
  <a href="https://api.anbowork.com/api/otp/v1/openapi.json">OpenAPI 3.1 规范</a>
</p>

```bash
# 一键启动零依赖本地 QA 工作台 + SMS Webhook 捕获收件箱（127.0.0.1）
npx anbocode-cli serve --open
```

<p>
  <img src="https://raw.githubusercontent.com/anbocodeHQ/anbocode-cli/main/assets/demo.gif?v=3" alt="anbocode-cli v0.3.0 终端 QA 演示" width="860" />
</p>

</div>

> **合规与用途说明：** 仅限合法授权的产品开发、QA 回归测试、E2E 注册/登录流程验证、2FA 调试及短信/邮件送达率检测使用。API Key（`otpk_...`）在所有报错与日志中均会自动脱敏。

---

## 与主流工具能力对比

<p align="center">
  <img src="https://raw.githubusercontent.com/anbocodeHQ/anbocode-cli/main/assets/vs-mainstream-zh.png?v=3" alt="anbocode-cli v0.3.0 对比主流 OTP 与 SMS 测试工具" width="860" />
</p>

---

## 快速上手（CLI）

```bash
# 1. 本地 4 标签 QA 工作台 + SMS Webhook 收件箱（支持 JSON & Twilio 表单）
npx anbocode-cli serve --port 4010 --open

# 2. CI 模板门禁（UCS-2 或超 1 条直接退出码 2，并导出矢量 PDF 与零 CDN HTML 报告）
npx anbocode-cli sms-audit "Your code is “482910” — valid for 5 min." \
  --require-gsm7 --max-segments 1 --pdf sms-report.pdf --html sms-report.html

# 3. 离线解析 .eml / MIME / HTML 验证邮件，同时提取 OTP 与激活链接（Magic Link）
npx anbocode-cli extract-email --file signup.eml --domain app.example.com
LINK=$(npx anbocode-cli extract-email --file signup.eml --link-only)

# 4. E.164 号码校验与 47 国 Sender ID 合规矩阵 PDF
npx anbocode-cli phone "07700 900123" --country GB
npx anbocode-cli sender-id "AnBoCode" --countries all --pdf sender-matrix.pdf

# 5. RFC 6238 TOTP 密钥强度审计 + 终端二维码 / 矢量 SVG 二维码
npx anbocode-cli totp GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ --audit --qr --qr-svg 2fa.svg
npx anbocode-cli hotp GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ --counter 0 --digits 6

# 6. 运行环境与 API 连通性自检
npx anbocode-cli doctor
```

---

## AI Agent 接入（Skills &amp; 14 工具 MCP Server）

```bash
npx skills add anbocodeHQ/anbocode-cli
```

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

- **8 个离线免 Key 工具**：`extract_otp_code`、`extract_email_verification`、`audit_sms_template`、`audit_sms_batch`、`parse_e164_phone`、`audit_sender_id`、`generate_totp_code`、`render_otpauth_qr`
- **6 个在线 OpenAPI v1 工具**：`anbocode_status_balance`、`anbocode_search_catalog`、`anbocode_create_sms_order`、`anbocode_wait_sms_code`、`anbocode_release_order`、`anbocode_email_order`

---

## 开源许可

MIT © [AnBoCode](https://www.anbocode.com/)
