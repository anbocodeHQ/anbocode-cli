<div align="center">

# anbocode-cli

**零依赖 OTP/SMS QA 工作台、本地 Webhook 捕获收件箱、CI 模板门禁、Sender ID 合规审计、RFC 4226/6238 HOTP &amp; TOTP 调试器，以及 AnBoCode OpenAPI v1 官方客户端 —— CLI + 12 工具 MCP Server。**

<p>
  <img src="https://img.shields.io/badge/node-%3E%3D20-0958D9?style=flat-square&labelColor=0F172A" alt="Node.js >= 20" />
  <img src="https://img.shields.io/badge/dependencies-0-0958D9?style=flat-square&labelColor=0F172A" alt="零依赖" />
  <img src="https://img.shields.io/badge/version-0.2.0-0958D9?style=flat-square&labelColor=0F172A" alt="v0.2.0" />
  <img src="https://img.shields.io/badge/mcp%20tools-12-0958D9?style=flat-square&labelColor=0F172A" alt="12 个 MCP 工具" />
  <img src="https://img.shields.io/badge/license-MIT-0958D9?style=flat-square&labelColor=0F172A" alt="MIT 许可证" />
  <a href="https://www.anbocode.com/"><img src="https://img.shields.io/badge/website-anbocode.com-0958D9?style=flat-square&labelColor=0F172A" alt="AnBoCode" /></a>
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
  <img src="https://raw.githubusercontent.com/anbocodeHQ/anbocode-cli/main/assets/workbench-preview.png?v=1" alt="anbocode-cli 本地 4 标签 QA 工作台预览" width="860" />
</p>

</div>

> **合规与用途说明：** 仅限合法授权的产品开发、QA 回归测试、E2E 注册/登录流程验证、2FA 调试及短信送达率检测使用。API Key（`otpk_...`）在所有报错与日志中均会自动脱敏。

---

## 与主流工具能力对比

<p align="center">
  <img src="https://raw.githubusercontent.com/anbocodeHQ/anbocode-cli/main/assets/vs-mainstream-zh.png?v=1" alt="anbocode-cli 对比主流 OTP 与 SMS 测试工具" width="860" />
</p>

| 检测与测试能力 | 普通正则 | Twilio 计算器（网页） | `oathtool` | 第三方接码脚本 | Mailosaur（$99+/月） | **`anbocode-cli` v0.2.0** |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| 多语种 OTP + WebOTP + 误报过滤 | 否 | 否 | 否 | 否 | 部分 | **是**（离线免 Key） |
| GSM-7 / UCS-2 拆条审计 + 隐形字符归一化 | 否 | 是 | 否 | 否 | 否 | **是**（离线免 Key） |
| 批量模板 CI 门禁（`--max-segments`，退出码 `2`） | 否 | 否 | 否 | 否 | 否 | **是** |
| 离线零 CDN 扁平 HTML QA 报告（`--html`） | 否 | 否 | 否 | 否 | 付费 | **是** |
| E.164 号码 + Alphanumeric Sender ID 合规矩阵 | 否 | 否 | 否 | 否 | 否 | **是**（15 国规则） |
| RFC 6238 TOTP + RFC 4226 HOTP + 熵值审计 | 否 | 否 | 部分 | 否 | 否 | **是** |
| 本地 SMS Webhook Catcher（`POST /webhook/sms`） | 否 | 否 | 否 | 否 | 付费云端 | **是**（`serve` 模式） |
| 在线测试号码 &amp; 临时邮箱 QA 接口 | 否 | 否 | 否 | 不稳 | 是（高价） | **是**（超时自动退款） |
| 零依赖本地 MCP Server（AI Agent 直连） | 否 | 否 | 否 | 否 | 否 | **是**（12 个工具） |

---

## 快速上手（CLI）

```bash
# 1. 本地 4 标签 QA 工作台 + SMS Webhook 收件箱（支持 JSON & Twilio 表单）
npx anbocode-cli serve --port 4010 --open

# 2. 纯验证码输出（无需 jq，直接供 Shell / Playwright 使用）
CODE=$(npx anbocode-cli extract "Order #99102 total \$49.00. Code: G-849201." --code-only)

# 3. CI 模板门禁（UCS-2 或超 1 条直接退出码 2，并导出零 CDN HTML 报告）
npx anbocode-cli sms-audit "Your code is “482910” — valid for 5 min." \
  --require-gsm7 --max-segments 1 --html sms-report.html

# 4. 批量模板审计
npx anbocode-cli sms-audit --file templates.json --require-gsm7 --max-segments 1 --html batch-report.html

# 5. E.164 与 Sender ID 国际合规矩阵
npx anbocode-cli phone "07700 900123" --country GB
npx anbocode-cli sender-id "AnBoCode" --countries US,GB,DE,SG,AU,JP

# 6. RFC 6238 TOTP 密钥强度审计 & RFC 4226 HOTP
npx anbocode-cli totp GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ --audit
npx anbocode-cli hotp GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ --counter 0 --digits 6

# 7. 运行环境与 API 连通性自检
npx anbocode-cli doctor
```

---

## MCP Server 接入（12 工具：6 离线免 Key + 6 在线 OpenAPI v1）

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

- **离线免 Key（6 个）**：`extract_otp_code`、`audit_sms_template`、`audit_sms_batch`、`parse_e164_phone`、`audit_sender_id`、`generate_totp_code`
- **在线 OpenAPI v1（6 个）**：`anbocode_status_balance`、`anbocode_search_catalog`、`anbocode_create_sms_order`、`anbocode_wait_sms_code`、`anbocode_release_order`、`anbocode_email_order`

---

## 本地测试

```bash
npm test
```

## 许可证

MIT © [AnBoCode](https://www.anbocode.com/)
