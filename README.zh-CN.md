<div align="center">

# anbocode-cli

**零依赖双模 CLI &amp; MCP Server —— 离线多语种 OTP 验证码提取、WebOTP 校验、GSM-7 / UCS-2 短信拆条成本审计、E.164 号码解析、RFC 6238 TOTP 调试，以及 AnBoCode OpenAPI v1 官方 QA 客户端。**

<p>
  <img src="https://img.shields.io/badge/node-%3E%3D20-0958D9?style=flat-square&labelColor=0F172A" alt="Node.js >= 20" />
  <img src="https://img.shields.io/badge/dependencies-0-0958D9?style=flat-square&labelColor=0F172A" alt="零依赖" />
  <img src="https://img.shields.io/badge/version-0.1.0-0958D9?style=flat-square&labelColor=0F172A" alt="v0.1.0" />
  <img src="https://img.shields.io/badge/mcp%20tools-10-0958D9?style=flat-square&labelColor=0F172A" alt="10 个 MCP 工具" />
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
# 免 Key 离线即用
npx anbocode-cli extract "Your verification code is 482910. Expires in 5 minutes."
```

</div>

> **合规与用途说明：** 仅限合法授权的产品开发、QA 回归测试、E2E 注册/登录流程验证、2FA 调试及短信送达率检测使用。API Key（`otpk_...`）在所有报错与日志中均会自动脱敏。

---

## 双模能力概览

| 模式 | 是否需要 Key | 包含能力 |
| :--- | :---: | :--- |
| **离线 QA 工具箱** | 无需 Key | 多语种 OTP 提取（EN/ZH/JA/KO/ES/FR/DE/RU/PT，自动过滤金额/日期/时间/单号误报）、WICG WebOTP 格式校验、GSM-7 / UCS-2 短信拆条与隐形字符审计、ITU-T E.164 号码校验、RFC 6238 TOTP &amp; `otpauth://` 生成与核验 |
| **AnBoCode OpenAPI v1 在线模式** | `ANBOCODE_API_KEY` | 服务状态与余额查询、180+ 国家与地区目录/实时库存/报价、测试手机号与临时邮箱下单、自动轮询并提取验证码、超时自动释放退款 |

---

## 快速上手（CLI）

### 1. 离线工具（免 Key）

```bash
# 智能提取验证码（过滤金额、日期、时间、订单号干扰）
npx anbocode-cli extract "Order #99102 total \$49.00. Your login code is G-849201." --json

# 校验 WICG WebOTP 标准短信格式
npx anbocode-cli extract $'Your code is 628419.\n@app.example.com #628419' --domain app.example.com

# 审计短信编码（揪出导致拆条成本翻倍的弯引号/破折号等隐形非 GSM 字符）
npx anbocode-cli sms-audit "Your code is “482910” — valid for 5 min."

# 解析与校验 ITU-T E.164 国际号码
npx anbocode-cli phone "+1 (415) 555-0199"
npx anbocode-cli phone "07700 900123" --country GB

# 本地生成或校验 RFC 6238 TOTP（2FA 测试）
npx anbocode-cli totp GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
npx anbocode-cli totp "otpauth://totp/Example:qa@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example" --json
```

### 2. 在线真机接码测试（可选配置 Key）

前往 [www.anbocode.com](https://www.anbocode.com/) 获取 `otpk_...` 密钥后配置环境变量：

```bash
export ANBOCODE_API_KEY="otpk_your_key_here"

npx anbocode-cli status
npx anbocode-cli balance
npx anbocode-cli catalog --country US --keyword tg
npx anbocode-cli order --project tg --country US --wait --timeout 120 --auto-release --json
npx anbocode-cli email create --site example.com --json
```

---

## MCP Server 接入（Claude Code / Cursor / Windsurf）

不填 `ANBOCODE_API_KEY` 也可直接调用全部 4 个离线 QA 工具：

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

### 提供 10 个 MCP 工具
- **离线只读（4 个）**：`extract_otp_code`、`audit_sms_template`、`parse_e164_phone`、`generate_totp_code`
- **在线 OpenAPI v1（6 个）**：`anbocode_status_balance`、`anbocode_search_catalog`、`anbocode_create_sms_order`、`anbocode_wait_sms_code`、`anbocode_release_order`、`anbocode_email_order`

---

## 本地测试

```bash
npm test
```

## 许可证

MIT © [AnBoCode](https://www.anbocode.com/)
