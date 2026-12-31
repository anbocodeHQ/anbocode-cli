# AnBoCode OTP & SMS QA CLI & MCP Server

Zero-dependency dual-mode CLI and 14-tool MCP server for offline SMS & `.eml` Email OTP / Magic Link extraction, GSM-7/UCS-2 segment auditing, 47-country Sender ID compliance matrices, E.164 validation, RFC 4226/6238 HOTP/TOTP + ISO/IEC 18004 QR codes, vector PDF/HTML reports, and AnBoCode OpenAPI v1 QA testing.

- **Official Website**: [anbocode.com](https://www.anbocode.com/)
- **GitHub Repository**: [github.com/anbocodeHQ/anbocode-cli](https://github.com/anbocodeHQ/anbocode-cli)
- **npm Package**: [anbocode-cli](https://www.npmjs.com/package/anbocode-cli)
- **Glama MCP Directory**: [glama.ai/mcp/servers/anbocodeHQ/anbocode-cli](https://glama.ai/mcp/servers/anbocodeHQ/anbocode-cli)

## Run as an MCP Server (Default Container Command)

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

## License

MIT — Maintained by [AnBoCode](https://www.anbocode.com/)
