FROM node:22-alpine

ARG VERSION=0.3.0

LABEL org.opencontainers.image.title="AnBoCode OTP & SMS QA CLI & MCP Server" \
      org.opencontainers.image.description="Zero-dependency dual-mode CLI and 14-tool MCP server for offline SMS/Email OTP & Magic Link extraction, GSM-7/UCS-2 auditing, 47-country Sender ID compliance, QR/HOTP/TOTP, vector PDF reports, and AnBoCode OpenAPI v1 QA testing." \
      org.opencontainers.image.url="https://www.anbocode.com/" \
      org.opencontainers.image.documentation="https://www.anbocode.com/" \
      org.opencontainers.image.source="https://github.com/anbocodeHQ/anbocode-cli" \
      org.opencontainers.image.vendor="AnBoCode" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}"

WORKDIR /app

COPY package.json LICENSE ./
COPY bin ./bin
COPY src ./src

RUN sed -i 's/\r$//' /app/bin/anbocode.mjs \
    && chmod +x /app/bin/anbocode.mjs \
    && ln -s /app/bin/anbocode.mjs /usr/local/bin/anbocode-cli \
    && ln -s /app/bin/anbocode.mjs /usr/local/bin/anbocode

USER node

ENTRYPOINT ["node", "/app/bin/anbocode.mjs"]
CMD ["mcp"]
