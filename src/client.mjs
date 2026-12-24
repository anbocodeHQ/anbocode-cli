import { extractOtp } from "./extract.mjs";

export const DEFAULT_BASE_URL = "https://api.anbowork.com/api/otp/v1";

/**
 * Redact an API key so secrets never appear in logs or error messages.
 */
export function maskApiKey(key) {
  const raw = String(key ?? "").trim();
  if (!raw) return "";
  if (raw.length <= 10) return "***";
  return `${raw.slice(0, 5)}***${raw.slice(-4)}`;
}

export class AnBoCodeApiError extends Error {
  constructor(message, { status = 0, code = 0, path = "" } = {}) {
    super(message);
    this.name = "AnBoCodeApiError";
    this.status = status;
    this.code = code;
    this.path = path;
  }
}

function redactSecretFromText(text, secret) {
  const str = String(text ?? "");
  if (!secret) return str;
  return str.split(secret).join(maskApiKey(secret));
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function enrichOrderOtp(order) {
  if (!order || typeof order !== "object") return order;
  const content = order.sms_content || order.content || "";
  const apiCode = order.sms_code || order.code || "";
  const parsed = content ? extractOtp(content) : { found: false, code: null, confidence: 0 };
  return {
    ...order,
    extractedOtp: apiCode || parsed.code || null,
    otpExtraction: parsed,
  };
}

/**
 * Zero-dependency HTTP client for the AnBoCode OpenAPI v1 (`/api/otp/v1`).
 */
export class AnBoCodeClient {
  constructor({
    apiKey = process.env.ANBOCODE_API_KEY || "",
    baseUrl = process.env.ANBOCODE_API_BASE || DEFAULT_BASE_URL,
    fetchImpl = globalThis.fetch,
    timeoutMs = 20000,
  } = {}) {
    this.apiKey = String(apiKey || "").trim();
    this.baseUrl = String(baseUrl || DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.fetchImpl = fetchImpl;
    this.timeoutMs = timeoutMs;
  }

  requireKey() {
    if (!this.apiKey) {
      throw new AnBoCodeApiError(
        "Missing ANBOCODE_API_KEY. Offline tools (extract, sms-audit, phone, totp) work without a key; for live QA testing, get an API key at https://www.anbocode.com/."
      );
    }
  }

  async request(method, path, { query = null, body = null } = {}) {
    this.requireKey();
    const url = new URL(`${this.baseUrl}${path}`);
    if (query) {
      for (const [k, v] of Object.entries(query)) {
        if (v !== undefined && v !== null && String(v) !== "") {
          url.searchParams.set(k, String(v));
        }
      }
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const res = await this.fetchImpl(url.toString(), {
        method,
        headers: {
          Authorization: `Bearer ${this.apiKey}`,
          Accept: "application/json",
          ...(body ? { "Content-Type": "application/json" } : {}),
        },
        body: body ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      });

      const rawText = await res.text();
      let payload = null;
      try {
        payload = rawText ? JSON.parse(rawText) : null;
      } catch {
        payload = null;
      }

      if (!res.ok) {
        const msg = redactSecretFromText(
          payload?.msg || payload?.message || `HTTP ${res.status} on ${method} ${path}`,
          this.apiKey
        );
        throw new AnBoCodeApiError(msg, { status: res.status, code: payload?.code || 0, path });
      }

      if (payload && typeof payload === "object" && "code" in payload) {
        if (payload.code !== 0) {
          throw new AnBoCodeApiError(
            redactSecretFromText(payload.msg || `API error code ${payload.code}`, this.apiKey),
            { status: res.status, code: payload.code, path }
          );
        }
        return payload.data;
      }

      return payload;
    } catch (err) {
      if (err instanceof AnBoCodeApiError) throw err;
      throw new AnBoCodeApiError(redactSecretFromText(err?.message || String(err), this.apiKey), {
        path,
      });
    } finally {
      clearTimeout(timer);
    }
  }

  getStatus() {
    return this.request("GET", "/status");
  }

  getBalance() {
    return this.request("GET", "/balance");
  }

  listCountries() {
    return this.request("GET", "/countries");
  }

  listCatalog({ country, keyword } = {}) {
    return this.request("GET", "/catalog", { query: { country, keyword } });
  }

  searchProjects({ keyword, country } = {}) {
    return this.request("GET", "/projects", { query: { keyword, country } });
  }

  getOffers({ projectId, country, channel } = {}) {
    return this.request("GET", "/offers", {
      query: { project_id: projectId, country, channel },
    });
  }

  createOrder({
    projectId,
    country,
    channel,
    projectName,
    projectToken,
    verificationType,
    operator,
    excludePrefixes,
    maxPriceCoins,
  }) {
    const body = { project_id: projectId };
    if (country) body.country = country;
    if (channel) body.channel = channel;
    if (projectName) body.project_name = projectName;
    if (projectToken) body.project_token = projectToken;
    if (verificationType) body.verification_type = verificationType;
    if (operator) body.operator = operator;
    if (excludePrefixes) body.exclude_prefixes = excludePrefixes;
    if (maxPriceCoins !== undefined && maxPriceCoins !== null) body.max_price_coins = Number(maxPriceCoins);
    return this.request("POST", "/orders", { body });
  }

  listOrders({ status, page, pageSize } = {}) {
    return this.request("GET", "/orders", {
      query: { status, page, page_size: pageSize },
    });
  }

  getOrder(id) {
    return this.request("GET", `/orders/${encodeURIComponent(String(id))}`).then(enrichOrderOtp);
  }

  releaseOrder(id) {
    return this.request("POST", `/orders/${encodeURIComponent(String(id))}/release`);
  }

  async waitForOrder(id, { timeoutSec = 120, intervalSec = 5, autoRelease = false } = {}) {
    const deadline = Date.now() + Math.max(1, Number(timeoutSec)) * 1000;
    const intervalMs = Math.max(50, Number(intervalSec) * 1000);
    let last = null;

    while (true) {
      last = await this.getOrder(id);
      if (last?.status === "received" || last?.status === "refunded") {
        return { ...last, timedOut: false, autoReleased: false };
      }
      if (Date.now() >= deadline) break;
      await sleep(Math.min(intervalMs, Math.max(0, deadline - Date.now())));
    }

    if (autoRelease && last?.status !== "received" && last?.status !== "refunded") {
      const released = await this.releaseOrder(id);
      return { ...enrichOrderOtp(released), timedOut: true, autoReleased: true };
    }

    return { ...last, timedOut: true, autoReleased: false };
  }

  createEmailOrder({ site }) {
    return this.request("POST", "/email/orders", { body: { site } });
  }

  listEmailOrders({ status, page, pageSize } = {}) {
    return this.request("GET", "/email/orders", {
      query: { status, page, page_size: pageSize },
    });
  }

  getEmailOrder(id) {
    return this.request("GET", `/email/orders/${encodeURIComponent(String(id))}`).then(enrichOrderOtp);
  }

  releaseEmailOrder(id) {
    return this.request("POST", `/email/orders/${encodeURIComponent(String(id))}/release`);
  }

  async waitForEmailOrder(id, { timeoutSec = 120, intervalSec = 5, autoRelease = false } = {}) {
    const deadline = Date.now() + Math.max(1, Number(timeoutSec)) * 1000;
    const intervalMs = Math.max(50, Number(intervalSec) * 1000);
    let last = null;

    while (true) {
      last = await this.getEmailOrder(id);
      if (last?.status === "received" || last?.status === "refunded") {
        return { ...last, timedOut: false, autoReleased: false };
      }
      if (Date.now() >= deadline) break;
      await sleep(Math.min(intervalMs, Math.max(0, deadline - Date.now())));
    }

    if (autoRelease && last?.status !== "received" && last?.status !== "refunded") {
      const released = await this.releaseEmailOrder(id);
      return { ...enrichOrderOtp(released), timedOut: true, autoReleased: true };
    }

    return { ...last, timedOut: true, autoReleased: false };
  }
}
