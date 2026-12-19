// Strict method-allowlisted, origin-locked Solana JSON-RPC proxy for Neat web.
// Keeps dedicated upstream RPC API keys strictly server-side (process.env.SOLANA_RPC_UPSTREAM).
// Never bundles or logs API keys.

const ALLOWED_METHODS = new Set([
  "getBalance",
  "getLatestBlockhash",
  "getAccountInfo",
  "getSlot",
  "sendTransaction",
  "getSignatureStatuses",
]);

const MAX_BODY_BYTES = 32_768;
const DEFAULT_ALLOWED_ORIGIN = "https://neat-web-gules.vercel.app";

function getHeader(req, name) {
  const v = req.headers?.[name.toLowerCase()];
  return Array.isArray(v) ? v[0] : v;
}

function sendJson(res, status, body, extraHeaders = {}) {
  res.statusCode = status;
  res.setHeader("content-type", "application/json; charset=utf-8");
  res.setHeader("cache-control", "no-store");
  res.setHeader("x-content-type-options", "nosniff");
  for (const [k, v] of Object.entries(extraHeaders)) res.setHeader(k, v);
  res.end(JSON.stringify(body));
}

async function readBodyLimited(req, maxBytes) {
  if (req.body !== undefined) {
    const raw = typeof req.body === "string" ? req.body : JSON.stringify(req.body);
    if (Buffer.byteLength(raw, "utf8") > maxBytes) {
      throw Object.assign(new Error("Request body too large"), { status: 413 });
    }
    return raw;
  }
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      throw Object.assign(new Error("Request body too large"), { status: 413 });
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString("utf8");
}

export function createRpcProxyHandler({
  upstreamUrl = process.env.SOLANA_RPC_UPSTREAM || "",
  allowedOrigin = process.env.RPC_ALLOWED_ORIGIN || DEFAULT_ALLOWED_ORIGIN,
  fetchImpl = fetch,
} = {}) {
  return async function handler(req, res) {
    const origin = getHeader(req, "origin") || "";
    const referer = getHeader(req, "referer") || "";
    const secFetchSite = getHeader(req, "sec-fetch-site") || "";
    const refererMatches = referer === allowedOrigin || referer.startsWith(allowedOrigin + "/");
    const originAllowed =
      origin === allowedOrigin ||
      (!origin && (secFetchSite === "same-origin" || refererMatches));

    if (req.method === "OPTIONS") {
      if (origin !== allowedOrigin) {
        return sendJson(res, 403, { error: "origin_forbidden" });
      }
      res.statusCode = 204;
      res.setHeader("access-control-allow-origin", allowedOrigin);
      res.setHeader("access-control-allow-methods", "POST, OPTIONS");
      res.setHeader("access-control-allow-headers", "content-type");
      res.setHeader("vary", "Origin");
      res.end();
      return;
    }

    if (req.method !== "POST") {
      return sendJson(res, 405, { error: "method_not_allowed" }, { allow: "POST, OPTIONS" });
    }

    if (!originAllowed) {
      return sendJson(res, 403, { error: "origin_forbidden" });
    }

    const corsHeaders = origin === allowedOrigin ? { "access-control-allow-origin": allowedOrigin, vary: "Origin" } : {};

    const ct = (getHeader(req, "content-type") || "").toLowerCase();
    if (!ct.includes("application/json")) {
      return sendJson(res, 415, { error: "unsupported_media_type" }, corsHeaders);
    }

    if (!upstreamUrl) {
      return sendJson(res, 503, { error: "rpc_not_configured" }, corsHeaders);
    }

    let raw;
    try {
      raw = await readBodyLimited(req, MAX_BODY_BYTES);
    } catch (e) {
      return sendJson(res, e.status || 400, { error: "payload_too_large" }, corsHeaders);
    }

    let payload;
    try {
      payload = JSON.parse(raw);
    } catch {
      return sendJson(res, 400, { error: "invalid_json" }, corsHeaders);
    }

    // Reject batch arrays and non-object JSON-RPC payloads.
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
      return sendJson(res, 400, { error: "invalid_rpc_request" }, corsHeaders);
    }

    const { jsonrpc, id, method, params } = payload;
    if (jsonrpc !== "2.0" || typeof method !== "string") {
      return sendJson(res, 400, { error: "invalid_rpc_request" }, corsHeaders);
    }

    if (!ALLOWED_METHODS.has(method)) {
      return sendJson(res, 403, { error: "rpc_method_not_allowed", method }, corsHeaders);
    }

    if (params !== undefined && !Array.isArray(params)) {
      return sendJson(res, 400, { error: "invalid_rpc_params" }, corsHeaders);
    }

    try {
      const upstream = await fetchImpl(upstreamUrl, {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: id ?? 1, method, params: params ?? [] }),
      });
      const text = await upstream.text();
      res.statusCode = upstream.status;
      res.setHeader("content-type", "application/json; charset=utf-8");
      res.setHeader("cache-control", "no-store");
      res.setHeader("x-content-type-options", "nosniff");
      for (const [k, v] of Object.entries(corsHeaders)) res.setHeader(k, v);
      res.end(text);
    } catch {
      // Never echo upstream URL or API key in error responses.
      sendJson(res, 502, { error: "upstream_rpc_error" }, corsHeaders);
    }
  };
}

export default createRpcProxyHandler();
