import { RelayError } from "./errors.ts";

const BASE_HEADERS: Record<string, string> = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
};

export function json(status: number, body: unknown, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { ...BASE_HEADERS, ...extra } });
}

export function errorResponse(e: RelayError, extra: Record<string, string> = {}): Response {
  return json(e.status, { ...e.details, error: e.code, message: e.message }, { ...e.headers, ...extra });
}

export function corsHeaders(origin: string | null, allowed: string[]): Record<string, string> | null {
  if (origin === null) return {};
  if (!allowed.includes(origin)) return null;
  return { "access-control-allow-origin": origin, vary: "Origin" };
}

export function preflightResponse(origin: string | null, allowed: string[]): Response {
  const h = corsHeaders(origin, allowed);
  if (h === null || origin === null) return json(403, { error: "origin_not_allowed", message: "origin not allowed" });
  return new Response(null, {
    status: 204,
    headers: {
      ...h,
      "access-control-allow-methods": "POST, OPTIONS",
      "access-control-allow-headers": "content-type",
      "access-control-max-age": "600",
    },
  });
}

/** Reads at most `max` bytes of the body and parses it as JSON. */
export async function readJsonLimited(req: Request, max: number): Promise<unknown> {
  const ct = req.headers.get("content-type") ?? "";
  if (!/^application\/json(\s*;|$)/i.test(ct)) throw new RelayError(415, "unsupported_media_type", "content-type must be application/json");
  const cl = req.headers.get("content-length");
  if (cl !== null && (!/^\d+$/.test(cl) || Number(cl) > max)) throw new RelayError(413, "body_too_large", `body exceeds ${max} bytes`);
  if (!req.body) throw new RelayError(400, "invalid_body", "empty body");
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let n = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    n += value.length;
    if (n > max) {
      await reader.cancel().catch(() => undefined);
      throw new RelayError(413, "body_too_large", `body exceeds ${max} bytes`);
    }
    chunks.push(value);
  }
  const buf = new Uint8Array(n);
  let o = 0;
  for (const c of chunks) {
    buf.set(c, o);
    o += c.length;
  }
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(buf);
  } catch {
    throw new RelayError(400, "invalid_body", "body is not valid UTF-8");
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new RelayError(400, "invalid_body", "body is not valid JSON");
  }
}
