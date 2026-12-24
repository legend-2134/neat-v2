// Vercel Edge/Serverless handler for OFAC-sanctioned jurisdiction geoblock rewrites.
// Invoked strictly when `vercel.json` matches `x-vercel-ip-country` / `x-vercel-ip-country-region`.

export const config = { runtime: "edge" };

const BLOCKED_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Service Unavailable — Neat</title>
</head>
<body style="font-family:system-ui,-apple-system,sans-serif;background:#0b0e14;color:#e5e7eb;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:24px;">
  <main style="max-width:480px;text-align:center;">
    <h1 style="font-size:1.35rem;margin-bottom:12px;">Service Unavailable in Your Jurisdiction</h1>
    <p style="color:#9ca3af;line-height:1.55;">
      Access to this hosted interface is restricted in jurisdictions subject to comprehensive
      OFAC sanctions (Cuba, Iran, North Korea, Syria, Russia, Belarus, and the Crimea, Donetsk,
      and Luhansk regions).
    </p>
  </main>
</body>
</html>`;

export default function handler() {
  return new Response(BLOCKED_HTML, {
    status: 451,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "x-robots-tag": "noindex",
      "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
    },
  });
}
