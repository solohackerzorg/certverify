// CertVerify backend: Cloudflare Worker + D1.
// Secrets (set with `wrangler secret put`, never commit them):
//   SIGNING_SECRET  - HMAC key that signs certificate tokens
//   ISSUER_API_KEY  - key an authorised issuer sends as a Bearer token
// Binding: DB (D1 database, see schema.sql)
// Optional var: ALLOWED_ORIGIN (defaults to the GitHub Pages origin)

const enc = new TextEncoder();

function b64url(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64urlDecodeToString(str) {
  const b = str.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b + "=".repeat((4 - (b.length % 4)) % 4));
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}
async function hmac(secret, message) {
  const key = await crypto.subtle.importKey(
    "raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  return b64url(await crypto.subtle.sign("HMAC", key, enc.encode(message)));
}
async function sha256(text) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(text)));
}
// Compare via digests so length and early-exit timing leak nothing useful.
async function secretMatches(given, expected) {
  if (!given || !expected) return false;
  const [a, b] = await Promise.all([sha256(given), sha256(expected)]);
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
function cors(env) {
  return {
    "Access-Control-Allow-Origin": env.ALLOWED_ORIGIN || "https://solohackerzorg.github.io",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
  };
}
function json(env, status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...cors(env) },
  });
}
async function isIssuer(request, env) {
  const auth = request.headers.get("Authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  return secretMatches(token, env.ISSUER_API_KEY);
}
function clean(value, max) {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}

async function issue(request, env) {
  if (!(await isIssuer(request, env))) return json(env, 401, { error: "Issuer authorisation required." });
  let data;
  try { data = await request.json(); } catch { return json(env, 400, { error: "Send JSON." }); }
  const payload = {
    v: 1,
    id: "CV-" + crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase(),
    name: clean(data.name, 120),
    course: clean(data.course, 160),
    issuer: clean(data.issuer, 120),
    issued: clean(data.issued, 10) || new Date().toISOString().slice(0, 10),
    grade: clean(data.grade, 40),
  };
  if (!payload.name || !payload.course || !payload.issuer) {
    return json(env, 400, { error: "name, course and issuer are required." });
  }
  if (!/^\d{4}-\d{2}-\d{2}$/.test(payload.issued)) {
    return json(env, 400, { error: "issued must be YYYY-MM-DD." });
  }
  const body = b64url(enc.encode(JSON.stringify(payload)));
  const token = body + "." + (await hmac(env.SIGNING_SECRET, body));
  await env.DB.prepare(
    "INSERT INTO certificates (id, name, course, issuer, grade, issued, token, status) VALUES (?, ?, ?, ?, ?, ?, ?, 'valid')"
  ).bind(payload.id, payload.name, payload.course, payload.issuer, payload.grade, payload.issued, token).run();
  return json(env, 201, { certificate: payload, token });
}

async function verify(request, env, url) {
  let token = url.searchParams.get("token") || "";
  if (!token && request.method === "POST") {
    try { token = (await request.json()).token || ""; } catch { /* handled below */ }
  }
  const [body, sig] = String(token).trim().split(".");
  if (!body || !sig) return json(env, 400, { valid: false, reason: "Token format is not correct." });
  const expected = await hmac(env.SIGNING_SECRET, body);
  if (!(await secretMatches(sig, expected))) {
    return json(env, 200, { valid: false, reason: "Signature does not match. Details may have been changed." });
  }
  let payload;
  try { payload = JSON.parse(b64urlDecodeToString(body)); }
  catch { return json(env, 200, { valid: false, reason: "Token could not be read." }); }
  // Signature alone is not enough: a revoked certificate must fail too.
  const row = await env.DB.prepare("SELECT status FROM certificates WHERE id = ?").bind(payload.id).first();
  if (!row) return json(env, 200, { valid: false, reason: "Certificate ID is not in the issuer record." });
  if (row.status !== "valid") return json(env, 200, { valid: false, reason: "This certificate has been revoked.", certificate: payload });
  return json(env, 200, { valid: true, certificate: payload });
}

async function revoke(request, env, id) {
  if (!(await isIssuer(request, env))) return json(env, 401, { error: "Issuer authorisation required." });
  const result = await env.DB.prepare(
    "UPDATE certificates SET status = 'revoked', revoked_at = datetime('now') WHERE id = ?"
  ).bind(id).run();
  const changed = result.meta && typeof result.meta.changes === "number" ? result.meta.changes : 1;
  if (!changed) return json(env, 404, { error: "Certificate not found." });
  return json(env, 200, { id, status: "revoked" });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") return new Response(null, { headers: cors(env) });
    if (!env.SIGNING_SECRET || !env.ISSUER_API_KEY || !env.DB) {
      return json(env, 500, { error: "Backend is not configured yet." });
    }
    if (url.pathname === "/health") return json(env, 200, { ok: true, service: "certverify" });
    if (url.pathname === "/api/certificates" && request.method === "POST") return issue(request, env);
    if (url.pathname === "/api/verify" && (request.method === "GET" || request.method === "POST")) return verify(request, env, url);
    const m = url.pathname.match(/^\/api\/certificates\/([^/]+)\/revoke$/);
    if (m && request.method === "POST") return revoke(request, env, decodeURIComponent(m[1]));
    return json(env, 404, { error: "Not found." });
  },
};
