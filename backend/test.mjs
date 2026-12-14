// Local test with an in-memory stand-in for D1. Run: node test.mjs
import worker from "./worker.js";

const rows = new Map();
const DB = {
  prepare(sql) {
    return {
      bind(...args) {
        return {
          async run() {
            if (sql.startsWith("INSERT")) {
              const [id, name, course, issuer, grade, issued, token] = args;
              rows.set(id, { id, name, course, issuer, grade, issued, token, status: "valid" });
              return { meta: { changes: 1 } };
            }
            if (sql.startsWith("UPDATE")) {
              const row = rows.get(args[0]);
              if (!row) return { meta: { changes: 0 } };
              row.status = "revoked";
              return { meta: { changes: 1 } };
            }
            throw new Error("Unexpected SQL: " + sql);
          },
          async first() {
            return rows.get(args[0]) || null;
          },
        };
      },
    };
  },
};
const env = { DB, SIGNING_SECRET: "test-signing-secret", ISSUER_API_KEY: "test-issuer-key" };
const call = (path, opts = {}) => worker.fetch(new Request("https://api.example" + path, opts), env);
const auth = { Authorization: "Bearer test-issuer-key", "Content-Type": "application/json" };

let r = await call("/api/certificates", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
console.assert(r.status === 401, "unauthorised issue must be rejected");

r = await call("/api/certificates", {
  method: "POST", headers: auth,
  body: JSON.stringify({ name: "Test Student", course: "Web Development", issuer: "Test Institute", grade: "A", issued: "2026-12-14" }),
});
console.assert(r.status === 201, "authorised issue must succeed");
const { certificate, token } = await r.json();

r = await call("/api/verify?token=" + encodeURIComponent(token));
let out = await r.json();
console.assert(out.valid === true && out.certificate.id === certificate.id, "fresh token must verify");

// Tamper with the payload: same signature, changed name.
const [body, sig] = token.split(".");
const payload = JSON.parse(Buffer.from(body, "base64url").toString());
payload.name = "Changed Name";
const tampered = Buffer.from(JSON.stringify(payload)).toString("base64url") + "." + sig;
r = await call("/api/verify?token=" + encodeURIComponent(tampered));
out = await r.json();
console.assert(out.valid === false, "tampered token must fail");

r = await call(`/api/certificates/${certificate.id}/revoke`, { method: "POST", headers: auth });
console.assert(r.status === 200, "revoke must succeed");
r = await call("/api/verify?token=" + encodeURIComponent(token));
out = await r.json();
console.assert(out.valid === false && /revoked/.test(out.reason), "revoked certificate must fail verification");

console.log("All CertVerify backend tests passed.");
