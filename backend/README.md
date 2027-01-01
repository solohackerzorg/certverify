# CertVerify backend

Cloudflare Worker API with a D1 database. Signing happens on the server, so the signing secret never reaches a browser.

## Endpoints

Public:

- `GET /health` service status, version and feature list
- `GET /api/verify` with `token` query parameter: verify a signed token
- `POST /api/verify` with JSON `{ "token": "..." }`
- `GET /api/certificates/:id` public lookup by certificate ID (case-insensitive), without exposing the token

Issuer only, with `Authorization: Bearer <ISSUER_API_KEY>`:

- `POST /api/certificates` issue one certificate
- `POST /api/certificates/bulk` issue 1 to 100 certificates atomically (all-or-nothing); invalid rows, duplicate custom IDs and already-existing IDs stop the whole batch before issuing
- `GET /api/certificates?q=&status=&issuer=&limit=&offset=` search and list records
- `GET /api/stats` totals for valid, not-yet-valid, expired, revoked, issuers and courses
- `GET /api/audit?certificateId=&action=&limit=&offset=` audit events
- `POST /api/certificates/:id/revoke` revoke with optional JSON reason

Certificate fields: `id` (optional custom serial, 1-64 letters, numbers or hyphens; case-insensitively unique, `409` if it already exists), `name`, `course`, `issuer`, `grade`, `courseCode`, `recipientEmail`, `issued`, `expires`, and `metadata` object. Dates must be real `YYYY-MM-DD` dates and expiry cannot be before issue.

Verification checks the signature, the database record (including grade and course code), revocation, expiry and future issue dates. A mathematically correct signature is not enough for a revoked or expired certificate.

## Rate limiting

Responses include `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset` and `X-Request-Id`. The built-in limiter is in memory per Worker isolate, so it is a useful guardrail but not a globally exact quota. For strict production limits, put Cloudflare rate limiting rules in front of the Worker. Set `RATE_LIMIT_PER_MINUTE` in `wrangler.toml` vars.

## Files

- `worker.js` API, no dependencies
- `schema.sql` fresh database schema
- `migrations/0002_advanced.sql` upgrade for the first schema
- `migrations/0003_custom_id_unique.sql` case-insensitive unique index on certificate IDs (1.4.0)
- `wrangler.toml.example` deployment template, no secrets
- `test.mjs` local tests with an in-memory D1 stand-in

## Deployment

1. Create the D1 database and copy its ID into `wrangler.toml`.
2. Apply `schema.sql` for a fresh database, or the migrations for an existing database (including `0003_custom_id_unique.sql` when upgrading to 1.4.0).
3. Set secrets with `wrangler secret put SIGNING_KEYS` (JSON map of key ID to secret) and `wrangler secret put ISSUER_API_KEY`. Existing deployments may keep `SIGNING_SECRET`; it is treated as legacy key `v1`.
4. Deploy the Worker.
5. In CertVerify settings, choose Issuer API mode and enter the Worker URL. Enter the issuer key only on a trusted issuer device; the page keeps it in tab session storage only.

## Tests

```bash
node backend/test.mjs
```

Covered: authorisation, validation, issuing, tampering, lookup, bulk issuing, expiry, search, stats, revocation, audit log, invalid bulk batches, compact payloads, legacy tokens, key rotation and unknown key IDs.


## Key rotation

Tokens include a key ID (`kid`). Configure signing keys as a JSON secret and choose the active key with a normal variable:

```bash
wrangler secret put SIGNING_KEYS
# paste: {"v1":"old-secret","v2":"new-secret"}
```

```toml
[vars]
ACTIVE_KID = "v2"
```

Rotation procedure:

1. Generate a new strong secret. Never reuse the issuer API key as a signing secret.
2. Add it to `SIGNING_KEYS` under a new ID such as `v2`, keeping every old key that issued certificates still in circulation.
3. Deploy with the old `ACTIVE_KID` first and confirm `/health` lists both key IDs. `/health` exposes key IDs only, never secrets.
4. Set `ACTIVE_KID = "v2"` and deploy again. New certificates are signed with `v2`; old certificates verify with their recorded `kid`.
5. Test one old certificate and one new certificate.
6. Keep legacy keys until every certificate signed with them has expired or been revoked. Removing a key makes its tokens fail with `unknown_key`.
7. If a key leaked, rotate immediately, keep the leaked key only as long as needed for controlled verification, and revoke/reissue affected certificates. A leaked HMAC key can forge tokens, so database status and revocation checks remain important.

Backward compatibility: tokens issued before key IDs have no `kid` and are verified as `v1` using `SIGNING_SECRET`, or `SIGNING_KEYS.v1` if present. New payloads use compact keys (`i`, `n`, `c`, `u`, `d`, optional `g`, `cc`, `x`) to reduce token length; old long-key payloads still verify.

## Short QR links

Issue responses include `verificationPath` as `/api/certificates/:id` for short ID lookup and `tokenVerificationPath` for full token verification. Frontends should put the short ID URL in QR codes when the API is reachable. This keeps QR density low even with long names or course titles. Use the token link only when record lookup is unavailable, print QR codes at least 25 mm wide with a quiet zone, and test scanning before printing.
