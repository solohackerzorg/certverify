# CertVerify backend

Cloudflare Worker API with a D1 database. Signing happens on the server, so the signing secret never reaches a browser.

## Endpoints

Public:

- `GET /health` service status, version and feature list
- `GET /api/verify?token=...` verify a signed token
- `POST /api/verify` with JSON `{ "token": "..." }`
- `GET /api/certificates/:id` public lookup by certificate ID, without exposing the token

Issuer only, with `Authorization: Bearer <ISSUER_API_KEY>`:

- `POST /api/certificates` issue one certificate
- `POST /api/certificates/bulk` issue 1 to 100 certificates; invalid rows stop the whole batch before issuing
- `GET /api/certificates?q=&status=&issuer=&limit=&offset=` search and list records
- `GET /api/stats` totals for valid, expired, revoked, issuers and courses
- `GET /api/audit?certificateId=&action=&limit=&offset=` audit events
- `POST /api/certificates/:id/revoke` revoke with optional JSON reason

Certificate fields: `name`, `course`, `issuer`, `grade`, `courseCode`, `recipientEmail`, `issued`, `expires`, and `metadata` object. Dates must be real `YYYY-MM-DD` dates and expiry cannot be before issue.

Verification checks the signature, the database record, revocation and expiry. A mathematically correct signature is not enough for a revoked or expired certificate.

## Rate limiting

Responses include `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset` and `X-Request-Id`. The built-in limiter is in memory per Worker isolate, so it is a useful guardrail but not a globally exact quota. For strict production limits, put Cloudflare rate limiting rules in front of the Worker. Set `RATE_LIMIT_PER_MINUTE` in `wrangler.toml` vars.

## Files

- `worker.js` API, no dependencies
- `schema.sql` fresh database schema
- `migrations/0002_advanced.sql` upgrade for the first schema
- `wrangler.toml.example` deployment template, no secrets
- `test.mjs` local tests with an in-memory D1 stand-in

## Deployment

1. Create the D1 database and copy its ID into `wrangler.toml`.
2. Apply `schema.sql` for a fresh database, or the migration for an existing first-version database.
3. Set secrets with `wrangler secret put SIGNING_SECRET` and `wrangler secret put ISSUER_API_KEY`.
4. Deploy the Worker.
5. In CertVerify settings, choose Issuer API mode and enter the Worker URL. Enter the issuer key only on a trusted issuer device; the page keeps it in tab session storage only.

## Tests

```bash
node backend/test.mjs
```

Covered: authorisation, validation, issuing, tampering, lookup, bulk issuing, expiry, search, stats, revocation, audit log and invalid bulk batches.
