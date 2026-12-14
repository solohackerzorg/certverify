# CertVerify backend

This backend moves certificate signing from the browser to a server. It is ready to deploy on Cloudflare Workers with a D1 database; deployment needs the account owner to sign in to Cloudflare and set the secrets described below.

## What changed in this design

The live demo signs in the browser, so the secret key is visible to whoever
uses the page. This backend moves signing to a server:

- `POST /api/certificates` issues a certificate. It needs the issuer key as a
  Bearer token, signs the token on the server with `SIGNING_SECRET`, and
  stores the certificate record.
- `GET /api/verify?token=...` is public. It checks the signature and then
  checks the database, so a revoked certificate fails even though its
  signature is still mathematically correct.
- `POST /api/certificates/:id/revoke` cancels a certificate, issuer key only.
- `GET /health` confirms the API is up.

## Files

- `worker.js` - the API (Cloudflare Worker, no dependencies)
- `schema.sql` - the D1 database table
- `wrangler.toml.example` - deployment config template, no secrets inside
- `test.mjs` - local tests with an in-memory database stand-in

Tests run and passing: unauthorised issuing is rejected, authorised issuing
works, a fresh token verifies, a tampered name fails, and a revoked
certificate fails verification.

## Why Cloudflare Workers + D1

The front end stays on GitHub Pages. The Worker is the small API layer and D1
is the certificate record store, so there is no server to maintain and the
signing secret never reaches a browser. Account limits and pricing should be
confirmed on his Cloudflare account at deploy time.

## One honest warning

The issuer key must not sit in a public web page either. Issuing should
happen from a protected issuer dashboard or a local tool that sends the key
only to the API. The public page should only verify. That split is what makes
the production version actually secure.

## Deployment steps

1. Sign in to Cloudflare so the Worker and D1 database can be created under the account owner.
2. Copy `wrangler.toml.example` to `wrangler.toml` and fill in the D1 database ID.
3. Apply `schema.sql` to the D1 database.
4. Set `SIGNING_SECRET` and `ISSUER_API_KEY` as Worker secrets, never in chat and never committed to GitHub.
5. Deploy the Worker and point the front end verification page at the API.

After the API is live, the front end gets one update: remove the secret-key
field, point verification at the API, and keep issuing behind the protected
issuer route.
