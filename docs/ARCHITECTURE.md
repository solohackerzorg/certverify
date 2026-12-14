# Architecture

Token format: `base64url(payload).base64url(HMAC-SHA256 signature)`.

Payload version 3 uses compact keys to reduce QR density: `kid`, `i` (certificate ID), `n` (name), `c` (course), `u` (issuer), `d` (issue date), and optional `g` (grade), `cc` (course code) and `x` (expiry). Empty optional fields are omitted. Verification normalizes compact payloads and older long-key version 1/2 payloads into the same certificate shape.

Key rotation: `SIGNING_KEYS` is a JSON secret mapping key IDs to HMAC secrets. `ACTIVE_KID` selects the signing key for new certificates. Verification reads the token `kid` only to select a key, then checks the signature. Tokens without `kid` use legacy `v1`, backed by `SIGNING_SECRET` or `SIGNING_KEYS.v1`. Unknown key IDs return `unknown_key`. Old keys must be retained while their certificates remain in circulation.

QR density: the default QR URL contains only the certificate ID (`?id=CV-...`) and resolves through API lookup, or demo records in the issuing browser. The compact token URL remains available when lookup is impossible. The frontend warns on long links, uses error-correction level M, and guidance is to print at least 25 mm wide with a quiet zone and test scanning.

Demo mode signs and verifies in the browser so the flow can be learned and tested. It also keeps issued records, revoked IDs and verification history in local browser storage. Demo mode is not a production trust system.

API mode moves trust to the backend:

1. The issuer sends certificate data with the issuer API key.
2. The Worker validates the data, signs the token with the server secret and stores the record in D1.
3. Public verification checks signature, database presence, revocation and expiry.
4. Lookup by ID returns public certificate status without exposing the token.
5. Issuer search, statistics and audit endpoints require the issuer key.
6. Bulk issuing validates every row before issuing any certificate.
7. Audit events record issuing, bulk issuing, successful verification, failed verification and revocation.

The rate limiter is per Worker isolate. It returns standard rate-limit headers, but globally strict quotas should use Cloudflare rate limiting rules.

Security boundaries:

- `SIGNING_KEYS`, legacy `SIGNING_SECRET` and `ISSUER_API_KEY` are Worker secrets, never committed and never sent to public verification users. Only key IDs may be shown in health output.
- The frontend keeps the issuer key in session storage only.
- Recipient email and metadata are stored for issuer use and are not returned by public lookup.
