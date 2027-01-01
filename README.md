# CertVerify: Open Source Certificate Verification with Signed Tokens and QR Codes

Version 1.4.0. Released under the MIT License.

CertVerify is an open source system for issuing and verifying certificates with signed tokens and QR codes. A school, institute, workshop or online course enters the certificate details once. CertVerify creates a signed record and a verification link. Anyone can scan the QR code or open the link to check the certificate. If someone changes the name, course, grade or date after issuing, the signature check fails.

**Live demo:** https://solohackerzorg.github.io/certverify/

**Repository:** https://github.com/solohackerzorg/certverify

## Why this exists

Paper certificates and PDF files are easy to edit. A name, grade or course title can be changed in a few minutes, and the edited file can still look official. CertVerify makes that change visible. The certificate details are signed by the issuer, and verification recalculates the signature before trusting anything shown on the page.

It is useful for schools, training institutes, workshops, online courses, community programmes and any organisation that issues certificates people later need to trust.

## Connection with ASTRIV certificate verification

This project follows the same type of algorithm used in the certificate verification approach used by ASTRIV: certificate details are placed in a signed token, the token is shared through a verification link and QR code, and verification checks the signature again before trusting the details shown.

The purpose is the same. A certificate should not be trusted only because it looks official. Its details should be checked against a signature created by the issuer. If the name, course, grade or date is changed after issuing, verification should fail.

CertVerify presents that approach in an open source form that schools, institutes and training organisations can study, adapt and build on.

## Features

### Issuing

- Issue one certificate from a simple form.
- Issue a full class from a CSV file, with preview before issuing. Strict CSV shape validation rejects rows with too many or too few columns, duplicate headers and unclosed quotes, naming the exact row, so an unquoted comma cannot silently shift certificate fields.
- Bulk API issuing for 1 to 100 certificates in one request. Every row is validated before any certificate in the batch is issued, and the batch is atomic: either every certificate lands or none do, so a mid-batch failure never leaves half a class issued.
- Bring your own certificate serial numbers: an optional `id` (1-64 letters, numbers or hyphens) works in the CSV, the single-issue API and bulk API issuing, so pre-printed serials match the verification record. Duplicate IDs, inside the batch or already issued, are rejected before anything is created.
- Certificate fields for name, course, issuer, grade, course code, recipient email, issue date and expiry date.
- Printable certificate view with QR code and verification link.
- Downloadable bulk results CSV with certificate IDs, links and tokens.

### Verification

- Verify by scanning a QR code, opening a verification link, pasting a token, or searching by certificate ID.
- Short certificate-ID links by default, so QR codes stay easy to scan.
- Compact signed-token links when record lookup is not available.
- Clear result states: valid, not yet valid (future issue date), expired, revoked, invalid, or unknown signing key.
- Certificate ID search and revocation are case-insensitive, so an ID typed from a printed certificate works in lower case too.
- Verification history stored in the browser, with a clear action.
- Copy token, copy link and share actions.

### Issuer dashboard

- Statistics for total, valid, not-yet-valid, expired and revoked certificates, plus issuer and course counts.
- Search and status filters over issued records.
- Revoke a certificate with a reason. Revoked certificates fail verification even if the signature is mathematically correct.
- Audit log for issued, bulk-issued, verified, verification-failed and revoked events.

### Security and operations

- HMAC-SHA256 signed tokens with key IDs (`kid`) for safe key rotation.
- Backend signing on the server, so the signing secret never reaches a browser in production.
- Issuer API key required for issuing, listing, statistics, audit and revocation.
- Public lookup by certificate ID without exposing the token, recipient email, metadata or the internal revocation reason.
- Strong validation for field types, lengths, email, real dates and expiry order.
- Rate-limit headers, request IDs and security headers on API responses.
- Demo mode for learning and API mode for production, in one clean responsive interface for phones, tablets, laptops and desktop screens.

## How it works

```text
Issuer enters details
        |
        v
Payload is created with a certificate ID and key ID (kid)
        |
        v
Payload is signed with HMAC-SHA256
        |
        v
Record is stored (backend mode) and a short QR link is printed
        |
        v
Anyone scans the QR code or pastes the token
        |
        v
Signature, database record, expiry and revocation are checked
        |
        v
Valid, expired, revoked or invalid result is shown
```

Step by step:

1. The issuer enters the student name, course, issuer, issue date, grade and optional expiry date.
2. Those details are placed in a small payload with a unique certificate ID and a key ID.
3. The payload is encoded and signed with HMAC-SHA256 using the issuer signing secret.
4. In backend mode the record is stored in the database. The QR code uses a short certificate-ID link by default.
5. When someone scans the code, the issuer record is checked. When a token is pasted, its key ID selects the correct signing key and the signature is calculated again and compared.
6. If everything matches and the certificate is not expired or revoked, the details are shown as verified. If any detail was changed, verification fails.

## Token format

A token has two parts separated by a dot:

```text
base64url(payload).base64url(HMAC-SHA256 signature)
```

New payloads use compact keys to keep tokens and QR codes shorter:

| Key | Meaning | Required |
| --- | --- | --- |
| `v` | Payload version, currently `3` | Yes |
| `kid` | Signing key ID used for this token | Yes |
| `i` | Certificate ID | Yes |
| `n` | Recipient name | Yes |
| `c` | Course or achievement | Yes |
| `u` | Issuer | Yes |
| `d` | Issue date, `YYYY-MM-DD` | Yes |
| `g` | Grade or result | No |
| `cc` | Course code | No |
| `x` | Expiry date, `YYYY-MM-DD` | No |

Empty optional fields are omitted. Older tokens with long keys such as `name`, `course` and `issuer` still verify. Older tokens without a `kid` are treated as key `v1`.

Example decoded payload:

```json
{
  "v": 3,
  "kid": "v2",
  "i": "CV-AB12CD34EF56",
  "n": "Ayesha Khan",
  "c": "Web Development Fundamentals",
  "u": "Example Institute",
  "d": "2026-12-14",
  "g": "A",
  "x": "2028-12-14"
}
```

The payload is readable by design. It is signed, not encrypted. Do not put private data such as CNIC numbers, passwords or personal notes in certificate fields.

## Key rotation

If a signing secret is leaked or simply needs to be replaced, changing one HMAC key would normally invalidate every old certificate. CertVerify avoids that with key IDs.

- Every new token records the `kid` that signed it.
- The backend accepts `SIGNING_KEYS`, a JSON secret mapping key IDs to secrets, for example `{"v1":"old-secret","v2":"new-secret"}`.
- `ACTIVE_KID` selects which key signs new certificates.
- Verification selects the key named by the token, so old certificates keep verifying with their legacy key.
- The legacy `SIGNING_SECRET` is treated as key `v1` for older deployments.
- An unknown `kid` returns a clear `unknown_key` result instead of looking like a tampered certificate.
- `GET /health` lists the active key ID and available key IDs only. It never exposes secrets.

Safe rotation procedure:

1. Generate a new strong secret. Do not reuse the issuer API key as a signing secret.
2. Add it to `SIGNING_KEYS` under a new ID such as `v2`, keeping every old key still in circulation.
3. Deploy with the old `ACTIVE_KID` first and confirm `/health` lists both key IDs.
4. Set `ACTIVE_KID` to `v2` and deploy again. New certificates use `v2`; old certificates verify with their recorded `kid`.
5. Test one old certificate and one new certificate.
6. Keep legacy keys until every certificate signed with them has expired or been revoked. Removing a key makes its tokens fail with `unknown_key`.
7. If a key leaked, rotate immediately and revoke or reissue affected certificates. A leaked HMAC key can forge tokens, which is why backend database and revocation checks matter.

## QR code density

A QR code that contains a long signed token URL becomes dense. Long names, long course titles and long remarks make it harder to scan on older phone cameras and low-resolution prints.

CertVerify handles this in three ways:

- QR codes use a short link by default, for example `https://solohackerzorg.github.io/certverify/?id=CV-AB12CD34EF56`.
- New token payloads use compact keys and omit empty fields, so token links are shorter than before.
- The interface warns when a link is moderately or highly dense.

A compact token link is still available when record lookup is not possible, such as cross-browser demo checks. For printing, keep the QR code at least 25 mm wide, keep the white quiet zone around it, use error-correction level M, and test scanning on an older phone before a full print run. For dense token links, print at least 30 mm wide.

## Demo mode and production mode

| | Demo mode | Production API mode |
| --- | --- | --- |
| Where signing happens | In the browser | On the backend server |
| Secret key | Typed into the page for learning | Stored as a server secret, never sent to browsers |
| Records | Stored in browser local storage | Stored in the D1 database |
| Revocation | Local demo records only | Checked against the issuer database for everyone |
| Best for | Learning, testing, small trials | Real institutes and public verification |

The browser demo exists so the signing process can be understood and tested. In production, the signing secret and issuer API key must not sit in a public web page. Issuing should happen from a trusted issuer device or dashboard, and the public page should only verify.

## Quick start

### Try the live demo

Open https://solohackerzorg.github.io/certverify/ and issue a test certificate in demo mode.

### Run it locally

Clone the repository, then serve the folder with Python:

```bash
git clone https://github.com/solohackerzorg/certverify.git
cd certverify
python3 -m http.server 8000
```

Then open http://localhost:8000 in your browser.

What `python3 -m http.server 8000` does:

- `python3` runs Python 3.
- `-m http.server` runs Python's built-in HTTP server module. The `-m` flag means run this library module as a program.
- `8000` is the port number. The site is served at `http://localhost:8000`.
- It serves the files in the current folder, so run it inside the `certverify` folder where `index.html` lives.
- It is only a local development server for testing on your own computer. It is not a production web server.
- Press `Ctrl+C` in the terminal to stop it.

Serving the folder is better than opening `index.html` directly as a file, because the page loads JavaScript, QR generation and verification links in a way that behaves like a real website. The same command is available as:

```bash
npm start
```

No build step is needed for the front end. It is plain HTML, CSS and JavaScript.

## Bulk CSV format

Bulk issuing accepts a CSV file or pasted CSV text. The first row must be the header row. Supported columns:

```csv
name,course,issuer,grade,courseCode,recipientEmail,issued,expires,id
Ayesha Khan,Web Development Fundamentals,Example Institute,A,WD-101,ayesha@example.com,2026-12-14,2028-12-14,INST-2026-001
Bilal Ahmed,Python Basics,Example Institute,B,PY-101,bilal@example.com,2026-12-14,,INST-2026-002
```

Rules:

- `name`, `course` and `issuer` are required for every row.
- `grade`, `courseCode`, `recipientEmail`, `issued`, `expires` and `id` are optional. Use `id` for your own serial numbers (1-64 letters, numbers or hyphens, starting with a letter or number); leave it empty to get a generated ID. IDs are case-insensitive and must not repeat inside the file or match an already issued certificate.
- Dates use `YYYY-MM-DD`. If `issued` is empty, the current date is used.
- `expires` cannot be before `issued`.
- Header names are matched case-insensitively: `courseCode`, `Course Code` and `COURSE_CODE` are the same column, and `email` is accepted for `recipientEmail`.
- Every row must have exactly as many columns as the header row. Extra or missing columns, duplicate headers and unclosed quotes are rejected with the row number, so quote any value that contains a comma.
- API bulk issuing accepts 1 to 100 certificates per request, validates every row before issuing any of them, and inserts the batch atomically (all-or-nothing).
- After issuing, download the results CSV to keep certificate IDs, verification links and tokens.

## API endpoints

The backend is a Cloudflare Worker. Public endpoints need no key. Issuer endpoints need the header `Authorization: Bearer <ISSUER_API_KEY>`.

| Method | Endpoint | Access | Purpose |
| --- | --- | --- | --- |
| `GET` | `/health` | Public | Service status, version, features, active key ID and available key IDs |
| `GET` | `/api/verify` with `token` query parameter | Public | Verify a signed token |
| `POST` | `/api/verify` | Public | Verify a token sent as JSON, `{ "token": "..." }` |
| `GET` | `/api/certificates/:id` | Public | Look up a certificate by ID without exposing token, email or metadata |
| `POST` | `/api/certificates` | Issuer | Issue one certificate |
| `POST` | `/api/certificates/bulk` | Issuer | Issue 1 to 100 certificates from `{ "certificates": [...] }` |
| `GET` | `/api/certificates?q=&status=&issuer=&limit=&offset=` | Issuer | Search and list certificate records |
| `GET` | `/api/stats` | Issuer | Totals for valid, not-yet-valid, expired, revoked, issuers and courses |
| `GET` | `/api/audit?certificateId=&action=&limit=&offset=` | Issuer | Read audit log events |
| `POST` | `/api/certificates/:id/revoke` | Issuer | Revoke a certificate, with optional JSON `reason` |

Certificate fields accepted by the API: `id` (optional custom serial), `name`, `course`, `issuer`, `grade`, `courseCode`, `recipientEmail`, `issued`, `expires` and a `metadata` object. A custom `id` that already exists returns `409`; duplicate IDs inside one bulk batch return `400` with the row indexes, and nothing is issued either way.

Example issue request:

```bash
curl -X POST https://your-worker.example.workers.dev/api/certificates \
  -H "Authorization: Bearer <ISSUER_API_KEY>" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Ayesha Khan",
    "course": "Web Development Fundamentals",
    "issuer": "Example Institute",
    "grade": "A",
    "issued": "2026-12-14",
    "expires": "2028-12-14"
  }'
```

Example verify request:

```bash
curl "https://your-worker.example.workers.dev/api/verify?token=<TOKEN>"
```

## Backend deployment summary

Full details are in [backend/README.md](backend/README.md). In short:

1. Create a Cloudflare D1 database named `certverify`.
2. Copy `backend/wrangler.toml.example` to `backend/wrangler.toml` and fill in the D1 database ID.
3. Apply `backend/schema.sql` for a fresh database, or `backend/migrations/0002_advanced.sql` to upgrade the first schema.
4. Set secrets with Wrangler. Never commit secrets to GitHub.

```bash
cd backend
wrangler secret put SIGNING_KEYS
wrangler secret put ISSUER_API_KEY
```

5. Set `ACTIVE_KID` and `ALLOWED_ORIGIN` in `wrangler.toml`.
6. Deploy the Worker.
7. In CertVerify settings, choose API mode and enter the Worker URL. Enter the issuer key only on a trusted issuer device. The page keeps it in tab session storage only.

The built-in rate limiter is in memory per Worker isolate. It is a useful guardrail, not a globally exact quota. For strict production limits, put Cloudflare rate limiting rules in front of the Worker.

## Security model

What CertVerify protects against:

- Edited certificate details. Any change breaks the HMAC signature.
- Fake certificates with invented details. Without the signing secret, a valid signature cannot be produced.
- Revoked certificates being presented as valid. Backend verification checks database status, not only the signature.
- Expired certificates being presented as current. Expiry is checked during verification.
- Key rotation breaking old certificates. Key IDs keep legacy verification working.
- Dense, unscannable QR codes. Short ID links are the default.

What it does not protect against:

- A leaked signing secret. Anyone with the HMAC key can forge tokens until the key is rotated and affected certificates are revoked or reissued.
- A leaked issuer API key. Anyone with it can issue, list and revoke certificates until it is changed.
- Private data placed in certificate fields. Payloads are signed, not encrypted, and public lookup shows certificate details.
- A compromised issuer device or browser session.
- Social engineering, such as a fake verification website. Always check that the verification page is on the institute's real domain.

Production rules:

- Keep `SIGNING_KEYS` and `ISSUER_API_KEY` as server secrets only.
- Use different values for the signing secret and the issuer API key.
- Enter the issuer key only on trusted devices.
- Rotate keys on a schedule and immediately after any suspected leak.
- Keep legacy keys only as long as their certificates remain in circulation.
- Review the audit log for unexpected issuing or revocation events.

## Project structure

```text
certverify/
  index.html              Front end page
  styles.css              Clean responsive interface styles
  app.js                  Issue, verify, dashboard and settings logic
  src/
    token.js              Token creation, verification, key IDs, QR link helpers
    csv.js                CSV parsing and generation for bulk issuing
  backend/
    worker.js             Cloudflare Worker API
    schema.sql            Fresh D1 database schema
    migrations/           Database upgrade scripts
    wrangler.toml.example Deployment config template, no secrets
    test.mjs              Backend tests with an in-memory database stand-in
    README.md             Backend deployment and operations guide
  docs/
    ARCHITECTURE.md       Design and data flow notes
  tests/
    token.test.js         Token and CSV tests
  package.json            Version, test and start scripts
  LICENSE                 MIT License
```

## Tests

Run the full test suite:

```bash
npm test
```

Or run each part separately:

```bash
npm run test:token
npm run test:backend
```

Coverage includes token issuing and verification, tamper detection, wrong keys, compact payloads, legacy tokens, key rotation, unknown key IDs, short and token QR links, QR density classification, CSV parsing, backend authorisation, validation, bulk issuing, expiry, lookup, search, statistics, revocation and audit logging.

## Changelog

### 1.4.0

- Custom certificate IDs now work in API mode, not only in the demo CSV: pass an optional `id` when issuing one certificate or a bulk batch, so institutes can use their own pre-printed serial numbers. IDs are format-checked, duplicates inside a batch return `400` with row indexes, and IDs that already exist (in any letter case) return `409` before anything is issued.
- Bulk API issuing is atomic. All certificates are built first and inserted in one transactional D1 batch, so a failure halfway through no longer leaves part of a class issued with no way to tell which rows landed; retrying is safe. A case-insensitive unique index (`backend/migrations/0003_custom_id_unique.sql`) backs this up in the database.
- Malformed percent-encoding in a certificate ID path (for example `/api/certificates/%E0%A4%A`) now returns `400` instead of a server error, on both lookup and revoke.
- Audit log `certificateId` and certificate list `issuer` filters are case-insensitive, matching ID lookup and revocation.
- Demo bulk issuing refuses rows whose custom ID already exists in demo records or the revoked list, instead of silently overwriting the earlier record, and API requests time out after 15 seconds instead of spinning forever on a hung backend.
- Verification tokens longer than 8192 characters are rejected as invalid before decoding, in both the API and the demo/library.
- CSV cells with whitespace before an opening quote (emitted by some spreadsheet exports) parse as quoted cells, and exported CSV quotes values containing a carriage return so they survive a round trip.
- Social sharing metadata now includes a 1200x630 `og:image`/`twitter:image` card, and the sitemap carries a `lastmod` date.

### 1.3.0

- Strict CSV shape validation for bulk issuing: rows with too many or too few columns, duplicate headers (including aliases such as `courseCode` plus `Course Code`), empty headers and unclosed quotes are rejected with the exact row number before anything is issued.
- Backend validation now rejects non-text `issued`/`expires` values instead of silently dropping them, so a numeric expiry can no longer create a certificate that never expires.
- Public lookup and token verification no longer expose the internal revocation reason or revocation time; issuers still see them in the authenticated list.
- The revoke endpoint enforces the same 256 KB request body limit as every other endpoint and rejects a non-text reason.
- Fractional `limit`/`offset` paging values are floored instead of causing database errors, and audit logs cap stored certificate IDs from unverified tokens.
- Issuing a future-dated or already-expired certificate now reports `not_yet_valid`/`expired` immediately in the API response and the demo, instead of always showing valid.
- Demo/library revocation checks are case-insensitive, a blocked QR library no longer loses the issued demo record (the verification link is shown as text), the dashboard stats grid fits all seven cards, and verification results are announced to screen readers.

### 1.2.0

- Fixed bulk CSV headers: `courseCode` and `recipientEmail` columns were silently dropped because headers were lowercased; headers are now matched case-insensitively with common aliases.
- Fixed CSV parsing so a quote inside an unquoted cell no longer swallows the rest of the file, and strengthened spreadsheet formula-injection protection in exported CSV.
- Backend verification now also compares grade and course code against the issuer record.
- Certificate ID lookup and revocation are case-insensitive in both demo and API modes.
- Future-dated certificates are counted and filterable as not-yet-valid in statistics, search and the dashboard, instead of being counted as valid.
- Request body size limit is enforced on the actual body, and API error responses (400/413) are returned correctly instead of becoming server errors.
- Certificate fields reject control and text-direction override characters; custom certificate IDs from CSV are format-checked and duplicate IDs in one bulk file are rejected before anything is issued.
- Search text is matched literally (`%` and `_` are no longer wildcards), unverified token details are labelled as untrusted claims, and saving a plain-HTTP API base URL warns that the issuer key would travel unencrypted.

### 1.1.0

- Future-dated certificates report `not_yet_valid`, token payloads are checked against the issuer record, CSV import/export hardened (headers, BOM, formula injection), constant-time signature comparison and crypto-random certificate IDs.

## Roadmap

- Issuer accounts with separate API keys per institute.
- Custom printable templates and institute branding.
- Email delivery of verification links.
- Public verification pages with institute profiles.
- Asymmetric signatures, so public verification does not need shared-secret key handling.
- Offline verification guidance for printed certificates.


## Frequently asked questions

### How does CertVerify stop fake or edited certificates?

Every certificate payload is signed with HMAC-SHA256 by the issuer. If the name, course, grade or date is changed after issuing, the signature check fails and verification shows the certificate as invalid.

### How can someone verify a certificate?

Scan the QR code, open the verification link, paste the signed token, or search by certificate ID. The result shows whether the certificate is valid, expired, revoked or invalid.

### Is CertVerify free and open source?

Yes. CertVerify is released under the MIT License. Schools, institutes, workshops and online courses can use, study and adapt it.

### Can an issued certificate be revoked or expire?

Yes. Certificates can carry an expiry date, and the issuer can revoke a certificate with a reason. Expired and revoked certificates fail verification even if the signature is correct.

## Author and related projects

CertVerify is built and maintained by [Muhammad Naseer](https://github.com/solohackerzorg), founder of [ASTRIV](https://solohackerzorg.github.io/astriv/), an education and technology ecosystem and agency in Islamabad, Pakistan. Related open source projects include [ScamCheck Pakistan](https://github.com/solohackerzorg/scamcheck-pakistan), which checks suspicious messages for scam patterns, and [NetDoctor](https://github.com/solohackerzorg/netdoctor), a domain health checker for DNS, SPF, DMARC, DKIM and TLS.

## Contributing

Contributions are welcome. Please keep changes focused and tested:

1. Fork the repository and create a branch.
2. Make the change and add or update tests.
3. Run `npm test` and confirm everything passes.
4. Explain the problem, the change and the test results clearly in the pull request.
5. Never commit real secrets, API keys or personal certificate data.

## License

Released under the [MIT License](LICENSE).
