# CertVerify

CertVerify is an advanced open source system for issuing and checking certificates with signed tokens and QR codes.

An institute enters the student name, course, issuer, date and grade. The tool creates a signed token that can be printed as a QR code on the certificate. Anyone can scan the code or paste the token to confirm the details. If a detail is changed after issuing, the signature check fails.

## Connection with ASTRIV certificate verification

This project follows the same type of algorithm used in the certificate verification approach at astriv.co: certificate details are placed in a signed token, the token is shared through a verification link and QR code, and verification checks the signature again before trusting the details shown.

The purpose is the same. A certificate should not be trusted only because it looks official. Its details should be checked against a signature created by the issuer. If the name, course, grade or date is changed after issuing, verification should fail.

CertVerify presents that approach in a small open source form that schools, institutes and training organisations can study, adapt and build on.

## Why this is useful

Paper certificates and PDF files are easy to edit. A name, grade or course can be changed in minutes. CertVerify makes that change visible because the token signature no longer matches the edited details.

It can be used by schools, training institutes, workshops, online courses and community programmes.

## How it works

The flow is kept close to the ASTRIV certificate verification model:

1. The issuer enters the certificate details: student name, course, issuer, issue date and grade.
2. Those details are placed in a small payload with a certificate ID.
3. The payload is encoded and signed with HMAC-SHA256 using the issuer secret key.
4. The QR code uses a short certificate-ID verification link by default, so it stays easy to scan. A compact signed-token link is also available when record lookup is not possible.
5. When someone scans the QR code, the issuer record is checked. When a token is pasted, its key ID selects the correct signing key and the signature is calculated again and compared.
6. If the signature matches, the certificate details are shown as verified. If any detail was changed, or the wrong issuer key is used, verification fails.

In a production deployment, signing should happen through a protected issuer backend, certificate IDs should be stored in a database, and revoked certificates should be rejected during public verification.

## Features

- Signed HMAC-SHA256 tokens with key IDs (`kid`) for safe key rotation
- Short ID QR links by default, compact token links when lookup is unavailable, and QR density warnings
- Certificate expiry dates and expired status
- Revocation with reason, checked against the issuer record
- Public lookup by certificate ID
- Bulk issuing from CSV, up to 100 certificates per API request
- Printable certificate view with QR code
- Copy and share verification links
- Verification history in the browser
- Issuer dashboard with search, status filters and statistics
- Audit log for issuing, verification, bulk issuing and revocation events
- API rate-limit headers and a simple per-isolate limiter
- Demo mode for learning, API mode for production issuing

## Run it

Open `index.html` in a browser, or serve the folder:

```bash
python3 -m http.server 8000
```

## Tests

```bash
npm test
```

## Important security note

The browser demo lets the user type a secret key so the signing process can be understood and tested. In a production system, the secret key must stay on a server. Certificates should be signed through a protected backend API, and the public verification page should only check tokens.

## Key rotation and QR density

Every new token carries a `kid`. Verification uses that ID to select the matching secret, so an institute can start signing with a new key while old certificates continue to verify with the retained legacy key. Old tokens without a `kid` are treated as `v1` and verify with the legacy `SIGNING_SECRET`. An unknown `kid` fails clearly instead of looking like a tampered certificate.

QR codes encode only `?id=CV-...` by default. The full signed token is still available as a compact token link for offline or cross-browser demo checks, but long names and course titles make that QR denser. The interface warns when a link is long. Print QR codes at least 25 mm wide, keep the white quiet zone around them, use error-correction level M, and test scanning on an older phone before a print run.

## Backend

A production backend is included in `backend/`: a Cloudflare Worker API with a D1 database. Issuing requires the issuer key and signs on the server, public verification checks both signature and database record, and revoked certificates fail verification. See `backend/README.md` for deployment steps.

## Roadmap

- Issuer accounts with separate API keys per institute
- Custom printable templates and institute branding
- Email delivery of verification links
- Public verification pages with institute profiles

## Open source

Contributions are welcome. Released under the MIT License.
