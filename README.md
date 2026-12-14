# CertVerify

CertVerify is a small open source tool for issuing and checking certificates with signed tokens and QR codes.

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
4. The signed token is placed in a public verification link and QR code for the printed or digital certificate.
5. When someone scans the QR code or pastes the token, the signature is calculated again and compared.
6. If the signature matches, the certificate details are shown as verified. If any detail was changed, or the wrong issuer key is used, verification fails.

In a production deployment, signing should happen through a protected issuer backend, certificate IDs should be stored in a database, and revoked certificates should be rejected during public verification.

## Run it

Open `index.html` in a browser, or serve the folder:

```bash
python3 -m http.server 8000
```

## Tests

```bash
node tests/token.test.js
```

## Important security note

The browser demo lets the user type a secret key so the signing process can be understood and tested. In a production system, the secret key must stay on a server. Certificates should be signed through a protected backend API, and the public verification page should only check tokens.

## Backend

A production backend is included in `backend/`: a Cloudflare Worker API with a D1 database. Issuing requires the issuer key and signs on the server, public verification checks both signature and database record, and revoked certificates fail verification. See `backend/README.md` for deployment steps.

## Roadmap

- Backend signing API with issuer accounts
- Public verification pages by certificate ID
- Revocation list for cancelled certificates
- Bulk certificate issuing from CSV
- Printable certificate templates with QR codes

## Open source

Contributions are welcome. Released under the MIT License.
