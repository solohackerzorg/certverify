# CertVerify

CertVerify is a small open source tool for issuing and checking certificates with signed tokens and QR codes.

An institute enters the student name, course, issuer, date and grade. The tool creates a signed token that can be printed as a QR code on the certificate. Anyone can scan the code or paste the token to confirm the details. If a detail is changed after issuing, the signature check fails.

## Why this is useful

Paper certificates and PDF files are easy to edit. A name, grade or course can be changed in minutes. CertVerify makes that change visible because the token signature no longer matches the edited details.

It can be used by schools, training institutes, workshops, online courses and community programmes.

## How it works

1. Certificate details are placed in a small payload.
2. The payload is encoded and signed with HMAC-SHA256 using the issuer secret key.
3. The signed token is placed in a verification link and QR code.
4. During verification, the signature is calculated again and compared.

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

## Roadmap

- Backend signing API with issuer accounts
- Public verification pages by certificate ID
- Revocation list for cancelled certificates
- Bulk certificate issuing from CSV
- Printable certificate templates with QR codes

## Open source

Contributions are welcome. Released under the MIT License.
