# Contributing to CertVerify

Thank you for helping make certificates harder to fake and easier to check.

## Before you start

- Read the security model and token format sections in `README.md`. Changes that touch signing, verification, expiry or revocation need extra care and tests.
- Never commit secrets. Signing keys and issuer API keys belong in server secrets only, never in code, issues or pull requests.
- Do not put private data such as CNIC numbers or passwords in certificate fields or test fixtures. Payloads are signed, not encrypted.

## Tests

Run the full test suite before opening a pull request:

```bash
npm test
```

Add tests for any change to token creation, verification, key rotation, bulk issuing or the backend API.

## Pull requests

Describe the problem, the change, and how you tested it. If the change affects what a verifier sees, say exactly which result states are affected: valid, expired, revoked, invalid, or unknown signing key.
