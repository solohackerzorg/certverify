# Security

CertVerify signs certificate payloads with HMAC-SHA256. In production, signing happens on the backend server so the signing secret never reaches a browser. The browser demo exists for learning and testing only.

## Production rules

- Keep `SIGNING_KEYS` and `ISSUER_API_KEY` as server secrets only.
- Use different values for the signing secret and the issuer API key.
- Enter the issuer key only on trusted devices.
- Rotate keys using key IDs (`kid`) so older certificates keep verifying, and revoke or reissue certificates if a key leaks.

## Reporting a problem

If you find a way to forge a token, bypass revocation or expiry checks, or expose issuer data, please open a GitHub issue describing the impact without including real secrets, real issuer keys or private certificate data. Use test data only.
