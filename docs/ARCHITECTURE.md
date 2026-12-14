# Architecture

Token format: `base64url(payload).base64url(HMAC-SHA256 signature)`.

The demo runs in the browser. A production version should move signing to a backend API, store issued certificate IDs and revocation status in a database, and keep issuer secret keys outside browser code.
