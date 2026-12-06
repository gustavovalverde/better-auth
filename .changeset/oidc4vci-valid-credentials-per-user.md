---
"@better-auth/oidc4vci": patch
---

Add `maxValidCredentialsPerUser`, which limits how many valid credentials of one configuration a user may hold, 100 by default. A credential in valid status counts during its signed validity interval, from `nbf` when present until `exp`. Upgrading requires the nullable `signedNotBefore` and `signedExpiresAt` fields. Existing rows without signed times continue to use their creation time and the configured credential lifetime. A credential request beyond the limit answers `credential_request_denied`, so one user can no longer create status list entries and issued-credential records without bound by reusing an access token with fresh nonces.
