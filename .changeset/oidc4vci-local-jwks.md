---
"@better-auth/oidc4vci": patch
---

Credential issuance and local status-list signing check the selected key against the set for an anonymous GET to the issuer's `jwks_uri`. The built-in lookup runs in process and bypasses HTTP hooks, disabled paths, and rate limits. Keep the public JWKS route enabled and ensure that hooks preserve the keys served to anonymous verifiers.
