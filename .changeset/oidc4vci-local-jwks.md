---
"@better-auth/oidc4vci": patch
---

Credential issuance and local status-list signing check the selected key against the set for an anonymous GET to the issuer's `jwks_uri`. The built-in lookup runs in process and bypasses HTTP hooks, disabled paths, and rate limits. Keep the public JWKS route enabled and ensure that hooks preserve the keys served to anonymous verifiers.

On a dynamic base URL, the anonymous JWKS lookup uses the origin Better Auth resolved for the request. Issuance and status-list signing fail if the captured JWT endpoint differs from the finalized plugin configuration. Keep the JWT plugin you passed to `betterAuth` registered and unwrapped throughout initialization: a replacement made before OAuth Provider initializes is not detected, and its keys are not the ones the public JWKS route serves.
