---
"@better-auth/oidc4vci": patch
---

Add `resolveCredentialExpiry` to cap the signed expiry of immediate and deferred credentials at the holder's evidence deadline. Issuance refuses a credential whose effective expiry has passed.

Use the `credentialIssuanceContext` symbol in a `resolveClaims` result to pass issuer-only evidence to `resolveCredentialExpiry`. The expiry resolver runs after the status entry is allocated, so issuers can catch a revocation between claim resolution and allocation. Refusal removes the unsigned status entry.

If an immediate credential expires while its status is being saved, the issuer lets the wallet retry through deferred issuance when enabled, or returns HTTP 503 with `Retry-After`.
