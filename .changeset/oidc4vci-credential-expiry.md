---
"@better-auth/oidc4vci": patch
---

Add `resolveCredentialExpiry` to cap the signed expiry of immediate and deferred credentials at the holder's evidence deadline. Issuance refuses a credential whose effective expiry has passed.
