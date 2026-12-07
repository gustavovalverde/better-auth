---
"@better-auth/haip": patch
---

Attach the configured certificate chain to a credential or locally signed status list only when the leaf certificate matches the signing key.

For HAIP issuers, set an OAuth `scope` on each credential configuration and require PAR with `pushedAuthorizationRequests: { enabled: true, required: true }`. PAR applies server-wide. Wallets must use client authentication and DPoP-bound access tokens. Remove `requireDpop` from your HAIP options. The credential endpoints require DPoP binding with custom signing algorithms as well.
