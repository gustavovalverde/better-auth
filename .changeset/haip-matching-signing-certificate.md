---
"@better-auth/haip": patch
---

Attach the configured certificate chain to a credential or locally signed status list only when the leaf certificate matches the signing key.

For HAIP issuers, set an OAuth `scope` on each credential configuration and enable PAR with `pushedAuthorizationRequests: { enabled: true }`. Credential authorization requests must use PAR, and credential grants require client authentication and DPoP. Ordinary OAuth clients follow the provider's policies, including any optional server-wide PAR requirement. Remove `requireDpop` from your HAIP options. The credential endpoints require DPoP binding with custom signing algorithms as well.
