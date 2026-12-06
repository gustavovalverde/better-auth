---
"@better-auth/oidc4vci": patch
---

Add `credentialClock` so credential timestamps and expiry checks can use the same time source as your evidence deadlines.

Deferred polls can retry when a slow clock reading leaves credential freshness uncertain. Immediate requests return a deferred transaction when deferred issuance is enabled, or HTTP 503 with `Retry-After` otherwise.

With database transactions enabled, an immediate status write that crosses the deadline rolls back and frees the quota for the retry.
