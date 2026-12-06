---
"@better-auth/oidc4vci": patch
---

Add `credentialClock` so credential timestamps and expiry checks can use the same time source as your evidence deadlines.

Deferred polls can retry when a slow clock reading leaves credential freshness uncertain. Immediate requests receive HTTP 503 with `Retry-After` in that case.
