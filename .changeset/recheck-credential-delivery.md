---
"@better-auth/oidc4vci": patch
---

Immediate and deferred issuance return a retryable response if completion takes the credential past its expiration. A deferred poll can retry with the same `transaction_id`.
