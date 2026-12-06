---
"@better-auth/oidc4vci": patch
---

Let wallets retry a deferred credential request after a signing failure while its transaction and access token are valid. Concurrent polls still receive at most one credential per transaction.
