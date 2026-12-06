---
"@better-auth/oidc4vci": patch
---

Let wallets retry a deferred credential request after a signing failure while its transaction and access token are valid. Database-backed transactions remain available if a polling attempt fails or its issuance lease expires. Concurrent polls receive at most one credential per transaction.
