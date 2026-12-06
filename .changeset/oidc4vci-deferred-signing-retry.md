---
"@better-auth/oidc4vci": patch
---

Let wallets retry a deferred credential request after a signing failure while its transaction and access token are valid. A slow issuer can finish while it still owns the transaction, and another poll can take over after the lease expires. A verification delete hook can veto completion, and an abandoned signing attempt leaves the user’s credential quota available. Concurrent polls receive at most one credential per transaction.

Apply the updated plugin schema to add the `oidc4vciDeferredLease` table and its unique index before upgrading. If an approval is deleted during readiness checking or signing, the poll returns `invalid_transaction_id`. Lease changes leave the approval intact for verification hooks. An error in a verification delete after-hook is logged after commit and the wallet still receives the credential.
