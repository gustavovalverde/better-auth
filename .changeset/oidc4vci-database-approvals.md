---
"@better-auth/oidc4vci": patch
---

Store issuance approvals in the transactional database and bind each credential request and deferred poll to its original grant. The issuer checks expiry and quota inside its database transactions using the configured credential clock.

Complete or discard pending deferred transactions before upgrading. Apply the schema update for `oidc4vciApproval`, then reissue outstanding offers and redeem new grants. Set `credentialClock` to the shared database clock when you run multiple issuer instances.
