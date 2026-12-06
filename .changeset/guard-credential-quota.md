---
"@better-auth/oidc4vci": patch
---

Enforce credential quotas across issuer instances, including concurrent issuance and credential restoration. The quota is active by default with a limit of 100 valid credentials per user and configuration. Approval and credential identifier use commit with publication. A failure before that commit leaves the authorization available and the provisional reservation reclaimable.

Apply the updated plugin schema before upgrading. Issuance and restoration require a transactional adapter that rolls back asynchronous callbacks. Set `transaction: true` in the Drizzle adapter options and use an asynchronous driver. Drizzle's synchronous `drizzle-orm/bun-sqlite` driver is unsupported.
