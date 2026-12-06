---
"@better-auth/oidc4vci": patch
---

Enforce credential quotas across issuer instances, including concurrent issuance and credential restoration. Temporary reservations expire after a failed issuance, and wallets can retry the same credential identifier when another request holds the remaining quota. A delayed completion preserves its approval, including when deferred lease cleanup fails. Apply the updated plugin schema and enable transactions on the issuer's database adapter before upgrading.
