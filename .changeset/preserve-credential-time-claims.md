---
"@better-auth/oidc4vci": patch
---

SD-JWT credentials keep `iat`, `exp`, and `nbf` in the signed payload when present, even when an offer or configuration requests them as selective disclosures.
