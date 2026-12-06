---
"@better-auth/oidc4vci": patch
---

Credential issuance and local status-list signing can verify signing keys when plugin initialization changes the router configuration. The built-in JWKS lookup reads the JWT plugin's key set in process, bypassing HTTP route hooks and rate limits.
