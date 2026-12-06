---
"@better-auth/oidc4vci": patch
---

Pin credential issuance to the signing algorithm advertised for each configuration and use the same key for the protected headers and signature, including during rotation. Set `statusList.signingAlgorithm` to configure the status-list signature independently.

With `credentialSigner`, issuance requires an active key for the configured algorithm and verifies the external signature against its public JWK. The adapter's `privateKey` field can hold an opaque key handle.
