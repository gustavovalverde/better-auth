---
"@better-auth/oidc4vci": patch
---

Pin credential issuance to the signing algorithm advertised for each configuration and use the same key for the protected headers and signature, including during rotation. Set `statusList.signingAlgorithm` to configure the status-list signature independently.

With `credentialSigner`, the issuer verifies the external signature against the selected public JWK and accepts an opaque key handle in the adapter's `privateKey` field.
