---
"@better-auth/oidc4vci": patch
---

Pin credential issuance to the signing algorithm advertised for each configuration and use the same key for the protected headers and signature, including during rotation. Set `statusList.signingAlgorithm` to configure the status-list signature independently.

Issuance requires the selected key to appear in the issuer's published JWKS. Register non-primary local signing algorithms in `jwt.jwks.keyPairConfigs`. For `credentialSigner`, OID4VCI reads public key metadata only. Use `getCredentialSigningKeys` for a separate public key store and set `jwks.remoteUrl` when using a custom JWT key adapter.
