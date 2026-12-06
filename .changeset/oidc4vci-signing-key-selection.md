---
"@better-auth/oidc4vci": patch
---

Pin credential issuance to the signing algorithm advertised for each configuration and use the same key for the protected headers and signature, including during rotation. Set `statusList.signingAlgorithm` to configure the status-list signature independently.

Issuance requires the selected key to be usable for signature verification in the issuer's published JWKS. For a custom JWKS, set `jwks.remoteUrl` and pass the route's builder as `resolvePublishedJwks`. When using `credentialSigner`, supply public keys through `getCredentialSigningKeys` and keep opaque handles out of the JWT key table.

Register non-primary local signing algorithms in `jwt.jwks.keyPairConfigs` when Better Auth signs ordinary JWTs. An issuer with a custom `jwt.sign` can set credential-only algorithms in OID4VCI without adding them to ID token discovery.
