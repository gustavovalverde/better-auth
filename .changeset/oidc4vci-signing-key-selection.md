---
"@better-auth/oidc4vci": patch
---

Pin credential issuance to the signing algorithm advertised for each configuration and use the same key for the protected headers and signature, including during rotation. Set `statusList.signingAlgorithm` to configure the status-list signature independently.

Credential issuance and local status-list signing verify signatures against the issuer's published JWKS. The built-in lookup runs publication hooks with the context of an anonymous GET and leaves public JWKS quota available for HTTP clients. Lookups time out after five seconds, signal cancellation, and cancel any built-in response body. For a custom JWKS, set `jwks.remoteUrl`, pass the route's builder as `resolvePublishedJwks`, and forward the optional second argument to cancellable work. When using `credentialSigner`, supply public keys through `getCredentialSigningKeys` and keep opaque handles out of the JWT key table.

Register non-primary local signing algorithms in `jwt.jwks.keyPairConfigs` when Better Auth signs ordinary JWTs. An issuer with a custom `jwt.sign` can set credential-only algorithms in OID4VCI without adding them to ID token discovery.
