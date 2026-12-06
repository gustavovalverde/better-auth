# OID4VCI signing

Set `signingAlgorithm` on a credential configuration to choose the algorithm for the issuer's signature. A configuration that omits it uses the JWT plugin's primary algorithm. Each SD-JWT VC configuration advertises its one algorithm in `credential_signing_alg_values_supported`.

For local signing, list every non-primary algorithm in the JWT plugin's `jwks.keyPairConfigs`. OID4VCI checks this configuration at startup. When the JWT plugin uses a custom `adapter.getJwks`, non-primary local credential signing also requires a custom `jwt.sign` for ordinary JWTs. With the built-in key store, set `advanced.database.defaultFindManyLimit` high enough to publish active and retired signing keys. Keep retired public keys available for as long as credentials they signed can still be presented.

If an external service holds your private key, configure `credentialSigner`. OID4VCI reads public metadata from the `jwks` table by default. You can supply that metadata from another store with `getCredentialSigningKeys`, which accepts ML-DSA-65 keys. For a custom JWT `adapter.getJwks`, configure `jwks.remoteUrl` to point to the public JWKS. Issuance requires an active key published in that JWKS or the built-in JWKS and verifies the returned signature against its public key. Use the protected header's `kid` to choose the external key, sign the supplied `header.payload` string, and return the base64url-encoded signature.

The following plugin options use RS256 with a 3072-bit key for the default credential configuration and ML-DSA-65 for an opt-in configuration. Use them with the OAuth provider plugin and your issuer's credential settings. ML-DSA-65 requires issuer and verifier runtimes with ML-DSA Web Crypto support. Its public key is an [AKP JWK](https://www.rfc-editor.org/rfc/rfc9964.html#section-3).

```ts
import { oidc4vci } from "@better-auth/oidc4vci"
import { jwt, type JWKOptions } from "better-auth/plugins/jwt"

// Beta.12 accepts ML-DSA-65 at runtime. Its JWT config type predates that support.
const keyPairConfigs: Array<JWKOptions | { alg: "ML-DSA-65" }> = [
  { alg: "ML-DSA-65" },
]

const jwtPlugin = jwt({
  jwks: {
    keyPairConfig: { alg: "RS256", modulusLength: 3072 },
    keyPairConfigs: keyPairConfigs as JWKOptions[],
  },
})

const credentialIssuer = oidc4vci({
  credentialConfigurations: [
    { id: "identity_verification", vct: "urn:example:identity" },
    {
      id: "identity_verification_pq",
      vct: "urn:example:identity:pq",
      signingAlgorithm: "ML-DSA-65",
    },
  ],
  statusList: { signingAlgorithm: "RS256" },
})
```

In this setup both credentials reference an RS256 status list. The issuer can serve one list to verifiers that already support classical status signatures. The credential's ML-DSA-65 signature protects the credential itself, while the revocation check still depends on RSA. `statusList.signingAlgorithm` applies to every status list from the issuer. Local status-list signing defaults to the JWT plugin's primary algorithm. A custom `jwt.sign` receives the status-list algorithm in its third argument and is responsible for the complete signed header.

For certificate-based verification, `createX5cHeaders(chain)` from `@better-auth/haip` includes the chain when its leaf public key matches the selected signing key. Rotate the certificate with its signing key where the verifier requires `x5c`. With a classical leaf, a verifier that accepts JWKS-based issuer verification can resolve the ML-DSA-65 key from the issuer's published key set. A HAIP verifier that requires `x5c` needs a matching issuer certificate.

## Credential expiry

Set `resolveCredentialExpiry` to cap a credential's validity at the holder's evidence deadline. The callback receives `userId`, `credentialConfigurationId`, and `defaultExpiresAt`. Return the evidence deadline as a `Date`, or return `defaultExpiresAt` when the configured lifetime applies. The signed `exp` uses the earlier date, rounded down to whole seconds.

To revalidate the evidence used for the claims, import `credentialIssuanceContext` from `@better-auth/oidc4vci` and return `{ ...claims, [credentialIssuanceContext]: evidenceVersion }` from `resolveClaims`. The plugin passes that value to `resolveCredentialExpiry` as `issuanceContext` and keeps it out of the signed credential.

The issuer calls `resolveCredentialExpiry` after allocating the status entry and before signing, including when completing a deferred request. The callback also receives the entry's `statusListId` and `statusListIndex`. If the evidence has been revoked, return a date at or before the current time. The endpoint returns `credential_request_denied` and removes the unsigned status entry. Credential quota accounting uses `credentialExpiresInSeconds`.
