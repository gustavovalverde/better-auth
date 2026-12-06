# OID4VCI signing

Set `signingAlgorithm` on a credential configuration to choose the algorithm for the issuer's signature. A configuration that omits it uses the JWT plugin's primary algorithm. Each SD-JWT VC configuration advertises its one algorithm in `credential_signing_alg_values_supported`.

For local signing, configure additional classical algorithms in the JWT plugin's `jwks.keyPairConfigs` to enable key creation on first use. Setting `signingAlgorithm: "ML-DSA-65"` on the credential configuration or status list also enables local generation for that algorithm. When a key expires, issuance selects or mints another key for the same algorithm. Keep retired public keys available for as long as credentials they signed can still be presented.

If an external service holds your private key, configure `credentialSigner` and provide an active public JWK for each configured algorithm through the JWT plugin's `adapter.getJwks`. The adapter's `privateKey` field can hold an opaque handle. If no active key matches, issuance fails before calling the signer. Use the protected header's `kid` to choose the external key when signing the supplied `header.payload` string. Return the base64url-encoded signature. Issuance verifies it against the selected public JWK.

The following plugin options use RS256 with a 3072-bit key for the default credential configuration and ML-DSA-65 for an opt-in configuration. Use them with the OAuth provider plugin and your issuer's credential settings. ML-DSA-65 requires issuer and verifier runtimes with ML-DSA Web Crypto support. Its public key is an [AKP JWK](https://www.rfc-editor.org/rfc/rfc9964.html#section-3).

```ts
import { oidc4vci } from "@better-auth/oidc4vci"
import { jwt } from "better-auth/plugins/jwt"

const jwtPlugin = jwt({
  jwks: {
    keyPairConfig: { alg: "RS256", modulusLength: 3072 },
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
