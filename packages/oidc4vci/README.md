# OID4VCI signing

Set `signingAlgorithm` on a credential configuration to choose the algorithm for the issuer's signature. A configuration that omits it uses the JWT plugin's primary algorithm. SD-JWT VC configurations advertise their explicit algorithm or the JWT plugin's primary algorithm in `credential_signing_alg_values_supported`.

A deployment that serves issuer metadata without issuing credentials can declare the algorithms of the issuer it describes without configuring signing keys or installing the JWT plugin. If the deployment omits the JWT plugin, set `signingAlgorithm` on each configuration whose algorithm you want to advertise.

When the JWT plugin signs ordinary JWTs locally, list every non-primary credential algorithm in `jwks.keyPairConfigs`. Better Auth beta.12 also advertises these algorithms for ID tokens. For credential-only algorithms, configure a custom `jwt.sign` that selects ordinary JWT keys and declare the credential algorithm on the OID4VCI configuration. A custom JWT key adapter requires `jwt.sign` for non-primary local credential algorithms. Keep retired public keys available for as long as credentials they signed can still be presented. If you use the built-in JWKS endpoint, set `advanced.database.defaultFindManyLimit` high enough to publish those keys alongside the active keys.

If an external service holds your private key, configure `credentialSigner` and provide its public key metadata through `getCredentialSigningKeys`, which accepts ML-DSA-65 keys. Keep external keys and handles in the external signer's keyring. If you previously stored opaque handles in the JWT plugin's `jwks` table, move them out before using ordinary JWT signing. Use the protected header's `kid` to choose the external key, sign the supplied `header.payload` string, and return the base64url-encoded signature.

Credential issuance and local status-list signing require the selected key to appear in the key set for an anonymous GET to the issuer's `jwks_uri`. For the built-in endpoint, the plugin passes a synthetic GET to the JWT plugin in process, with empty headers and no cookies. The lookup bypasses HTTP hooks, disabled paths, and rate limits. Keep the route enabled and serve the same keys to anonymous verifiers. A disabled route or a hook that changes the response can hide keys that pass the check.

For a dynamic `baseURL`, the lookup uses the origin Better Auth resolved for the issuance or status-list request. If you enable `advanced.trustedProxyHeaders`, that resolution can use the forwarded host and protocol. A `protocol` set in the `baseURL` configuration takes precedence over the forwarded protocol. The synthetic GET carries the resulting URL and starts with empty headers.

Keep the JWT plugin you passed to `betterAuth` registered throughout initialization. If the JWT endpoint that OID4VCI captured during initialization differs from the endpoint in the finalized plugin configuration, issuance and status-list signing return HTTP 500. The issuer logs the mismatch once per auth instance.

This check cannot detect every replacement. If another plugin replaces the JWT plugin with a different key set before OAuth Provider initializes, OID4VCI and the finalized configuration both use the replacement while the public JWKS route still serves the original plugin's keys. Credentials and status lists are then signed with a key that public verification rejects. Do not replace or wrap the JWT plugin during initialization.

For a custom JWKS, set the JWT plugin's `jwks.remoteUrl` to its URL and pass the route's JWKS builder as `resolvePublishedJwks`. Publish external signing keys through that builder. Key-set lookups time out after five seconds. Forward `request.signal` from a custom JWT key adapter or the optional signal from `resolvePublishedJwks` to cancellable work.

The plugin verifies each credential and locally signed status list with the selected key from the published set. On lookup or signature failure, issuance removes the status entry and returns an error. A status-list request returns an error without a public cache lifetime.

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

The issuer calls `resolveCredentialExpiry` after allocating the status entry and before signing, including when completing a deferred request. The callback also receives the entry's `statusListId` and `statusListIndex`. If the evidence has been revoked, return a date at or before the current time. The endpoint returns `credential_request_denied` and removes the unsigned status entry.

When you run multiple issuer instances, set `credentialClock` to read database time through the adapter it receives. It supplies approval expiry checks, quota checks, and credential timing. If the final clock check inside the publication transaction leaves freshness uncertain, a deferred poll can retry the same transaction. An immediate request returns a transaction to poll when `deferredIssuance.shouldDefer` is configured. Otherwise, it returns HTTP 503 with `Retry-After`. A wallet can retry with the same credential identifier and a fresh nonce and proof while the identifier and access token remain valid. Publication is final at commit, and a commit or delivery delay can outlast the signed expiry.

The issuer keeps protected claims such as `iss`, `iat`, `nbf`, `exp`, `cnf`, `status`, `vct`, and `vct#integrity` in the signed JWT payload whenever they are present. An offer selects top-level claims, and the issuer checks mandatory claims in the final payload. An empty selection uses the configuration’s `sdJwt.disclosures`.

## Credential grants

Set `scope` on a configuration to issue it through the OAuth authorization-code flow. Use a dedicated scope: a request for a configured scope without a `resource` targets the credential issuer and requires fresh consent, so a shared scope such as `profile` would turn ordinary sign-ins into credential requests. Allow the scope in the OAuth provider and the wallet client. HAIP requires a scope on every advertised configuration. Wallets can use `openid_credential` authorization details at PAR to select the configuration and top-level claims. The consent page reads the requested configurations and claims from the `oidc4vci_authorization_details` parameter of the signed OAuth query. Both scope and detail requests for the credential resource require fresh consent. Scope-only consent shows the configuration’s default disclosures. Wallets can narrow either code grant at the token endpoint. Token response details include the issuer location when authorization servers are advertised, and refresh preserves their credential identifiers.

Enable `revocableJwtAccessTokens: true` in the OAuth provider and register the credential endpoint as a JWT resource. The issuer verifies token activity, audience, and sender binding through the provider on every request. Opaque tokens receive HTTP 401. With secondary storage, set `verification.storeInDatabase: true` to keep revocation markers durable. With HAIP, credential authorization requests must be pushed, wallets must authenticate as OAuth clients, and credential tokens must be DPoP-bound. Other OAuth clients keep the provider's own PAR policy.

The issuer stores each authorization-code grant's encrypted approval in `oidc4vciGrantSelection`. Refresh reads that approval and preserves its credential identifiers. A grant can publish one credential per configuration. The issuer writes the credential status and spend in the same transaction. Configure `grantSelectionRetentionSeconds` to collect old selections by their creation time during code redemption.

Redeeming a pre-authorized code stores the token exchange and its credential approval together. If storage fails before the transaction commits, the wallet can redeem the same code again. The issuer binds the approved selection to the exact access token in the one-time approval. Pre-authorized exchanges issue no refresh token. A request by configuration ID or credential identifier spends that same approval upon publication.

A deferred poll uses an access token from the originating grant. Publication consumes the deferred transaction and any pre-authorized approval alongside the status and spend writes. A failure before commit lets the wallet retry while the approvals and access token remain valid.

The issuer stores pre-authorized codes, their approvals, and deferred transactions in `oidc4vciApproval` even when you configure secondary storage. The offer URI uses an encrypted copy of the code in `oidc4vciOffer`. Redemption clears that copy and the transaction-code verifier atomically. Retrieving the URI after redemption returns HTTP 410. Migrate any policy that relied on verification delete-before hooks before upgrading, because the hooks no longer see OIDC4VCI approvals. `authorizeCredentialOffer` and `resolveClaims` can enforce policies in their respective stages.

Complete or discard pending deferred transactions before applying the schema update. Reissue outstanding offers and have wallets re-authorize after the upgrade. Credential issuance refuses user tokens from pre-upgrade grants, including tokens obtained by refreshing those grants. See the [issuer guide](https://www.better-auth.com/docs/plugins/oidc4vci#credential-grants) for secret rotation, missed response, and provider revocation limits.

## Credential quota

The quota is active by default and allows 100 valid credentials per user and credential configuration. Set `maxValidCredentialsPerUser` to change the limit. A credential in valid status counts from its signed `nbf`, if present, until its signed `exp`. The issuer checks for overlapping validity when publishing or restoring a credential, including windows that start in the future. Revoking or suspending a credential frees its place.

Apply the updated plugin schema before switching all issuer instances that share a database to this version. Set the same quota, lifetime, and credential clock source on those instances. The schema adds `oidc4vciCredentialQuota` with a unique index on the user and a fixed-length configuration digest, and nullable `quotaReservationExpiresAt`, `signedNotBefore`, and `signedExpiresAt` fields on `oidc4vciIssuedCredential`. The issuer did not store signed times on older rows, so it continues to count those rows using their creation time and the configured credential lifetime. Issuance approvals and quota require an adapter that can roll back an asynchronous transaction callback and serialize concurrent writes to the quota row. Set `transaction: true` in the Drizzle adapter options and use a driver with asynchronous transactions. The synchronous `drizzle-orm/bun-sqlite` driver is unsupported. Enable transactions in Kysely or Prisma when their configurations require it. For MongoDB, pass the client for a replica set or sharded cluster.

If valid credentials fill the quota, the request returns `credential_request_denied`. In-progress issuance can reserve a place for up to 60 seconds. While reservations fill the remaining quota, immediate requests return HTTP 503 with `Retry-After` and deferred polls return HTTP 202 with the same transaction ID. An immediate wallet can retry the same credential identifier with a fresh nonce and proof.
