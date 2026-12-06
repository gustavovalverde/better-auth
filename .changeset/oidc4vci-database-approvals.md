---
"@better-auth/oidc4vci": minor
"@better-auth/oidc4vp": patch
---

Publish one credential per grant and configuration for authorization-code and pre-authorized code issuance. The issuer records the spend in the same transaction as the valid status. Refreshing an access token preserves the authorization-code grant reference. Both pre-authorized request forms use the approved configuration and claim selection. Deferred polls use the originating grant and can retry before completion. A failed pre-authorized token exchange leaves the code redeemable. Successful redemption clears its encrypted offer copy and transaction-code verifier, and later offer-URI requests return HTTP 410. Confidential wallets authenticate when redeeming an offer. Public wallets can still redeem anonymously.

Before upgrading, migrate policies implemented through verification delete-before hooks. The hooks no longer see OIDC4VCI approvals. Complete or discard pending deferred transactions, apply the schema update, then reissue outstanding offers and have wallets re-authorize. Credential issuance requires a new grant reference, so refreshing a pre-upgrade token cannot authorize issuance. For authorization-code issuance, configure and authorize each credential's `scope`. HAIP requires a scope on every advertised configuration and accepts `openid_credential` authorization details at PAR.

Offers accept top-level claim paths. An empty selection uses `sdJwt.disclosures` and limits the credential to those user claims. The issuer checks mandatory claims after adding protected claims and refuses attempts to selectively disclose protected claims.

Use a transactional adapter that rolls back asynchronous callbacks and serializes concurrent writes. For Drizzle, set `transaction: true` and choose an asynchronous driver. Drizzle's synchronous `drizzle-orm/bun-sqlite` driver is unsupported. When issuers share a database, read time through the adapter passed to `credentialClock`.

Quota defaults to 100 valid credentials per user and configuration. It follows signed validity, including `nbf` and `exp`. Restoring a credential uses the same quota. Older status rows without signed times use their creation time and configured lifetime. `resolveCredentialExpiry` can cap expiry at an evidence deadline, and `credentialIssuanceContext` can pass evidence from the claims resolver. Wallets can retry a live approval after a temporary failure. When freshness is uncertain before publication commits, the wallet receives a pending response or HTTP 503 with `Retry-After` and can reuse its identifier with fresh proof. A committed publication is final.

Register the credential audience as an OAuth provider resource. The credential endpoints support pairwise subjects and apply the provider's DPoP policy. Remove `allowAccessTokenInBody`, `accessTokenJwksUrl`, `accessTokenIssuer`, and `dpop.proofMaxAgeSeconds`. The `accessTokenValidator` callback receives a deep-frozen copy of the provider's introspection payload. New credentials omit `sub` by default, use `cnf.jwk` for holder binding, and are no longer stored on issued status rows. OID4VP reports `VerifiedPresentation.subject` as `undefined` for credentials without `sub`.

Status lists use random free indices, roll over to a new list when crowded, and publish every entry. `statusList.size` supports up to 1048576 entries. Run the Better Auth migration or generate and apply the schema with your ORM.

Set `signingAlgorithm` per configuration to advertise and use that algorithm. You can set `statusList.signingAlgorithm` independently. Credential and local status-list signatures use a key from the issuer's published JWKS. Keep the JWT plugin registered throughout initialization. With a custom JWKS, supply its builder as `resolvePublishedJwks`. For external signers, provide public key metadata through `getCredentialSigningKeys`. Register non-primary algorithms in `jwt.jwks.keyPairConfigs` when Better Auth signs ordinary JWTs.
