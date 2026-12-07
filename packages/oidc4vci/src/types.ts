import type { GenericEndpointContext } from "@better-auth/core";
import type { DBTransactionAdapter } from "@better-auth/core/db/adapter";
import type { JWSAlgorithms } from "better-auth/plugins/jwt";
import type { Session, User } from "better-auth/types";
import type { JSONWebKeySet, JWK } from "jose";

export type Awaitable<T> = T | Promise<T>;

/** Signing algorithms supported by the credential issuer. */
export type Oidc4vciSigningAlgorithm = JWSAlgorithms | "ML-DSA-65";

export type SdJwtDisclosureFrame = {
	_sd?: string[];
	_sd_decoy?: number;
	[key: string]: unknown;
};

export type JwkRecord = {
	id: string;
	publicKey: string;
	privateKey: string;
	createdAt: Date;
	alg?: string | null;
	crv?: string | null;
	expiresAt?: Date | null;
};

/** Public key metadata used to select an active external credential key. */
export type CredentialSigningKey = Omit<JwkRecord, "privateKey" | "alg"> & {
	alg?: Oidc4vciSigningAlgorithm | null;
};

export type Oidc4vciCredentialFormat =
	| "dc+sd-jwt"
	| "vc+sd-jwt"
	| "mso_mdoc"
	| "jwt_vc_json";

export type Oidc4vciCredentialErrorCode =
	| "invalid_credential_request"
	| "unknown_credential_configuration"
	| "unknown_credential_identifier"
	| "invalid_proof"
	| "invalid_nonce"
	| "invalid_transaction_id"
	| "credential_request_denied";

export type RequestedClaim = {
	name: string;
	mandatory: boolean;
};

export type ResolveClaimsInput = {
	user: User;
	credentialConfigurationId: string;
	credentialIdentifier?: string;
	requestedClaims: readonly Readonly<RequestedClaim>[];
};

/** A JSON value the issuer can include in a signed credential. */
export type CredentialClaimValue =
	| string
	| number
	| boolean
	| null
	| readonly CredentialClaimValue[]
	| { readonly [name: string]: CredentialClaimValue };

/** Claim values and symbol-keyed issuer metadata such as `credentialIssuanceContext`. */
export type ResolveClaimsResult = {
	[name: string]: CredentialClaimValue | undefined;
	[key: symbol]: unknown;
};

export type StatusListOptions = {
	listId: string;
	bits: 1 | 2 | 4 | 8;
	ttlSeconds: number;
	size: number;
};

export type ProofValidationResult = {
	/** Public key the issued credential is bound to (`cnf.jwk`). */
	jwk: JWK;
	/** The `c_nonce` the proof is bound to. */
	cNonce: string;
	/** Additional `cnf` members beyond `jwk`. */
	extraCnf?: Record<string, unknown>;
};

export type ProofValidator = (input: {
	/** The proof value from `proofs[<proof_type>][0]` (a compact JWT for `attestation`). */
	proof: unknown;
	proofType: string;
	/** The Credential Issuer Identifier, the expected proof audience. */
	audience: string;
	userId?: string;
	clientId?: string;
}) => Awaitable<ProofValidationResult>;

export type CredentialOfferAuthorizationInput = {
	session: { session: Session; user: User };
	/** The user the credential would describe. */
	userId: string;
	credentialConfigurationId: string;
	clientId: string;
	ctx: GenericEndpointContext;
};

export type CredentialStatusAuthorizationInput = {
	session: { session: Session; user: User };
	credential: { id: string; userId: string; status: number };
	status: number;
	ctx: GenericEndpointContext;
};

export type Oidc4vciOptions = {
	/**
	 * Delete authorization-code selections older than this age during code
	 * redemption. An omitted value leaves retention to the deployment.
	 * Wallets need fresh consent after their selection is deleted.
	 */
	grantSelectionRetentionSeconds?: number;

	/**
	 * Credential Issuer Identifier (issuer URL used in metadata).
	 *
	 * Defaults to the JWT issuer (if configured) or BetterAuth baseURL.
	 */
	credentialIssuer?: string;
	/**
	 * Base URL for issuer endpoints (credential, nonce, offer, status list).
	 *
	 * Defaults to BetterAuth baseURL. The oauth-provider checks a DPoP proof's
	 * `htu` against its own base URL, so DPoP-bound credential requests need
	 * the two to match.
	 */
	issuerBaseURL?: string;
	/**
	 * OAuth Authorization Servers issuing access tokens for this Credential Issuer.
	 *
	 * If omitted, wallets assume the credential_issuer is also the authorization server.
	 */
	authorizationServers?: string[];
	/**
	 * Convenience alias for a single authorization server URL.
	 */
	authorizationServer?: string;
	/**
	 * Additional well-known paths (root-relative) to serve issuer metadata from.
	 */
	wellKnownAliases?: string[];
	/**
	 * Audience the credential endpoints require of an access token. Defaults
	 * to `credentialAudience`. It must be a resource registered with the
	 * oauth-provider, which validates the token.
	 */
	accessTokenAudience?: string;
	/**
	 * Default OAuth client id to associate with offers.
	 *
	 * If you don't provide this, `createCredentialOffer` must pass `client_id`.
	 */
	defaultWalletClientId?: string;
	/**
	 * Credential configurations supported by this issuer. Each configuration
	 * maps to a single SD-JWT VC `vct`.
	 */
	credentialConfigurations: {
		id: string;
		vct: string;
		format?: Oidc4vciCredentialFormat;
		/**
		 * Issuer signing algorithm for this configuration. Defaults to the
		 * JWT plugin's primary key algorithm (EdDSA when unset).
		 */
		signingAlgorithm?: Oidc4vciSigningAlgorithm;
		/** OAuth scope that authorizes this configuration. Set for HAIP issuance. */
		scope?: string;
		sdJwt?: {
			/**
			 * Top-level user claims to make selectively disclosable.
			 * Keep protected claims such as `iat`, `nbf`, and `vct#integrity`
			 * out of this list.
			 * Defaults to ["name", "email", "email_verified"] when omitted.
			 * Set to [] to omit user claims when the offer leaves its selection empty.
			 */
			disclosures?: string[];
			/**
			 * Number of decoy digests to add to the SD list.
			 *
			 * @default 0
			 */
			decoyCount?: number;
		};
	}[];
	/**
	 * Resolve JSON claim values for a read-only copy of the grant’s approved selection.
	 *
	 * When omitted, defaults to the user profile (name, email, email_verified).
	 */
	resolveClaims?: (input: ResolveClaimsInput) => Awaitable<ResolveClaimsResult>;
	/**
	 * Decides whether the signed-in user may create a credential offer.
	 * Offers carry a pre-authorized code that redeems a credential about
	 * `userId`, so the default allows only offers about the signed-in user.
	 */
	authorizeCredentialOffer?: (
		input: CredentialOfferAuthorizationInput,
	) => Awaitable<boolean>;
	/**
	 * Decides whether the signed-in user may change a credential's status.
	 * The default lets a holder revoke (status other than 0) their own
	 * credentials; restoring a credential to valid requires this callback.
	 */
	authorizeCredentialStatusUpdate?: (
		input: CredentialStatusAuthorizationInput,
	) => Awaitable<boolean>;
	/**
	 * Access token audience used for the credential endpoint. Register it as
	 * an oauth-provider resource: the provider refuses a token whose audience
	 * it does not serve.
	 *
	 * Defaults to `${issuerBaseURL}/oidc4vci/credential` (issuerBaseURL defaults to BetterAuth baseURL).
	 */
	credentialAudience?: string;
	/**
	 * SD-JWT VC lifetime (seconds).
	 *
	 * @default 31536000 (365d)
	 */
	credentialExpiresInSeconds?: number;
	/**
	 * Time authority for issuance approvals, quota, and signed validity. Return
	 * the current Unix time in milliseconds. Use a shared database clock when
	 * issuer instances share a database. The issuer samples it inside the
	 * transactions that check expiry and update quota. Read through the
	 * supplied adapter to use the active connection when one is held.
	 *
	 * @default Date.now
	 */
	credentialClock?: (adapter: DBTransactionAdapter) => Awaitable<number>;
	/**
	 * Revalidate the claim evidence and resolve the latest time a credential
	 * may remain valid. Called after allocating the status entry and before
	 * signing an immediate or deferred credential. The signed expiry is the
	 * earlier of the returned date and `defaultExpiresAt`, rounded down to
	 * whole seconds. An expiry at or before issuance is refused.
	 */
	resolveCredentialExpiry?: (input: {
		userId: string;
		credentialConfigurationId: string;
		defaultExpiresAt: Date;
		issuanceContext: unknown;
		statusListId: string;
		statusListIndex: number;
	}) => Awaitable<Date>;
	/**
	 * Most valid credentials of one configuration a user may hold. Issuance
	 * briefly reserves a place. A credential in valid status counts between
	 * its signed `nbf` (when present) and `exp`. Publication and restoration
	 * need a free place throughout the remaining validity interval. If the
	 * user already holds the maximum, the request returns
	 * `credential_request_denied`. Active by default. Requires a database
	 * adapter that rolls back asynchronous transactions and serializes
	 * concurrent writes to the same quota row.
	 *
	 * @default 100
	 */
	maxValidCredentialsPerUser?: number;
	/**
	 * DPoP (RFC 9449) policy for the credential and deferred credential
	 * endpoints. The oauth-provider verifies every DPoP-bound access token's
	 * proof with its own `dpop` settings (algorithms, proof age, and nonces),
	 * so these options only narrow that policy.
	 */
	dpop?: {
		/**
		 * Reject access tokens that are not DPoP-bound.
		 *
		 * @default false
		 */
		required?: boolean;
		/**
		 * JWS algorithms these endpoints accept for DPoP proofs, a subset of
		 * the oauth-provider's `dpop.signingAlgorithms`. Defaults to the
		 * provider's list.
		 */
		signingAlgorithms?: readonly string[];
	};
	/**
	 * Maximum age of a `jwt` proof, measured from its `iat`.
	 *
	 * @default 300
	 */
	proofMaxAgeSeconds?: number;
	/**
	 * Status list configuration (OAuth Status List for SD-JWT VC).
	 */
	statusList?: {
		/**
		 * Signing algorithm for all status lists at this issuer. Defaults
		 * to the JWT plugin's primary key algorithm for local signing.
		 * A custom `jwt.sign` receives this option in its signing config.
		 */
		signingAlgorithm?: Oidc4vciSigningAlgorithm;
		/**
		 * Identifier for the status list (single issuer default is "default").
		 */
		listId?: string;
		/**
		 * Bits per status entry.
		 *
		 * @default 1
		 */
		bits?: 1 | 2 | 4 | 8;
		/**
		 * Time-to-live for the status list JWT (seconds).
		 *
		 * @default 3600
		 */
		ttlSeconds?: number;
		/**
		 * Number of entries in each status list, at most 1048576 (2^20). Each
		 * credential gets a random free index in this range (HAIP 1.0 §6.1),
		 * and a published list always has this many entries, so it reveals
		 * neither the order of issuance nor how many credentials the list
		 * holds. Once random draws stop finding free indices in a list (around
		 * three quarters full), credentials go to a new list, `<listId>-2`,
		 * then `<listId>-3`, so a list's id reveals roughly when its
		 * credentials were issued.
		 *
		 * @default 131072
		 */
		size?: number;
	};
	/**
	 * Deferred issuance configuration.
	 * When enabled, the issuer may return a transaction_id and issue later via the
	 * deferred credential endpoint.
	 */
	deferredIssuance?: {
		/**
		 * Decide whether to defer issuance for a given request.
		 * If omitted, deferred issuance is disabled. When provided, an
		 * immediate request may also defer if a delay during issuance
		 * leaves credential freshness uncertain.
		 */
		shouldDefer?: (input: {
			credentialConfigurationId: string;
			userId: string;
			clientId?: string;
		}) => Awaitable<boolean>;
		/**
		 * Check if a deferred credential is ready for issuance.
		 * When omitted, the deferred endpoint always issues immediately.
		 * Return false to tell the wallet to poll again after `interval`.
		 */
		isReady?: (input: {
			credentialConfigurationId: string;
			userId: string;
			clientId?: string;
		}) => Awaitable<boolean>;
		/**
		 * Minimum wait time (seconds) to suggest to the wallet before polling.
		 * Defaults to one second for a clock delay or an in-progress issuance.
		 *
		 * @default 3600
		 */
		intervalSeconds?: number;
		/**
		 * How long the transaction_id is valid for (seconds).
		 *
		 * @default 3600
		 */
		transactionExpiresInSeconds?: number;
	};
	/**
	 * Custom raw signer for SD-JWT VC issuance.
	 *
	 * Receives the compact `header.payload` string and must return the base64url-encoded
	 * signature produced by the key named in the protected header.
	 * Issuance verifies the signature against the selected public JWK.
	 * Provision an active key for each configured algorithm before issuing.
	 */
	credentialSigner?: (data: string) => Awaitable<string>;
	/**
	 * Supply active public key metadata from the external signer's keyring.
	 * Required with `credentialSigner`. Publish these keys through the
	 * issuer's custom JWKS.
	 */
	getCredentialSigningKeys?: (
		ctx: GenericEndpointContext,
	) => Awaitable<readonly CredentialSigningKey[]>;
	/**
	 * Return the same public JWKS as the route configured in the JWT
	 * plugin's `jwks.remoteUrl`. Use the route's JWKS builder directly.
	 * Credential issuance and local status-list signing wait up to five
	 * seconds for the lookup. Pass the supplied signal to cancellable work.
	 */
	resolvePublishedJwks?: (
		ctx: GenericEndpointContext,
		signal?: AbortSignal,
	) => Awaitable<JSONWebKeySet>;
	/**
	 * Resolve additional protected headers for SD-JWT VCs and locally signed
	 * status list JWTs. The callback receives the public JWK of the selected key.
	 *
	 * Use this to add headers such as an x5c certificate chain. The plugin
	 * sets `alg`, `kid`, and `typ` from the selected key and token format.
	 */
	resolveCredentialHeaders?: (input: {
		kid: string;
		alg: string;
		publicJwk: JWK;
		format: string;
		credentialConfigurationId: string;
	}) => Awaitable<Record<string, unknown>>;
	/**
	 * Additional access token checks, run after the oauth-provider validated
	 * the token and its DPoP proof. `tokenPayload` is the provider's RFC 7662
	 * introspection form, provided as a deep-frozen copy with `active`,
	 * `client_id`, and the user id in `sub`,
	 * even when the token's own `sub` is pairwise. Throw to reject the
	 * request.
	 */
	accessTokenValidator?: (input: {
		request: Request;
		tokenPayload: Readonly<Record<string, unknown>>;
	}) => Awaitable<void>;
	/**
	 * Validators for proof types other than `jwt`, keyed by proof type (for
	 * example `attestation`). The built-in `jwt` validator is always available.
	 * Each validator returns the key the credential is bound to and the
	 * `c_nonce` the proof carries.
	 */
	proofValidators?: Record<string, ProofValidator>;
};

export type CredentialConfiguration =
	Oidc4vciOptions["credentialConfigurations"][number];
