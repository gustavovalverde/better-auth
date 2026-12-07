import { extendOAuthProvider } from "@better-auth/oauth-provider";
import type { BetterAuthPlugin } from "better-auth";
import {
	adaptCredentialAuthorizationRequest,
	recordCredentialConsent,
} from "./authorization-details";
import { credentialAuthorizationGrantExtension } from "./authorization-grant";
import { MAX_STATUS_LIST_SIZE, PROTECTED_CREDENTIAL_CLAIMS } from "./constants";
import { createCredentialEndpoint } from "./endpoints/credential";
import { createDeferredCredentialEndpoint } from "./endpoints/deferred";
import { createMetadataEndpoints } from "./endpoints/metadata";
import { createNonceEndpoint } from "./endpoints/nonce";
import {
	createCredentialOfferEndpoint,
	createGetCredentialOfferEndpoint,
} from "./endpoints/offer";
import {
	createStatusListEndpoint,
	createUpdateCredentialStatusEndpoint,
} from "./endpoints/status";
import {
	createPreAuthorizedCodeHandler,
	PRE_AUTH_GRANT_TYPE,
} from "./grant-handler";
import {
	assertCredentialTransactionAdapter,
	deleteUserCredentialQuotas,
} from "./quota";
import {
	credentialRefreshResponseFields,
	finishCredentialTokenResponse,
} from "./refresh-details";
import { schema } from "./schema";
import type { Oidc4vciOptions } from "./types";
import { registerSigningContext } from "./utils/resolvers";
import { validateSigningKeyOptions } from "./utils/signing-key";

declare module "@better-auth/core" {
	interface BetterAuthPluginRegistry<AuthOptions, Options> {
		oidc4vci: {
			creator: typeof oidc4vci;
		};
	}
}

export { isCredentialAuthorizationRequest } from "./authorization-details";
export { isCredentialAuthorizationGrant } from "./authorization-grant";
export { credentialIssuanceContext } from "./constants";
export { PRE_AUTH_GRANT_TYPE } from "./grant-handler";
export { schema } from "./schema";
export type * from "./types";

export function oidc4vci(options: Oidc4vciOptions) {
	for (const configuration of options.credentialConfigurations) {
		const claim = configuration.sdJwt?.disclosures?.find((name) =>
			PROTECTED_CREDENTIAL_CLAIMS.has(name),
		);
		if (claim !== undefined) {
			throw new Error(
				`@better-auth/oidc4vci: protected claim ${claim} cannot be selectively disclosed in configuration ${configuration.id}`,
			);
		}
	}
	const statusListSize = options.statusList?.size;
	if (
		statusListSize !== undefined &&
		!(
			Number.isSafeInteger(statusListSize) &&
			statusListSize > 0 &&
			statusListSize <= MAX_STATUS_LIST_SIZE
		)
	) {
		throw new Error(
			`@better-auth/oidc4vci: statusList.size must be an integer from 1 to ${MAX_STATUS_LIST_SIZE}`,
		);
	}
	const maxValidCredentials = options.maxValidCredentialsPerUser;
	if (
		maxValidCredentials !== undefined &&
		!(Number.isSafeInteger(maxValidCredentials) && maxValidCredentials > 0)
	) {
		throw new Error(
			"@better-auth/oidc4vci: maxValidCredentialsPerUser must be a positive integer",
		);
	}
	const retention = options.grantSelectionRetentionSeconds;
	if (
		retention !== undefined &&
		(!Number.isSafeInteger(retention) || retention <= 0)
	)
		throw new Error(
			"@better-auth/oidc4vci: grantSelectionRetentionSeconds must be a positive integer",
		);
	const { getCredentialIssuerMetadata, wellKnownAliasEndpoints } =
		createMetadataEndpoints(options);
	const credential = createCredentialEndpoint(options);
	const deferredCredential = createDeferredCredentialEndpoint(options);

	return {
		id: "oidc4vci",
		schema,
		options,
		init(ctx) {
			const jwtPlugin = registerSigningContext(ctx);
			// The pre-authorized_code grant requires oauth-provider. A metadata-only
			// deployment (no oauth-provider) still serves the issuer well-known
			// documents, so register the grant only when the provider is present.
			const cleanup = {
				options: {
					databaseHooks: {
						user: {
							delete: {
								after: async (user: { id: string }) => {
									await deleteUserCredentialQuotas(ctx.adapter, user.id);
								},
							},
						},
					},
				},
			};
			const provider = ctx.getPlugin("oauth-provider");
			if (!provider) return cleanup;
			assertCredentialTransactionAdapter(ctx.adapter);
			if (
				!provider.options.revocableJwtAccessTokens ||
				provider.options.disableJwtPlugin
			) {
				throw new Error(
					"@better-auth/oidc4vci requires OAuth Provider JWT access tokens with revocableJwtAccessTokens: true",
				);
			}
			if (
				ctx.options.secondaryStorage &&
				!ctx.options.verification?.storeInDatabase
			) {
				throw new Error(
					"@better-auth/oidc4vci requires verification.storeInDatabase: true when secondary storage is configured",
				);
			}
			const disabledPaths = ctx.options.disabledPaths ?? [];
			if (
				!disabledPaths.includes(credential.path) ||
				(typeof options.deferredIssuance?.shouldDefer === "function" &&
					!disabledPaths.includes(deferredCredential.path))
			) {
				validateSigningKeyOptions(jwtPlugin?.options, options);
			}
			extendOAuthProvider(ctx, {
				...credentialAuthorizationGrantExtension(options),
				tokenResponseFields: credentialRefreshResponseFields(options),
				grants: {
					[PRE_AUTH_GRANT_TYPE]: createPreAuthorizedCodeHandler(options),
				},
			});
			return cleanup;
		},
		hooks: {
			before: [
				{
					matcher: ({ path }) =>
						path === "/oauth2/par" || path === "/oauth2/authorize",
					handler: adaptCredentialAuthorizationRequest(options),
				},
				{
					matcher: ({ path }) => path === "/oauth2/consent",
					handler: recordCredentialConsent,
				},
			],
			after: [
				{
					matcher: ({ path }) => path === "/oauth2/token",
					handler: finishCredentialTokenResponse(options),
				},
			],
		},
		endpoints: {
			/**
			 * OIDC4VCI Credential Issuer Metadata.
			 *
			 * Serve this at `/.well-known/openid-credential-issuer` via your
			 * framework's routing (e.g. a Next.js route file) when BetterAuth
			 * is mounted under a basePath (e.g. /api/auth).
			 */
			getCredentialIssuerMetadata,
			...wellKnownAliasEndpoints,

			/**
			 * OID4VCI nonce endpoint (§7), the only source of `c_nonce` values
			 * for proofs.
			 */
			nonce: createNonceEndpoint(),

			/**
			 * OAuth Status List endpoint (SD-JWT VC status list).
			 */
			statusList: createStatusListEndpoint(options),

			/**
			 * Creates a pre-authorized code credential offer. Requires a session;
			 * offers about another user require `authorizeCredentialOffer`.
			 */
			createCredentialOffer: createCredentialOfferEndpoint(options),

			/**
			 * OIDC4VCI credential offer URI resolution.
			 */
			getCredentialOffer: createGetCredentialOfferEndpoint(options),

			/**
			 * Updates credential status (revocation). Holders may revoke their own
			 * credentials; anything else requires `authorizeCredentialStatusUpdate`.
			 */
			updateCredentialStatus: createUpdateCredentialStatusEndpoint(options),

			/**
			 * OID4VCI credential endpoint (§8). Requires an access token the
			 * oauth-provider issued for this endpoint, its DPoP proof when the
			 * token is bound, and one proof of possession bound to a `c_nonce`.
			 */
			credential,

			/**
			 * OIDC4VCI deferred credential endpoint.
			 */
			deferredCredential,
		},
		rateLimit: [
			{
				pathMatcher: (path: string) =>
					path === "/oidc4vci/nonce" || path === "/oidc4vci/credential-offer",
				window: 60,
				max: 30,
			},
		],
	} satisfies BetterAuthPlugin;
}
