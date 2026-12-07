import {
	extendOAuthProvider,
	getOAuthProviderApi,
} from "@better-auth/oauth-provider";
import {
	isCredentialAuthorizationGrant,
	isCredentialAuthorizationRequest,
	PRE_AUTH_GRANT_TYPE,
} from "@better-auth/oidc4vci";
import type { BetterAuthPlugin } from "better-auth";
import {
	APIError,
	createAuthEndpoint,
	createAuthMiddleware,
} from "better-auth/api";
import * as z from "zod";
import { HAIP_DPOP_SIGNING_ALGORITHMS } from "./dpop";
import { schema } from "./schema";
import type { HaipOptions } from "./types";
import { createVpSession, getVpRequestObject } from "./vp-request";
import {
	createWalletAttestationStrategy,
	issueAttestationChallenge,
	WALLET_ATTESTATION_AUTH_METHOD,
	WALLET_ATTESTATION_TYPE,
} from "./wallet-attestation";

declare module "@better-auth/core" {
	interface BetterAuthPluginRegistry<AuthOptions, Options> {
		haip: {
			creator: typeof haip;
		};
	}
}

export type {
	DcqlMatcherPresentation,
	DcqlMatchResult,
	DcqlQuery,
} from "./dcql";
export { createDcqlMatcher } from "./dcql";
export { HAIP_DPOP_SIGNING_ALGORITHMS } from "./dpop";
export type { JarmDecryptionResult, JarmHandlerOptions } from "./jarm";
export { createJarmHandler } from "./jarm";
export type { KeyAttestationOptions } from "./key-attestation";
export { createKeyAttestationValidator } from "./key-attestation";
export { schema } from "./schema";
export type { TrustedIssuer } from "./trust";
export type { Awaitable, HaipOptions } from "./types";
export type {
	HaipVerifierOptions,
	VpAuthorizationRequest,
	VpResponseMode,
} from "./vp-request";
export { createVpSessionResolver, getVerifierClientId } from "./vp-request";
export type { WalletAttestationOptions } from "./wallet-attestation";
export {
	createWalletAttestationStrategy,
	WALLET_ATTESTATION_AUTH_METHOD,
	WALLET_ATTESTATION_TYPE,
} from "./wallet-attestation";
export { computeX509Hash, createX5cHeaders } from "./x5c";

const REQUIRED_PEER_PLUGINS = ["oauth-provider", "jwt", "oidc4vci"] as const;
const CHALLENGE_PATH = "/oauth2/attestation-challenge";
const REQUEST_OBJECT_PATH = "/haip/vp/request-object";

function requireWalletAuthentication(
	method?: string | null,
	error = "invalid_client",
) {
	if (method === "none")
		throw new APIError("BAD_REQUEST", {
			error,
			error_description: "HAIP requires wallet client authentication",
		});
}

export function haip(options?: HaipOptions) {
	const walletAttestation = options?.walletAttestation;
	const authenticateWalletAttestation = walletAttestation
		? createWalletAttestationStrategy(walletAttestation)
		: undefined;
	const attestationAlgorithms = walletAttestation?.signingAlgorithms ?? [
		"ES256",
	];

	return {
		id: "haip",
		schema,
		options,
		init(ctx) {
			const pluginIds = new Set(ctx.options.plugins?.map((p) => p.id) ?? []);
			for (const required of REQUIRED_PEER_PLUGINS) {
				if (!pluginIds.has(required)) {
					throw new Error(
						`@better-auth/haip requires the "${required}" plugin. Add it to your plugins array.`,
					);
				}
			}
			// HAIP §4.1 requires PAR. The provider serves it, so it must be enabled
			// there, where its endpoint and rate limit are configured.
			const par =
				ctx.getPlugin("oauth-provider")?.options.pushedAuthorizationRequests;
			if (!par?.enabled) {
				throw new Error(
					"@better-auth/haip requires pushed authorization requests. Set `pushedAuthorizationRequests: { enabled: true }` in oauthProvider().",
				);
			}

			const oidc4vci = ctx.getPlugin("oidc4vci");
			const missingScope = oidc4vci?.options.credentialConfigurations.find(
				({ scope }) => !scope?.trim(),
			);
			if (missingScope) {
				throw new Error(
					`@better-auth/haip credential configuration ${missingScope.id} requires a scope`,
				);
			}
			if (oidc4vci) {
				oidc4vci.options.dpop = {
					...oidc4vci.options.dpop,
					required: true,
					signingAlgorithms:
						oidc4vci.options.dpop?.signingAlgorithms ??
						options?.dpopSigningAlgorithms ??
						HAIP_DPOP_SIGNING_ALGORITHMS,
				};
			}

			extendOAuthProvider(ctx, {
				clientMetadata: {
					validate({ client }) {
						if (client.grant_types?.includes(PRE_AUTH_GRANT_TYPE))
							requireWalletAuthentication(
								client.token_endpoint_auth_method,
								"invalid_client_metadata",
							);
					},
				},
				async beforeAuthorization({ ctx, client, pushed, query }) {
					if (
						!oidc4vci ||
						!(await isCredentialAuthorizationRequest(
							ctx,
							oidc4vci.options,
							query,
						))
					)
						return;
					requireWalletAuthentication(client.tokenEndpointAuthMethod);
					if (!pushed)
						throw new APIError("BAD_REQUEST", {
							error: "invalid_request",
							error_description: "HAIP requires a pushed authorization request",
						});
				},
				async beforeTokenIssuance(input) {
					const { client, confirmation, grantType } = input;
					if (
						grantType !== PRE_AUTH_GRANT_TYPE &&
						(!oidc4vci ||
							!(await isCredentialAuthorizationGrant(oidc4vci.options, input)))
					)
						return;
					requireWalletAuthentication(client.tokenEndpointAuthMethod);
					if (!confirmation || !("jkt" in confirmation) || !confirmation.jkt)
						throw new APIError("BAD_REQUEST", {
							error: "invalid_dpop_proof",
							error_description: "HAIP requires a DPoP-bound token",
						});
				},
				metadata: ({ ctx: endpointCtx }) => ({
					authorization_details_types_supported: ["openid_credential"],
					...(walletAttestation
						? {
								challenge_endpoint: `${endpointCtx.context.baseURL}${CHALLENGE_PATH}`,
								client_attestation_signing_alg_values_supported:
									attestationAlgorithms,
								client_attestation_pop_signing_alg_values_supported:
									attestationAlgorithms,
							}
						: {}),
				}),
				...(authenticateWalletAttestation
					? {
							clientAuthentication: {
								[WALLET_ATTESTATION_AUTH_METHOD]: {
									assertionTypes: [WALLET_ATTESTATION_TYPE],
									authenticate: authenticateWalletAttestation,
								},
							},
						}
					: {}),
			});
		},
		hooks: {
			before: [
				{
					matcher: ({ path }) => path === "/oauth2/par",
					handler: createAuthMiddleware(async (ctx) => {
						// The provider authenticates the wallet, including when Basic or an
						// assertion supplies the ID. A public wallet must send client_id.
						const clientId: unknown = ctx.body?.client_id;
						const provider = ctx.context.getPlugin("oauth-provider");
						const issuer = ctx.context.getPlugin("oidc4vci");
						if (
							provider &&
							issuer &&
							typeof clientId === "string" &&
							(await isCredentialAuthorizationRequest(
								ctx,
								issuer.options,
								ctx.body,
							))
						) {
							const client = await getOAuthProviderApi(
								ctx,
								provider.options,
							).getClient(clientId);
							requireWalletAuthentication(client?.tokenEndpointAuthMethod);
						}
					}),
				},
			],
		},
		endpoints: {
			/**
			 * Creates a VP request: a session plus a signed request object
			 * (HAIP §5.1) that wallets fetch from `request_uri`. Server-only,
			 * because the request object is signed with the verifier identity.
			 */
			createHaipVpRequest: createAuthEndpoint.serverOnly(
				{
					method: "POST",
					body: z.object({
						dcql_query: z.unknown(),
						response_mode: z
							.enum(["direct_post", "direct_post.jwt"])
							.optional(),
					}),
				},
				async (ctx) => {
					if (!options?.verifier) {
						throw new APIError("BAD_REQUEST", {
							error: "invalid_request",
							error_description:
								"haip verifier options are required to create VP requests",
						});
					}
					return createVpSession(ctx, options.verifier, {
						dcqlQuery: ctx.body.dcql_query,
						responseMode: ctx.body.response_mode ?? "direct_post.jwt",
						expiresInSeconds: options.vpRequestExpiresInSeconds ?? 300,
					});
				},
			),
			/**
			 * Serves a VP session's signed request object
			 * (`application/oauth-authz-req+jwt`) at its `request_uri`.
			 */
			getHaipVpRequestObject: createAuthEndpoint(
				REQUEST_OBJECT_PATH,
				{
					method: "GET",
					query: z.object({ session_id: z.string() }),
				},
				async (ctx) => {
					const requestObject = await getVpRequestObject(
						ctx,
						ctx.query.session_id,
					);
					if (!requestObject) {
						throw new APIError("NOT_FOUND", {
							error: "invalid_request_uri",
							error_description: "VP request not found or expired",
						});
					}
					return new Response(requestObject, {
						status: 200,
						headers: {
							"content-type": "application/oauth-authz-req+jwt",
							"cache-control": "no-store",
						},
					});
				},
			),
			...(walletAttestation
				? {
						/**
						 * Attestation challenge endpoint
						 * (draft-ietf-oauth-attestation-based-client-auth §8).
						 */
						haipAttestationChallenge: createAuthEndpoint(
							CHALLENGE_PATH,
							{
								method: "POST",
								metadata: { noStore: true },
							},
							async (ctx) => {
								const challenge = await issueAttestationChallenge(
									ctx,
									walletAttestation.challengeExpiresInSeconds ?? 300,
								);
								return ctx.json({ attestation_challenge: challenge });
							},
						),
					}
				: {}),
		},
		rateLimit: [
			{
				pathMatcher: (path: string) => path === CHALLENGE_PATH,
				window: 60,
				max: 30,
			},
			{
				pathMatcher: (path: string) => path === REQUEST_OBJECT_PATH,
				window: 60,
				max: 60,
			},
		],
	} satisfies BetterAuthPlugin;
}
