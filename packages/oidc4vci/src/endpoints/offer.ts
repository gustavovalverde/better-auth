import {
	APIError,
	createAuthEndpoint,
	sensitiveSessionMiddleware,
} from "better-auth/api";
import {
	generateRandomString,
	symmetricDecrypt,
	symmetricEncrypt,
} from "better-auth/crypto";
import * as z from "zod";
import { APPROVAL_MODEL, createIssuanceApproval } from "../approval";
import { readCredentialClock } from "../clock";
import {
	DEFAULT_SD_DISCLOSURES,
	PROTECTED_CREDENTIAL_CLAIMS,
	VERIFICATION_TYPES,
} from "../constants";
import {
	requireCredentialTransactions,
	withCredentialTransaction,
} from "../quota";
import type { Oidc4vciOptions } from "../types";
import {
	resolveAuthorizationServers,
	resolveCredentialEndpoint,
	resolveCredentialIssuer,
	resolveCredentialOfferUri,
} from "../utils/resolvers";
import { hashIssuerToken } from "../utils/token";

const offerBodySchema = z.object({
	client_id: z.string().optional(),
	/** The user the credential describes. Defaults to the signed-in user. */
	userId: z.string().optional(),
	credential_configuration_id: z.string(),
	issuer_state: z.string().optional(),
	tx_code: z.string().optional(),
	tx_code_input_mode: z.enum(["numeric", "text"]).optional(),
	tx_code_length: z.number().int().positive().optional(),
	expires_in: z.number().int().positive().max(3600).optional(),
	claims: z
		.array(
			z.object({
				path: z.array(z.string()).min(1),
				mandatory: z.boolean().optional(),
			}),
		)
		.optional(),
});

const offerQuerySchema = z.object({
	offer_id: z.string(),
});

export function createCredentialOfferEndpoint(options: Oidc4vciOptions) {
	return createAuthEndpoint(
		"/oidc4vci/credential-offer",
		{
			method: "POST",
			use: [sensitiveSessionMiddleware],
			body: offerBodySchema,
			metadata: { noStore: true },
		},
		async (ctx) => {
			if (ctx.body.claims?.some(({ path }) => path.length !== 1)) {
				throw new APIError("BAD_REQUEST", {
					error: "invalid_request",
					error_description: "credential offer claims must use top-level paths",
				});
			}
			const protectedClaim = ctx.body.claims?.find(
				({ path, mandatory }) =>
					!mandatory && PROTECTED_CREDENTIAL_CLAIMS.has(path[0]!),
			);
			if (protectedClaim) {
				throw new APIError("BAD_REQUEST", {
					error: "invalid_request",
					error_description: `protected claim ${protectedClaim.path[0]} cannot be selectively disclosed`,
				});
			}
			const session = ctx.context.session;
			const cfg = options.credentialConfigurations.find(
				(c) => c.id === ctx.body.credential_configuration_id,
			);
			if (!cfg) {
				throw new APIError("BAD_REQUEST", {
					message: "unknown credential_configuration_id",
				});
			}

			const userId = ctx.body.userId ?? session.user.id;
			const user = await ctx.context.internalAdapter.findUserById(userId);
			if (!user) {
				throw new APIError("BAD_REQUEST", { message: "user not found" });
			}

			const expiresInSeconds = ctx.body.expires_in ?? 600;

			const clientId = ctx.body.client_id ?? options.defaultWalletClientId;
			if (!clientId) {
				throw new APIError("BAD_REQUEST", {
					message: "client_id is required",
				});
			}

			// The pre-authorized code redeems a credential about `userId`, so an
			// offer about another user needs the deployment's explicit consent.
			const authorized = options.authorizeCredentialOffer
				? await options.authorizeCredentialOffer({
						session,
						userId: user.id,
						credentialConfigurationId: cfg.id,
						clientId,
						ctx,
					})
				: user.id === session.user.id;
			if (!authorized) {
				throw new APIError("FORBIDDEN", {
					message: "not allowed to create a credential offer for this user",
				});
			}

			const preAuthorizedCode = generateRandomString(43, "a-z", "A-Z", "0-9");
			const identifier = await hashIssuerToken(
				ctx,
				preAuthorizedCode,
				"pre_authorized_code",
			);

			const txCodeHash = ctx.body.tx_code
				? await hashIssuerToken(ctx, ctx.body.tx_code, "tx_code")
				: undefined;
			const claims = ctx.body.claims?.length
				? ctx.body.claims
				: (cfg.sdJwt?.disclosures ?? DEFAULT_SD_DISCLOSURES).map((name) => ({
						path: [name],
					}));

			const encrypted = await symmetricEncrypt({
				key: ctx.context.secret,
				data: preAuthorizedCode,
			});

			const txCodeInputMode = ctx.body.tx_code
				? (ctx.body.tx_code_input_mode ?? "numeric")
				: undefined;
			const txCodeLength = ctx.body.tx_code
				? (ctx.body.tx_code_length ?? ctx.body.tx_code.length)
				: undefined;

			await requireCredentialTransactions(ctx, userId);
			const offer = await withCredentialTransaction(ctx, async (adapter) => {
				const now = new Date((await readCredentialClock(options, adapter)).now);
				const expiresAt = new Date(now.getTime() + expiresInSeconds * 1000);

				const stored = await adapter.create({
					model: "oidc4vciOffer",
					data: {
						walletClientId: clientId,
						userId,
						credentialConfigurationId: cfg.id,
						preAuthorizedCodeEncrypted: encrypted,
						txCodeHash,
						txCodeInputMode,
						txCodeLength,
						issuerState: ctx.body.issuer_state,
						expiresAt,
						createdAt: now,
					},
				});
				await createIssuanceApproval(
					adapter,
					identifier,
					{
						type: VERIFICATION_TYPES.PRE_AUTH_CODE,
						clientId,
						userId,
						credentialConfigurationId: cfg.id,
						issuerState: ctx.body.issuer_state,
						txCodeHash,
						offerId: stored.id,
						claims,
						credentialAudience:
							options.credentialAudience ??
							resolveCredentialEndpoint(ctx, options),
					},
					expiresAt,
				);
				await adapter.deleteMany({
					model: APPROVAL_MODEL,
					where: [{ field: "expiresAt", operator: "lte", value: now }],
				});
				return stored;
			});

			const issuerIdentifier = resolveCredentialIssuer(ctx, options);
			const credentialOfferUri = resolveCredentialOfferUri(
				ctx,
				options,
				offer.id,
			);
			const authorizationServers = resolveAuthorizationServers(options);
			const authorizationServer = authorizationServers?.length
				? authorizationServers[0]
				: undefined;
			const credentialOffer = {
				credential_issuer: issuerIdentifier,
				credential_configuration_ids: [cfg.id],
				grants: {
					"urn:ietf:params:oauth:grant-type:pre-authorized_code": {
						"pre-authorized_code": preAuthorizedCode,
						...(authorizationServer
							? { authorization_server: authorizationServer }
							: {}),
						...(ctx.body.tx_code
							? {
									tx_code: {
										input_mode: txCodeInputMode,
										length: txCodeLength,
									},
								}
							: {}),
					},
				},
			};

			return ctx.json({
				offer_id: offer.id,
				credential_offer_uri: credentialOfferUri,
				credential_offer: credentialOffer,
			});
		},
	);
}

export function createGetCredentialOfferEndpoint(options: Oidc4vciOptions) {
	return createAuthEndpoint(
		"/oidc4vci/credential-offer",
		{
			method: "GET",
			query: offerQuerySchema,
			metadata: { noStore: true },
		},
		async (ctx) => {
			const offer = await withCredentialTransaction(ctx, async (adapter) => {
				const stored = await adapter.findOne<{
					id: string;
					walletClientId: string;
					userId: string;
					credentialConfigurationId: string;
					preAuthorizedCodeEncrypted: string;
					txCodeHash?: string | null;
					txCodeInputMode?: string | null;
					txCodeLength?: number | null;
					issuerState?: string | null;
					expiresAt: Date;
				}>({
					model: "oidc4vciOffer",
					where: [{ field: "id", value: ctx.query.offer_id }],
				});
				if (!stored) throw new APIError("NOT_FOUND");
				if (!stored.preAuthorizedCodeEncrypted) {
					throw new APIError("GONE", {
						error: "invalid_request",
						error_description: "credential offer already redeemed",
					});
				}
				const { now } = await readCredentialClock(options, adapter);
				if (stored.expiresAt.getTime() <= now) throw new APIError("NOT_FOUND");
				return stored;
			});

			const preAuthorizedCode = await symmetricDecrypt({
				key: ctx.context.secret,
				data: offer.preAuthorizedCodeEncrypted,
			});

			const issuerIdentifier = resolveCredentialIssuer(ctx, options);
			const authorizationServers = resolveAuthorizationServers(options);
			const authorizationServer = authorizationServers?.length
				? authorizationServers[0]
				: undefined;
			return ctx.json({
				credential_issuer: issuerIdentifier,
				credential_configuration_ids: [offer.credentialConfigurationId],
				grants: {
					"urn:ietf:params:oauth:grant-type:pre-authorized_code": {
						"pre-authorized_code": preAuthorizedCode,
						...(authorizationServer
							? { authorization_server: authorizationServer }
							: {}),
						...(offer.txCodeHash
							? {
									tx_code: {
										input_mode: offer.txCodeInputMode ?? "numeric",
										length: offer.txCodeLength ?? 8,
									},
								}
							: {}),
					},
				},
			});
		},
	);
}
