import type { GenericEndpointContext } from "@better-auth/core";
import { defineRequestState } from "@better-auth/core/context";
import type { DBTransactionAdapter, Where } from "@better-auth/core/db/adapter";
import type {
	OAuthAuthorizationDetail,
	OAuthOptions,
	OAuthProviderExtension,
} from "@better-auth/oauth-provider";
import { createHash } from "@better-auth/utils/hash";
import { APIError, createAuthMiddleware } from "better-auth/api";
import { symmetricDecrypt, symmetricEncrypt } from "better-auth/crypto";
import type { ApprovedConfiguration } from "./authorization-details";
import {
	credentialClaimPaths,
	credentialLocations,
	invalidDetails,
	narrowCredentialSelection,
	parseScopes,
	readAuthorizationDetails,
	requireCredentialConsent,
	selectApprovedConfigurations,
} from "./authorization-details";
import { readCredentialClock } from "./clock";
import { CREDENTIAL_GRANT_CLAIM } from "./constants";
import { withCredentialTransaction } from "./quota";
import type { Oidc4vciOptions } from "./types";
import { resolveCredentialAudience } from "./utils/resolvers";
import { getProviderApi, hashCredentialAccessToken } from "./utils/token";

export const AUTHORIZATION_GRANT_MODEL = "oidc4vciAuthorizationGrant";
export const AUTHORIZATION_TOKEN_MODEL = "oidc4vciAuthorizationToken";

type AuthorizationGrant = {
	id: string;
	userId: string;
	clientId: string;
	configurations: string;
	expiresAt: Date | null;
};

type GrantRegistration = {
	providerGrant: string;
	userId: string;
	clientId: string;
	configurations: ApprovedConfiguration[];
};

type TokenBinding = {
	grantId: string;
	expiresAt: Date;
};

type GrantIssuance = {
	registration: GrantRegistration;
	existing?: AuthorizationGrant;
	credentialAudience: boolean;
};

const REFRESH_BINDING = "oidc4vci_refresh_binding";
const DEFAULT_REFRESH_TOKEN_TTL = 30 * 24 * 60 * 60;

const revocationCallbacks = new WeakSet<OAuthOptions<string[]>>();

const grantIssuance = defineRequestState<GrantIssuance | undefined>(
	() => undefined,
);

function grantKey(grantId: string) {
	return createHash("SHA-256", "hex").digest(grantId);
}

export async function registerCredentialGrant(
	adapter: DBTransactionAdapter,
	registration: GrantRegistration,
	expiresAt: Date,
) {
	const grant = await adapter.create<
		{
			providerGrant: string;
			userId: string;
			clientId: string;
			configurations: string;
			expiresAt: Date;
		},
		AuthorizationGrant
	>({
		model: AUTHORIZATION_GRANT_MODEL,
		data: {
			...registration,
			providerGrant: await grantKey(registration.providerGrant),
			configurations: JSON.stringify(registration.configurations),
			expiresAt,
		},
	});
	if (!grant) throw new Error("could not register the credential grant");
	return grant;
}

export async function bindCredentialAccessToken(
	adapter: DBTransactionAdapter,
	grant: AuthorizationGrant,
	accessToken: string,
	expiresAt: Date,
) {
	const token = await adapter.create({
		model: AUTHORIZATION_TOKEN_MODEL,
		data: {
			tokenHash: await hashCredentialAccessToken(accessToken),
			grantId: grant.id,
			clientId: grant.clientId,
			expiresAt,
		},
	});
	if (!token) throw new Error("could not bind the credential access token");
}

async function registeredGrant(adapter: DBTransactionAdapter, grantId: string) {
	return adapter.findOne<AuthorizationGrant>({
		model: AUTHORIZATION_GRANT_MODEL,
		where: [{ field: "providerGrant", value: await grantKey(grantId) }],
	});
}

export async function findCredentialGrant(
	adapter: DBTransactionAdapter,
	accessToken: string,
) {
	const binding = await adapter.findOne<TokenBinding>({
		model: AUTHORIZATION_TOKEN_MODEL,
		where: [
			{
				field: "tokenHash",
				value: await hashCredentialAccessToken(accessToken),
			},
		],
	});
	if (!binding) return null;
	return adapter.findOne<AuthorizationGrant>({
		model: AUTHORIZATION_GRANT_MODEL,
		where: [{ field: "id", value: binding.grantId }],
	});
}

export function grantConfigurations(
	grant: Pick<AuthorizationGrant, "configurations">,
) {
	return JSON.parse(grant.configurations) as ApprovedConfiguration[];
}

export function assertReservedGrantClaim(payload: Record<string, unknown>) {
	if (Object.hasOwn(payload, CREDENTIAL_GRANT_CLAIM)) {
		throw new APIError("BAD_REQUEST", {
			error: "invalid_request",
			error_description: `reserved credential grant claim ${CREDENTIAL_GRANT_CLAIM} is configured`,
		});
	}
}

function issuerToken(
	options: Oidc4vciOptions,
	ctx: GenericEndpointContext,
	resources?: string[],
) {
	return resources?.includes(resolveCredentialAudience(ctx, options)) ?? false;
}

export function credentialAuthorizationGrantExtension(
	options: Oidc4vciOptions,
): Pick<
	OAuthProviderExtension,
	"beforeAuthorization" | "beforeTokenIssuance" | "tokenResponseFields"
> {
	return {
		async beforeAuthorization({ ctx, query, client }) {
			await requireCredentialConsent(ctx, options, query, client.clientId);
		},
		async tokenResponseFields({ ctx, grantType }) {
			const issuance = await grantIssuance.get();
			if (grantType !== "refresh_token" || !issuance?.credentialAudience)
				return {};
			// The provider caches its response before endpoint after-hooks run.
			// Carry the validated grant into that cached response and strip it whenever it is delivered.
			return {
				[REFRESH_BINDING]: await symmetricEncrypt({
					key: ctx.context.secret,
					data: issuance.registration.providerGrant,
				}),
			};
		},
		async beforeTokenIssuance({
			ctx,
			grantType,
			user,
			client,
			resources,
			grantId,
			verificationValue,
		}) {
			if (!user || !grantId) return;
			const credentialAudience = issuerToken(options, ctx, resources);
			if (grantType === "refresh_token") {
				const existing = await registeredGrant(ctx.context.adapter, grantId);
				if (
					!existing?.expiresAt ||
					existing.userId !== user.id ||
					existing.clientId !== client.clientId
				)
					return;
				if (
					(ctx.body as Record<string, unknown> | undefined)
						?.authorization_details !== undefined
				)
					invalidDetails(
						"refresh uses the credential selection approved at code redemption",
					);
				await grantIssuance.set({
					existing,
					credentialAudience,
					registration: {
						providerGrant: grantId,
						userId: user.id,
						clientId: client.clientId,
						configurations: grantConfigurations(existing),
					},
				});
				return;
			}
			if (grantType !== "authorization_code" || !verificationValue) return;
			const { query } = verificationValue;
			const originalResources =
				typeof query.resource === "string" ? [query.resource] : query.resource;
			if (
				!credentialAudience &&
				!originalResources?.includes(resolveCredentialAudience(ctx, options))
			)
				return;
			const authorization = await readAuthorizationDetails(
				ctx,
				options,
				query,
				client.clientId,
			);
			if (!authorization) return;
			const configurations = narrowCredentialSelection(
				ctx,
				options,
				selectApprovedConfigurations(
					options,
					parseScopes(query.scope),
					authorization,
				),
			);
			if (!configurations.length) return;
			await grantIssuance.set({
				credentialAudience,
				registration: {
					providerGrant: grantId,
					userId: user.id,
					clientId: client.clientId,
					configurations,
				},
			});
		},
	};
}

export function credentialDetails(
	ctx: GenericEndpointContext,
	options: Oidc4vciOptions,
	configurations: ApprovedConfiguration[],
	scopes: string[],
): OAuthAuthorizationDetail[] {
	return configurations.flatMap((cfg) =>
		cfg.credentialIdentifier && (!cfg.scope || scopes.includes(cfg.scope))
			? [
					{
						type: "openid_credential",
						credential_configuration_id: cfg.id,
						credential_identifiers: [cfg.credentialIdentifier],
						...credentialLocations(ctx, options),
						...(cfg.requestedClaims.length && {
							claims: credentialClaimPaths(cfg.requestedClaims),
						}),
					},
				]
			: [],
	);
}

export function finishCredentialAuthorization(options: Oidc4vciOptions) {
	return createAuthMiddleware(async (ctx) => {
		const response = ctx.context.returned;
		if (
			!response ||
			typeof response !== "object" ||
			!("access_token" in response) ||
			typeof response.access_token !== "string"
		)
			return;
		const accessToken = response.access_token;
		const { [REFRESH_BINDING]: refreshBinding, ...publicResponse } =
			response as Record<string, unknown>;
		let issuance = await grantIssuance.get();
		if (
			!issuance &&
			typeof refreshBinding === "string" &&
			ctx.body?.grant_type === "refresh_token"
		) {
			const grantId = await symmetricDecrypt({
				key: ctx.context.secret,
				data: refreshBinding,
			});
			const existing = await registeredGrant(ctx.context.adapter, grantId);
			if (existing) {
				if (ctx.body.authorization_details !== undefined)
					invalidDetails(
						"refresh uses the credential selection approved at code redemption",
					);
				issuance = {
					existing,
					credentialAudience: true,
					registration: {
						providerGrant: grantId,
						userId: existing.userId,
						clientId: existing.clientId,
						configurations: grantConfigurations(existing),
					},
				};
			}
		}
		if (!issuance)
			return refreshBinding === undefined
				? undefined
				: ctx.json(publicResponse);

		const { registration, existing, credentialAudience } = issuance;
		if (credentialAudience) {
			const payload = await getProviderApi(ctx).validateAccessToken(
				accessToken,
				registration.clientId,
			);
			assertReservedGrantClaim(payload);
		}
		const expire = publicResponse.expires_at;
		if (typeof expire !== "number" || !Number.isFinite(expire))
			throw new APIError("INTERNAL_SERVER_ERROR", { error: "server_error" });
		const accessExpiry = new Date(expire * 1000);
		const accessTTL = publicResponse.expires_in;
		const providerTTL =
			ctx.context.getPlugin("oauth-provider")?.options.refreshTokenExpiresIn;
		// beta.12 does not return the refresh expiry. The configured lifetime is
		// an upper bound when a resource shortens it. The provider still verifies
		// the actual refresh token before calling beforeTokenIssuance.
		const expiresAt =
			typeof publicResponse.refresh_token === "string" &&
			typeof accessTTL === "number"
				? new Date(
						Math.max(
							expire,
							expire - accessTTL + (providerTTL ?? DEFAULT_REFRESH_TOKEN_TTL),
						) * 1000,
					)
				: accessExpiry;
		// In MongoDB, the first write initializes the unique token index.
		// A transactional read must not hold that collection open during setup.
		const alreadyBound =
			existing &&
			credentialAudience &&
			(await findCredentialGrant(ctx.context.adapter, accessToken))?.id ===
				existing.id;
		try {
			await withCredentialTransaction(ctx, async (adapter) => {
				const { now } = await readCredentialClock(options, adapter);
				const grant = existing
					? await registeredGrant(adapter, registration.providerGrant)
					: await registerCredentialGrant(adapter, registration, expiresAt);
				if (!grant?.expiresAt || grant.expiresAt <= new Date(now)) return;
				if (existing) {
					await adapter.updateMany({
						model: AUTHORIZATION_GRANT_MODEL,
						where: [
							{ field: "id", value: grant.id },
							{ field: "expiresAt", operator: "lt", value: expiresAt },
						],
						update: { expiresAt },
					});
				}
				if (credentialAudience && !alreadyBound) {
					await bindCredentialAccessToken(
						adapter,
						grant,
						accessToken,
						accessExpiry,
					);
				}
				await purgeExpiredCredentialGrants(adapter, new Date(now));
			});
		} catch (error) {
			// A competing refresh can insert the same binding first. Roll back
			// before reading it, including on adapters that abort on unique errors.
			if (
				!existing ||
				!credentialAudience ||
				(await findCredentialGrant(ctx.context.adapter, accessToken))?.id !==
					existing.id
			)
				throw error;
		}

		await requireGrantClient(ctx, registration.clientId);

		const stored = credentialAudience
			? await findCredentialGrant(ctx.context.adapter, accessToken)
			: null;
		const details = stored
			? credentialDetails(
					ctx,
					options,
					grantConfigurations(stored),
					parseScopes(publicResponse.scope),
				)
			: [];
		if (details.length)
			return ctx.json({ ...publicResponse, authorization_details: details });
		if (refreshBinding !== undefined) return ctx.json(publicResponse);
	});
}

/** The provider reports grant revocations through its public callback. */
export function registerGrantRevocation(provider: OAuthOptions<string[]>) {
	if (revocationCallbacks.has(provider)) return;
	const callback = provider.onTokenRevoked;
	provider.onTokenRevoked = async (event) => {
		try {
			const grantId = event.type === "access_token" ? undefined : event.grantId;
			if (grantId) {
				const providerGrant = await grantKey(grantId);
				await withCredentialTransaction(event.ctx, async (adapter) => {
					await deleteCredentialGrants(adapter, [
						{ field: "providerGrant", value: providerGrant },
						{ field: "clientId", value: event.clientId },
					]);
				});
			}
		} finally {
			await callback?.(event);
		}
	};
	revocationCallbacks.add(provider);
}

function usesApplicationClientCascade(ctx: GenericEndpointContext) {
	const { id, options } = ctx.context.adapter;
	return (
		id === "mongodb-adapter" ||
		(id === "prisma" && options?.provider === "mongodb")
	);
}

export async function deleteClientCredentialGrants(
	ctx: GenericEndpointContext,
	clientId: string,
) {
	if (!usesApplicationClientCascade(ctx)) return;
	const where = [{ field: "clientId", value: clientId }];
	await withCredentialTransaction(ctx, async (adapter) => {
		await adapter.deleteMany({ model: AUTHORIZATION_GRANT_MODEL, where });
		await adapter.deleteMany({ model: AUTHORIZATION_TOKEN_MODEL, where });
	});
}

export async function requireGrantClient(
	ctx: GenericEndpointContext,
	clientId: string,
) {
	if (!usesApplicationClientCascade(ctx)) return;
	// A deletion can overlap registration on MongoDB. Check again after
	// commit, without turning a temporary lookup failure into a lost grant.
	try {
		if (await getProviderApi(ctx).getClient(clientId)) return;
		await deleteClientCredentialGrants(ctx, clientId);
	} catch (error) {
		ctx.context.logger.error(
			"Could not verify credential grant client after commit",
			error,
		);
		return;
	}
	throw new APIError("BAD_REQUEST", { error: "invalid_client" });
}

export async function purgeExpiredCredentialGrants(
	adapter: DBTransactionAdapter,
	now: Date,
) {
	await adapter.deleteMany({
		model: AUTHORIZATION_GRANT_MODEL,
		where: [{ field: "expiresAt", value: null }],
	});
	for (const model of [AUTHORIZATION_TOKEN_MODEL, AUTHORIZATION_GRANT_MODEL]) {
		await adapter.deleteMany({
			model,
			where: [{ field: "expiresAt", operator: "lte", value: now }],
		});
	}
}

export async function deleteCredentialGrants(
	adapter: DBTransactionAdapter,
	where: Where[],
) {
	for (;;) {
		const grants = await adapter.findMany<{ id: string }>({
			model: AUTHORIZATION_GRANT_MODEL,
			where,
			select: ["id"],
			limit: 100,
		});
		if (!grants.length) return;
		const ids = grants.map(({ id }) => id);
		await adapter.deleteMany({
			model: AUTHORIZATION_TOKEN_MODEL,
			where: [{ field: "grantId", operator: "in", value: ids }],
		});
		await adapter.deleteMany({
			model: AUTHORIZATION_GRANT_MODEL,
			where: [{ field: "id", operator: "in", value: ids }],
		});
	}
}
