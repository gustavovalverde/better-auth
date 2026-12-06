import type { GenericEndpointContext } from "@better-auth/core";
import { defineRequestState } from "@better-auth/core/context";
import type { DBTransactionAdapter, Where } from "@better-auth/core/db/adapter";
import type { OAuthProviderExtension } from "@better-auth/oauth-provider";
import { createHash } from "@better-auth/utils/hash";
import { APIError, createAuthMiddleware } from "better-auth/api";
import type { ApprovedConfiguration } from "./authorization-details";
import {
	invalidDetails,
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
	scopes: string[];
	grantId: string;
};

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
	return (
		resources?.length === 1 &&
		resources[0] === resolveCredentialAudience(ctx, options)
	);
}

export function credentialAuthorizationGrantExtension(
	options: Oidc4vciOptions,
): Pick<OAuthProviderExtension, "beforeAuthorization" | "beforeTokenIssuance"> {
	return {
		async beforeAuthorization({ ctx, query, client }) {
			await requireCredentialConsent(ctx, options, query, client.clientId);
		},
		async beforeTokenIssuance({
			ctx,
			grantType,
			user,
			client,
			scopes,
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
					scopes,
					grantId,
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
			const configurations = selectApprovedConfigurations(
				ctx,
				options,
				parseScopes(query.scope),
				authorization,
			);
			if (!configurations.length) return;
			await grantIssuance.set({
				credentialAudience,
				scopes,
				grantId,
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

function credentialDetails(
	configurations: ApprovedConfiguration[],
	scopes: string[],
) {
	return configurations.flatMap((cfg) =>
		cfg.credentialIdentifier && cfg.scope && scopes.includes(cfg.scope)
			? [
					{
						type: "openid_credential",
						credential_configuration_id: cfg.id,
						credential_identifiers: [cfg.credentialIdentifier],
						claims: cfg.requestedClaims.map(({ name, mandatory }) => ({
							path: [name],
							...(mandatory && { mandatory }),
						})),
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
		const issuance = await grantIssuance.get();

		if (!issuance) {
			if (ctx.body?.grant_type !== "refresh_token") return;
			// A repeated refresh can return an earlier provider response without
			// entering beforeTokenIssuance again.
			const grant = await findCredentialGrant(ctx.context.adapter, accessToken);
			if (!grant) return;
			const details = credentialDetails(
				grantConfigurations(grant),
				parseScopes(Reflect.get(response, "scope")),
			);
			if (details.length)
				return ctx.json({ ...response, authorization_details: details });
			return;
		}

		if (issuance.credentialAudience) {
			const payload = await getProviderApi(ctx).validateAccessToken(
				accessToken,
				issuance.registration.clientId,
			);
			assertReservedGrantClaim(payload);
		}
		const expire = Reflect.get(response, "expires_at") as unknown;
		if (typeof expire !== "number" || !Number.isFinite(expire))
			throw new APIError("INTERNAL_SERVER_ERROR", { error: "server_error" });
		const accessExpiry = new Date(expire * 1000);

		const registered = await withCredentialTransaction(ctx, async (adapter) => {
			const { now } = await readCredentialClock(options, adapter);
			let expiresAt = accessExpiry;
			if (typeof Reflect.get(response, "refresh_token") === "string") {
				const [refresh] = await adapter.findMany<{ expiresAt: Date }>({
					model: "oauthRefreshToken",
					where: [
						{ field: "grantId", value: issuance.grantId },
						{ field: "clientId", value: issuance.registration.clientId },
						{ field: "revoked", value: null },
					],
					sortBy: { field: "expiresAt", direction: "desc" },
					limit: 1,
				});
				if (refresh && refresh.expiresAt > expiresAt)
					expiresAt = refresh.expiresAt;
			}
			const existing = issuance.existing;
			if (existing) {
				if (!existing.expiresAt || existing.expiresAt <= new Date(now)) return;
				await adapter.updateMany({
					model: AUTHORIZATION_GRANT_MODEL,
					where: [
						{ field: "id", value: existing.id },
						{ field: "expiresAt", operator: "lt", value: expiresAt },
					],
					update: { expiresAt },
				});
			}
			const grant =
				existing ??
				(await registerCredentialGrant(
					adapter,
					issuance.registration,
					expiresAt,
				));
			if (issuance.credentialAudience)
				await bindCredentialAccessToken(
					adapter,
					grant,
					accessToken,
					accessExpiry,
				);
			await purgeExpiredCredentialGrants(adapter, new Date(now));
			return true;
		});

		if (registered && issuance.credentialAudience) {
			const details = credentialDetails(
				issuance.registration.configurations,
				issuance.scopes,
			);
			if (details.length)
				return ctx.json({ ...response, authorization_details: details });
		}
	});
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
