import type { GenericEndpointContext } from "@better-auth/core";
import { defineRequestState } from "@better-auth/core/context";
import type {
	OAuthAuthorizationDetail,
	OAuthProviderExtension,
} from "@better-auth/oauth-provider";
import { createHash } from "@better-auth/utils/hash";
import { createHMAC } from "@better-auth/utils/hmac";
import { createAuthMiddleware } from "better-auth/api";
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
import { withCredentialTransaction } from "./quota";
import type { Oidc4vciOptions } from "./types";
import { resolveCredentialAudience } from "./utils/resolvers";

export const GRANT_SELECTION_MODEL = "oidc4vciGrantSelection";

type GrantOwner = { grantId: string; userId: string; clientId: string };

type GrantSelection = {
	grantKey: string;
	ownerHash: string;
	configurations: string;
};

const codeSelection = defineRequestState<
	| (GrantOwner & {
			configurations: ApprovedConfiguration[];
			credentialAudience: boolean;
	  })
	| undefined
>(() => undefined);
const hmac = createHMAC("SHA-256", "base64urlnopad");

function grantKey(grantId: string) {
	return createHash("SHA-256", "hex").digest(grantId);
}

function ownership(owner: GrantOwner) {
	return JSON.stringify([owner.grantId, owner.userId, owner.clientId]);
}

export async function readGrantSelection(
	ctx: GenericEndpointContext,
	owner: GrantOwner,
) {
	const key = await grantKey(owner.grantId);
	const row = await ctx.context.adapter.findOne<GrantSelection>({
		model: GRANT_SELECTION_MODEL,
		where: [{ field: "grantKey", value: key }],
	});
	if (
		!row ||
		!(await hmac.verify(ctx.context.secret, ownership(owner), row.ownerHash))
	)
		return null;
	try {
		const configurations = await symmetricDecrypt({
			key: ctx.context.secret,
			data: row.configurations,
		});
		return {
			key,
			configurations: JSON.parse(configurations) as ApprovedConfiguration[],
		};
	} catch {
		return null;
	}
}

export function includesCredentialAudience(
	ctx: GenericEndpointContext,
	options: Oidc4vciOptions,
	resources?: string[],
) {
	return resources?.includes(resolveCredentialAudience(ctx, options)) ?? false;
}

export function credentialAuthorizationGrantExtension(
	options: Oidc4vciOptions,
): Pick<OAuthProviderExtension, "beforeAuthorization" | "beforeTokenIssuance"> {
	return {
		async beforeAuthorization({ ctx, query, client, session }) {
			await requireCredentialConsent(
				ctx,
				options,
				query,
				client.clientId,
				!!session,
			);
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
			const owner = { grantId, userId: user.id, clientId: client.clientId };
			const credentialAudience = includesCredentialAudience(
				ctx,
				options,
				resources,
			);
			if (grantType === "refresh_token") {
				if (
					ctx.body?.authorization_details !== undefined &&
					(credentialAudience || (await readGrantSelection(ctx, owner)))
				)
					invalidDetails(
						"refresh uses the credential selection approved at code redemption",
					);
				return;
			}
			if (grantType !== "authorization_code" || !verificationValue) return;
			const { query } = verificationValue;
			const originalResources =
				typeof query.resource === "string" ? [query.resource] : query.resource;
			if (
				!credentialAudience &&
				!includesCredentialAudience(ctx, options, originalResources)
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
			if (configurations.length)
				await codeSelection.set({
					...owner,
					configurations,
					credentialAudience,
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
		const response: unknown = ctx.context.returned;
		if (
			!response ||
			typeof response !== "object" ||
			!("access_token" in response) ||
			typeof response.access_token !== "string"
		)
			return;
		const selection = await codeSelection.get();
		if (!selection) return;
		const { grantId, configurations, credentialAudience } = selection;
		const data: GrantSelection = {
			grantKey: await grantKey(grantId),
			ownerHash: await hmac.sign(ctx.context.secret, ownership(selection)),
			configurations: await symmetricEncrypt({
				key: ctx.context.secret,
				data: JSON.stringify(configurations),
			}),
		};
		await withCredentialTransaction(ctx, async (adapter) => {
			const { now } = await readCredentialClock(options, adapter);
			await adapter.create({
				model: GRANT_SELECTION_MODEL,
				data: { ...data, createdAt: new Date(now) },
			});
			if (options.grantSelectionRetentionSeconds !== undefined)
				await adapter.deleteMany({
					model: GRANT_SELECTION_MODEL,
					where: [
						{
							field: "createdAt",
							operator: "lte",
							value: new Date(
								now - options.grantSelectionRetentionSeconds * 1000,
							),
						},
					],
				});
		});
		if (!credentialAudience) return;
		const details = credentialDetails(
			ctx,
			options,
			configurations,
			parseScopes(Reflect.get(response, "scope")),
		);
		if (details.length)
			return ctx.json({ ...response, authorization_details: details });
	});
}
