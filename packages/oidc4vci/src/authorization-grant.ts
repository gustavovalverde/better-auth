import type { GenericEndpointContext } from "@better-auth/core";
import { defineRequestState } from "@better-auth/core/context";
import type { DBTransactionAdapter } from "@better-auth/core/db/adapter";
import type { OAuthProviderExtension } from "@better-auth/oauth-provider";
import { createHash } from "@better-auth/utils/hash";
import { APIError, createAuthMiddleware } from "better-auth/api";
import { symmetricDecrypt, symmetricEncrypt } from "better-auth/crypto";
import * as z from "zod";
import {
	CREDENTIAL_GRANT_CLAIM,
	PROTECTED_CREDENTIAL_CLAIMS,
} from "./constants";
import type {
	CredentialConfiguration,
	Oidc4vciOptions,
	RequestedClaim,
} from "./types";
import { defaultRequestedClaims, resolveRequestedClaims } from "./utils/claims";
import {
	resolveCredentialAudience,
	resolveCredentialIssuer,
} from "./utils/resolvers";

export const AUTHORIZATION_GRANT_MODEL = "oidc4vciAuthorizationGrant";

const REQUEST_SELECTION = "oidc4vci_selection";

const selectionSchema = z
	.array(
		z.object({
			type: z.literal("openid_credential"),
			credential_configuration_id: z.string().min(1),
			locations: z.array(z.string()).min(1).optional(),
			claims: z
				.array(
					z.object({
						path: z.tuple([z.string().min(1)]),
						mandatory: z.boolean().optional(),
					}),
				)
				.optional(),
		}),
	)
	.min(1);

type ApprovedConfiguration = {
	id: string;
	scope: string;
	requestedClaims: RequestedClaim[];
	credentialIdentifier?: string;
};

const credentialTokenDetails = defineRequestState<
	{
		type: "openid_credential";
		credential_configuration_id: string;
		credential_identifiers: string[];
		claims: { path: string[]; mandatory?: boolean }[];
	}[]
>(() => []);

async function setCredentialTokenDetails(
	configurations: ApprovedConfiguration[],
) {
	await credentialTokenDetails.set(
		configurations.flatMap((cfg) =>
			cfg.credentialIdentifier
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
		),
	);
}

export const addCredentialTokenDetails = createAuthMiddleware(async (ctx) => {
	const result = ctx.context.returned;
	if (!result || typeof result !== "object" || !("access_token" in result))
		return;
	const details = await credentialTokenDetails.get();
	if (details.length)
		return ctx.json({ ...result, authorization_details: details });
});

type AuthorizationGrant = {
	id: string;
	userId: string;
	clientId: string;
	configurations: string;
};

function invalidDetails(description: string): never {
	throw new APIError("BAD_REQUEST", {
		error: "invalid_authorization_details",
		error_description: description,
	});
}

function forCredentialAudience(
	ctx: GenericEndpointContext,
	options: Oidc4vciOptions,
	resources: string[] | undefined,
) {
	return (
		resources?.length === 1 &&
		resources[0] === resolveCredentialAudience(ctx, options)
	);
}

function approvedConfiguration(
	cfg: CredentialConfiguration,
	scope: string,
	selection?: z.infer<typeof selectionSchema>[number]["claims"],
): ApprovedConfiguration {
	return {
		id: cfg.id,
		scope,
		requestedClaims: selection?.length
			? resolveRequestedClaims(selection)
			: defaultRequestedClaims(cfg),
	};
}

/** Translate credential details into scopes before the provider validates PAR. */
export function adaptCredentialAuthorizationRequest(options: Oidc4vciOptions) {
	return createAuthMiddleware(async (ctx) => {
		const body = ctx.body as Record<string, unknown> | undefined;
		if (!body || body.authorization_details === undefined) return;
		let raw: unknown;
		if (typeof body.authorization_details === "string") {
			try {
				raw = JSON.parse(body.authorization_details);
			} catch {
				return; // Let the provider report malformed authorization details.
			}
		}
		if (
			!Array.isArray(raw) ||
			!raw.some(
				(detail: unknown) =>
					!!detail &&
					typeof detail === "object" &&
					"type" in detail &&
					detail.type === "openid_credential",
			)
		)
			return;

		const audience = resolveCredentialAudience(ctx, options);
		const resources =
			typeof body.resource === "string" ? [body.resource] : body.resource;
		if (
			resources !== undefined &&
			(!Array.isArray(resources) ||
				!forCredentialAudience(ctx, options, resources))
		) {
			invalidDetails(
				"credential authorization details require the credential resource",
			);
		}
		if (body[REQUEST_SELECTION] !== undefined) {
			invalidDetails("invalid credential authorization details");
		}
		const selection = selectionSchema.safeParse(raw);
		if (!selection.success)
			invalidDetails(
				"credential authorization details must select top-level claims",
			);
		const configurations = new Map<string, ApprovedConfiguration>();
		for (const {
			credential_configuration_id: id,
			locations,
			claims,
		} of selection.data) {
			const cfg = options.credentialConfigurations.find(
				(candidate) => candidate.id === id,
			);
			if (!cfg?.scope || configurations.has(id)) {
				invalidDetails(
					"credential authorization details must select a configured scope once",
				);
			}
			if (
				locations &&
				!locations.includes(resolveCredentialIssuer(ctx, options))
			) {
				invalidDetails(
					"credential authorization details do not include this issuer",
				);
			}
			if (
				claims?.some(
					({ path, mandatory }) =>
						!mandatory && PROTECTED_CREDENTIAL_CLAIMS.has(path[0]),
				)
			) {
				invalidDetails("protected claims cannot be selectively disclosed");
			}
			configurations.set(id, approvedConfiguration(cfg, cfg.scope, claims));
		}
		if (body.scope !== undefined && typeof body.scope !== "string") {
			throw new APIError("BAD_REQUEST", { error: "invalid_scope" });
		}
		const scope = new Set(
			typeof body.scope === "string"
				? body.scope.split(" ").filter(Boolean)
				: [],
		);
		for (const cfg of configurations.values()) scope.add(cfg.scope);
		body[REQUEST_SELECTION] = await symmetricEncrypt({
			key: ctx.context.secret,
			data: JSON.stringify({
				clientId: body.client_id,
				codeChallenge: body.code_challenge,
				audience,
				configurations: Array.from(configurations.values()),
			}),
		});
		body.resource = audience;
		body.scope = Array.from(scope).join(" ");
		// The provider reads the amended body for its validation and stored request.
		Reflect.deleteProperty(body, "authorization_details");
	});
}

function grantKey(grantId: string) {
	return createHash("SHA-256", "hex").digest(grantId);
}

async function registeredGrant(adapter: DBTransactionAdapter, grantId: string) {
	return adapter.findOne<AuthorizationGrant>({
		model: AUTHORIZATION_GRANT_MODEL,
		where: [{ field: "providerGrant", value: await grantKey(grantId) }],
	});
}

export function credentialAuthorizationGrantExtension(
	options: Oidc4vciOptions,
): Pick<OAuthProviderExtension, "beforeTokenIssuance" | "claims"> {
	return {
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
			if (!user || !grantId || !forCredentialAudience(ctx, options, resources))
				return;
			if (grantType !== "authorization_code") return;

			const query = verificationValue?.query;
			const sealed: unknown = query && Reflect.get(query, REQUEST_SELECTION);
			let configurations: ApprovedConfiguration[];
			if (typeof sealed === "string") {
				let selection: {
					clientId: string;
					codeChallenge?: string;
					audience: string;
					configurations: ApprovedConfiguration[];
				};
				try {
					selection = JSON.parse(
						await symmetricDecrypt({ key: ctx.context.secret, data: sealed }),
					);
				} catch {
					invalidDetails("invalid credential authorization selection");
				}
				if (
					selection.clientId !== client.clientId ||
					selection.codeChallenge !== query?.code_challenge ||
					selection.audience !== resolveCredentialAudience(ctx, options)
				)
					invalidDetails(
						"credential authorization selection does not match the grant",
					);
				configurations = selection.configurations
					.filter(({ scope }) => scopes.includes(scope))
					.map((cfg) => ({
						...cfg,
						credentialIdentifier: crypto.randomUUID(),
					}));
			} else {
				configurations = options.credentialConfigurations.flatMap((cfg) =>
					cfg.scope && scopes.includes(cfg.scope)
						? [approvedConfiguration(cfg, cfg.scope)]
						: [],
				);
			}
			if (!configurations.length) return;
			const grant = await ctx.context.adapter.create({
				model: AUTHORIZATION_GRANT_MODEL,
				data: {
					providerGrant: await grantKey(grantId),
					userId: user.id,
					clientId: client.clientId,
					configurations: JSON.stringify(configurations),
				},
			});
			if (!grant)
				throw new APIError("INTERNAL_SERVER_ERROR", {
					error: "server_error",
					error_description: "could not register the credential grant",
				});
			await setCredentialTokenDetails(configurations);
		},
		claims: {
			async accessToken({ ctx, grantId, user, client, resources }) {
				if (
					!grantId ||
					!user ||
					!forCredentialAudience(ctx, options, resources)
				)
					return {};
				const grant = await registeredGrant(ctx.context.adapter, grantId);
				if (
					!grant ||
					grant.userId !== user.id ||
					grant.clientId !== client.clientId
				)
					return {};
				return { [CREDENTIAL_GRANT_CLAIM]: `authorization_code:${grant.id}` };
			},
		},
	};
}

export async function findApprovedConfiguration(
	adapter: DBTransactionAdapter,
	grantId: string,
	userId: string,
	clientId: string | undefined,
	request: { configurationId?: string; identifier?: string },
) {
	const grant = await adapter.findOne<AuthorizationGrant>({
		model: AUTHORIZATION_GRANT_MODEL,
		where: [{ field: "id", value: grantId }],
	});
	if (!grant || grant.userId !== userId || grant.clientId !== clientId) return;
	return (JSON.parse(grant.configurations) as ApprovedConfiguration[]).find(
		(cfg) =>
			request.identifier
				? cfg.credentialIdentifier === request.identifier
				: !cfg.credentialIdentifier && cfg.id === request.configurationId,
	);
}
