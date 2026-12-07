import type { GenericEndpointContext } from "@better-auth/core";
import { defineRequestState } from "@better-auth/core/context";
import { verifyOAuthQueryParams } from "@better-auth/oauth-provider";
import { createHMAC } from "@better-auth/utils/hmac";
import { APIError, createAuthMiddleware } from "better-auth/api";
import * as z from "zod";
import { PROTECTED_CREDENTIAL_CLAIMS } from "./constants";
import type { Oidc4vciOptions, RequestedClaim } from "./types";
import { defaultRequestedClaims, resolveRequestedClaims } from "./utils/claims";
import {
	resolveAuthorizationServers,
	resolveCredentialAudience,
	resolveCredentialIssuer,
} from "./utils/resolvers";
import { getProviderApi } from "./utils/token";

const DETAILS = "oidc4vci_authorization_details";
const REQUESTED_SCOPES = "oidc4vci_requested_scopes";
const DETAIL_CONFIGURATIONS = "oidc4vci_detail_configurations";
const SIGNATURE = "oidc4vci_selection_signature";
const acceptedSelection = defineRequestState<string | undefined>(
	() => undefined,
);
const hmac = createHMAC("SHA-256", "base64urlnopad");

const detailsSchema = z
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

export type ApprovedConfiguration = {
	id: string;
	scope?: string;
	requestedClaims: RequestedClaim[];
	credentialIdentifier?: string;
};

export function invalidDetails(description: string): never {
	throw new APIError("BAD_REQUEST", {
		error: "invalid_authorization_details",
		error_description: description,
	});
}

function decodeDetails(raw: unknown) {
	if (typeof raw !== "string") return raw;
	try {
		return JSON.parse(raw) as unknown;
	} catch {
		invalidDetails("authorization_details must be a JSON array");
	}
}

export function containsCredentialDetails(value: unknown) {
	return (
		Array.isArray(value) &&
		value.some(
			(entry: unknown) =>
				!!entry &&
				typeof entry === "object" &&
				"type" in entry &&
				entry.type === "openid_credential",
		)
	);
}

function parseCredentialDetails(
	ctx: GenericEndpointContext,
	options: Oidc4vciOptions,
	raw: unknown,
	allowEmptyClaims = false,
) {
	const parsed = detailsSchema.safeParse(raw);
	if (!parsed.success)
		invalidDetails(
			"credential authorization details must select top-level claims",
		);
	const issuer = resolveCredentialIssuer(ctx, options);
	const requireLocations = !!resolveAuthorizationServers(options)?.length;
	const ids = new Set<string>();
	for (const {
		credential_configuration_id: id,
		locations,
		claims,
	} of parsed.data) {
		if (!allowEmptyClaims && claims?.length === 0)
			invalidDetails("claims must be a nonempty array when provided");
		if (ids.has(id))
			invalidDetails("select each credential configuration once");
		ids.add(id);
		if (
			(requireLocations && !locations) ||
			(locations && !locations.includes(issuer))
		)
			invalidDetails(
				"credential authorization details must name this issuer in locations",
			);
		if (
			claims?.some(
				({ path, mandatory }) =>
					!mandatory && PROTECTED_CREDENTIAL_CLAIMS.has(path[0]),
			)
		)
			invalidDetails("protected claims cannot be selectively disclosed");
	}
	return parsed.data;
}

function detailsInput(
	clientId: string,
	audience: string,
	challenge: unknown,
	details: string,
	scopes: string,
	configurationIds: string,
) {
	return JSON.stringify([
		DETAILS,
		clientId,
		audience,
		challenge ?? null,
		details,
		scopes,
		configurationIds,
	]);
}

export function credentialClaimPaths(claims: RequestedClaim[]) {
	return claims.map(
		({ name, mandatory }): { path: [string]; mandatory?: true } => ({
			path: [name],
			...(mandatory && { mandatory }),
		}),
	);
}

export function credentialLocations(
	ctx: GenericEndpointContext,
	options: Oidc4vciOptions,
) {
	return resolveAuthorizationServers(options)?.length
		? { locations: [resolveCredentialIssuer(ctx, options)] }
		: {};
}

function selectsCredentialResource(
	ctx: GenericEndpointContext,
	options: Oidc4vciOptions,
	request: object,
) {
	const resource: unknown = Reflect.get(request, "resource");
	const resources = typeof resource === "string" ? [resource] : resource;
	return (
		Array.isArray(resources) &&
		resources.includes(resolveCredentialAudience(ctx, options))
	);
}

function classifyCredentialAuthorizationRequest(
	ctx: GenericEndpointContext,
	options: Oidc4vciOptions,
	request: object,
) {
	const details = decodeDetails(Reflect.get(request, "authorization_details"));
	const scopes = parseScopes(Reflect.get(request, "scope"));
	return {
		details,
		scopes,
		hasDetails: containsCredentialDetails(details),
		hasScope: options.credentialConfigurations.some(
			({ scope }) => scope && scopes.includes(scope),
		),
		hasResource: selectsCredentialResource(ctx, options, request),
	};
}

/** Recognizes credential authorization by details, configuration scope, or resource. */
export async function isCredentialAuthorizationRequest(
	ctx: GenericEndpointContext,
	options: Oidc4vciOptions,
	request: Record<string, unknown>,
) {
	const parameters = { ...request };
	if (ctx.path === "/oauth2/par") await readFormResources(ctx, parameters);
	const { hasDetails, hasScope, hasResource } =
		classifyCredentialAuthorizationRequest(ctx, options, parameters);
	return hasDetails || hasScope || hasResource;
}

async function readFormResources(
	ctx: GenericEndpointContext,
	parameters: Record<string, unknown>,
) {
	const request = ctx.request;
	if (
		ctx.method !== "POST" ||
		typeof parameters.resource !== "string" ||
		!request?.headers
			.get("content-type")
			?.toLowerCase()
			.includes("application/x-www-form-urlencoded")
	)
		return;
	// Before hooks see a single value until the provider normalizes repeated form keys.
	const form = new URLSearchParams(await request.clone().text());
	const resources = form.getAll("resource");
	if (resources.length > 1 && resources.at(-1) === parameters.resource)
		parameters.resource = resources.filter(Boolean);
}

/** Requests fresh consent with a readable, authenticated selection. */
export function adaptCredentialAuthorizationRequest(options: Oidc4vciOptions) {
	return createAuthMiddleware(async (ctx) => {
		const pushed = ctx.path === "/oauth2/par";
		const parameters = (
			pushed || ctx.method === "POST" ? ctx.body : ctx.query
		) as Record<string, unknown> | undefined;
		if (!parameters || (!pushed && parameters.request_uri !== undefined))
			return;
		await readFormResources(ctx, parameters);
		const {
			details,
			scopes: suppliedScopes,
			hasDetails,
			hasScope,
			hasResource,
		} = classifyCredentialAuthorizationRequest(ctx, options, parameters);
		if (
			!hasDetails &&
			!hasResource &&
			(!hasScope || parameters.resource !== undefined)
		)
			return;
		if (
			parameters[DETAILS] !== undefined ||
			parameters[SIGNATURE] !== undefined ||
			parameters[REQUESTED_SCOPES] !== undefined ||
			parameters[DETAIL_CONFIGURATIONS] !== undefined
		)
			invalidDetails("unexpected credential authorization parameters");

		const explicit = hasDetails
			? parseCredentialDetails(ctx, options, details)
			: [];
		if (!hasDetails && !hasScope && parameters.scope !== undefined) return;
		if (parameters.scope !== undefined && typeof parameters.scope !== "string")
			throw new APIError("BAD_REQUEST", { error: "invalid_scope" });

		const provider = getProviderApi(ctx, "authorization_code");
		const providerOptions = ctx.context.getPlugin("oauth-provider")?.options;
		let client: Awaited<ReturnType<typeof provider.getClient>> = null;
		if (pushed) {
			await provider.challengeDpopNonce();
			({ client } = await provider.authenticateClient({
				requireCredentials: false,
			}));
		} else if (typeof parameters.client_id === "string") {
			client = await provider.getClient(parameters.client_id);
		}
		if (!client) return;

		const allowedScopes = client.scopes ?? providerOptions?.scopes ?? [];
		const defaults = providerOptions?.clientRegistrationDefaultScopes;
		const requestedScopes =
			parameters.scope === undefined
				? allowedScopes.filter((value) => !defaults || defaults.includes(value))
				: suppliedScopes;
		const selections = new Map(
			explicit.map((detail) => [detail.credential_configuration_id, detail]),
		);
		const effectiveScopes = new Set(requestedScopes);
		for (const { credential_configuration_id: id } of explicit) {
			const scope = options.credentialConfigurations.find(
				(cfg) => cfg.id === id,
			)?.scope;
			if (!scope)
				invalidDetails(
					"credential authorization details must select a configured scope",
				);
			effectiveScopes.add(scope);
		}
		for (const cfg of options.credentialConfigurations) {
			const detail = selections.get(cfg.id);
			if (!detail && (!cfg.scope || !requestedScopes.includes(cfg.scope)))
				continue;
			selections.set(cfg.id, {
				type: "openid_credential",
				credential_configuration_id: cfg.id,
				...credentialLocations(ctx, options),
				...detail,
				claims:
					detail?.claims ?? credentialClaimPaths(defaultRequestedClaims(cfg)),
			});
		}
		if (!selections.size) return;
		const prompts = new Set(parseScopes(parameters.prompt));
		if (!prompts.has("none")) prompts.add("consent");

		const audience = resolveCredentialAudience(ctx, options);
		if (
			parameters.resource !== undefined &&
			!selectsCredentialResource(ctx, options, parameters)
		)
			invalidDetails(
				"credential authorization details require the credential resource",
			);
		const readable = JSON.stringify(Array.from(selections.values()));
		const scopes = requestedScopes.join(" ");
		const configurationIds = JSON.stringify(
			explicit.map((detail) => detail.credential_configuration_id),
		);
		parameters[DETAILS] = readable;
		parameters[REQUESTED_SCOPES] = scopes;
		parameters[DETAIL_CONFIGURATIONS] = configurationIds;
		parameters[SIGNATURE] = await hmac.sign(
			ctx.context.secret,
			detailsInput(
				client.clientId,
				audience,
				parameters.code_challenge,
				readable,
				scopes,
				configurationIds,
			),
		);
		parameters.resource ??= audience;
		parameters.scope = Array.from(effectiveScopes).join(" ");
		parameters.prompt = Array.from(prompts).join(" ");
		if (hasDetails) Reflect.deleteProperty(parameters, "authorization_details");
	});
}

export const recordCredentialConsent = createAuthMiddleware(async (ctx) => {
	const { oauth_query, accept } = ctx.body ?? {};
	if (accept !== true || typeof oauth_query !== "string") return;
	const query = new URLSearchParams(oauth_query);
	const signature = query.get(SIGNATURE);
	if (
		signature &&
		(await verifyOAuthQueryParams(oauth_query, ctx.context.secret))
	)
		await acceptedSelection.set(signature);
});

export async function readAuthorizationDetails(
	ctx: GenericEndpointContext,
	options: Oidc4vciOptions,
	query: object,
	clientId: string,
) {
	const readable: unknown = Reflect.get(query, DETAILS);
	const signature: unknown = Reflect.get(query, SIGNATURE);
	const scopes: unknown = Reflect.get(query, REQUESTED_SCOPES);
	const configurationIds: unknown = Reflect.get(query, DETAIL_CONFIGURATIONS);
	if (
		readable === undefined &&
		signature === undefined &&
		scopes === undefined &&
		configurationIds === undefined
	)
		return;
	if (
		typeof readable !== "string" ||
		typeof signature !== "string" ||
		typeof scopes !== "string" ||
		typeof configurationIds !== "string" ||
		!(await hmac.verify(
			ctx.context.secret,
			detailsInput(
				clientId,
				resolveCredentialAudience(ctx, options),
				Reflect.get(query, "code_challenge"),
				readable,
				scopes,
				configurationIds,
			),
			signature,
		))
	)
		invalidDetails(
			"credential authorization selection does not match the grant",
		);
	return {
		details: parseCredentialDetails(
			ctx,
			options,
			decodeDetails(readable),
			true,
		),
		detailIds: new Set(JSON.parse(configurationIds) as string[]),
		signature,
	};
}

export async function requireCredentialConsent(
	ctx: GenericEndpointContext,
	options: Oidc4vciOptions,
	query: object,
	clientId: string,
	freshSession: boolean,
) {
	const selected = await readAuthorizationDetails(
		ctx,
		options,
		query,
		clientId,
	);
	const { hasScope, hasResource } = classifyCredentialAuthorizationRequest(
		ctx,
		options,
		query,
	);
	if (
		(!selected && hasResource && hasScope) ||
		(selected &&
			!parseScopes(Reflect.get(query, "prompt")).includes("consent") &&
			(await acceptedSelection.get()) !== selected.signature)
	) {
		throw new APIError("BAD_REQUEST", {
			error: freshSession ? "consent_required" : "login_required",
			error_description: freshSession
				? "credential authorization requires fresh consent"
				: "authentication required",
		});
	}
}

export function parseScopes(scope: unknown) {
	return typeof scope === "string" ? scope.split(" ").filter(Boolean) : [];
}

export function selectApprovedConfigurations(
	options: Oidc4vciOptions,
	scopes: string[],
	authorization: NonNullable<
		Awaited<ReturnType<typeof readAuthorizationDetails>>
	>,
) {
	return authorization.details.flatMap((detail): ApprovedConfiguration[] => {
		const id = detail.credential_configuration_id;
		const cfg = options.credentialConfigurations.find(
			(candidate) => candidate.id === id,
		);
		if (!cfg?.scope || !scopes.includes(cfg.scope)) return [];
		return [
			{
				id,
				scope: cfg.scope,
				requestedClaims: resolveRequestedClaims(detail.claims ?? []),
				credentialIdentifier: authorization.detailIds.has(id)
					? crypto.randomUUID()
					: undefined,
			},
		];
	});
}

export function narrowCredentialSelection(
	ctx: GenericEndpointContext,
	options: Oidc4vciOptions,
	configurations: ApprovedConfiguration[],
) {
	const requested = (ctx.body as Record<string, unknown> | undefined)
		?.authorization_details;
	if (requested === undefined) return configurations;
	const narrowing = parseCredentialDetails(
		ctx,
		options,
		decodeDetails(requested),
	);
	const issuer = resolveCredentialIssuer(ctx, options);
	const byId = new Map(configurations.map((cfg) => [cfg.id, cfg]));
	for (const detail of narrowing) {
		if (detail.locations?.some((location) => location !== issuer))
			invalidDetails("credential location was not authorized");
		const current = byId.get(detail.credential_configuration_id);
		if (!current) invalidDetails("credential configuration was not authorized");
		const authorized = new Map(
			current.requestedClaims.map((claim) => [claim.name, claim]),
		);
		const selected = detail.claims
			? resolveRequestedClaims(detail.claims)
			: current.requestedClaims;
		const claims = selected.map(({ name, mandatory }) => {
			const claim = authorized.get(name);
			if (!claim || (mandatory && !claim.mandatory))
				invalidDetails("credential claim selection exceeds the authorization");
			return claim;
		});
		byId.set(current.id, {
			...current,
			requestedClaims: claims,
			credentialIdentifier: current.credentialIdentifier ?? crypto.randomUUID(),
		});
	}
	const narrowedIds = new Set(
		narrowing.map((detail) => detail.credential_configuration_id),
	);
	return Array.from(byId.values()).filter(
		(cfg) => !cfg.credentialIdentifier || narrowedIds.has(cfg.id),
	);
}
