import type { GenericEndpointContext } from "@better-auth/core";
import { defineRequestState } from "@better-auth/core/context";
import { verifyOAuthQueryParams } from "@better-auth/oauth-provider";
import { createHMAC } from "@better-auth/utils/hmac";
import { APIError, createAuthMiddleware } from "better-auth/api";
import * as z from "zod";
import { PROTECTED_CREDENTIAL_CLAIMS } from "./constants";
import type {
	CredentialConfiguration,
	Oidc4vciOptions,
	RequestedClaim,
} from "./types";
import { defaultRequestedClaims, resolveRequestedClaims } from "./utils/claims";
import {
	resolveAuthorizationServers,
	resolveCredentialAudience,
	resolveCredentialIssuer,
} from "./utils/resolvers";
import { getProviderApi } from "./utils/token";

const DETAILS = "oidc4vci_authorization_details";
const REQUESTED_SCOPES = "oidc4vci_requested_scopes";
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

type CredentialDetail = z.infer<typeof detailsSchema>[number];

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

function containsCredentialDetails(value: unknown) {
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
) {
	return JSON.stringify([
		DETAILS,
		clientId,
		audience,
		challenge ?? null,
		details,
		scopes,
	]);
}

function detailsConfiguration(
	cfg: CredentialConfiguration,
	detail: CredentialDetail,
): ApprovedConfiguration {
	return {
		id: cfg.id,
		scope: cfg.scope,
		requestedClaims: detail.claims?.length
			? resolveRequestedClaims(detail.claims)
			: defaultRequestedClaims(cfg),
		credentialIdentifier: crypto.randomUUID(),
	};
}

/** Requests fresh consent with a readable, authenticated selection. */
export function adaptCredentialAuthorizationRequest(options: Oidc4vciOptions) {
	return createAuthMiddleware(async (ctx) => {
		const body = ctx.body as Record<string, unknown> | undefined;
		if (!body || body.authorization_details === undefined) return;
		const raw = decodeDetails(body.authorization_details);
		if (!containsCredentialDetails(raw)) return;
		if (
			body[DETAILS] !== undefined ||
			body[SIGNATURE] !== undefined ||
			body[REQUESTED_SCOPES] !== undefined
		)
			invalidDetails("unexpected credential authorization parameters");

		const details = parseCredentialDetails(ctx, options, raw);
		if (body.scope !== undefined && typeof body.scope !== "string")
			throw new APIError("BAD_REQUEST", { error: "invalid_scope" });
		const requestedScopes = parseScopes(body.scope).join(" ");
		const scope = new Set(parseScopes(requestedScopes));
		for (const detail of details) {
			const cfg = options.credentialConfigurations.find(
				({ id }) => id === detail.credential_configuration_id,
			);
			if (!cfg?.scope)
				invalidDetails(
					"credential authorization details must select a configured scope",
				);
			scope.add(cfg.scope);
		}
		const prompts = new Set(parseScopes(body.prompt));
		if (prompts.has("none"))
			invalidDetails("credential authorization details require fresh consent");
		prompts.add("consent");

		const provider = getProviderApi(ctx, "authorization_code");
		await provider.challengeDpopNonce();
		const { clientId } = await provider.authenticateClient({
			requireCredentials: false,
		});

		const audience = resolveCredentialAudience(ctx, options);
		// An explicit list can include other resources. The provider still validates
		// that list and authenticates any request that has not already been proved.
		const resources =
			typeof body.resource === "string" ? [body.resource] : body.resource;
		if (
			resources !== undefined &&
			(!Array.isArray(resources) || !resources.includes(audience))
		)
			invalidDetails(
				"credential authorization details require the credential resource",
			);
		const readable = JSON.stringify(details);
		body[DETAILS] = readable;
		body[REQUESTED_SCOPES] = requestedScopes;
		body[SIGNATURE] = await hmac.sign(
			ctx.context.secret,
			detailsInput(
				clientId,
				audience,
				body.code_challenge,
				readable,
				requestedScopes,
			),
		);
		body.resource ??= audience;
		body.scope = Array.from(scope).join(" ");
		body.prompt = Array.from(prompts).join(" ");
		Reflect.deleteProperty(body, "authorization_details");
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
	if (readable === undefined && signature === undefined && scopes === undefined)
		return;
	if (
		typeof readable !== "string" ||
		typeof signature !== "string" ||
		typeof scopes !== "string" ||
		!(await hmac.verify(
			ctx.context.secret,
			detailsInput(
				clientId,
				resolveCredentialAudience(ctx, options),
				Reflect.get(query, "code_challenge"),
				readable,
				scopes,
			),
			signature,
		))
	)
		invalidDetails(
			"credential authorization selection does not match the grant",
		);
	return {
		details: parseCredentialDetails(ctx, options, decodeDetails(readable)),
		signature,
		scopes: parseScopes(scopes),
	};
}

export async function requireCredentialConsent(
	ctx: GenericEndpointContext,
	options: Oidc4vciOptions,
	query: object,
	clientId: string,
) {
	const selected = await readAuthorizationDetails(
		ctx,
		options,
		query,
		clientId,
	);
	if (
		selected &&
		!parseScopes(Reflect.get(query, "prompt")).includes("consent") &&
		(await acceptedSelection.get()) !== selected.signature
	) {
		throw new APIError("BAD_REQUEST", {
			error: "consent_required",
			error_description:
				"credential authorization details require fresh consent",
		});
	}
}

export function parseScopes(scope: unknown) {
	return typeof scope === "string" ? scope.split(" ").filter(Boolean) : [];
}

export function selectApprovedConfigurations(
	ctx: GenericEndpointContext,
	options: Oidc4vciOptions,
	scopes: string[],
	authorization?: { details: CredentialDetail[]; scopes: string[] },
) {
	const details = new Map(
		authorization?.details.map((detail) => [
			detail.credential_configuration_id,
			detail,
		]),
	);
	const configurations = options.credentialConfigurations.flatMap((cfg) => {
		if (!cfg.scope || !scopes.includes(cfg.scope)) return [];
		const detail = details.get(cfg.id);
		if (!detail && authorization && !authorization.scopes.includes(cfg.scope))
			return [];
		return [
			detail
				? detailsConfiguration(cfg, detail)
				: {
						id: cfg.id,
						scope: cfg.scope,
						requestedClaims: defaultRequestedClaims(cfg),
					},
		];
	});

	const requested = (ctx.body as Record<string, unknown> | undefined)
		?.authorization_details;
	if (requested === undefined) return configurations;
	const narrowing = parseCredentialDetails(
		ctx,
		options,
		decodeDetails(requested),
	);
	const byId = new Map(configurations.map((cfg) => [cfg.id, cfg]));
	for (const detail of narrowing) {
		const current = byId.get(detail.credential_configuration_id);
		if (!current) invalidDetails("credential configuration was not authorized");
		const authorized = new Map(
			current.requestedClaims.map((claim) => [claim.name, claim]),
		);
		const selected = detail.claims?.length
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
