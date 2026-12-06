import type { AuthContext, GenericEndpointContext } from "@better-auth/core";
import { APIError } from "better-auth/api";
import type { JwtOptions, jwt } from "better-auth/plugins/jwt";
import {
	DEFAULT_STATUS_LIST_BITS,
	DEFAULT_STATUS_LIST_ID,
	DEFAULT_STATUS_LIST_SIZE,
	DEFAULT_STATUS_LIST_TTL_SECONDS,
} from "../constants";
import type {
	Oidc4vciOptions,
	Oidc4vciSigningAlgorithm,
	StatusListOptions,
} from "../types";

const signingContext = Symbol("OID4VCI signing context");

type SigningAuthContext = AuthContext & {
	[signingContext]?: {
		root: AuthContext;
		jwtPlugin: ReturnType<typeof jwt> | null;
		jwksMismatchLogged?: boolean;
	};
};

export function registerSigningContext(root: SigningAuthContext) {
	const jwtPlugin = root.getPlugin("jwt");
	root[signingContext] = { root, jwtPlugin };
	return jwtPlugin;
}

export function getSigningContext(
	ctx: Pick<GenericEndpointContext, "context">,
) {
	const auth: SigningAuthContext = ctx.context;
	return auth[signingContext];
}

export function requireSigningJwtPlugin(ctx: GenericEndpointContext) {
	const binding = getSigningContext(ctx);
	if (!binding?.jwtPlugin) {
		throw new APIError("INTERNAL_SERVER_ERROR", {
			message: "jwt plugin is required",
		});
	}

	const { root, jwtPlugin } = binding;
	const publisher = root.options.plugins?.find((plugin) => plugin.id === "jwt");
	if (publisher?.endpoints?.getJwks !== jwtPlugin.endpoints.getJwks) {
		const message =
			"OID4VCI JWT plugin does not match the finalized JWKS publisher";
		if (!binding.jwksMismatchLogged) {
			binding.jwksMismatchLogged = true;
			root.logger.error(message);
		}
		throw new APIError("INTERNAL_SERVER_ERROR", { message });
	}

	return jwtPlugin;
}

export function resolveSigningAlgorithm(
	algorithm: Oidc4vciSigningAlgorithm | undefined,
	jwtOptions: JwtOptions | undefined,
): Oidc4vciSigningAlgorithm {
	return algorithm ?? jwtOptions?.jwks?.keyPairConfig?.alg ?? "EdDSA";
}

export function resolveCredentialIssuer(
	ctx: Pick<GenericEndpointContext, "context">,
	options: Oidc4vciOptions,
) {
	return (
		options.credentialIssuer ??
		getSigningContext(ctx)?.jwtPlugin?.options?.jwt?.issuer ??
		ctx.context.baseURL
	);
}

export function resolveAuthorizationServers(options: Oidc4vciOptions) {
	if (options.authorizationServers?.length) {
		return options.authorizationServers;
	}
	if (options.authorizationServer) {
		return [options.authorizationServer];
	}
	return undefined;
}

export function stripTrailingSlash(value: string) {
	let end = value.length;
	while (end > 0 && value[end - 1] === "/") end--;
	return value.slice(0, end);
}

function resolveIssuerBaseURL(
	ctx: { context: { baseURL: string } },
	options: Oidc4vciOptions,
) {
	const base = options.issuerBaseURL ?? ctx.context.baseURL;
	return stripTrailingSlash(base);
}

export function resolveCredentialEndpoint(
	ctx: { context: { baseURL: string } },
	options: Oidc4vciOptions,
) {
	return `${resolveIssuerBaseURL(ctx, options)}/oidc4vci/credential`;
}

export function resolveCredentialAudience(
	ctx: { context: { baseURL: string } },
	options: Oidc4vciOptions,
) {
	return (
		options.accessTokenAudience ??
		options.credentialAudience ??
		resolveCredentialEndpoint(ctx, options)
	);
}

export function resolveNonceEndpoint(
	ctx: { context: { baseURL: string } },
	options: Oidc4vciOptions,
) {
	return `${resolveIssuerBaseURL(ctx, options)}/oidc4vci/nonce`;
}

export function resolveDeferredEndpoint(
	ctx: { context: { baseURL: string } },
	options: Oidc4vciOptions,
) {
	return `${resolveIssuerBaseURL(ctx, options)}/oidc4vci/credential/deferred`;
}

function resolveStatusListEndpoint(
	ctx: { context: { baseURL: string } },
	options: Oidc4vciOptions,
) {
	return `${resolveIssuerBaseURL(ctx, options)}/oidc4vci/status-list`;
}

export function resolveCredentialOfferUri(
	ctx: { context: { baseURL: string } },
	options: Oidc4vciOptions,
	offerId: string,
) {
	return `${resolveIssuerBaseURL(ctx, options)}/oidc4vci/credential-offer?offer_id=${offerId}`;
}

export function resolveStatusListOptions(
	options: Oidc4vciOptions,
): StatusListOptions {
	return {
		listId: options.statusList?.listId ?? DEFAULT_STATUS_LIST_ID,
		bits: options.statusList?.bits ?? DEFAULT_STATUS_LIST_BITS,
		ttlSeconds:
			options.statusList?.ttlSeconds ?? DEFAULT_STATUS_LIST_TTL_SECONDS,
		size: options.statusList?.size ?? DEFAULT_STATUS_LIST_SIZE,
	};
}

export function resolveWellKnownAliases(options: Oidc4vciOptions): string[] {
	return options.wellKnownAliases ?? [];
}

export function getStatusListUri(
	ctx: { context: { baseURL: string } },
	options: Oidc4vciOptions,
	listId: string,
) {
	const url = new URL(resolveStatusListEndpoint(ctx, options));
	if (listId !== DEFAULT_STATUS_LIST_ID) {
		url.searchParams.set("list_id", listId);
	}
	return url.toString();
}
