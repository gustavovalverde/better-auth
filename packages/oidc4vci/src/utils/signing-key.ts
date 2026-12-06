import type { AuthContext, GenericEndpointContext } from "@better-auth/core";
import type { AsyncLocalStorage } from "@better-auth/core/async_hooks";
import type {
	AuthEndpointContext,
	RequestStateWeakMap,
} from "@better-auth/core/context";
import {
	getCurrentAdapter,
	getCurrentAuthContextAsyncLocalStorage,
	getRequestStateAsyncLocalStorage,
	runWithAdapter,
} from "@better-auth/core/context";
import { env } from "@better-auth/core/env";
import { BetterAuthError } from "@better-auth/core/error";
import { isLoopbackHost } from "@better-auth/core/utils/host";
import {
	getBaseURL,
	getOrigin,
	isDynamicBaseURLConfig,
	resolveBaseURL,
} from "better-auth";
import { APIError, router } from "better-auth/api";
import { createCookieGetter, getCookies } from "better-auth/cookies";
import { symmetricDecrypt } from "better-auth/crypto";
import type { JWKOptions, JwtOptions } from "better-auth/plugins/jwt";
import { createJwk } from "better-auth/plugins/jwt";
import type { JSONWebKeySet, JWK } from "jose";
import {
	calculateJwkThumbprint,
	createLocalJWKSet,
	exportJWK,
	importJWK,
} from "jose";
import type {
	JwkRecord,
	Oidc4vciOptions,
	Oidc4vciSigningAlgorithm,
} from "../types";
import { resolveSigningAlgorithm } from "./resolvers";

export function validateSigningKeyOptions(
	jwtOptions: JwtOptions | undefined,
	options: Oidc4vciOptions,
) {
	if (
		options.credentialSigner &&
		(!options.getCredentialSigningKeys ||
			!jwtOptions?.jwks?.remoteUrl ||
			!options.resolvePublishedJwks)
	) {
		throw new Error(
			"OID4VCI credentialSigner requires getCredentialSigningKeys, jwks.remoteUrl, and resolvePublishedJwks",
		);
	}
	if (jwtOptions?.jwt?.sign) return;

	const primaryAlg = resolveSigningAlgorithm(undefined, jwtOptions);
	const algorithms = options.credentialSigner
		? []
		: options.credentialConfigurations.map(
				({ signingAlgorithm }) => signingAlgorithm,
			);
	algorithms.push(options.statusList?.signingAlgorithm);
	for (const alg of algorithms) {
		if (!alg || alg === primaryAlg) continue;
		if (
			!jwtOptions?.jwks?.keyPairConfigs?.some((config) => config.alg === alg)
		) {
			throw new Error(
				`OID4VCI local signing with ${alg} requires jwt.jwks.keyPairConfigs`,
			);
		}
		if (jwtOptions.adapter?.getJwks) {
			throw new Error(
				"OID4VCI non-primary local signing with a custom JWT keyring requires jwt.sign",
			);
		}
	}
}

function newestSigningKey<
	Row extends Pick<JwkRecord, "alg" | "createdAt" | "expiresAt">,
>(
	rows: readonly Row[] | null | undefined,
	options: JwtOptions | undefined,
	alg: Oidc4vciSigningAlgorithm,
) {
	const primaryAlg = resolveSigningAlgorithm(undefined, options);
	const now = new Date();
	return rows
		?.filter(
			(row) =>
				(row.alg ?? primaryAlg) === alg &&
				(!row.expiresAt || row.expiresAt > now),
		)
		.sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime())[0];
}

function publicSigningKey(
	row: Pick<JwkRecord, "id" | "publicKey">,
	alg: Oidc4vciSigningAlgorithm,
) {
	return { alg, kid: row.id, publicJwk: JSON.parse(row.publicKey) as JWK };
}

function unpublishedSigningKey() {
	return new APIError("INTERNAL_SERVER_ERROR", {
		message: "credential signing key is not available in the published JWKS",
	});
}

export async function resolveExternalSigningKey(
	ctx: GenericEndpointContext,
	jwtOptions: JwtOptions | undefined,
	options: Oidc4vciOptions,
	alg: Oidc4vciSigningAlgorithm,
) {
	const rows = await options.getCredentialSigningKeys?.(ctx);
	const row = newestSigningKey(rows, jwtOptions, alg);
	if (!row) {
		throw new APIError("INTERNAL_SERVER_ERROR", {
			message: `no active ${alg} key for credentialSigner`,
		});
	}
	return publicSigningKey(row, alg);
}

async function getLocalRows(
	ctx: GenericEndpointContext,
	options: JwtOptions | undefined,
	alg: Oidc4vciSigningAlgorithm,
) {
	if (options?.adapter?.getJwks) return options.adapter.getJwks(ctx);
	const adapter = await getCurrentAdapter(ctx.context.adapter);
	if (!options?.jwks?.remoteUrl)
		return adapter.findMany<JwkRecord>({ model: "jwks" });

	const limit = 100;
	const rows: JwkRecord[] = [];
	// The custom publisher can expose keys beyond the built-in JWKS query's first page.
	const where =
		alg === resolveSigningAlgorithm(undefined, options)
			? undefined
			: [{ field: "alg", value: alg }];
	for (let offset = 0; ; offset += limit) {
		const page = await adapter.findMany<JwkRecord>({
			model: "jwks",
			where,
			sortBy: { field: "id", direction: "asc" },
			limit,
			offset,
		});
		rows.push(...page);
		if (page.length < limit) return rows;
	}
}

export async function resolveLocalSigningKey(
	ctx: GenericEndpointContext,
	options: JwtOptions | undefined,
	alg: Oidc4vciSigningAlgorithm,
) {
	const rows = await getLocalRows(ctx, options, alg);
	let row = newestSigningKey(rows, options, alg);
	if (!row) {
		const jwksRowLimit =
			ctx.context.options.advanced?.database?.defaultFindManyLimit ?? 100;
		if (
			!options?.adapter?.getJwks &&
			!options?.jwks?.remoteUrl &&
			rows &&
			rows.length >= jwksRowLimit
		) {
			throw unpublishedSigningKey();
		}
		const isPrimary = alg === resolveSigningAlgorithm(undefined, options);
		const keyPairConfig =
			options?.jwks?.keyPairConfigs?.find((config) => config.alg === alg) ??
			(isPrimary ? options?.jwks?.keyPairConfig : undefined);
		if (!keyPairConfig && !isPrimary && !options?.jwt?.sign) {
			throw new APIError("INTERNAL_SERVER_ERROR", {
				message: `no active ${alg} signing key. Configure it in jwt.jwks.keyPairConfigs`,
			});
		}
		row = await createJwk(ctx, {
			...options,
			jwks: {
				...options?.jwks,
				// Beta.12 delegates key generation to jose, which supports ML-DSA-65.
				keyPairConfig: keyPairConfig ?? ({ alg } as JWKOptions),
			},
		});
	}
	const privateJwk = options?.jwks?.disablePrivateKeyEncryption
		? row.privateKey
		: await symmetricDecrypt({
				key: ctx.context.secretConfig,
				data: JSON.parse(row.privateKey),
			});
	return {
		...publicSigningKey(row, alg),
		privateKey: await importJWK(JSON.parse(privateJwk), alg),
	};
}

const dispatchJwks = Symbol("OID4VCI JWKS dispatch");

type JwksAuthContext = AuthContext & {
	[dispatchJwks]?: (request: Request) => Promise<JSONWebKeySet | undefined>;
};

export function registerJwksAuthContext(auth: JwksAuthContext) {
	// Beta.12 keeps the original options in the HTTP handler's closure.
	// Init sees normalized options before plugin option contributions are merged.
	const routerOptions = {
		...auth.options,
		plugins: auth.options.plugins?.slice(),
	};
	// A resolved root URL survives a static-to-dynamic change in an earlier init.
	const dynamic =
		!auth.baseURL && isDynamicBaseURLConfig(routerOptions.baseURL);
	auth[dispatchJwks] = async (request) => {
		const { signal } = request;
		const endpointScope: AsyncLocalStorage<AuthEndpointContext | undefined> =
			await getCurrentAuthContextAsyncLocalStorage();
		const requestScope: AsyncLocalStorage<RequestStateWeakMap | undefined> =
			await getRequestStateAsyncLocalStorage();
		return endpointScope.run(undefined, () =>
			requestScope.run(undefined, async () => {
				const resolved = await resolveJwksAuthContext(auth, request, dynamic);
				signal.throwIfAborted();
				const { handler } = router(resolved, routerOptions);
				return runWithAdapter(resolved.adapter, async () => {
					const { body, status } = await handler(request);
					if (!body) return;
					if (signal.aborted || status !== 200) {
						void body.cancel(signal.reason).catch(() => {});
						return;
					}
					const { readable, writable } = new TransformStream<Uint8Array>();
					void body.pipeTo(writable, { signal }).catch(() => {});
					return new Response(readable).json();
				});
			}),
		);
	};
}

async function resolveJwksAuthContext(
	auth: AuthContext,
	request: Request,
	dynamic: boolean,
): Promise<AuthContext> {
	// Mirror the HTTP Request path in Better Auth beta.12's
	// src/auth/base.ts and src/context/helpers.ts, which keep the resolver private.
	const basePath = auth.options.basePath || "/api/auth";
	const baseURLConfig = auth.options.baseURL;
	const descriptors = Object.getOwnPropertyDescriptors(auth);
	const resolved: AuthContext = Object.create(Object.getPrototypeOf(auth), {
		...descriptors,
		rateLimit: {
			value: { ...auth.rateLimit, enabled: false },
			enumerable: descriptors.rateLimit?.enumerable ?? true,
			configurable: descriptors.rateLimit?.configurable ?? true,
			writable: descriptors.rateLimit?.writable ?? true,
		},
	});
	resolved.session = null;
	resolved.newSession = null;
	if (dynamic || !baseURLConfig) {
		const baseURL = resolveBaseURL(
			baseURLConfig,
			basePath,
			request,
			undefined,
			auth.options.advanced?.trustedProxyHeaders,
		);
		if (!baseURL) {
			throw new BetterAuthError(
				dynamic
					? "Could not resolve base URL from request. Check your allowedHosts config."
					: "Could not get base URL from request. Please provide a valid base URL.",
			);
		}
		resolved.baseURL = baseURL;
		resolved.options = {
			...auth.options,
			baseURL: getOrigin(baseURL) || undefined,
		};
	}

	const trustOptions = dynamic
		? { ...resolved.options, baseURL: baseURLConfig }
		: resolved.options;
	const origins: (string | null | undefined)[] = [];
	if (isDynamicBaseURLConfig(trustOptions.baseURL)) {
		const { allowedHosts, fallback, protocol } = trustOptions.baseURL;
		for (const host of allowedHosts) {
			if (host.includes("://")) {
				origins.push(host);
				continue;
			}
			if (!protocol || protocol === "https" || protocol === "auto") {
				origins.push(`https://${host}`);
			}
			if (protocol === "http" || protocol === "auto" || isLoopbackHost(host)) {
				origins.push(`http://${host}`);
			}
		}
		if (fallback) {
			try {
				origins.push(new URL(fallback).origin);
			} catch {}
		}
	} else {
		const baseURL = getBaseURL(
			typeof trustOptions.baseURL === "string"
				? trustOptions.baseURL
				: undefined,
			trustOptions.basePath,
			request,
		);
		if (baseURL) origins.push(new URL(baseURL).origin);
	}
	if (Array.isArray(trustOptions.trustedOrigins)) {
		origins.push(...trustOptions.trustedOrigins);
	}
	if (typeof trustOptions.trustedOrigins === "function") {
		origins.push(...(await trustOptions.trustedOrigins(request)));
	}
	const envTrustedOrigins = env.BETTER_AUTH_TRUSTED_ORIGINS;
	if (envTrustedOrigins) origins.push(...envTrustedOrigins.split(","));
	resolved.trustedOrigins = origins.filter((origin): origin is string =>
		Boolean(origin),
	);

	const providers = resolved.options.account?.accountLinking?.trustedProviders;
	const trustedProviders =
		typeof providers === "function" ? await providers(request) : providers;
	resolved.trustedProviders = trustedProviders?.filter(Boolean) ?? [];
	if (dynamic && auth.options.advanced?.crossSubDomainCookies?.enabled) {
		resolved.authCookies = getCookies(resolved.options);
		resolved.createAuthCookie = createCookieGetter(resolved.options);
	}
	return resolved;
}

async function readPublishedJwks(
	ctx: GenericEndpointContext,
	options: Oidc4vciOptions,
	signal: AbortSignal,
): Promise<JSONWebKeySet | undefined> {
	const jwt = ctx.context.getPlugin("jwt")!;
	if (jwt.options?.jwks?.remoteUrl) {
		return options.resolvePublishedJwks?.(ctx, signal);
	}

	const baseURL = ctx.context.baseURL.replace(/\/+$/, "");
	const request = new Request(`${baseURL}${jwt.endpoints.getJwks.path}`, {
		signal,
	});
	const auth: JwksAuthContext = ctx.context;
	return auth[dispatchJwks]?.(request);
}

export async function resolvePublishedVerificationKey(
	ctx: GenericEndpointContext,
	options: Oidc4vciOptions,
	key: ReturnType<typeof publicSigningKey>,
) {
	const controller = new AbortController();
	let timeout: ReturnType<typeof setTimeout> | undefined;
	try {
		const deadline = new Promise<never>((_, reject) => {
			timeout = setTimeout(() => {
				const error = new Error("published JWKS lookup timed out");
				reject(error);
				controller.abort(error);
			}, 5_000);
		});
		const jwks = await Promise.race([
			readPublishedJwks(ctx, options, controller.signal),
			deadline,
		]).finally(() => clearTimeout(timeout));
		if (jwks) {
			const verificationKey = await createLocalJWKSet(jwks)({
				alg: key.alg,
				kid: key.kid,
			});
			if (
				(await calculateJwkThumbprint(await exportJWK(verificationKey))) ===
				(await calculateJwkThumbprint(key.publicJwk))
			) {
				return verificationKey;
			}
		}
	} catch (error) {
		ctx.context.logger.error(
			"OID4VCI could not read the published JWKS",
			error,
		);
	}
	throw unpublishedSigningKey();
}
