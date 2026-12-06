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
import { isLoopbackHost } from "@better-auth/core/utils/host";
import { isDynamicBaseURLConfig } from "better-auth";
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

const jwksAuthContexts = new WeakMap<AuthContext["getPlugin"], AuthContext>();

export function registerJwksAuthContext(ctx: AuthContext) {
	// Per-request contexts keep this identity but replace dynamic baseURL options.
	jwksAuthContexts.set(ctx.getPlugin, ctx);
}

async function resolveJwksAuthContext(
	ctx: AuthContext,
	request: Request,
): Promise<AuthContext> {
	const auth = jwksAuthContexts.get(ctx.getPlugin) ?? ctx;
	const { baseURL, trustedOrigins } = auth.options;
	const origin = new URL(request.url).origin;
	const dynamic = isDynamicBaseURLConfig(baseURL);
	const options =
		dynamic || !baseURL ? { ...auth.options, baseURL: origin } : auth.options;
	const origins: (string | null | undefined)[] = [];
	// Beta.12 keeps HTTP request context resolution internal to Better Auth.
	if (dynamic) {
		const { allowedHosts, fallback, protocol } = baseURL;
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
		origins.push(origin);
	}
	origins.push(
		...((typeof trustedOrigins === "function"
			? await trustedOrigins(request)
			: trustedOrigins) ?? []),
		...(env.BETTER_AUTH_TRUSTED_ORIGINS?.split(",") ?? []),
	);
	const providers = options.account?.accountLinking?.trustedProviders;
	const trustedProviders =
		typeof providers === "function" ? await providers(request) : providers;
	return {
		...auth,
		baseURL: ctx.baseURL,
		options,
		trustedOrigins: origins.filter((origin): origin is string =>
			Boolean(origin),
		),
		trustedProviders: trustedProviders?.filter(Boolean) ?? [],
		...(dynamic &&
			options.advanced?.crossSubDomainCookies?.enabled && {
				authCookies: getCookies(options),
				createAuthCookie: createCookieGetter(options),
			}),
		session: null,
		newSession: null,
		rateLimit: { ...auth.rateLimit, enabled: false },
	};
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
	const endpointScope: AsyncLocalStorage<AuthEndpointContext | undefined> =
		await getCurrentAuthContextAsyncLocalStorage();
	const requestScope: AsyncLocalStorage<RequestStateWeakMap | undefined> =
		await getRequestStateAsyncLocalStorage();
	return endpointScope.run(undefined, () =>
		requestScope.run(undefined, async () => {
			const auth = await resolveJwksAuthContext(ctx.context, request);
			signal.throwIfAborted();
			const { handler } = router(auth, auth.options);
			return runWithAdapter(auth.adapter, async () => {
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
