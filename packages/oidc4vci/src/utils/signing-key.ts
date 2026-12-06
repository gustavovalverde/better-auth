import type { GenericEndpointContext } from "@better-auth/core";
import { runWithAdapter, runWithRequestState } from "@better-auth/core/context";
import { getAuthEndpointUrl } from "@better-auth/oauth-provider/internal";
import { APIError } from "better-auth/api";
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
import { getSigningContext, resolveSigningAlgorithm } from "./resolvers";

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
	const { adapter } = ctx.context;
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
	const root = getSigningContext(ctx)?.root;
	if (!root) throw unpublishedSigningKey();

	const context = {
		...ctx.context,
		adapter: root.adapter,
		secretConfig: root.secretConfig,
	};
	return runWithAdapter(root.adapter, () =>
		readOrCreateSigningKey({ ...ctx, context }, options, alg),
	);
}

async function readOrCreateSigningKey(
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

async function readPublishedJwks(
	ctx: GenericEndpointContext,
	options: Oidc4vciOptions,
	signal: AbortSignal,
): Promise<JSONWebKeySet | undefined> {
	const binding = getSigningContext(ctx);
	if (!binding?.jwtPlugin) return;
	const { root, jwtPlugin } = binding;
	if (jwtPlugin.options?.jwks?.remoteUrl) {
		return runWithAdapter(root.adapter, () =>
			options.resolvePublishedJwks?.(ctx, signal),
		);
	}

	const { getJwks } = jwtPlugin.endpoints;
	const path = getJwks.path;
	const request = new Request(getAuthEndpointUrl(ctx, path), { signal });
	// Better Auth has already resolved the host and applied its proxy policy.
	const resolved = ctx.context;
	const context = {
		...root,
		baseURL: resolved.baseURL,
		options: { ...root.options, baseURL: resolved.options.baseURL },
		authCookies: resolved.authCookies,
		createAuthCookie: resolved.createAuthCookie,
		session: null,
		newSession: null,
	};
	return runWithAdapter(root.adapter, () =>
		runWithRequestState(new WeakMap(), () =>
			getJwks({ context, request, headers: request.headers, path }),
		),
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
