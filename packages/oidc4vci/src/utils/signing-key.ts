import type { GenericEndpointContext } from "@better-auth/core";
import { getCurrentAdapter } from "@better-auth/core/context";
import { APIError } from "better-auth/api";
import { symmetricDecrypt } from "better-auth/crypto";
import type { JwtOptions } from "better-auth/plugins/jwt";
import { createJwk } from "better-auth/plugins/jwt";
import type { JSONWebKeySet, JWK } from "jose";
import { calculateJwkThumbprint, importJWK } from "jose";
import type {
	CredentialSigningKey,
	JwkRecord,
	Oidc4vciOptions,
	Oidc4vciSigningAlgorithm,
} from "../types";
import { resolveSigningAlgorithm } from "./resolvers";

export function validateSigningKeyOptions(
	jwtOptions: JwtOptions | undefined,
	options: Oidc4vciOptions,
) {
	const primaryAlg = resolveSigningAlgorithm(undefined, jwtOptions);
	const algorithms = options.credentialSigner
		? []
		: options.credentialConfigurations.map(
				({ signingAlgorithm }) => signingAlgorithm,
			);
	if (!jwtOptions?.jwt?.sign)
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
		if (jwtOptions.adapter?.getJwks && !jwtOptions.jwt?.sign) {
			throw new Error(
				"OID4VCI non-primary local signing with a custom JWT keyring requires jwt.sign",
			);
		}
	}
	if (
		options.credentialSigner &&
		jwtOptions?.adapter?.getJwks &&
		!jwtOptions.jwks?.remoteUrl
	) {
		throw new Error(
			"OID4VCI credentialSigner with a custom JWT keyring requires jwks.remoteUrl",
		);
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

function jwksRowLimit(ctx: GenericEndpointContext) {
	return ctx.context.options.advanced?.database?.defaultFindManyLimit ?? 100;
}

function unpublishedSigningKey() {
	return new APIError("INTERNAL_SERVER_ERROR", {
		message: "credential signing key is not available in the published JWKS",
	});
}

async function getPublicRows(ctx: GenericEndpointContext, limit?: number) {
	const adapter = await getCurrentAdapter(ctx.context.adapter);
	return adapter.findMany<CredentialSigningKey>({
		model: "jwks",
		limit,
		select: ["id", "publicKey", "alg", "crv", "createdAt", "expiresAt"],
	});
}

export async function resolveExternalSigningKey(
	ctx: GenericEndpointContext,
	jwtOptions: JwtOptions | undefined,
	options: Oidc4vciOptions,
	alg: Oidc4vciSigningAlgorithm,
) {
	const rows = options.getCredentialSigningKeys
		? await options.getCredentialSigningKeys(ctx)
		: await getPublicRows(ctx);
	const row = newestSigningKey(rows, jwtOptions, alg);
	if (!row) {
		throw new APIError("INTERNAL_SERVER_ERROR", {
			message: `no active ${alg} key for credentialSigner`,
		});
	}
	return publicSigningKey(row, alg);
}

export async function resolveLocalSigningKey(
	ctx: GenericEndpointContext,
	options: JwtOptions | undefined,
	alg: Oidc4vciSigningAlgorithm,
) {
	const rows = options?.adapter?.getJwks
		? await options.adapter.getJwks(ctx)
		: await (await getCurrentAdapter(ctx.context.adapter)).findMany<JwkRecord>({
				model: "jwks",
			});
	let row = newestSigningKey(rows, options, alg);
	if (!row) {
		if (
			!options?.adapter?.getJwks &&
			!options?.jwks?.remoteUrl &&
			rows &&
			rows.length >= jwksRowLimit(ctx)
		) {
			throw unpublishedSigningKey();
		}
		const keyPairConfig =
			options?.jwks?.keyPairConfigs?.find((config) => config.alg === alg) ??
			(alg === resolveSigningAlgorithm(undefined, options)
				? (options?.jwks?.keyPairConfig ?? { alg: "EdDSA" as const })
				: undefined);
		if (!keyPairConfig) {
			throw new APIError("INTERNAL_SERVER_ERROR", {
				message: `no active ${alg} signing key. Configure it in jwt.jwks.keyPairConfigs`,
			});
		}
		row = await createJwk(ctx, {
			...options,
			jwks: { ...options?.jwks, keyPairConfig },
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
	external: boolean,
): Promise<JSONWebKeySet | undefined> {
	const jwt = ctx.context.getPlugin("jwt")!;
	const { jwks, adapter: customAdapter } = jwt.options ?? {};
	if (jwks?.remoteUrl) {
		const response = await fetch(jwks.remoteUrl, {
			redirect: "error",
			cache: "no-store",
		});
		return response.ok ? ((await response.json()) as JSONWebKeySet) : undefined;
	}
	if (external) {
		if (customAdapter?.getJwks) return undefined;
		const limit = jwksRowLimit(ctx);
		// With pagination, a projection can return a different slice from the JWKS endpoint.
		const rows = await getPublicRows(ctx, limit + 1);
		if (rows.length > limit) return undefined;
		const now = Date.now();
		const graceMs = (jwks?.gracePeriod ?? 30 * 24 * 60 * 60) * 1000;
		return {
			keys: rows
				.filter(
					(row) => !row.expiresAt || row.expiresAt.getTime() + graceMs > now,
				)
				.map((row) => ({
					alg: row.alg ?? resolveSigningAlgorithm(undefined, jwt.options),
					...(JSON.parse(row.publicKey) as JWK),
					kid: row.id,
				})),
		};
	}
	const endpoint = jwt.endpoints.getJwks;
	const request = new Request(`${ctx.context.baseURL}${endpoint.path}`);
	return endpoint({
		context: ctx.context,
		path: endpoint.path,
		request,
		headers: request.headers,
	});
}

export async function assertPublishedSigningKey(
	ctx: GenericEndpointContext,
	key: ReturnType<typeof publicSigningKey>,
	external = false,
) {
	try {
		const jwks = await readPublishedJwks(ctx, external);
		const published = jwks?.keys.find(({ kid }) => kid === key.kid);
		if (
			published &&
			(!published.alg || published.alg === key.alg) &&
			(await calculateJwkThumbprint(published)) ===
				(await calculateJwkThumbprint(key.publicJwk))
		) {
			return;
		}
	} catch (error) {
		ctx.context.logger.error(
			"OID4VCI could not read the published JWKS",
			error,
		);
	}
	throw unpublishedSigningKey();
}
