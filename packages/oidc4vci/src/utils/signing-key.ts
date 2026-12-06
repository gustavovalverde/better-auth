import type { GenericEndpointContext } from "@better-auth/core";
import { getCurrentAdapter } from "@better-auth/core/context";
import { APIError } from "better-auth/api";
import { symmetricDecrypt } from "better-auth/crypto";
import type { JWKOptions, Jwk, JwtOptions } from "better-auth/plugins/jwt";
import { createJwk } from "better-auth/plugins/jwt";
import type { JWK } from "jose";
import { importJWK } from "jose";
import type { Oidc4vciSigningAlgorithm } from "../types";
import { resolveSigningAlgorithm } from "./resolvers";

async function findSigningKey(
	ctx: GenericEndpointContext,
	options: JwtOptions | undefined,
	alg: Oidc4vciSigningAlgorithm,
) {
	const rows = options?.adapter?.getJwks
		? await options.adapter.getJwks(ctx)
		: await (await getCurrentAdapter(ctx.context.adapter)).findMany<Jwk>({
				model: "jwks",
			});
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

function publicSigningKey(row: Jwk, alg: Oidc4vciSigningAlgorithm) {
	return { alg, kid: row.id, publicJwk: JSON.parse(row.publicKey) as JWK };
}

export async function resolveExternalSigningKey(
	ctx: GenericEndpointContext,
	options: JwtOptions | undefined,
	alg: Oidc4vciSigningAlgorithm,
) {
	const row = await findSigningKey(ctx, options, alg);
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
	let row = await findSigningKey(ctx, options, alg);
	if (!row) {
		const keyPairConfig =
			options?.jwks?.keyPairConfigs?.find((config) => config.alg === alg) ??
			(alg === resolveSigningAlgorithm(undefined, options)
				? (options?.jwks?.keyPairConfig ?? { alg })
				: undefined);
		if (!keyPairConfig && alg !== "ML-DSA-65") {
			throw new APIError("INTERNAL_SERVER_ERROR", {
				message: `no active ${alg} signing key. Configure it in jwt.jwks.keyPairConfigs`,
			});
		}
		row = await createJwk(ctx, {
			...options,
			jwks: {
				...options?.jwks,
				// Beta.12 passes the algorithm to jose, which supports ML-DSA-65.
				keyPairConfig: (keyPairConfig ?? { alg }) as JWKOptions,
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
