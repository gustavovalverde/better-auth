import type { GenericEndpointContext } from "@better-auth/core";
import {
	getCurrentAdapter,
	runWithTransaction,
} from "@better-auth/core/context";
import { APIError, isAPIError } from "better-auth/api";
import type { JwtOptions } from "better-auth/plugins/jwt";
import type { User } from "better-auth/types";
import type { JWK } from "jose";
import {
	credentialIssuanceContext,
	DEFAULT_MAX_VALID_CREDENTIALS_PER_USER,
} from "./constants";
import { throwOidc4vciCredentialError, withCredentialStorage } from "./error";
import { createStatusListEntry, PROVISIONAL_STATUS } from "./status-list";
import type {
	CredentialConfiguration,
	Oidc4vciCredentialFormat,
	Oidc4vciOptions,
	ResolveClaimsResult,
} from "./types";
import {
	filterClaimsForRequest,
	resolveClaimsForUser,
	resolveRequestedClaims,
} from "./utils/claims";
import {
	getStatusListUri,
	resolveCredentialIssuer,
	resolveSigningAlgorithm,
} from "./utils/resolvers";
import { buildDisclosureFrame, issueSdJwtCredential } from "./utils/sd-jwt";
import {
	resolveExternalSigningKey,
	resolveLocalSigningKey,
	resolvePublishedVerificationKey,
} from "./utils/signing-key";

export type HolderBinding = {
	jwk: JWK;
	extraCnf?: Record<string, unknown>;
};

const CREDENTIAL_CLOCK_TIMEOUT_MS = 5_000;
const issuancePending = Symbol("credential issuance pending");

/**
 * Issues one SD-JWT VC bound to the holder key (`cnf.jwk`, as SD-JWT VC and
 * HAIP expect), allocates its status list entry, and records that entry
 * without the credential, which the issuer never reads again. The
 * credential carries no `sub`: SD-JWT VC makes it optional and needs no
 * binding between `sub` and `cnf`, and any identifier in it would let the
 * verifiers it reaches link the holder. `resolveClaims` may return an
 * issuer-assigned `sub` when a deployment needs one.
 */
export async function issueCredential(
	ctx: GenericEndpointContext,
	options: Oidc4vciOptions,
	input: {
		cfg: CredentialConfiguration;
		user: User;
		binding: HolderBinding;
		authorizationDetails: Record<string, unknown>[];
		credentialIdentifier?: string;
		completeIssuance?: (
			isFresh: () => boolean,
			finalize: () => Promise<void>,
		) => Promise<boolean>;
	},
) {
	const { cfg, user, binding } = input;
	const jwtPlugin = ctx.context.getPlugin("jwt");
	if (!jwtPlugin) {
		throw new APIError("INTERNAL_SERVER_ERROR", {
			message: "jwt plugin is required",
		});
	}

	const requestedClaims = resolveRequestedClaims(input.authorizationDetails, {
		credentialConfigurationId: cfg.id,
		credentialIdentifier: input.credentialIdentifier,
	});
	const resolvedClaims = await resolveClaimsForUser(options, {
		user,
		credentialConfigurationId: cfg.id,
		credentialIdentifier: input.credentialIdentifier,
		requestedClaims,
	});
	const issuanceContext = resolvedClaims[credentialIssuanceContext];
	const { claims, missingMandatory } = filterClaimsForRequest(
		resolvedClaims,
		requestedClaims,
	);
	if (missingMandatory.length) {
		throwOidc4vciCredentialError(
			"credential_request_denied",
			`missing required claims: ${missingMandatory.join(", ")}`,
		);
	}

	await assertCredentialQuota(ctx, options, { userId: user.id, cfg });
	const format = cfg.format ?? "dc+sd-jwt";
	const entry = await withCredentialStorage(() =>
		createStatusListEntry(ctx, options, {
			userId: user.id,
			credentialConfigurationId: cfg.id,
			format,
		}),
	);
	try {
		const { now } = await readCredentialClock(options);
		const iat = Math.floor(now / 1000);
		let exp = iat + credentialLifetimeSeconds(options);
		if (options.resolveCredentialExpiry) {
			const expiry = await options.resolveCredentialExpiry({
				userId: user.id,
				credentialConfigurationId: cfg.id,
				defaultExpiresAt: new Date(exp * 1000),
				issuanceContext,
				statusListId: entry.statusListId,
				statusListIndex: entry.statusListIndex,
			});
			if (!(expiry instanceof Date) || !Number.isFinite(expiry.getTime())) {
				throw new APIError("INTERNAL_SERVER_ERROR", {
					message: "resolveCredentialExpiry must return a valid Date",
				});
			}
			exp = Math.min(exp, Math.floor(expiry.getTime() / 1000));
		}
		if (!(exp > iat)) {
			denyExpiredCredential();
		}
		await assertFutureCredentialExpiry(options, exp);
		const credential = await signCredential(ctx, options, {
			cfg,
			jwtOptions: jwtPlugin.options,
			format,
			claims,
			binding,
			requestedClaims,
			iat,
			exp,
			status: {
				idx: entry.statusListIndex,
				uri: getStatusListUri(ctx, options, entry.statusListId),
			},
		});
		const isFresh = await assertFutureCredentialExpiry(options, exp);
		const setStatus = async (previous: number, status: number) => {
			const adapter = await getCurrentAdapter(ctx.context.adapter);
			return withCredentialStorage(() =>
				adapter.updateMany({
					model: "oidc4vciIssuedCredential",
					where: [
						{ field: "id", value: entry.id },
						{ field: "status", value: previous },
					],
					update: { status },
				}),
			);
		};
		const finalize = async () => {
			await assertCredentialQuota(ctx, options, { userId: user.id, cfg });
			if ((await setStatus(PROVISIONAL_STATUS, 0)) !== 1) {
				throw new APIError("INTERNAL_SERVER_ERROR", {
					error: "server_error",
					error_description: "could not finalize the credential status entry",
				});
			}
		};
		if (input.completeIssuance) {
			if (!(await input.completeIssuance(isFresh, finalize)))
				throw issuancePending;
		} else {
			const { adapter, logger } = ctx.context;
			if (adapter.options?.adapterConfig.transaction === false) {
				await finalize();
				if (!isFresh()) {
					try {
						await setStatus(0, PROVISIONAL_STATUS);
					} catch (error) {
						logger.error("Could not demote the undelivered credential", error);
					}
					throw issuancePending;
				}
			} else {
				await runWithTransaction(adapter, async () => {
					await finalize();
					if (!isFresh()) throw issuancePending;
				});
			}
		}
		return credential;
	} catch (error) {
		await withCredentialStorage(() =>
			ctx.context.adapter.deleteMany({
				model: "oidc4vciIssuedCredential",
				where: [
					{ field: "id", value: entry.id },
					{ field: "status", value: PROVISIONAL_STATUS },
				],
			}),
		);
		if (error === issuancePending) return null;
		if (isAPIError(error)) throw error;
		throw new APIError("INTERNAL_SERVER_ERROR", { error: "server_error" });
	}
}

/**
 * Refuses a credential beyond `maxValidCredentialsPerUser`. A credential
 * counts while its status is valid and it was issued within
 * `credentialExpiresInSeconds`, so revoking or outliving one frees a place.
 */
async function assertCredentialQuota(
	ctx: GenericEndpointContext,
	options: Oidc4vciOptions,
	input: { userId: string; cfg: CredentialConfiguration },
) {
	const max =
		options.maxValidCredentialsPerUser ??
		DEFAULT_MAX_VALID_CREDENTIALS_PER_USER;
	const issuedSince = new Date(
		Date.now() - credentialLifetimeSeconds(options) * 1000,
	);
	const adapter = await getCurrentAdapter(ctx.context.adapter);
	const valid = await withCredentialStorage(() =>
		adapter.count({
			model: "oidc4vciIssuedCredential",
			where: [
				{ field: "userId", value: input.userId },
				{ field: "credentialConfigurationId", value: input.cfg.id },
				{ field: "status", value: 0 },
				{ field: "createdAt", operator: "gt", value: issuedSince },
			],
		}),
	);
	if (valid >= max) {
		throwOidc4vciCredentialError(
			"credential_request_denied",
			"the user already holds the maximum number of valid credentials of this configuration",
		);
	}
}

function credentialLifetimeSeconds(options: Oidc4vciOptions) {
	return options.credentialExpiresInSeconds ?? 31536000;
}

async function readCredentialClock(options: Oidc4vciOptions) {
	const startedAt = performance.now();
	if (!options.credentialClock) {
		return { now: Date.now(), startedAt };
	}

	let timeout: ReturnType<typeof setTimeout> | undefined;
	try {
		const deadline = new Promise<never>((_, reject) => {
			timeout = setTimeout(
				() => reject(new Error("credential clock timed out")),
				CREDENTIAL_CLOCK_TIMEOUT_MS,
			);
		});
		const now = await Promise.race([options.credentialClock(), deadline]);
		if (
			!Number.isFinite(now) ||
			performance.now() - startedAt >= CREDENTIAL_CLOCK_TIMEOUT_MS
		) {
			throw new Error("invalid credential clock reading");
		}
		return { now, startedAt };
	} catch {
		throw new APIError("INTERNAL_SERVER_ERROR", {
			error: "server_error",
			error_description: "could not read the credential clock",
		});
	} finally {
		clearTimeout(timeout);
	}
}

function denyExpiredCredential(): never {
	throwOidc4vciCredentialError(
		"credential_request_denied",
		"credential expiry must be in the future",
	);
}

async function assertFutureCredentialExpiry(
	options: Oidc4vciOptions,
	exp: number,
) {
	const { now, startedAt } = await readCredentialClock(options);
	const deadline = exp * 1000;
	if (now >= deadline) {
		denyExpiredCredential();
	}
	// The sample could have been taken at any point in the clock read.
	const isFresh = () => now + (performance.now() - startedAt) < deadline;
	if (!isFresh()) {
		throw issuancePending;
	}
	return isFresh;
}

async function signCredential(
	ctx: GenericEndpointContext,
	options: Oidc4vciOptions,
	input: {
		cfg: CredentialConfiguration;
		jwtOptions: JwtOptions | undefined;
		format: Oidc4vciCredentialFormat;
		claims: ResolveClaimsResult;
		binding: HolderBinding;
		requestedClaims: ReturnType<typeof resolveRequestedClaims>;
		iat: number;
		exp: number;
		status: { idx: number; uri: string };
	},
) {
	const { cfg, jwtOptions, format, binding, requestedClaims } = input;
	const { [credentialIssuanceContext]: _issuanceContext, ...claims } =
		input.claims;
	// Resolved claims come first so they can never replace the registered
	// claims, holder binding, or status reference.
	const payload = {
		...claims,
		iss: resolveCredentialIssuer(ctx, options),
		vct: cfg.vct,
		iat: input.iat,
		exp: input.exp,
		status: { status_list: input.status },
		cnf: {
			...binding.extraCnf,
			jwk: binding.jwk,
		},
	};

	const disclosureFrame = buildDisclosureFrame(cfg, payload, requestedClaims);
	// SD-JWT signs raw input using the issuer's keyring. jwt.sign signs
	// complete JWTs and may be configured separately for OAuth tokens.
	const signingAlgorithm = resolveSigningAlgorithm(
		cfg.signingAlgorithm,
		jwtOptions,
	);
	const { credentialSigner } = options;
	const signingKey = credentialSigner
		? await resolveExternalSigningKey(
				ctx,
				jwtOptions,
				options,
				signingAlgorithm,
			)
		: await resolveLocalSigningKey(ctx, jwtOptions, signingAlgorithm);
	const { kid, alg, publicJwk } = signingKey;
	const additionalHeaders = await options.resolveCredentialHeaders?.({
		kid,
		alg,
		publicJwk: structuredClone(publicJwk),
		format,
		credentialConfigurationId: cfg.id,
	});
	const verificationKey = await resolvePublishedVerificationKey(
		ctx,
		options,
		signingKey,
	);
	await assertFutureCredentialExpiry(options, input.exp);
	return issueSdJwtCredential({
		payload,
		signingKey,
		verificationKey,
		disclosureFrame,
		format,
		additionalHeaders,
		credentialSigner,
	});
}
