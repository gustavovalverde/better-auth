import type { GenericEndpointContext } from "@better-auth/core";
import type { DBTransactionAdapter } from "@better-auth/core/db/adapter";
import { APIError, isAPIError } from "better-auth/api";
import type { JwtOptions } from "better-auth/plugins/jwt";
import type { User } from "better-auth/types";
import type { JWK } from "jose";
import { credentialIssuanceContext } from "./constants";
import { throwOidc4vciCredentialError, withCredentialStorage } from "./error";
import {
	credentialLifetimeSeconds,
	denyCredentialQuota,
	ensureCredentialQuota,
	isCredentialQuotaDenial,
	liveCredentialReservation,
	remainingCredentialQuota,
	reserveCredentialQuota,
	withCredentialQuotaTransaction,
} from "./quota";
import {
	createStatusListEntry,
	ISSUED_CREDENTIAL_MODEL,
	PREPARED_STATUS,
	PROVISIONAL_STATUS,
} from "./status-list";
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
	requireSigningJwtPlugin,
	resolveCredentialIssuer,
	resolveSigningAlgorithm,
} from "./utils/resolvers";
import { buildDisclosureFrame, issueSdJwtCredential } from "./utils/sd-jwt";
import {
	resolveExternalSigningKey,
	resolveLocalSigningKey,
	resolvePublishedVerificationKey,
} from "./utils/signing-key";
import type { IssuanceApproval } from "./utils/token";
import {
	commitIssuanceApprovals,
	evictPublishedCacheApprovals,
	restorePublicationApprovals,
} from "./utils/token";

export type HolderBinding = {
	jwk: JWK;
	extraCnf?: Record<string, unknown>;
};

const CREDENTIAL_CLOCK_TIMEOUT_MS = 5_000;
const issuancePending = Symbol("credential issuance pending");
export const quotaPending = Symbol("credential quota reserved");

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
		prepareCompletion?: (
			adapter: DBTransactionAdapter,
			publishBy: Date,
		) => Promise<boolean>;
		approvals?: IssuanceApproval[];
		afterPublication?: () => Promise<void>;
	},
): Promise<string | null | typeof quotaPending> {
	const { cfg, user, binding } = input;
	const jwtPlugin = requireSigningJwtPlugin(ctx);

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
	const nbf = resolvedClaims.nbf;
	if (
		nbf !== undefined &&
		(typeof nbf !== "number" ||
			!Number.isFinite(new Date(nbf * 1000).getTime()))
	) {
		throw new APIError("INTERNAL_SERVER_ERROR", {
			message: "resolveClaims must return nbf as a valid NumericDate",
		});
	}
	const signedNotBefore = nbf === undefined ? null : new Date(nbf * 1000);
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

	const scope = { userId: user.id, credentialConfigurationId: cfg.id };
	const key = await ensureCredentialQuota(ctx, scope);
	const format = cfg.format ?? "dc+sd-jwt";
	const entry = await withCredentialStorage(() =>
		createStatusListEntry(ctx, options, {
			userId: user.id,
			credentialConfigurationId: cfg.id,
			format,
		}),
	);
	const owned = [
		{ field: "id", value: entry.id },
		{ field: "status", operator: "lt" as const, value: 0 },
	];
	try {
		const { now } = await readCredentialClock(options);
		const reservation = await reserveCredentialQuota(
			ctx,
			options,
			scope,
			key,
			entry.id,
			new Date(Math.max(now, signedNotBefore?.getTime() ?? now)),
		);
		if (reservation === "full") denyCredentialQuota();
		if (reservation === "reserved") throw quotaPending;
		if (reservation === "expired") throw issuancePending;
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
		if (nbf !== undefined && nbf >= exp) {
			throwOidc4vciCredentialError(
				"credential_request_denied",
				"credential not-before must precede expiry",
			);
		}
		const signedExpiresAt = new Date(exp * 1000);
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
			nbf,
			status: {
				idx: entry.statusListIndex,
				uri: getStatusListUri(ctx, options, entry.statusListId),
			},
		});
		const signingFreshness = await assertFutureCredentialExpiry(options, exp);
		const publishBy = new Date(
			Math.min(
				entry.quotaReservationExpiresAt.getTime(),
				Date.now() + signingFreshness.remainingTime(),
			),
		);
		await withCredentialQuotaTransaction(ctx, key, async (adapter) => {
			if (!signingFreshness.isFresh() || publishBy <= new Date())
				throw issuancePending;
			if (
				input.prepareCompletion &&
				!(await input.prepareCompletion(adapter, publishBy))
			) {
				throw issuancePending;
			}
			const updated = await adapter.updateMany({
				model: ISSUED_CREDENTIAL_MODEL,
				where: [...liveCredentialReservation(entry.id, PROVISIONAL_STATUS)],
				update: {
					status: PREPARED_STATUS,
					quotaReservationExpiresAt: publishBy,
				},
			});
			if (updated !== 1 || !signingFreshness.isFresh()) throw issuancePending;
		});

		// The status transaction deliberately commits a provisional row. Only a
		// fresh sample taken after that commit can authorize publication.
		const freshness = await assertFutureCredentialExpiry(options, exp, true);
		const isFresh = () =>
			signingFreshness.isFresh() &&
			freshness.isFresh() &&
			new Date() < publishBy;
		if (!isFresh()) throw issuancePending;
		const approvals = input.approvals ?? [];
		const consumed = await withCredentialQuotaTransaction(
			ctx,
			key,
			async (adapter) => {
				if (!isFresh()) throw issuancePending;
				const clockNow = signedExpiresAt.getTime() - freshness.remainingTime();
				const startsAt = new Date(
					Math.max(clockNow, signedNotBefore?.getTime() ?? clockNow),
				);
				if (
					!(await remainingCredentialQuota(
						adapter,
						options,
						scope,
						startsAt,
						signedExpiresAt,
					))
				)
					denyCredentialQuota();
				const published = await adapter.updateMany({
					model: ISSUED_CREDENTIAL_MODEL,
					where: [...liveCredentialReservation(entry.id, PREPARED_STATUS)],
					update: {
						status: 0,
						quotaReservationExpiresAt: null,
						signedNotBefore,
						signedExpiresAt,
					},
				});
				if (published !== 1 || !isFresh()) throw issuancePending;
				const records = await commitIssuanceApprovals(ctx, adapter, approvals);
				if (!isFresh()) throw issuancePending;
				return records;
			},
		);
		await input.afterPublication?.();
		try {
			await assertFutureCredentialExpiry(options, exp, true);
			if (!isFresh()) throw issuancePending;
		} catch (error) {
			await withCredentialQuotaTransaction(ctx, key, async (adapter) => {
				await adapter.deleteMany({
					model: ISSUED_CREDENTIAL_MODEL,
					where: [{ field: "id", value: entry.id }],
				});
				await restorePublicationApprovals(ctx, adapter, approvals, consumed);
			});
			throw error;
		}
		await evictPublishedCacheApprovals(ctx, approvals);
		return credential;
	} catch (error) {
		try {
			await withCredentialStorage(() =>
				ctx.context.adapter.deleteMany({
					model: ISSUED_CREDENTIAL_MODEL,
					where: [...owned],
				}),
			);
		} catch (cleanupError) {
			if (
				error !== issuancePending &&
				error !== quotaPending &&
				!isCredentialQuotaDenial(error)
			) {
				throw cleanupError;
			}
			ctx.context.logger.error(
				"Could not remove the provisional credential",
				cleanupError,
			);
		}
		if (error === issuancePending) return null;
		if (error === quotaPending) return quotaPending;
		if (isAPIError(error)) throw error;
		throw new APIError("INTERNAL_SERVER_ERROR", { error: "server_error" });
	}
}

export async function readCredentialClock(options: Oidc4vciOptions) {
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
	retryIfExpired = false,
) {
	const { now, startedAt } = await readCredentialClock(options);
	const deadline = exp * 1000;
	if (now >= deadline) {
		if (retryIfExpired) throw issuancePending;
		denyExpiredCredential();
	}
	// The sample could have been taken at any point in the clock read.
	const remainingTime = () =>
		Math.min(
			deadline - now - (performance.now() - startedAt),
			options.credentialClock ? Infinity : deadline - Date.now(),
		);
	const isFresh = () => remainingTime() > 0;
	if (!isFresh()) {
		throw issuancePending;
	}
	return { isFresh, remainingTime };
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
		nbf?: number;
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
		...(input.nbf !== undefined && { nbf: input.nbf }),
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
