import type { GenericEndpointContext } from "@better-auth/core";
import type { DBTransactionAdapter } from "@better-auth/core/db/adapter";
import { isUniqueViolation } from "@better-auth/core/db/internal";
import { createHash } from "@better-auth/utils/hash";
import { APIError, isAPIError } from "better-auth/api";
import type { JwtOptions } from "better-auth/plugins/jwt";
import type { User } from "better-auth/types";
import type { JWK } from "jose";
import type { IssuanceApproval } from "./approval";
import {
	commitIssuanceApprovals,
	isLiveApproval,
	restorePublicationApprovals,
} from "./approval";
import { readCredentialClock } from "./clock";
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
	retrySQLiteBusy,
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
	RequestedClaim,
	ResolveClaimsResult,
} from "./types";
import {
	filterClaimsForRequest,
	missingRequiredClaims,
	resolveClaimsForUser,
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

export type HolderBinding = {
	jwk: JWK;
	extraCnf?: Record<string, unknown>;
};

const CREDENTIAL_SPEND_MODEL = "oidc4vciCredentialSpend";

const issuancePending = Symbol("credential issuance pending");
export const quotaPending = Symbol("credential quota reserved");

/**
 * Issues one SD-JWT VC bound to the holder key (`cnf.jwk`, as SD-JWT VC and
 * HAIP expect), allocates its status list entry, and records that entry
 * without the credential, which the issuer never reads again. The
 * credential carries no `sub`: SD-JWT VC makes it optional and needs no
 * binding between `sub` and `cnf`, and any identifier in it would let the
 * verifiers it reaches link the holder. `resolveClaims` may return an
 * issuer-assigned `sub` when the grant selects it.
 */
export async function issueCredential(
	ctx: GenericEndpointContext,
	options: Oidc4vciOptions,
	input: {
		cfg: CredentialConfiguration;
		user: User;
		binding: HolderBinding;
		requestedClaims: RequestedClaim[];
		grantReference: string;
		credentialIdentifier?: string;
		prepareCompletion?: (
			adapter: DBTransactionAdapter,
			now: Date,
			publishBy: Date,
		) => Promise<boolean>;
		canPublish?: (adapter: DBTransactionAdapter) => Promise<boolean>;
		approvals: IssuanceApproval[];
	},
): Promise<string | null | typeof quotaPending> {
	const { cfg, user, binding } = input;
	const jwtPlugin = requireSigningJwtPlugin(ctx);

	const { requestedClaims, approvals } = input;
	const resolvedClaims = await resolveClaimsForUser(options, {
		user,
		credentialConfigurationId: cfg.id,
		credentialIdentifier: input.credentialIdentifier,
		requestedClaims: Object.freeze(
			requestedClaims.map((claim) => Object.freeze({ ...claim })),
		),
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
	const claims = filterClaimsForRequest(resolvedClaims, requestedClaims);
	const integrity = resolvedClaims["vct#integrity"];

	const scope = { userId: user.id, credentialConfigurationId: cfg.id };
	const key = await ensureCredentialQuota(ctx, scope);
	const format = cfg.format ?? "dc+sd-jwt";
	const entry = await withCredentialStorage(() =>
		retrySQLiteBusy(() =>
			createStatusListEntry(ctx, options, {
				userId: user.id,
				credentialConfigurationId: cfg.id,
				format,
			}),
		),
	);
	const owned = [
		{ field: "id", value: entry.id },
		{ field: "status", operator: "lt" as const, value: 0 },
	];
	try {
		const { reservation, now } = await withCredentialQuotaTransaction(
			ctx,
			key,
			async (adapter) => {
				const { now } = await readCredentialClock(options, adapter);
				const sampled = new Date(now);
				for (const { record, reject } of approvals) {
					if (!isLiveApproval(record, sampled)) reject();
				}
				const reservation = await reserveCredentialQuota(
					adapter,
					options,
					scope,
					entry.id,
					new Date(Math.max(now, signedNotBefore?.getTime() ?? now)),
					sampled,
				);
				return { reservation, now };
			},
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
		await assertFutureCredentialExpiry(options, ctx.context.adapter, exp);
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
			integrity: typeof integrity === "string" ? integrity : undefined,
			status: {
				idx: entry.statusListIndex,
				uri: getStatusListUri(ctx, options, entry.statusListId),
			},
		});
		const signingFreshness = await assertFutureCredentialExpiry(
			options,
			ctx.context.adapter,
			exp,
		);
		const publishBy = new Date(
			Math.min(
				entry.quotaReservationExpiresAt.getTime(),
				signedExpiresAt.getTime(),
			),
		);
		await withCredentialQuotaTransaction(ctx, key, async (adapter) => {
			const now = new Date((await readCredentialClock(options, adapter)).now);
			if (!signingFreshness.isFresh() || publishBy <= now)
				throw issuancePending;
			if (
				input.prepareCompletion &&
				!(await input.prepareCompletion(adapter, now, publishBy))
			)
				throw issuancePending;
			const updated = await adapter.updateMany({
				model: ISSUED_CREDENTIAL_MODEL,
				where: [
					...liveCredentialReservation(entry.id, PROVISIONAL_STATUS, now),
				],
				update: {
					status: PREPARED_STATUS,
					quotaReservationExpiresAt: publishBy,
				},
			});
			if (updated !== 1 || !signingFreshness.isFresh()) throw issuancePending;
		});

		const hash = createHash("SHA-256", "hex");
		const [grantReference, credentialConfigurationId] = await Promise.all([
			hash.digest(input.grantReference),
			hash.digest(cfg.id),
		]);
		const { isFresh, spend } = await withCredentialQuotaTransaction(
			ctx,
			key,
			async (adapter) => {
				const freshness = await assertFutureCredentialExpiry(
					options,
					adapter,
					exp,
					true,
				);
				const now = new Date(freshness.now);
				const isFresh = () => signingFreshness.isFresh() && freshness.isFresh();
				if (!isFresh() || publishBy <= now) throw issuancePending;
				if (input.canPublish && !(await input.canPublish(adapter)))
					throw issuancePending;
				const startsAt = new Date(
					Math.max(freshness.now, signedNotBefore?.getTime() ?? freshness.now),
				);
				if (
					!(await remainingCredentialQuota(
						adapter,
						options,
						scope,
						startsAt,
						signedExpiresAt,
					))
				) {
					denyCredentialQuota();
				}
				const published = await adapter.updateMany({
					model: ISSUED_CREDENTIAL_MODEL,
					where: [...liveCredentialReservation(entry.id, PREPARED_STATUS, now)],
					update: {
						status: 0,
						quotaReservationExpiresAt: null,
						signedNotBefore,
						signedExpiresAt,
					},
				});
				if (published !== 1 || !isFresh()) throw issuancePending;
				await commitIssuanceApprovals(adapter, approvals, now);
				if (!isFresh()) throw issuancePending;
				const spend = await recordCredentialSpend(adapter, {
					grantReference,
					credentialConfigurationId,
				});
				if (!isFresh()) throw issuancePending;
				return { isFresh, spend };
			},
		);
		try {
			await assertFutureCredentialExpiry(
				options,
				ctx.context.adapter,
				exp,
				true,
			);
			if (!isFresh()) throw issuancePending;
		} catch (error) {
			await withCredentialQuotaTransaction(ctx, key, async (adapter) => {
				await adapter.deleteMany({
					model: ISSUED_CREDENTIAL_MODEL,
					where: [{ field: "id", value: entry.id }],
				});
				await restorePublicationApprovals(adapter, approvals);
				await adapter.deleteMany({
					model: CREDENTIAL_SPEND_MODEL,
					where: [{ field: "id", value: spend.id }],
				});
			});
			throw error;
		}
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

async function recordCredentialSpend(
	adapter: DBTransactionAdapter,
	data: { grantReference: string; credentialConfigurationId: string },
) {
	try {
		const spend = await adapter.create<typeof data, { id: string }>({
			model: CREDENTIAL_SPEND_MODEL,
			data,
		});
		if (!spend) throw new Error("could not record the credential grant spend");
		return spend;
	} catch (error) {
		if (!isUniqueViolation(error)) throw error;
		throwOidc4vciCredentialError(
			"credential_request_denied",
			"grant already used for this credential configuration",
		);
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
	adapter: DBTransactionAdapter,
	exp: number,
	retryIfExpired = false,
) {
	const { now, startedAt } = await readCredentialClock(options, adapter);
	const deadline = exp * 1000;
	if (now >= deadline) {
		if (retryIfExpired) throw issuancePending;
		denyExpiredCredential();
	}
	// The sample could have been taken at any point in the clock read.
	const isFresh = () => deadline - now > performance.now() - startedAt;
	if (!isFresh()) {
		throw issuancePending;
	}
	return { now, isFresh };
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
		requestedClaims: RequestedClaim[];
		iat: number;
		exp: number;
		nbf?: number;
		integrity?: string;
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
		...(input.integrity !== undefined && { "vct#integrity": input.integrity }),
		iat: input.iat,
		exp: input.exp,
		...(input.nbf !== undefined && { nbf: input.nbf }),
		status: { status_list: input.status },
		cnf: {
			...binding.extraCnf,
			jwk: binding.jwk,
		},
	};

	const missing = missingRequiredClaims(payload, requestedClaims);
	if (missing.length) {
		throwOidc4vciCredentialError(
			"credential_request_denied",
			`missing required claims: ${missing.join(", ")}`,
		);
	}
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
	await assertFutureCredentialExpiry(options, ctx.context.adapter, input.exp);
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
