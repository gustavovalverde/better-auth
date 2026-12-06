import type { GenericEndpointContext } from "@better-auth/core";
import {
	getCurrentAdapter,
	runWithTransaction,
} from "@better-auth/core/context";
import type { SecondaryStorage } from "@better-auth/core/db";
import { APIError, createAuthEndpoint } from "better-auth/api";
import type { Verification } from "better-auth/types";
import type { JWK } from "jose";
import * as z from "zod";
import { VERIFICATION_TYPES } from "../constants";
import {
	throwBearerTokenError,
	throwOidc4vciCredentialError,
	withCredentialStorage,
} from "../error";
import { issueCredential } from "../issuance";
import type { Oidc4vciOptions } from "../types";
import { verifyCredentialAuthorization } from "../utils/credential-request";
import { requireCredentialAccessToken } from "../utils/proof";
import { resolveDeferredEndpoint } from "../utils/resolvers";
import { hashIssuerToken } from "../utils/token";
import { buildIssuerMetadataResult, getOpenid4vciIssuer } from "./metadata";

const LEASE_MS = 60_000;
const LEASE_MODEL = "oidc4vciDeferredLease";

type LeaseAdapter = Awaited<ReturnType<typeof getCurrentAdapter>>;
type DeferredLease = {
	id: string;
	owner: string;
	takeoverAt: Date;
};

type DeferredValue = {
	type?: string;
	userId?: string;
	clientId?: string;
	credentialConfigurationId?: unknown;
	credentialIdentifier?: string;
	jwk?: JWK;
	extraCnf?: Record<string, unknown>;
};

function invalidTransaction(description = "invalid transaction_id"): never {
	throwOidc4vciCredentialError("invalid_transaction_id", description);
}

function isLive(
	verification: Verification | null | undefined,
): verification is Verification {
	return (
		!!verification && new Date(verification.expiresAt).getTime() > Date.now()
	);
}

async function findDeferredTransaction(
	ctx: GenericEndpointContext,
	identifier: string,
) {
	const { adapter, internalAdapter, options, secondaryStorage } = ctx.context;
	const verification = await internalAdapter.findVerificationValue(identifier);
	if (
		!verification ||
		!secondaryStorage ||
		!options.verification?.storeInDatabase
	) {
		return verification;
	}
	// The cached copy locates the stored identifier. The database is authoritative.
	const currentAdapter = await getCurrentAdapter(adapter);
	const [stored] = await currentAdapter.findMany<Verification>({
		model: "verification",
		where: [{ field: "identifier", value: verification.identifier }],
		sortBy: { field: "createdAt", direction: "desc" },
		limit: 1,
	});
	return stored ?? null;
}

function findLease(adapter: LeaseAdapter, verificationId: string) {
	return adapter.findOne<DeferredLease>({
		model: LEASE_MODEL,
		where: [{ field: "verificationId", value: verificationId }],
	});
}

async function claimLease(
	adapter: LeaseAdapter,
	verification: Verification,
	owner: string,
) {
	const now = new Date();
	const expiresAt = new Date(verification.expiresAt);
	const takeoverAt = new Date(
		Math.min(now.getTime() + LEASE_MS, expiresAt.getTime()),
	);
	await adapter.deleteMany({
		model: LEASE_MODEL,
		where: [{ field: "expiresAt", operator: "lte", value: now }],
	});
	const current = await findLease(adapter, verification.id);
	if (current) {
		if (current.takeoverAt > now) return false;
		const claimed = await adapter.incrementOne<DeferredLease>({
			model: LEASE_MODEL,
			where: [
				{ field: "id", value: current.id },
				{ field: "takeoverAt", operator: "lte", value: now },
			],
			increment: {},
			set: { owner, takeoverAt },
		});
		if (claimed?.owner === owner) return true;
		const latest = await findLease(adapter, verification.id);
		if (latest?.owner === current.owner && latest.takeoverAt <= now) {
			throw new Error("could not claim the deferred transaction");
		}
		return false;
	}

	try {
		const created = await adapter.create<{
			verificationId: string;
			owner: string;
			takeoverAt: Date;
			expiresAt: Date;
		}>({
			model: LEASE_MODEL,
			data: { verificationId: verification.id, owner, takeoverAt, expiresAt },
		});
		if (created?.owner === owner) return true;
		throw new Error("could not create the deferred lease");
	} catch (error) {
		if (await findLease(adapter, verification.id)) return false;
		throw error;
	}
}

async function consumeCachedTransaction(
	ctx: GenericEndpointContext,
	cache: SecondaryStorage,
	identifier: string,
	isFresh: () => boolean,
): Promise<boolean> {
	const { internalAdapter } = ctx.context;
	const result = await withCredentialStorage(async () => {
		if (!isFresh()) return "pending";
		const consumed = await internalAdapter.consumeVerificationValue(identifier);
		if (!consumed) {
			if (isLive(await internalAdapter.findVerificationValue(identifier))) {
				throw new Error("could not consume the deferred transaction");
			}
			return "invalid";
		}
		if (isFresh()) return "complete";

		// Cache-only verification has no conditional update. Restore the exact
		// approved value using the original deadline and the stored identifier.
		const remaining = consumed.expiresAt.getTime() - Date.now();
		if (remaining <= 0) return "invalid";
		await cache.set(
			`verification:${consumed.identifier}`,
			JSON.stringify(consumed),
			Math.ceil(remaining / 1000),
		);
		return "pending";
	});
	if (result === "invalid")
		invalidTransaction("invalid or expired transaction_id");
	return result === "complete";
}

/**
 * Deferred Credential Endpoint (OID4VCI 1.0 §9). A transaction that is not
 * ready yet answers 202 with `interval`; a ready one issues the credential
 * and invalidates the `transaction_id`.
 */
export function createDeferredCredentialEndpoint(options: Oidc4vciOptions) {
	const inFlight = new Map<string, Verification>();
	return createAuthEndpoint(
		"/oidc4vci/credential/deferred",
		{
			method: "POST",
			requireRequest: true,
			body: z.record(z.string(), z.unknown()),
			metadata: { noStore: true },
		},
		async (ctx) => {
			if (typeof options.deferredIssuance?.shouldDefer !== "function") {
				throw new APIError("NOT_FOUND");
			}

			const { tokenPayload, userId, clientId } =
				await requireCredentialAccessToken(
					ctx,
					options,
					resolveDeferredEndpoint(ctx, options),
				);
			const requestBody = ctx.body;

			try {
				await getOpenid4vciIssuer().parseDeferredCredentialRequest({
					deferredCredentialRequest: requestBody,
					contentType: "application/json",
					issuerMetadata: buildIssuerMetadataResult(ctx, options),
				});
			} catch (error) {
				throwOidc4vciCredentialError(
					"invalid_credential_request",
					error instanceof Error
						? error.message
						: "invalid deferred credential request",
				);
			}

			const transactionId = requestBody.transaction_id;
			if (!transactionId || typeof transactionId !== "string") {
				throwOidc4vciCredentialError(
					"invalid_credential_request",
					"transaction_id is required",
				);
			}

			const identifier = await hashIssuerToken(
				ctx,
				transactionId,
				"transaction_id",
			);
			const {
				adapter,
				internalAdapter,
				options: authOptions,
				secondaryStorage,
			} = ctx.context;
			const cacheOnly =
				!authOptions.verification?.storeInDatabase && secondaryStorage;
			const lookup = () =>
				withCredentialStorage(() => findDeferredTransaction(ctx, identifier));
			const verification =
				(cacheOnly ? inFlight.get(identifier) : undefined) ??
				(await lookup()) ??
				(cacheOnly ? inFlight.get(identifier) : undefined);
			if (!isLive(verification)) {
				invalidTransaction("invalid or expired transaction_id");
			}
			let value: DeferredValue;
			try {
				value = JSON.parse(verification.value) as DeferredValue;
			} catch {
				invalidTransaction();
			}
			if (
				value.type !== VERIFICATION_TYPES.DEFERRED_CREDENTIAL ||
				typeof value.credentialConfigurationId !== "string" ||
				!value.jwk ||
				(value.userId && value.userId !== userId) ||
				(value.clientId && clientId && value.clientId !== clientId)
			) {
				invalidTransaction();
			}
			const cfg = options.credentialConfigurations.find(
				(c) => c.id === value.credentialConfigurationId,
			);
			if (!cfg) {
				invalidTransaction();
			}

			const authorizationDetails = Array.isArray(
				tokenPayload.authorization_details,
			)
				? (tokenPayload.authorization_details as Record<string, unknown>[])
				: [];
			const authError = verifyCredentialAuthorization({
				authorizationDetails,
				credentialConfigurationId: cfg.id,
				credentialIdentifier: value.credentialIdentifier,
				credentialScope: cfg.scope,
				tokenPayload: tokenPayload as Record<string, unknown>,
			});
			if (authError) {
				throwBearerTokenError({
					status: "FORBIDDEN",
					error: authError.error,
					errorDescription: authError.errorDescription,
				});
			}

			const pending = (retry: boolean) => {
				ctx.setStatus(202);
				return ctx.json({
					transaction_id: transactionId,
					interval:
						options.deferredIssuance?.intervalSeconds ?? (retry ? 1 : 3600),
					...(retry ? { error: "issuance_pending" } : {}),
				});
			};

			if (cacheOnly) {
				if (inFlight.has(identifier)) return pending(true);
			} else {
				const lease = await withCredentialStorage(() =>
					findLease(adapter, verification.id),
				);
				if (!isLive(verification))
					invalidTransaction("invalid or expired transaction_id");
				if (lease && lease.takeoverAt.getTime() > Date.now())
					return pending(true);
			}
			if (typeof options.deferredIssuance?.isReady === "function") {
				const ready = await options.deferredIssuance.isReady({
					credentialConfigurationId: cfg.id,
					userId,
					clientId,
				});
				if (!isLive(verification))
					invalidTransaction("invalid or expired transaction_id");
				if (!ready) return pending(false);
			}

			if (!isLive(verification))
				invalidTransaction("invalid or expired transaction_id");
			const owner = crypto.randomUUID();
			const owned = [
				{ field: "verificationId", value: verification.id },
				{ field: "owner", value: owner },
			];
			if (cacheOnly) {
				if (inFlight.has(identifier)) return pending(true);
				inFlight.set(identifier, verification);
			} else if (
				!(await withCredentialStorage(() =>
					claimLease(adapter, verification, owner),
				))
			) {
				if (!isLive(await lookup()))
					invalidTransaction("invalid or expired transaction_id");
				return pending(true);
			}
			let completed = false;
			try {
				if (!cacheOnly) {
					const current = await lookup();
					if (!isLive(current))
						invalidTransaction("invalid or expired transaction_id");
					if (
						current.id !== verification.id ||
						current.value !== verification.value
					)
						invalidTransaction();
				}
				const user = await withCredentialStorage(() =>
					internalAdapter.findUserById(userId),
				);
				if (!user) {
					throw new APIError("BAD_REQUEST", { message: "user not found" });
				}

				const credential = await issueCredential(ctx, options, {
					cfg,
					user,
					binding: { jwk: value.jwk, extraCnf: value.extraCnf },
					authorizationDetails,
					credentialIdentifier: value.credentialIdentifier,
					completeIssuance: async (isFresh, finalize) => {
						if (cacheOnly) {
							if (
								!(await consumeCachedTransaction(
									ctx,
									cacheOnly,
									identifier,
									isFresh,
								))
							)
								return false;
							await finalize();
							return true;
						}
						if (!isFresh()) return false;
						completed = await runWithTransaction(
							adapter,
							async () => {
								const txAdapter = await getCurrentAdapter(adapter);
								if (!isLive(verification))
									invalidTransaction("invalid or expired transaction_id");
								const expiresAt = new Date(verification.expiresAt);
								// Reserve the rest of the transaction's lifetime for completion.
								const completing = await withCredentialStorage(() =>
									txAdapter.incrementOne<DeferredLease>({
										model: LEASE_MODEL,
										where: [
											...owned,
											{ field: "expiresAt", operator: "gt", value: new Date() },
										],
										increment: {},
										set: { takeoverAt: expiresAt },
									}),
								);
								if (completing?.owner !== owner) {
									if (!isLive(await lookup()))
										invalidTransaction("invalid or expired transaction_id");
									const lease = await withCredentialStorage(() =>
										findLease(txAdapter, verification.id),
									);
									if (lease?.owner === owner) {
										throw new APIError("INTERNAL_SERVER_ERROR", {
											error: "server_error",
											error_description:
												"could not complete the deferred transaction",
										});
									}
									return false;
								}
								if (!isLive(verification))
									invalidTransaction("invalid or expired transaction_id");
								if (!isFresh()) return false;
								const consumed = await withCredentialStorage(() =>
									internalAdapter.consumeVerificationValue(identifier),
								);
								if (!consumed) {
									if (!isLive(verification))
										invalidTransaction("invalid or expired transaction_id");
									throw new APIError("INTERNAL_SERVER_ERROR", {
										error: "server_error",
										error_description:
											"could not consume the deferred transaction",
									});
								}
								if (
									consumed.id !== verification.id ||
									consumed.value !== verification.value
								)
									invalidTransaction();
								await finalize();
								return true;
							},
							{
								onAfterCommitHookError(error) {
									ctx.context.logger.error(
										"Deferred credential verification after-commit hook failed",
										error,
									);
								},
							},
						);
						return completed;
					},
				});
				if (credential !== null)
					return ctx.json({ credentials: [{ credential }] });
				if (!isLive(verification))
					invalidTransaction("invalid or expired transaction_id");
				return pending(true);
			} finally {
				if (cacheOnly) {
					inFlight.delete(identifier);
				} else {
					try {
						await withCredentialStorage(() =>
							adapter.deleteMany({ model: LEASE_MODEL, where: owned }),
						);
					} catch (error) {
						if (!completed) throw error;
						ctx.context.logger.error(
							"Could not release the completed deferred credential lease",
							error,
						);
					}
				}
			}
		},
	);
}
