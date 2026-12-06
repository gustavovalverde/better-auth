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

type DeferredValue = {
	type?: string;
	userId?: string;
	clientId?: string;
	credentialConfigurationId?: unknown;
	credentialIdentifier?: string;
	jwk?: JWK;
	extraCnf?: Record<string, unknown>;
	lease?: { token: string; expiresAt: number };
	completing?: true;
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
	// The cached copy locates the stored identifier, but cannot report claims or deletions.
	const currentAdapter = await getCurrentAdapter(adapter);
	const [stored] = await currentAdapter.findMany<Verification>({
		model: "verification",
		where: [{ field: "identifier", value: verification.identifier }],
		sortBy: { field: "createdAt", direction: "desc" },
		limit: 1,
	});
	return stored ?? null;
}

function leaseGuard(id: string, value: string) {
	return [
		{ field: "id", value: id },
		{ field: "value", value },
	];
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

			if (
				(cacheOnly && inFlight.has(identifier)) ||
				value.completing ||
				(value.lease && value.lease.expiresAt > Date.now())
			)
				return pending(true);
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

			const lease = {
				token: crypto.randomUUID(),
				expiresAt: Date.now() + LEASE_MS,
			};
			const { lease: previousLease, ...approved } = value;
			const approvedValue = previousLease
				? JSON.stringify(approved)
				: verification.value;
			const claimedValue = JSON.stringify({ ...approved, lease });
			const completingValue = JSON.stringify({
				...approved,
				lease,
				completing: true,
			});
			const owned = leaseGuard(verification.id, claimedValue);
			if (cacheOnly) {
				if (inFlight.has(identifier)) return pending(true);
				inFlight.set(identifier, verification);
			} else {
				const claimed = await withCredentialStorage(() =>
					adapter.incrementOne<Verification>({
						model: "verification",
						where: [
							...leaseGuard(verification.id, verification.value),
							{ field: "expiresAt", operator: "gt", value: new Date() },
						],
						increment: {},
						set: { value: claimedValue },
					}),
				);
				if (claimed?.value !== claimedValue) {
					const current = await lookup();
					if (!isLive(current))
						invalidTransaction("invalid or expired transaction_id");
					if (current.value === verification.value) {
						throw new APIError("INTERNAL_SERVER_ERROR", {
							error: "server_error",
							error_description: "could not claim the deferred transaction",
						});
					}
					return pending(true);
				}
			}
			let completed = false;
			try {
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
						completed = await runWithTransaction(adapter, async () => {
							const txAdapter = await getCurrentAdapter(adapter);
							// Only the owner can freeze the lease. Once frozen, no poll can
							// take over while the internal adapter runs the delete hooks.
							const completing = await withCredentialStorage(() =>
								txAdapter.incrementOne<Verification>({
									model: "verification",
									where: [
										...owned,
										{ field: "expiresAt", operator: "gt", value: new Date() },
									],
									increment: {},
									set: { value: completingValue },
								}),
							);
							if (completing?.value !== completingValue) {
								const current = await lookup();
								if (!isLive(current))
									invalidTransaction("invalid or expired transaction_id");
								if (current.value === claimedValue) {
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
								consumed.value !== completingValue
							)
								invalidTransaction();
							await finalize();
							return true;
						});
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
				} else if (!completed) {
					await withCredentialStorage(() =>
						adapter.incrementOne({
							model: "verification",
							where: [
								{ field: "id", value: verification.id },
								{
									field: "value",
									operator: "in",
									value: [claimedValue, completingValue],
								},
							],
							increment: {},
							set: { value: approvedValue },
						}),
					);
				}
			}
		},
	);
}
