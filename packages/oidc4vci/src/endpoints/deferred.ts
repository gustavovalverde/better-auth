import type { DBTransactionAdapter } from "@better-auth/core/db/adapter";
import { APIError, createAuthEndpoint } from "better-auth/api";
import type { JWK } from "jose";
import * as z from "zod";
import type { ApprovalRecord } from "../approval";
import {
	APPROVAL_MODEL,
	findIssuanceApproval,
	isLiveApproval,
	parseApproval,
} from "../approval";
import { readCredentialClock } from "../clock";
import { VERIFICATION_TYPES } from "../constants";
import { throwOidc4vciCredentialError, withCredentialStorage } from "../error";
import { issueCredential, quotaPending } from "../issuance";
import {
	ensureCredentialQuota,
	withCredentialQuotaTransaction,
	withCredentialTransaction,
} from "../quota";
import type { Oidc4vciOptions, RequestedClaim } from "../types";
import { authorizeCredentialGrant } from "../utils/credential-request";
import { requireCredentialAccessToken } from "../utils/proof";
import { resolveDeferredEndpoint } from "../utils/resolvers";
import { hashIssuerToken } from "../utils/token";
import { buildIssuerMetadataResult, getOpenid4vciIssuer } from "./metadata";

const LEASE_MS = 60_000;
type DeferredValue = {
	type: string;
	grantReference: string;
	credentialConfigurationId: string;
	requestedClaims: RequestedClaim[];
	credentialIdentifier?: string;
	jwk: JWK;
	extraCnf?: Record<string, unknown>;
};

function invalidTransaction(description = "invalid transaction_id"): never {
	throwOidc4vciCredentialError("invalid_transaction_id", description);
}

function leaseTakeoverAt(now: Date, expiresAt: Date) {
	const sampled = now.getTime();
	// Leave time to take over even if the remaining approval is shorter than a lease.
	return (
		sampled +
		Math.min(LEASE_MS, Math.floor((expiresAt.getTime() - sampled) / 2))
	);
}

/**
 * Deferred Credential Endpoint (OID4VCI 1.0 §9). A transaction that is not
 * ready yet answers 202 with `interval`; a ready one issues the credential
 * and invalidates the `transaction_id`.
 */
export function createDeferredCredentialEndpoint(options: Oidc4vciOptions) {
	return createAuthEndpoint(
		"/oidc4vci/credential/deferred",
		{
			method: "POST",
			requireRequest: true,
			body: z.unknown(),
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
			const parsed = z.record(z.string(), z.unknown()).safeParse(ctx.body);
			if (!parsed.success) {
				throwOidc4vciCredentialError(
					"invalid_credential_request",
					"request body must be an object",
				);
			}
			const requestBody = parsed.data;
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
			const { adapter, internalAdapter } = ctx.context;
			const lookup = (current: DBTransactionAdapter) =>
				findIssuanceApproval(current, identifier);
			const record = await withCredentialStorage(() => lookup(adapter));
			const value = parseApproval<DeferredValue>(record);
			if (
				!record ||
				value?.type !== VERIFICATION_TYPES.DEFERRED_CREDENTIAL ||
				!value.jwk ||
				!value.grantReference ||
				!Array.isArray(value.requestedClaims)
			) {
				invalidTransaction();
			}
			const grant = await authorizeCredentialGrant(
				ctx,
				options,
				tokenPayload as Record<string, unknown>,
				userId,
				clientId,
				value.credentialIdentifier
					? { identifier: value.credentialIdentifier }
					: { configurationId: value.credentialConfigurationId },
				invalidTransaction,
			);
			if (
				grant.reference !== value.grantReference ||
				grant.cfg.id !== value.credentialConfigurationId
			)
				invalidTransaction();
			const { cfg, approval } = grant;

			const key = await ensureCredentialQuota(ctx, {
				userId,
				credentialConfigurationId: cfg.id,
			});
			const owner = crypto.randomUUID();
			const row = [{ field: "id", value: record.id }];
			const owned = [...row, { field: "leaseOwner", value: owner }];
			const pending = (retry: boolean) => {
				ctx.setStatus(202);
				return ctx.json({
					transaction_id: transactionId,
					interval:
						options.deferredIssuance?.intervalSeconds ?? (retry ? 1 : 3600),
					...(retry ? { error: "issuance_pending" } : {}),
				});
			};

			const decide = <T>(
				decision: (
					current: DBTransactionAdapter,
					now: Date,
					currentRecord: ApprovalRecord,
				) => Promise<T>,
			) =>
				withCredentialStorage(() =>
					withCredentialQuotaTransaction(ctx, key, async (current) => {
						const now = new Date(
							(await readCredentialClock(options, current)).now,
						);
						const currentRecord = await lookup(current);
						if (
							!isLiveApproval(currentRecord, now) ||
							currentRecord.id !== record.id ||
							currentRecord.value !== record.value
						)
							invalidTransaction("invalid or expired transaction_id");
						if (approval) {
							const origin = await current.findOne<ApprovalRecord>({
								model: APPROVAL_MODEL,
								where: [{ field: "id", value: approval.record.id }],
							});
							if (
								!isLiveApproval(origin, now) ||
								origin.value !== approval.record.value
							)
								invalidTransaction("invalid or expired credential identifier");
						}
						return decision(current, now, currentRecord);
					}),
				);
			const hasActiveLease = (record: ApprovalRecord, now: Date) =>
				!!record.leaseTakeoverAt && record.leaseTakeoverAt > now;
			if (
				await decide(async (_, now, current) => hasActiveLease(current, now))
			) {
				return pending(true);
			}

			const ready = await options.deferredIssuance.isReady?.({
				credentialConfigurationId: cfg.id,
				userId,
				clientId,
			});
			if (ready === false) {
				await decide(async () => {});
				return pending(false);
			}
			const claimed = await decide(async (adapter, now, current) => {
				if (hasActiveLease(current, now)) return false;
				const lease = await adapter.incrementOne<ApprovalRecord>({
					model: APPROVAL_MODEL,
					where: row,
					increment: {},
					set: {
						leaseOwner: owner,
						leaseTakeoverAt: new Date(leaseTakeoverAt(now, record.expiresAt)),
					},
				});
				if (lease?.leaseOwner !== owner)
					throw new Error("could not claim the deferred transaction");
				return true;
			});
			if (!claimed) return pending(true);

			let completed = false;
			try {
				const user = await withCredentialStorage(() =>
					internalAdapter.findUserById(userId),
				);
				if (!user)
					throw new APIError("BAD_REQUEST", { message: "user not found" });
				const credential = await issueCredential(ctx, options, {
					cfg,
					user,
					binding: { jwk: value.jwk, extraCnf: value.extraCnf },
					requestedClaims: value.requestedClaims,
					grantReference: grant.reference,
					credentialIdentifier: value.credentialIdentifier,
					prepareCompletion: async (current, now, publishBy) => {
						if (!isLiveApproval(record, now))
							invalidTransaction("invalid or expired transaction_id");
						const renewed = await current.incrementOne<ApprovalRecord>({
							model: APPROVAL_MODEL,
							where: [
								...owned,
								{ field: "expiresAt", operator: "gt", value: now },
							],
							increment: {},
							set: {
								leaseTakeoverAt: new Date(
									Math.min(
										leaseTakeoverAt(now, record.expiresAt),
										publishBy.getTime(),
									),
								),
							},
						});
						if (renewed?.leaseOwner === owner) return true;
						const lease = await current.findOne({
							model: APPROVAL_MODEL,
							where: owned,
						});
						if (lease)
							throw new Error("could not complete the deferred transaction");
						return false;
					},
					canPublish: async (current) =>
						!!(await current.findOne({ model: APPROVAL_MODEL, where: owned })),
					approvals: [
						{ record, reject: invalidTransaction },
						...(approval ? [approval] : []),
					],
				});
				if (credential !== null && credential !== quotaPending) {
					completed = true;
					return ctx.json({ credentials: [{ credential }] });
				}
				await decide(async () => {});
				return pending(true);
			} finally {
				if (!completed) {
					try {
						await withCredentialTransaction(ctx, (current) =>
							current.updateMany({
								model: APPROVAL_MODEL,
								where: owned,
								update: { leaseOwner: null, leaseTakeoverAt: null },
							}),
						);
					} catch (error) {
						ctx.context.logger.error(
							"Could not release the deferred credential lease",
							error,
						);
					}
				}
			}
		},
	);
}
