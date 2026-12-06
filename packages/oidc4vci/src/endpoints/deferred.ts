import type { GenericEndpointContext } from "@better-auth/core";
import { runWithTransaction } from "@better-auth/core/context";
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

const rollbackConsume = Symbol("deferred consume exceeded credential expiry");

async function consumeDeferredTransaction(
	ctx: GenericEndpointContext,
	identifier: string,
	isFresh: () => boolean,
): Promise<boolean> {
	const { adapter, internalAdapter, options, secondaryStorage } = ctx.context;
	const cacheOnly = options.verification?.storeInDatabase
		? undefined
		: secondaryStorage;
	const canRollBack =
		!cacheOnly &&
		typeof adapter.options?.adapterConfig.transaction === "function";
	return withCredentialStorage(async () => {
		const consume = async () => {
			if (!isFresh()) return undefined;
			const consumed =
				await internalAdapter.consumeVerificationValue(identifier);
			if (consumed && canRollBack && !isFresh()) throw rollbackConsume;
			return consumed;
		};
		let consumed: Verification | null | undefined;
		try {
			consumed = canRollBack
				? await runWithTransaction(adapter, consume)
				: await consume();
		} catch (error) {
			if (error === rollbackConsume) return false;
			throw error;
		}
		if (consumed === undefined) return false;
		if (consumed === null) {
			const remaining = await internalAdapter.findVerificationValue(identifier);
			if (remaining && remaining.expiresAt > new Date()) {
				throw new Error("could not consume the deferred transaction");
			}
			return false;
		}
		if (isFresh()) return true;

		// A slow commit can cross the deadline even after the in-transaction
		// check. Put back the exact approved record without rerunning create
		// hooks or hashing its stored identifier again.
		const remaining = consumed.expiresAt.getTime() - Date.now();
		if (remaining > 0) {
			if (cacheOnly) {
				await cacheOnly.set(
					`verification:${consumed.identifier}`,
					JSON.stringify(consumed),
					Math.ceil(remaining / 1000),
				);
			} else {
				const restored = await adapter.create({
					model: "verification",
					data: consumed,
					forceAllowId: true,
				});
				if (!restored)
					throw new Error("could not restore the deferred transaction");
			}
		}
		return false;
	});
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
			const verification =
				inFlight.get(identifier) ??
				(await withCredentialStorage(() =>
					ctx.context.internalAdapter.findVerificationValue(identifier),
				)) ??
				inFlight.get(identifier);
			if (!verification?.expiresAt || verification.expiresAt <= new Date()) {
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

			if (inFlight.has(identifier)) return pending(true);
			if (
				typeof options.deferredIssuance?.isReady === "function" &&
				!(await options.deferredIssuance.isReady({
					credentialConfigurationId: cfg.id,
					userId,
					clientId,
				}))
			) {
				return pending(false);
			}

			if (inFlight.has(identifier)) return pending(true);
			inFlight.set(identifier, verification);
			try {
				const user = await withCredentialStorage(() =>
					ctx.context.internalAdapter.findUserById(userId),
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
					completeIssuance: (isFresh) =>
						consumeDeferredTransaction(ctx, identifier, isFresh),
				});
				return credential === null
					? pending(true)
					: ctx.json({ credentials: [{ credential }] });
			} finally {
				inFlight.delete(identifier);
			}
		},
	);
}
