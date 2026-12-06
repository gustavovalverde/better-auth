import {
	APIError,
	createAuthEndpoint,
	sensitiveSessionMiddleware,
} from "better-auth/api";
import * as z from "zod";
import { readCredentialClock } from "../clock";
import { withCredentialStorage } from "../error";
import {
	claimCredentialQuota,
	credentialQuotaRetryError,
	denyCredentialQuota,
	ensureCredentialQuota,
	storedCredentialExpiry,
	withCredentialQuotaTransaction,
	withCredentialTransaction,
} from "../quota";
import { buildStatusListJwt, ISSUED_CREDENTIAL_MODEL } from "../status-list";
import type { Oidc4vciOptions } from "../types";
import { resolveStatusListOptions } from "../utils/resolvers";

const statusListQuerySchema = z.object({
	list_id: z.string().optional(),
});

const credentialStatusBodySchema = z.object({
	credential_id: z.string(),
	status: z.number().int().min(0).max(255).optional(),
});

export function createStatusListEndpoint(options: Oidc4vciOptions) {
	return createAuthEndpoint(
		"/oidc4vci/status-list",
		{
			method: "GET",
			query: statusListQuerySchema,
		},
		async (ctx) => {
			const statusListOptions = resolveStatusListOptions(options);
			const listId = ctx.query?.list_id ?? statusListOptions.listId;
			const jwt = await buildStatusListJwt(ctx, options, listId);
			return new Response(jwt, {
				status: 200,
				headers: {
					"content-type": "application/statuslist+jwt",
					"cache-control": `public, max-age=${statusListOptions.ttlSeconds}`,
				},
			});
		},
	);
}

/**
 * Changes the status of an issued credential. By default a holder may revoke
 * their own credentials; restoring one, or changing another user's, requires
 * `authorizeCredentialStatusUpdate`.
 */
export function createUpdateCredentialStatusEndpoint(options: Oidc4vciOptions) {
	return createAuthEndpoint(
		"/oidc4vci/credential/status",
		{
			method: "POST",
			use: [sensitiveSessionMiddleware],
			body: credentialStatusBodySchema,
		},
		async (ctx) => {
			const session = ctx.context.session;
			const credentialId = ctx.body.credential_id;
			const nextStatus = ctx.body.status ?? 1;
			const bits = resolveStatusListOptions(options).bits;
			if (nextStatus >= 2 ** bits) {
				throw new APIError("BAD_REQUEST", {
					message: `status must fit in ${bits} bit(s)`,
				});
			}

			const where = [
				{ field: "id", value: credentialId },
				{ field: "status", operator: "gte" as const, value: 0 },
			];
			type Adapter = typeof ctx.context.adapter;
			const findCredential = (adapter: Pick<Adapter, "findOne">) =>
				adapter.findOne<{
					id: string;
					userId: string;
					credentialConfigurationId: string;
					createdAt: Date;
					signedNotBefore?: Date | null;
					signedExpiresAt?: Date | null;
					status: number;
				}>({ model: ISSUED_CREDENTIAL_MODEL, where });
			const credential = await findCredential(ctx.context.adapter);
			if (!credential) {
				throw new APIError("NOT_FOUND");
			}

			const authorized = options.authorizeCredentialStatusUpdate
				? await options.authorizeCredentialStatusUpdate({
						session,
						credential,
						status: nextStatus,
						ctx,
					})
				: credential.userId === session.user.id && nextStatus !== 0;
			if (!authorized) {
				// Another user's credential looks unknown.
				throw new APIError(
					credential.userId === session.user.id ? "FORBIDDEN" : "NOT_FOUND",
				);
			}

			const update = (adapter: Pick<Adapter, "update">, now: Date) =>
				adapter.update({
					model: ISSUED_CREDENTIAL_MODEL,
					where,
					update: {
						status: nextStatus,
						revokedAt: nextStatus === 0 ? null : now,
					},
				});
			const needsQuota = await withCredentialStorage(() =>
				withCredentialTransaction(ctx, async (adapter) => {
					const now = new Date(
						(await readCredentialClock(options, adapter)).now,
					);
					if (
						nextStatus === 0 &&
						storedCredentialExpiry(credential, options) > now
					)
						return true;
					await update(adapter, now);
					return false;
				}),
			);
			if (needsQuota) {
				const scope = {
					userId: credential.userId,
					credentialConfigurationId: credential.credentialConfigurationId,
				};
				const key = await ensureCredentialQuota(ctx, scope);
				const result = await withCredentialStorage(() =>
					withCredentialQuotaTransaction(ctx, key, async (adapter) => {
						const now = new Date(
							(await readCredentialClock(options, adapter)).now,
						);
						const current = await findCredential(adapter);
						if (!current) return "missing";
						const expires = storedCredentialExpiry(current, options);
						const begins = new Date(
							Math.max(
								now.getTime(),
								current.signedNotBefore?.getTime() ?? now.getTime(),
							),
						);
						if (current.status !== 0 && begins < expires) {
							const availability = await claimCredentialQuota(
								adapter,
								options,
								scope,
								begins,
								now,
								expires,
							);
							if (availability !== "available") return availability;
						}
						await update(adapter, now);
						return "updated";
					}),
				);
				if (result === "missing") throw new APIError("NOT_FOUND");
				if (result === "full") denyCredentialQuota();
				if (result === "reserved") throw credentialQuotaRetryError();
			}

			return ctx.json({
				credential_id: credentialId,
				status: nextStatus,
			});
		},
	);
}
