import type { GenericEndpointContext } from "@better-auth/core";
import { getCurrentAdapter } from "@better-auth/core/context";
import type { DBTransactionAdapter } from "@better-auth/core/db/adapter";
import type {
	OAuthProviderApi,
	StoreTokenType,
} from "@better-auth/oauth-provider";
import { getOAuthProviderApi } from "@better-auth/oauth-provider";
import { createHash } from "@better-auth/utils/hash";
import { APIError } from "better-auth/api";
import type { Verification } from "better-auth/types";
import { withCredentialStorage } from "../error";

/**
 * The oauth-provider capability surface for this request. Issuer state (offer
 * codes, `c_nonce`, credential identifiers, transaction ids) is keyed by the
 * provider's own token hash so it follows the provider's `storeTokens` policy.
 */
export function getProviderApi(ctx: GenericEndpointContext): OAuthProviderApi {
	const provider = ctx.context.getPlugin("oauth-provider");
	if (!provider) {
		throw new APIError("INTERNAL_SERVER_ERROR", {
			error: "server_error",
			error_description: "oidc4vci requires the oauth-provider plugin",
		});
	}
	return getOAuthProviderApi(ctx, provider.options);
}

export async function hashIssuerToken(
	ctx: GenericEndpointContext,
	token: string,
	type: StoreTokenType,
) {
	return getProviderApi(ctx).hashToken(token, type);
}

const LEASE_MODEL = "oidc4vciDeferredLease";

export type IssuanceApproval = {
	identifier: string;
	record: Verification;
	reject: () => never;
};

function cacheOnly(ctx: GenericEndpointContext) {
	const { secondaryStorage, options } = ctx.context;
	return !!secondaryStorage && !options.verification?.storeInDatabase;
}

async function receiptWhere(identifier: string) {
	const digest = await createHash("SHA-256", "hex").digest(identifier);
	return [{ field: "verificationId", value: `published:${digest}` }];
}

export async function findIssuanceApproval(
	ctx: GenericEndpointContext,
	identifier: string,
) {
	return withCredentialStorage(async () => {
		const { adapter, internalAdapter, options, secondaryStorage } = ctx.context;
		if (
			cacheOnly(ctx) &&
			(await adapter.findOne({
				model: LEASE_MODEL,
				where: [
					...(await receiptWhere(identifier)),
					{ field: "expiresAt", operator: "gt", value: new Date() },
				],
			}))
		) {
			return null;
		}
		const record = await internalAdapter.findVerificationValue(identifier);
		if (!record || !secondaryStorage || !options.verification?.storeInDatabase)
			return record;
		// The cache can still contain a verification deleted from the database.
		const current = await getCurrentAdapter(adapter);
		const [stored] = await current.findMany<Verification>({
			model: "verification",
			where: [{ field: "identifier", value: record.identifier }],
			sortBy: { field: "createdAt", direction: "desc" },
			limit: 1,
		});
		return stored ?? null;
	});
}

function matchesApproval(
	record: Verification | null,
	approval: IssuanceApproval,
) {
	return (
		record?.id === approval.record.id &&
		record.value === approval.record.value &&
		new Date(record.expiresAt).getTime() > Date.now()
	);
}

/** Consumes database approvals or records cache approval use in the publication transaction. */
export async function commitIssuanceApprovals(
	ctx: GenericEndpointContext,
	tx: DBTransactionAdapter,
	approvals: IssuanceApproval[],
) {
	const consumed: Verification[] = [];
	const useReceipts = cacheOnly(ctx);
	if (useReceipts && approvals.length) {
		await tx.deleteMany({
			model: LEASE_MODEL,
			where: [{ field: "expiresAt", operator: "lte", value: new Date() }],
		});
	}
	for (const approval of approvals) {
		if (useReceipts) {
			const where = await receiptWhere(approval.identifier);
			if (await tx.findOne({ model: LEASE_MODEL, where })) approval.reject();
			const current = await ctx.context.internalAdapter.findVerificationValue(
				approval.identifier,
			);
			if (!matchesApproval(current, approval)) approval.reject();
			const expiresAt = new Date(approval.record.expiresAt);
			await tx.create({
				model: LEASE_MODEL,
				data: {
					verificationId: where[0]!.value,
					owner: crypto.randomUUID(),
					takeoverAt: expiresAt,
					expiresAt,
				},
			});
		} else {
			const { internalAdapter } = ctx.context;
			const record = await withCredentialStorage(() =>
				internalAdapter.consumeVerificationValue(approval.identifier),
			);
			if (!record) {
				if (
					!matchesApproval(
						await findIssuanceApproval(ctx, approval.identifier),
						approval,
					)
				)
					approval.reject();
				throw new APIError("INTERNAL_SERVER_ERROR", {
					error: "server_error",
					error_description: "could not consume the credential approval",
				});
			}
			if (!matchesApproval(record, approval)) approval.reject();
			consumed.push(record);
		}
	}
	return consumed;
}

export async function evictPublishedCacheApprovals(
	ctx: GenericEndpointContext,
	approvals: IssuanceApproval[],
) {
	if (!cacheOnly(ctx)) return;
	for (const approval of approvals) {
		try {
			await ctx.context.internalAdapter.consumeVerificationValue(
				approval.identifier,
			);
		} catch (error) {
			ctx.context.logger.error(
				"Could not evict a published credential approval",
				error,
			);
		}
	}
}

export async function restorePublicationApprovals(
	ctx: GenericEndpointContext,
	tx: DBTransactionAdapter,
	approvals: IssuanceApproval[],
	consumed: Verification[],
) {
	if (cacheOnly(ctx)) {
		for (const { identifier } of approvals) {
			await tx.deleteMany({
				model: LEASE_MODEL,
				where: await receiptWhere(identifier),
			});
		}
	} else {
		for (const record of consumed) {
			if (record.expiresAt.getTime() <= Date.now()) continue;
			await tx.create({
				model: "verification",
				data: record,
				forceAllowId: true,
			});
		}
	}
}
