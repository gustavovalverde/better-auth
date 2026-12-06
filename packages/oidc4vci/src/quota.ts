import type { GenericEndpointContext } from "@better-auth/core";
import {
	getCurrentAdapter,
	runWithTransaction,
} from "@better-auth/core/context";
import type {
	DBAdapter,
	DBTransactionAdapter,
} from "@better-auth/core/db/adapter";
import { createHash } from "@better-auth/utils/hash";
import { APIError, isAPIError } from "better-auth/api";
import { DEFAULT_MAX_VALID_CREDENTIALS_PER_USER } from "./constants";
import { throwOidc4vciCredentialError, withCredentialStorage } from "./error";
import {
	ISSUED_CREDENTIAL_MODEL,
	PREPARED_STATUS,
	PROVISIONAL_STATUS,
	UNCLAIMED_STATUS,
} from "./status-list";
import type { Oidc4vciOptions } from "./types";

const QUOTA_MODEL = "oidc4vciCredentialQuota";
const transactionChecks = new WeakMap<DBAdapter, Promise<boolean>>();
const QUOTA_EXCEEDED =
	"the user already holds the maximum number of valid credentials of this configuration";

type CredentialQuotaScope = {
	userId: string;
	credentialConfigurationId: string;
};

function quotaWhere(scope: CredentialQuotaScope) {
	return [
		{ field: "userId", value: scope.userId },
		{
			field: "credentialConfigurationId",
			value: scope.credentialConfigurationId,
		},
	];
}

async function quotaKey(scope: CredentialQuotaScope) {
	return {
		userId: scope.userId,
		// Keep the physical column so existing stores can switch keys without a migration.
		credentialConfigurationId: `sha256:${await createHash("SHA-256", "hex").digest(scope.credentialConfigurationId)}`,
	};
}

async function supportsQuotaRollback(adapter: DBAdapter, userId: string) {
	const probe = {
		userId,
		credentialConfigurationId: `probe:${crypto.randomUUID()}`,
	};
	const rollback = Symbol("credential quota rollback probe");
	let callback: Promise<never> | undefined;
	let rolledBack = false;
	let leaked = false;
	try {
		try {
			await adapter.transaction((current) => {
				callback = (async () => {
					await Promise.resolve();
					await current.create({
						model: QUOTA_MODEL,
						data: { ...probe, revision: crypto.randomUUID() },
					});
					await lockCredentialQuota(current, probe);
					throw rollback;
				})();
				// Some drivers return before the asynchronous callback settles.
				void callback.catch(() => {});
				return callback;
			});
		} catch (error) {
			if (error !== rollback) throw error;
			rolledBack = true;
		}
		await callback?.catch((error: unknown) => {
			if (error !== rollback) throw error;
		});
	} finally {
		await callback?.catch(() => {});
		const where = quotaWhere(probe);
		if (await adapter.findOne({ model: QUOTA_MODEL, where })) {
			leaked = true;
			await adapter.deleteMany({ model: QUOTA_MODEL, where });
		}
	}
	return rolledBack && !leaked;
}

export async function deleteUserCredentialQuotas(
	adapter: DBTransactionAdapter,
	userId: string,
) {
	await adapter.deleteMany({
		model: QUOTA_MODEL,
		where: [{ field: "userId", value: userId }],
	});
}

export function credentialLifetimeSeconds(options: Oidc4vciOptions) {
	return options.credentialExpiresInSeconds ?? 31536000;
}

export function denyCredentialQuota(): never {
	throwOidc4vciCredentialError("credential_request_denied", QUOTA_EXCEEDED);
}

export function isCredentialQuotaDenial(error: unknown) {
	return isAPIError(error) && error.body?.error_description === QUOTA_EXCEEDED;
}

export function credentialQuotaRetryError() {
	return new APIError(
		"SERVICE_UNAVAILABLE",
		{
			error: "server_error",
			error_description:
				"another credential issuance has reserved the available quota",
		},
		{ "Retry-After": "1", "Cache-Control": "no-store" },
	);
}

export async function ensureCredentialQuota(
	ctx: GenericEndpointContext,
	scope: CredentialQuotaScope,
) {
	const { adapter } = ctx.context;
	// The memory adapter merges concurrent transactions without locking writes.
	if (
		typeof adapter.options?.adapterConfig?.transaction !== "function" ||
		adapter.id === "memory"
	) {
		throw new APIError("INTERNAL_SERVER_ERROR", {
			error: "server_error",
			error_description:
				"credential quotas require an adapter with transactions that serialize writes to the same row",
		});
	}

	const key = await quotaKey(scope);
	const rollbackSupported = await withCredentialStorage(async () => {
		let check = transactionChecks.get(adapter);
		if (!check) {
			check = supportsQuotaRollback(adapter, scope.userId);
			transactionChecks.set(adapter, check);
		}
		try {
			return await check;
		} catch (error) {
			transactionChecks.delete(adapter);
			throw error;
		}
	});
	if (!rollbackSupported) {
		throw new APIError("INTERNAL_SERVER_ERROR", {
			error: "server_error",
			error_description:
				"credential quotas require an adapter that can rollback an asynchronous transaction callback",
		});
	}

	await withCredentialStorage(async () => {
		const find = () =>
			adapter.findOne({ model: QUOTA_MODEL, where: quotaWhere(key) });
		if (await find()) return;
		try {
			await adapter.create({
				model: QUOTA_MODEL,
				data: { ...key, revision: crypto.randomUUID() },
			});
		} catch (error) {
			// A concurrent issuer may have inserted the unique scope row.
			if (!(await find())) throw error;
		}
	});
	return key;
}

async function lockCredentialQuota(
	adapter: DBTransactionAdapter,
	scope: CredentialQuotaScope,
) {
	// Write before taking the occupancy snapshot, so concurrent transactions
	// wait or retry on the same row even if they use different credentials.
	const updated = await adapter.updateMany({
		model: QUOTA_MODEL,
		where: quotaWhere(scope),
		update: { revision: crypto.randomUUID() },
	});
	if (updated !== 1) throw new Error("could not lock the credential quota");
}

export async function withCredentialQuotaTransaction<T>(
	ctx: GenericEndpointContext,
	scope: CredentialQuotaScope,
	operation: (adapter: DBTransactionAdapter) => Promise<T>,
) {
	const { adapter } = ctx.context;
	for (let attempt = 0; ; attempt++) {
		try {
			return await runWithTransaction(
				adapter,
				async () => {
					const current = await getCurrentAdapter(adapter);
					if (current === adapter) {
						throw new APIError("INTERNAL_SERVER_ERROR", {
							error: "server_error",
							error_description:
								"credential issuance requires a shared database transaction",
						});
					}
					await lockCredentialQuota(current, scope);
					return operation(current);
				},
				{
					onAfterCommitHookError(error) {
						ctx.context.logger.error(
							"Credential publication after-commit hook failed",
							error,
						);
					},
				},
			);
		} catch (error) {
			// SQLite writers on separate connections can receive BUSY without waiting.
			if (
				attempt >= 5 ||
				!(error && typeof error === "object") ||
				!(
					("code" in error && error.code === "SQLITE_BUSY") ||
					("errcode" in error && error.errcode === 5)
				)
			)
				throw error;
			await new Promise((resolve) => setTimeout(resolve, 5 * (attempt + 1)));
		}
	}
}

export async function claimCredentialQuota(
	adapter: DBTransactionAdapter,
	options: Oidc4vciOptions,
	scope: CredentialQuotaScope,
	now: Date,
) {
	const max =
		options.maxValidCredentialsPerUser ??
		DEFAULT_MAX_VALID_CREDENTIALS_PER_USER;
	const issuedSince = new Date(
		now.getTime() - credentialLifetimeSeconds(options) * 1000,
	);
	const where = quotaWhere(scope);
	// Fence expired owners before counting. Publication may atomically move a
	// prepared row to valid, so reservations must be counted before valid rows.
	await adapter.deleteMany({
		model: ISSUED_CREDENTIAL_MODEL,
		where: [
			...where,
			{ field: "status", operator: "lt", value: 0 },
			{ field: "quotaReservationExpiresAt", operator: "lte", value: now },
		],
	});
	const reserved = await adapter.count({
		model: ISSUED_CREDENTIAL_MODEL,
		where: [
			...where,
			{
				field: "status",
				operator: "in",
				value: [PROVISIONAL_STATUS, PREPARED_STATUS],
			},
			{ field: "quotaReservationExpiresAt", operator: "gt", value: now },
		],
	});
	const valid = await adapter.count({
		model: ISSUED_CREDENTIAL_MODEL,
		where: [
			...where,
			{ field: "status", value: 0 },
			{ field: "createdAt", operator: "gt", value: issuedSince },
		],
	});
	if (valid >= max) return "full";
	return valid + reserved >= max ? "reserved" : "available";
}

export function liveCredentialReservation(
	id: string,
	status: number,
	now = new Date(),
) {
	return [
		{ field: "id", value: id },
		{ field: "status", value: status },
		{ field: "quotaReservationExpiresAt", operator: "gt", value: now },
	] as const;
}

export async function reserveCredentialQuota(
	ctx: GenericEndpointContext,
	options: Oidc4vciOptions,
	scope: CredentialQuotaScope,
	key: CredentialQuotaScope,
	id: string,
) {
	return withCredentialQuotaTransaction(ctx, key, async (adapter) => {
		const now = new Date();
		const available = await claimCredentialQuota(adapter, options, scope, now);
		if (available !== "available") return available;

		const updated = await adapter.updateMany({
			model: ISSUED_CREDENTIAL_MODEL,
			where: [...liveCredentialReservation(id, UNCLAIMED_STATUS, now)],
			update: { status: PROVISIONAL_STATUS },
		});
		return updated === 1 ? "available" : "expired";
	});
}
