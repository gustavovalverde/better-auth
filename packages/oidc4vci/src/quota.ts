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
const transactionChecks = new WeakMap<
	DBAdapter,
	{ transaction: DBAdapter["transaction"]; result: Promise<boolean> }
>();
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
	const probe = { userId, credentialConfigurationId: "probe:rollback" };
	const where = quotaWhere(probe);
	const rollback = Symbol("credential quota rollback probe");
	// A missing row is inconclusive, since another process may be probing too.
	for (let attempt = 0; attempt < 3; attempt++) {
		const baseline = crypto.randomUUID();
		const changed = crypto.randomUUID();
		const baselineWhere = [...where, { field: "revision", value: baseline }];
		await adapter.deleteMany({
			model: QUOTA_MODEL,
			where: [
				{
					field: "credentialConfigurationId",
					value: probe.credentialConfigurationId,
				},
			],
		});
		let callback: Promise<never> | undefined;
		let rolledBack = false;
		try {
			try {
				await adapter.create({
					model: QUOTA_MODEL,
					data: { ...probe, revision: baseline },
				});
			} catch (error) {
				if (await adapter.findOne({ model: QUOTA_MODEL, where })) continue;
				throw error;
			}
			try {
				await adapter.transaction((current) => {
					callback = (async () => {
						await Promise.resolve();
						const updated = await current.updateMany({
							model: QUOTA_MODEL,
							where: baselineWhere,
							update: { revision: changed },
						});
						if (updated !== 1) throw rollback;
						rolledBack = true;
						throw rollback;
					})();
					void callback.catch(() => {});
					return callback;
				});
				return false;
			} catch (error) {
				if (error !== rollback) throw error;
			}
			const stored = await adapter.findOne<{ revision: string }>({
				model: QUOTA_MODEL,
				where,
			});
			if (stored?.revision === changed) return false;
			if (rolledBack && stored?.revision === baseline) return true;
		} finally {
			await callback?.catch(() => {});
			await adapter.deleteMany({
				model: QUOTA_MODEL,
				where: [
					...where,
					{ field: "revision", operator: "in", value: [baseline, changed] },
				],
			});
		}
	}
	throw new Error("could not complete the credential rollback probe");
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

const TRANSACTION_REQUIREMENT =
	"OIDC4VCI approvals and credential quotas require a database adapter that can roll back asynchronous transactions and serialize concurrent writes to the same row";

export function assertCredentialTransactionAdapter(adapter: DBAdapter) {
	// The memory adapter merges concurrent transactions without locking writes.
	if (
		typeof adapter.options?.adapterConfig?.transaction !== "function" ||
		adapter.id === "memory"
	)
		throw new Error(TRANSACTION_REQUIREMENT);
}

export async function requireCredentialTransactions(
	ctx: GenericEndpointContext,
	userId: string,
) {
	const { adapter } = ctx.context;
	assertCredentialTransactionAdapter(adapter);

	const rollbackSupported = await withCredentialStorage(async () => {
		let check = transactionChecks.get(adapter);
		if (!check || check.transaction !== adapter.transaction) {
			check = {
				transaction: adapter.transaction,
				result: retrySQLiteBusy(() => supportsQuotaRollback(adapter, userId)),
			};
			transactionChecks.set(adapter, check);
		}
		try {
			return await check.result;
		} catch (error) {
			transactionChecks.delete(adapter);
			throw error;
		}
	});
	if (!rollbackSupported) {
		throw new APIError("INTERNAL_SERVER_ERROR", {
			error: "server_error",
			error_description: TRANSACTION_REQUIREMENT,
		});
	}
}

export async function ensureCredentialQuota(
	ctx: GenericEndpointContext,
	scope: CredentialQuotaScope,
) {
	const { adapter } = ctx.context;
	await requireCredentialTransactions(ctx, scope.userId);
	const key = await quotaKey(scope);
	await withCredentialStorage(() =>
		retrySQLiteBusy(async () => {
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
		}),
	);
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

export async function retrySQLiteBusy<T>(operation: () => Promise<T>) {
	for (let attempt = 0; ; attempt++) {
		try {
			return await operation();
		} catch (error) {
			// SQLite writers on separate connections can receive BUSY without waiting.
			if (
				attempt >= 5 ||
				!(error && typeof error === "object") ||
				!(
					("code" in error &&
						typeof error.code === "string" &&
						(error.code === "SQLITE_BUSY" ||
							error.code.startsWith("SQLITE_BUSY_"))) ||
					("errcode" in error &&
						typeof error.errcode === "number" &&
						(error.errcode & 0xff) === 5)
				)
			)
				throw error;
			await new Promise((resolve) => setTimeout(resolve, 5 * (attempt + 1)));
		}
	}
}

export async function withCredentialTransaction<T>(
	ctx: GenericEndpointContext,
	operation: (adapter: DBTransactionAdapter) => Promise<T>,
) {
	const { adapter } = ctx.context;
	return retrySQLiteBusy(() =>
		runWithTransaction(
			adapter,
			async () => {
				const current = await getCurrentAdapter(adapter);
				if (current === adapter) {
					throw new APIError("INTERNAL_SERVER_ERROR", {
						error: "server_error",
						error_description: TRANSACTION_REQUIREMENT,
					});
				}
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
		),
	);
}

export function withCredentialQuotaTransaction<T>(
	ctx: GenericEndpointContext,
	scope: CredentialQuotaScope,
	operation: (adapter: DBTransactionAdapter) => Promise<T>,
) {
	return withCredentialTransaction(ctx, async (adapter) => {
		await lockCredentialQuota(adapter, scope);
		return operation(adapter);
	});
}

type StoredCredentialValidity = {
	id: string;
	createdAt: Date;
	signedNotBefore?: Date | null;
	signedExpiresAt?: Date | null;
};

export function storedCredentialExpiry(
	row: Omit<StoredCredentialValidity, "id">,
	options: Oidc4vciOptions,
) {
	return (
		row.signedExpiresAt ??
		new Date(
			row.createdAt.getTime() + credentialLifetimeSeconds(options) * 1000,
		)
	);
}

/** Returns the fewest free places at any instant in the validity interval. */
export async function remainingCredentialQuota(
	adapter: DBTransactionAdapter,
	options: Oidc4vciOptions,
	scope: CredentialQuotaScope,
	from: Date,
	until?: Date,
) {
	const max =
		options.maxValidCredentialsPerUser ??
		DEFAULT_MAX_VALID_CREDENTIALS_PER_USER;
	const where = [...quotaWhere(scope), { field: "status", value: 0 }];
	const signed = [
		...where,
		{ field: "signedExpiresAt", operator: "gt" as const, value: from },
	];
	const legacy = [
		...where,
		{ field: "signedExpiresAt", value: null },
		{
			field: "createdAt",
			operator: "gt" as const,
			value: new Date(
				from.getTime() - credentialLifetimeSeconds(options) * 1000,
			),
		},
	];
	const start = from.getTime();
	const end = until?.getTime() ?? start + 1;
	const events: { at: number; delta: number }[] = [];
	const limit = 250;
	for (const predicate of [signed, legacy]) {
		let cursor: string | undefined;
		for (;;) {
			const rows = await adapter.findMany<StoredCredentialValidity>({
				model: ISSUED_CREDENTIAL_MODEL,
				where:
					cursor === undefined
						? predicate
						: [...predicate, { field: "id", operator: "gt", value: cursor }],
				sortBy: { field: "id", direction: "asc" },
				limit,
			});
			for (const row of rows) {
				const begins = Math.max(start, row.signedNotBefore?.getTime() ?? start);
				const expires = Math.min(
					end,
					storedCredentialExpiry(row, options).getTime(),
				);
				if (begins < expires) {
					events.push({ at: begins, delta: 1 }, { at: expires, delta: -1 });
				}
			}
			if (rows.length < limit) break;
			cursor = rows.at(-1)!.id;
		}
	}
	// A slot that ends at a timestamp is free for one that starts at that timestamp.
	events.sort((a, b) => a.at - b.at || a.delta - b.delta);
	let peak = 0;
	let occupied = 0;
	for (const { delta } of events) {
		occupied += delta;
		peak = Math.max(peak, occupied);
	}
	return Math.max(0, max - peak);
}

export async function claimCredentialQuota(
	adapter: DBTransactionAdapter,
	options: Oidc4vciOptions,
	scope: CredentialQuotaScope,
	validAt: Date,
	now: Date,
	until?: Date,
) {
	const where = quotaWhere(scope);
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
	const remaining = await remainingCredentialQuota(
		adapter,
		options,
		scope,
		validAt,
		until,
	);
	if (!remaining) return "full";
	return reserved >= remaining ? "reserved" : "available";
}

export function liveCredentialReservation(
	id: string,
	status: number,
	now: Date,
) {
	return [
		{ field: "id", value: id },
		{ field: "status", value: status },
		{ field: "quotaReservationExpiresAt", operator: "gt", value: now },
	] as const;
}

export async function reserveCredentialQuota(
	adapter: DBTransactionAdapter,
	options: Oidc4vciOptions,
	scope: CredentialQuotaScope,
	id: string,
	validAt: Date,
	now: Date,
) {
	const available = await claimCredentialQuota(
		adapter,
		options,
		scope,
		validAt,
		now,
	);
	if (available !== "available") return available;
	const updated = await adapter.updateMany({
		model: ISSUED_CREDENTIAL_MODEL,
		where: [...liveCredentialReservation(id, UNCLAIMED_STATUS, now)],
		update: { status: PROVISIONAL_STATUS },
	});
	return updated === 1 ? "available" : "expired";
}
