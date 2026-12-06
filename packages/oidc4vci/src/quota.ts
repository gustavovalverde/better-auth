import type { GenericEndpointContext } from "@better-auth/core";
import type { DBTransactionAdapter } from "@better-auth/core/db/adapter";
import { APIError, isAPIError } from "better-auth/api";
import { DEFAULT_MAX_VALID_CREDENTIALS_PER_USER } from "./constants";
import { throwOidc4vciCredentialError, withCredentialStorage } from "./error";
import { ISSUED_CREDENTIAL_MODEL, PROVISIONAL_STATUS } from "./status-list";
import type { Oidc4vciOptions } from "./types";

const QUOTA_RESERVATION_MS = 60_000;
const QUOTA_MODEL = "oidc4vciCredentialQuota";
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

	await withCredentialStorage(async () => {
		const find = () =>
			adapter.findOne({ model: QUOTA_MODEL, where: quotaWhere(scope) });
		if (await find()) return;
		try {
			await adapter.create({
				model: QUOTA_MODEL,
				data: { ...scope, revision: crypto.randomUUID() },
			});
		} catch (error) {
			// A concurrent issuer may have inserted the unique scope row.
			if (!(await find())) throw error;
		}
	});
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
			return await adapter.transaction(async (current) => {
				await lockCredentialQuota(current, scope);
				return operation(current);
			});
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
	const valid = await adapter.count({
		model: ISSUED_CREDENTIAL_MODEL,
		where: [
			...where,
			{ field: "status", value: 0 },
			{ field: "createdAt", operator: "gt", value: issuedSince },
		],
	});
	if (valid >= max) return "full";

	const reserved = await adapter.count({
		model: ISSUED_CREDENTIAL_MODEL,
		where: [
			...where,
			{ field: "status", value: PROVISIONAL_STATUS },
			{ field: "quotaReservationExpiresAt", operator: "gt", value: now },
		],
	});
	if (valid + reserved >= max) return "reserved";

	// Fence an expired owner before reusing its place, even if its clock lags.
	await adapter.deleteMany({
		model: ISSUED_CREDENTIAL_MODEL,
		where: [
			...where,
			{ field: "status", value: PROVISIONAL_STATUS },
			{ field: "quotaReservationExpiresAt", operator: "lte", value: now },
		],
	});
	return "available";
}

export function ownedCredentialReservation(id: string) {
	return [
		{ field: "id", value: id },
		{ field: "status", value: PROVISIONAL_STATUS },
	] as const;
}

export async function reserveCredentialQuota(
	ctx: GenericEndpointContext,
	options: Oidc4vciOptions,
	scope: CredentialQuotaScope,
	id: string,
) {
	return withCredentialQuotaTransaction(ctx, scope, async (adapter) => {
		const now = new Date();
		const available = await claimCredentialQuota(adapter, options, scope, now);
		if (available !== "available") return available;

		const expiresAt = new Date(now.getTime() + QUOTA_RESERVATION_MS);
		const updated = await adapter.updateMany({
			model: ISSUED_CREDENTIAL_MODEL,
			where: [...ownedCredentialReservation(id)],
			update: { quotaReservationExpiresAt: expiresAt },
		});
		if (updated !== 1)
			throw new Error("could not reserve the credential quota");
		return expiresAt;
	});
}
