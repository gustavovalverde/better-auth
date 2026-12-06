import type { DBTransactionAdapter } from "@better-auth/core/db/adapter";
import { createHash } from "@better-auth/utils/hash";
import { APIError } from "better-auth/api";
import type { RequestedClaim } from "./types";

export const APPROVAL_MODEL = "oidc4vciApproval";

export type ApprovalRecord = {
	id: string;
	identifier: string;
	value: string;
	expiresAt: Date;
	leaseOwner?: string | null;
	leaseTakeoverAt?: Date | null;
};

export type CredentialApprovalValue = {
	type: "oidc4vci_credential_identifier";
	userId: string;
	clientId: string;
	credentialConfigurationId: string;
	requestedClaims: RequestedClaim[];
	tokenHash: string;
	issuerState?: string;
};

export type IssuanceApproval = {
	record: ApprovalRecord;
	reject: () => never;
};

function approvalKey(identifier: string) {
	return createHash("SHA-256", "hex").digest(identifier);
}

export async function findIssuanceApproval(
	adapter: DBTransactionAdapter,
	identifier: string,
) {
	return adapter.findOne<ApprovalRecord>({
		model: APPROVAL_MODEL,
		where: [{ field: "identifier", value: await approvalKey(identifier) }],
	});
}

export async function createIssuanceApproval(
	adapter: DBTransactionAdapter,
	identifier: string,
	value: object,
	expiresAt: Date,
) {
	const created = await adapter.create<{
		identifier: string;
		value: string;
		expiresAt: Date;
	}>({
		model: APPROVAL_MODEL,
		data: {
			identifier: await approvalKey(identifier),
			value: JSON.stringify(value),
			expiresAt,
		},
	});
	if (!created) throw new Error("could not store the issuance approval");
}

export function parseApproval<T>(record: ApprovalRecord | null) {
	try {
		return record ? (JSON.parse(record.value) as T) : null;
	} catch {
		return null;
	}
}

export function isLiveApproval(
	record: ApprovalRecord | null | undefined,
	now: Date,
): record is ApprovalRecord {
	return !!record && record.expiresAt > now;
}

export async function commitIssuanceApprovals(
	tx: DBTransactionAdapter,
	approvals: IssuanceApproval[],
	now: Date,
) {
	for (const { record, reject } of approvals) {
		const where = [{ field: "id", value: record.id }];
		const consumed = await tx.consumeOne<ApprovalRecord>({
			model: APPROVAL_MODEL,
			where: [...where, { field: "expiresAt", operator: "gt", value: now }],
		});
		if (!consumed) {
			const current = await tx.findOne<ApprovalRecord>({
				model: APPROVAL_MODEL,
				where,
			});
			if (!isLiveApproval(current, now) || current.value !== record.value)
				reject();
			throw new APIError("INTERNAL_SERVER_ERROR", {
				error: "server_error",
				error_description: "could not consume the credential approval",
			});
		}
		if (consumed.value !== record.value) reject();
	}
}

export async function restorePublicationApprovals(
	tx: DBTransactionAdapter,
	approvals: IssuanceApproval[],
) {
	// Preserve the original deadline. A later consume still checks it in a transaction.
	for (const { record } of approvals) {
		await tx.create({
			model: APPROVAL_MODEL,
			data: { ...record, leaseOwner: null, leaseTakeoverAt: null },
			forceAllowId: true,
		});
	}
}
