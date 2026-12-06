import { getCurrentAdapter } from "@better-auth/core/context";
import { expect, it, vi } from "vitest";
import { PREPARED_STATUS } from "../src/status-list";
import {
	CONFIG_ID,
	createIssuer,
	createJwtProof,
	createSecondaryStorage,
	DEFERRED_URL,
} from "./issuer";

type Issuer = Awaited<ReturnType<typeof createIssuer>>;

async function requestCredential(
	issuer: Issuer,
	token: string,
	selector = { credential_configuration_id: CONFIG_ID },
) {
	const { proofJwt } = await createJwtProof({ nonce: await issuer.nonce() });
	return issuer.requestCredential({
		accessToken: token,
		body: { ...selector, proofs: { jwt: [proofJwt] } },
	});
}

it("stores approval state durably even when secondary storage is configured", async () => {
	const secondaryStorage = createSecondaryStorage();
	const writes = vi.spyOn(secondaryStorage, "set");
	const issuer = await createIssuer({
		secondaryStorage,
		disableOAuthJwt: true,
	});
	const { tokens } = await issuer.issueAccessToken();
	const { adapter } = await issuer.auth.$context;
	expect(await adapter.count({ model: "oauthAccessToken" })).toBe(1);
	expect(
		writes.mock.calls.some(([, value]) =>
			/oidc4vci_(pre_authorized_code|credential_identifier)/.test(value),
		),
	).toBe(false);
	expect((await requestCredential(issuer, tokens.access_token)).status).toBe(
		200,
	);
});

it("keeps database approvals independent of the worker clock and creates no receipts", async () => {
	const now = Date.now();
	const issuer = await createIssuer({
		secondaryStorage: createSecondaryStorage(),
		oidc4vci: {
			credentialClock: () => now,
			deferredIssuance: {
				shouldDefer: () => true,
				transactionExpiresInSeconds: 2,
			},
		},
	});
	const { tokens } = await issuer.issueAccessToken();
	const accepted = await requestCredential(issuer, tokens.access_token);
	expect(accepted.status).toBe(202);
	const { transaction_id } = await accepted.json();
	const { adapter } = await issuer.auth.$context;
	vi.useFakeTimers({ toFake: ["Date"] });
	try {
		vi.setSystemTime(now + 10_000);
		const published = await issuer.requestCredential({
			accessToken: tokens.access_token,
			url: DEFERRED_URL,
			body: { transaction_id },
		});
		expect(published.status).toBe(200);
		expect(await adapter.count({ model: "oidc4vciApproval" })).toBe(0);
	} finally {
		vi.useRealTimers();
	}
});

it("rejects a token whose configuration claim disagrees with its approval", async () => {
	const issuer = await createIssuer({
		customAccessTokenClaims: () => ({
			credential_configuration_id: "different",
		}),
		oidc4vci: {
			credentialConfigurations: [
				{ id: CONFIG_ID, vct: "urn:example:approved" },
			],
		},
	});
	const { tokens } = await issuer.issueAccessToken();
	const credential = await requestCredential(issuer, tokens.access_token);
	expect(credential.status).toBe(403);
	const { adapter } = await issuer.auth.$context;
	expect(await adapter.count({ model: "oidc4vciIssuedCredential" })).toBe(0);
});

it("rejects a deferred poll from a different grant for the same client and holder", async () => {
	const resolveClaims = vi.fn(() => ({
		name: "Holder",
		email: "holder@example.com",
	}));
	const issuer = await createIssuer({
		oidc4vci: { deferredIssuance: { shouldDefer: () => true }, resolveClaims },
	});
	const { headers } = await issuer.signInWithTestUser();
	const clientId = await issuer.createWalletClient(headers);
	const redeem = async (claim: string) => {
		const { code } = await issuer.createOffer(headers, {
			client_id: clientId,
			credential_configuration_id: CONFIG_ID,
			claims: [{ path: [claim] }],
		});
		return issuer.redeemTokens({ code, clientId });
	};
	const original = await redeem("name");
	const other = await redeem("email");
	const accepted = await requestCredential(issuer, original.access_token);
	expect(accepted.status).toBe(202);
	const { transaction_id } = await accepted.json();
	const poll = (accessToken: string) =>
		issuer.requestCredential({
			url: DEFERRED_URL,
			accessToken,
			body: { transaction_id },
		});
	expect((await poll(other.access_token)).status).toBe(400);
	expect(resolveClaims).not.toHaveBeenCalled();
	expect((await poll(original.access_token)).status).toBe(200);
	expect(resolveClaims).toHaveBeenCalledWith(
		expect.objectContaining({
			requestedClaims: [{ name: "name", mandatory: false }],
		}),
	);
});

it("reads the issuance clock inside the reservation and publication transactions", async () => {
	const now = Date.now();
	let adapter: Awaited<Issuer["auth"]["$context"]>["adapter"] | undefined;
	const reads: boolean[] = [];
	const issuer = await createIssuer({
		oidc4vci: {
			credentialClock: async (...connections: unknown[]) => {
				if (adapter) {
					const active = await getCurrentAdapter(adapter);
					expect(connections[0]).toBe(active);
					reads.push(active !== adapter);
				}
				return now;
			},
		},
	});
	const { tokens } = await issuer.issueAccessToken();
	({ adapter } = await issuer.auth.$context);
	expect((await requestCredential(issuer, tokens.access_token)).status).toBe(
		200,
	);
	expect(reads.filter(Boolean).length).toBeGreaterThanOrEqual(2);
});

it("does not expire an overlapping credential while waiting for the publication lock", async () => {
	const now = Date.now();
	const issuer = await createIssuer({
		oidc4vci: { credentialClock: () => now, maxValidCredentialsPerUser: 1 },
	});
	const { user, tokens } = await issuer.issueAccessToken();
	const { adapter } = await issuer.auth.$context;
	const transact = adapter.transaction.bind(adapter);
	const model = "oidc4vciIssuedCredential";
	let prepared = false;
	vi.spyOn(adapter, "transaction").mockImplementation(async (callback) => {
		const publishing = prepared;
		let preparing = false;
		const result = await transact(async (tx) => {
			const update = tx.updateMany.bind(tx);
			vi.spyOn(tx, "updateMany").mockImplementation(async (query) => {
				if (publishing && query.model === "oidc4vciCredentialQuota") {
					vi.advanceTimersByTime(200);
				}
				if (query.model === model && query.update.status === PREPARED_STATUS) {
					preparing = true;
				}
				return update(query);
			});
			return callback(tx);
		});
		if (preparing) {
			await adapter.create({
				model,
				data: {
					userId: user.id,
					credentialConfigurationId: CONFIG_ID,
					statusListId: "other",
					statusListIndex: 0,
					format: "dc+sd-jwt",
					status: 0,
					createdAt: new Date(now),
					signedExpiresAt: new Date(now + 50),
				},
			});
			prepared = true;
		}
		return result;
	});
	vi.useFakeTimers({ toFake: ["Date", "performance"] });
	try {
		const response = await requestCredential(issuer, tokens.access_token);
		expect(prepared).toBe(true);
		expect(response.status).toBe(400);
		expect(await response.json()).toMatchObject({
			error: "credential_request_denied",
		});
		expect(
			await adapter.count({ model, where: [{ field: "status", value: 0 }] }),
		).toBe(1);
	} finally {
		vi.useRealTimers();
	}
});

it("checks restoration expiry inside the quota transaction", async () => {
	const now = Date.now();
	let adapter: Awaited<Issuer["auth"]["$context"]>["adapter"] | undefined;
	const issuer = await createIssuer({
		oidc4vci: {
			maxValidCredentialsPerUser: 1,
			authorizeCredentialStatusUpdate: () => true,
			credentialClock: async () =>
				adapter && (await getCurrentAdapter(adapter)) === adapter
					? now + 60_000
					: now,
		},
	});
	const { user, headers } = await issuer.issueAccessToken();
	({ adapter } = await issuer.auth.$context);
	const model = "oidc4vciIssuedCredential";
	const insert = (status: number, statusListIndex: number) =>
		adapter!.create<Record<string, unknown>, { id: string }>({
			model,
			data: {
				userId: user.id,
				credentialConfigurationId: CONFIG_ID,
				statusListId: "default",
				statusListIndex,
				format: "dc+sd-jwt",
				status,
				createdAt: new Date(now),
				signedExpiresAt: new Date(now + 30_000),
			},
		});
	await insert(0, 0);
	const suspended = await insert(1, 1);
	await expect(
		issuer.auth.api.updateCredentialStatus({
			headers,
			body: { credential_id: suspended.id, status: 0 },
		}),
	).rejects.toMatchObject({ body: { error: "credential_request_denied" } });
});

it("removes a probe left by a previous process before checking rollback", async () => {
	const issuer = await createIssuer();
	const { user, tokens } = await issuer.issueAccessToken();
	const { adapter } = await issuer.auth.$context;
	const model = "oidc4vciCredentialQuota";
	const where = [
		{ field: "credentialConfigurationId", value: "probe:rollback" },
	];
	await adapter.create({
		model,
		data: {
			userId: user.id,
			credentialConfigurationId: "probe:rollback",
			revision: "interrupted",
		},
	});
	const transaction = adapter.transaction.bind(adapter);
	vi.spyOn(adapter, "transaction").mockImplementation((callback) =>
		transaction(callback),
	);
	expect((await requestCredential(issuer, tokens.access_token)).status).toBe(
		200,
	);
	expect(await adapter.count({ model, where })).toBe(0);
});
