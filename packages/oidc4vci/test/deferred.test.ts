import { oauthProvider } from "@better-auth/oauth-provider";
import { betterAuth } from "better-auth";
import { base64url, exportJWK, generateKeyPair, jwtVerify } from "jose";
import { describe, expect, it, vi } from "vitest";
import type { Oidc4vciOptions } from "../src";
import { oidc4vci } from "../src";
import { VERIFICATION_TYPES } from "../src/constants";
import { PREPARED_STATUS } from "../src/status-list";
import {
	BASE_URL,
	CONFIG_ID,
	createIssuer,
	createJwtProof,
	createSecondaryStorage,
	DEFERRED_URL,
	readCredential,
} from "./issuer";
import { createQuotaDatabases } from "./quota-databases";

describe("oidc4vci - deferred issuance", async () => {
	let ready = false;
	const issuer = await createIssuer({
		oidc4vci: {
			deferredIssuance: {
				shouldDefer: () => true,
				isReady: () => ready,
				intervalSeconds: 5,
			},
		},
	});

	it("advertises the deferred credential endpoint", async () => {
		const metadata = (await issuer.auth.api.getCredentialIssuerMetadata()) as {
			deferred_credential_endpoint?: string;
		};
		expect(metadata.deferred_credential_endpoint).toBe(DEFERRED_URL);
	});

	it("answers 202 until ready, then issues once per transaction_id", async () => {
		const { tokens } = await issuer.issueAccessToken();
		const { proofJwt, jwk } = await createJwtProof({
			nonce: await issuer.nonce(),
		});
		const deferred = await issuer.requestCredential({
			accessToken: tokens.access_token,
			body: {
				credential_configuration_id: CONFIG_ID,
				proofs: { jwt: [proofJwt] },
			},
		});
		expect(deferred.status).toBe(202);
		const { transaction_id, interval } = (await deferred.json()) as {
			transaction_id: string;
			interval: number;
		};
		expect(transaction_id).toBeTypeOf("string");
		expect(interval).toBe(5);

		ready = false;
		const pending = await issuer.requestCredential({
			accessToken: tokens.access_token,
			url: DEFERRED_URL,
			body: { transaction_id },
		});
		expect(pending.status, await pending.clone().text()).toBe(202);
		expect(await pending.json()).toEqual({ transaction_id, interval: 5 });

		ready = true;
		const issued = await issuer.requestCredential({
			accessToken: tokens.access_token,
			url: DEFERRED_URL,
			body: { transaction_id },
		});
		expect(issued.status).toBe(200);
		const credential = readCredential(await issued.json());
		const payload = JSON.parse(
			Buffer.from(credential.split(".")[1]!, "base64url").toString(),
		) as { cnf?: unknown };
		expect(payload.cnf).toEqual({ jwk });

		const again = await issuer.requestCredential({
			accessToken: tokens.access_token,
			url: DEFERRED_URL,
			body: { transaction_id },
		});
		expect(again.status).toBe(400);
		expect((await again.json()).error).toBe("invalid_transaction_id");
	});
});

/** @see https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#name-deferred-credential-endpoin */
it("allows retry after a signer failure and releases only one credential to concurrent polls", async () => {
	const key = await generateKeyPair("EdDSA");
	const publicJwk = await exportJWK(key.publicKey);
	const kid = "deferred-key";
	const signing = Promise.withResolvers<void>();
	const finishSigning = Promise.withResolvers<void>();
	const signer = vi.fn(async (data: string) => {
		signing.resolve();
		await finishSigning.promise;
		const signature = await crypto.subtle.sign(
			"Ed25519",
			key.privateKey,
			new TextEncoder().encode(data),
		);
		return base64url.encode(new Uint8Array(signature));
	});
	signer.mockRejectedValueOnce(new Error("offline test signer"));

	const issuer = await createIssuer({
		disableOAuthJwt: true,
		jwt: {
			disableSettingJwtHeader: true,
			jwt: { issuer: BASE_URL },
			jwks: { remoteUrl: `${BASE_URL}/keys`, keyPairConfig: { alg: "EdDSA" } },
		},
		oidc4vci: {
			deferredIssuance: { shouldDefer: () => true, intervalSeconds: 5 },
			credentialSigner: signer,
			getCredentialSigningKeys: () => [
				{
					id: kid,
					publicKey: JSON.stringify(publicJwk),
					createdAt: new Date(),
				},
			],
			resolvePublishedJwks: () => ({ keys: [{ ...publicJwk, kid }] }),
		},
	});
	const { adapter } = await issuer.auth.$context;
	const { tokens } = await issuer.issueAccessToken();
	const { proofJwt } = await createJwtProof({ nonce: await issuer.nonce() });
	const deferred = await issuer.requestCredential({
		accessToken: tokens.access_token,
		body: {
			credential_configuration_id: CONFIG_ID,
			proofs: { jwt: [proofJwt] },
		},
	});
	expect(deferred.status).toBe(202);
	const { transaction_id } = await deferred.json();
	expect(transaction_id).toBeTypeOf("string");

	const poll = () =>
		issuer.requestCredential({
			accessToken: tokens.access_token,
			url: DEFERRED_URL,
			body: { transaction_id },
		});
	const failed = await poll();
	expect(failed.status).toBe(500);
	expect(signer).toHaveBeenCalledTimes(1);
	expect(await adapter.count({ model: "oidc4vciIssuedCredential" })).toBe(0);

	const winner = poll();
	try {
		await Promise.race([signing.promise, winner]);
		const concurrent = await poll();
		expect(concurrent.status).toBe(202);
		expect(await concurrent.json()).toEqual({
			transaction_id,
			interval: 5,
			error: "issuance_pending",
		});
	} finally {
		finishSigning.resolve();
	}
	const issued = await winner;
	expect(issued.status).toBe(200);
	expect(signer).toHaveBeenCalledTimes(2);
	const credential = readCredential(await issued.json()).split("~")[0]!;
	const { payload } = await jwtVerify<{
		status: { status_list: { idx: number } };
	}>(credential, key.publicKey, { algorithms: ["EdDSA"] });
	const entries = await adapter.findMany({ model: "oidc4vciIssuedCredential" });
	expect(entries).toMatchObject([
		{ statusListIndex: payload.status.status_list.idx },
	]);

	const replay = await poll();
	expect(replay.status).toBe(400);
	expect(await replay.json()).toMatchObject({
		error: "invalid_transaction_id",
	});
});

async function startDeferred(
	options?: Partial<Oidc4vciOptions>,
	storage: "database" | "database and cache" | "cache only" = "database",
) {
	const {
		databases: [database, secondDatabase],
		migrate,
	} = await createQuotaDatabases("SQLite");
	const oidc4vciOptions = {
		credentialConfigurations: [{ id: CONFIG_ID, vct: "urn:example:kyc:v1" }],
		deferredIssuance: { shouldDefer: () => true },
		...options,
	};
	const issuer = await createIssuer({
		database,
		migrateDatabase: migrate,
		oidc4vci: oidc4vciOptions,
		secondaryStorage:
			storage === "database" ? undefined : createSecondaryStorage(),
		verification: {
			storeInDatabase: storage !== "cache only",
			storeIdentifier: "hashed",
		},
	});
	const { tokens } = await issuer.issueAccessToken();
	const { proofJwt } = await createJwtProof({ nonce: await issuer.nonce() });
	const deferred = await issuer.requestCredential({
		accessToken: tokens.access_token,
		body: {
			credential_configuration_id: CONFIG_ID,
			proofs: { jwt: [proofJwt] },
		},
	});
	expect(deferred.status).toBe(202);
	const { transaction_id } = await deferred.json();
	const context = await issuer.auth.$context;
	const second = betterAuth({
		...context.options,
		database: secondDatabase,
		plugins: [
			...(context.options.plugins ?? []).filter(
				({ id }) => id !== "oidc4vci" && id !== "oauth-provider",
			),
			oauthProvider({
				...context.getPlugin("oauth-provider")!.options,
				extensions: [],
			}),
			oidc4vci(oidc4vciOptions),
		],
	});
	const { adapter: secondAdapter } = await second.$context;
	const poll = () =>
		issuer.requestCredential({
			accessToken: tokens.access_token,
			url: DEFERRED_URL,
			body: { transaction_id },
		});
	const pollSecond = () =>
		second.handler(
			new Request(DEFERRED_URL, {
				method: "POST",
				headers: {
					authorization: `Bearer ${tokens.access_token}`,
					"content-type": "application/json",
				},
				body: JSON.stringify({ transaction_id }),
			}),
		);
	return { ...context, secondAdapter, poll, pollSecond, transaction_id };
}

it.each(["returns null", "throws"] as const)(
	"keeps the approved transaction retrievable when the claim %s",
	async (failure) => {
		const { adapter, poll, pollSecond } = await startDeferred();
		const transaction = adapter.transaction.bind(adapter);
		const failed = vi.fn();
		const claim = vi
			.spyOn(adapter, "transaction")
			.mockImplementation((callback) =>
				transaction((tx) => {
					const increment = tx.incrementOne.bind(tx);
					vi.spyOn(tx, "incrementOne").mockImplementation(async (query) => {
						if (query.model !== "oidc4vciApproval") return increment(query);
						failed();
						if (failure === "returns null") return null;
						throw new Error("test storage unavailable");
					});
					return callback(tx);
				}),
			);

		const refused = await poll();
		expect(refused.status).toBe(500);
		expect(await refused.json()).toMatchObject({ error: "server_error" });
		expect(failed).toHaveBeenCalledOnce();
		expect(await adapter.count({ model: "oidc4vciIssuedCredential" })).toBe(0);
		claim.mockRestore();
		expect((await pollSecond()).status).toBe(200);
	},
);

it.each(Array.from({ length: 50 }, (_, index) => index + 1))(
	"completes two concurrent SQLite polls without a storage error (run %i)",
	async () => {
		const finishSigning = Promise.withResolvers<void>();
		const resolveCredentialHeaders = vi.fn(async () => {
			await finishSigning.promise;
			return {};
		});
		const { adapter, poll, pollSecond, transaction_id } = await startDeferred({
			resolveCredentialHeaders,
		});

		const polls = [poll(), pollSecond()];
		try {
			const pending = await Promise.race(polls);
			expect(pending.status, await pending.clone().text()).toBe(202);
			expect(await pending.clone().json()).toMatchObject({
				transaction_id,
				error: "issuance_pending",
			});
			expect(
				await adapter.count({
					model: "oidc4vciApproval",
					where: [{ field: "leaseOwner", operator: "ne", value: null }],
				}),
			).toBe(1);

			finishSigning.resolve();
			const issued = (await Promise.all(polls)).find((res) => res !== pending)!;
			expect(issued.status).toBe(200);
			expect(readCredential(await issued.json())).toBeTypeOf("string");
			expect(resolveCredentialHeaders).toHaveBeenCalledOnce();
			expect(
				await adapter.count({
					model: "oidc4vciApproval",
					where: [{ field: "leaseOwner", operator: "ne", value: null }],
				}),
			).toBe(0);
		} finally {
			finishSigning.resolve();
			await Promise.allSettled(polls);
		}
	},
);

it.each(["database", "database and cache"] as const)(
	"recovers an expired lease at quota one using %s and fences the old owner",
	async (storage) => {
		const signing = Promise.withResolvers<void>();
		const finishSigning = Promise.withResolvers<void>();
		const successorSigning = Promise.withResolvers<void>();
		const finishSuccessor = Promise.withResolvers<void>();
		const resolveCredentialHeaders = vi
			.fn<NonNullable<Oidc4vciOptions["resolveCredentialHeaders"]>>()
			.mockImplementationOnce(async () => {
				signing.resolve();
				await finishSigning.promise;
				return {};
			})
			.mockImplementationOnce(async () => {
				successorSigning.resolve();
				await finishSuccessor.promise;
				return {};
			});
		const { adapter, poll, pollSecond, transaction_id } = await startDeferred(
			{
				maxValidCredentialsPerUser: 1,
				resolveCredentialHeaders,
			},
			storage,
		);
		const first = poll();
		let successor: Promise<Response> | undefined;
		try {
			await Promise.race([signing.promise, first]);
			const busy = await pollSecond();
			expect(busy.status).toBe(202);
			expect(await busy.json()).toMatchObject({ transaction_id, interval: 1 });
			expect(resolveCredentialHeaders).toHaveBeenCalledOnce();
			expect(await adapter.count({ model: "oidc4vciIssuedCredential" })).toBe(
				1,
			);

			vi.useFakeTimers({ toFake: ["Date"] });
			vi.setSystemTime(Date.now() + 61_000);
			successor = pollSecond();
			await Promise.race([successorSigning.promise, successor]);
			expect(resolveCredentialHeaders).toHaveBeenCalledTimes(2);
			// The successor has reclaimed the abandoned provisional row.
			expect(await adapter.count({ model: "oidc4vciIssuedCredential" })).toBe(
				1,
			);

			finishSigning.resolve();
			const stale = await first;
			expect(stale.status).toBe(202);
			expect(await stale.json()).toEqual({
				transaction_id,
				interval: 1,
				error: "issuance_pending",
			});

			finishSuccessor.resolve();
			const issued = await successor;
			expect(issued.status).toBe(200);
			expect(readCredential(await issued.json())).toBeTypeOf("string");
			expect(
				await adapter.findMany({ model: "oidc4vciIssuedCredential" }),
			).toMatchObject([{ status: 0 }]);
			const replay = await poll();
			expect(replay.status).toBe(400);
			expect(await replay.json()).toMatchObject({
				error: "invalid_transaction_id",
			});
		} finally {
			finishSigning.resolve();
			finishSuccessor.resolve();
			await Promise.allSettled([first, successor]);
			vi.useRealTimers();
		}
	},
);

it.each(["database", "cache only"] as const)(
	"returns invalid_transaction_id when the approved transaction expires during a poll using %s",
	async (storage) => {
		const { poll } = await startDeferred(
			{
				deferredIssuance: {
					shouldDefer: () => true,
					transactionExpiresInSeconds: 30,
				},
				resolveCredentialHeaders: () => {
					vi.setSystemTime(Date.now() + 31_000);
					return {};
				},
			},
			storage,
		);
		vi.useFakeTimers({ toFake: ["Date"] });
		try {
			const expired = await poll();
			expect(expired.status).toBe(400);
			expect(await expired.json()).toMatchObject({
				error: "invalid_transaction_id",
			});
		} finally {
			vi.useRealTimers();
		}
	},
);

it.each(["database", "cache only"] as const)(
	"rejects an expired transaction after isReady resolves false using %s",
	async (storage) => {
		const isReady = vi.fn(async () => {
			vi.setSystemTime(Date.now() + 31_000);
			return false;
		});
		const { poll } = await startDeferred(
			{
				deferredIssuance: {
					shouldDefer: () => true,
					transactionExpiresInSeconds: 30,
					isReady,
				},
			},
			storage,
		);
		vi.useFakeTimers({ toFake: ["Date"] });
		try {
			const expired = await poll();
			expect(isReady).toHaveBeenCalledOnce();
			expect(expired.status).toBe(400);
			expect(await expired.json()).toMatchObject({
				error: "invalid_transaction_id",
			});
		} finally {
			vi.useRealTimers();
		}
	},
);

/** @see https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-9.3 */
describe.each(["database", "database and cache"] as const)(
	"deleted approval using %s",
	(storage) => {
		it.each(["readiness", "signing"] as const)(
			"returns invalid_transaction_id when the approval is removed during %s",
			async (stage) => {
				let deleteApproval: () => Promise<void>;
				const isReady = vi.fn(async () => {
					await deleteApproval();
					return false;
				});
				const resolveCredentialHeaders = vi.fn(async () => {
					await deleteApproval();
					return {};
				});
				const { adapter, poll } = await startDeferred(
					{
						deferredIssuance: {
							shouldDefer: () => true,
							isReady: stage === "readiness" ? isReady : undefined,
						},
						resolveCredentialHeaders:
							stage === "signing" ? resolveCredentialHeaders : undefined,
					},
					storage,
				);
				deleteApproval = async () => {
					const approvals = await adapter.findMany<{
						id: string;
						value: string;
					}>({
						model: "oidc4vciApproval",
					});
					const approval = approvals.find(({ value }) =>
						value.includes(VERIFICATION_TYPES.DEFERRED_CREDENTIAL),
					);
					expect(approval).toBeDefined();
					expect(
						await adapter.deleteMany({
							model: "oidc4vciApproval",
							where: [{ field: "id", value: approval!.id }],
						}),
					).toBe(1);
				};
				const refused = await poll();
				expect(
					stage === "readiness" ? isReady : resolveCredentialHeaders,
				).toHaveBeenCalledOnce();
				expect(refused.status).toBe(400);
				expect(await refused.json()).toMatchObject({
					error: "invalid_transaction_id",
				});
				expect(await adapter.count({ model: "oidc4vciIssuedCredential" })).toBe(
					0,
				);
			},
		);
	},
);

it("lets a wallet retry when signing outlives the quota reservation", async () => {
	const resolveCredentialHeaders = vi
		.fn()
		.mockImplementationOnce(() => {
			vi.setSystemTime(Date.now() + 61_000);
			return {};
		})
		.mockReturnValue({});
	const { poll, transaction_id } = await startDeferred({
		resolveCredentialHeaders,
	});
	vi.useFakeTimers({ toFake: ["Date"] });
	try {
		const pending = await poll();
		expect(pending.status, await pending.clone().text()).toBe(202);
		expect(await pending.json()).toMatchObject({ transaction_id });
		const issued = await poll();
		expect(issued.status).toBe(200);
		expect(readCredential(await issued.json())).toBeTypeOf("string");
		expect((await poll()).status).toBe(400);
	} finally {
		vi.useRealTimers();
	}
});

it("retains the approved record when the lease release fails after a clock delay", async () => {
	const deadline = (Math.floor(Date.now() / 1000) + 60) * 1000;
	let clock = deadline - 10_000;
	let sampled = false;
	const { adapter, poll, pollSecond, transaction_id } = await startDeferred({
		credentialClock: () => {
			if (sampled) {
				sampled = false;
				vi.advanceTimersByTime(10);
				return deadline - 2;
			}
			return clock;
		},
		resolveCredentialExpiry: () => new Date(clock + 10_000),
		resolveCredentialHeaders() {
			sampled = clock < deadline;
			return {};
		},
	});
	const transact = adapter.transaction.bind(adapter);
	const failed = vi.fn();
	const release = vi
		.spyOn(adapter, "transaction")
		.mockImplementation((callback) =>
			transact((tx) => {
				const update = tx.updateMany.bind(tx);
				vi.spyOn(tx, "updateMany").mockImplementation(async (query) => {
					if (
						query.model === "oidc4vciApproval" &&
						query.update.leaseOwner === null
					) {
						failed();
						throw new Error("test storage unavailable");
					}
					return update(query);
				});
				return callback(tx);
			}),
		);

	vi.useFakeTimers({ toFake: ["Date", "performance"] });
	try {
		const refused = await poll();
		expect(refused.status).toBe(202);
		expect(await refused.json()).toMatchObject({
			transaction_id,
			error: "issuance_pending",
		});
		expect(failed).toHaveBeenCalledOnce();
		release.mockRestore();
		expect(await adapter.count({ model: "oidc4vciIssuedCredential" })).toBe(0);
		const pending = await pollSecond();
		expect(pending.status, await pending.clone().text()).toBe(202);
		expect(await pending.json()).toMatchObject({ transaction_id });
		clock += 61_000;
		expect((await pollSecond()).status).toBe(200);
	} finally {
		vi.useRealTimers();
	}
});

/** @see https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3 */
it.each(["clock read", "status write"] as const)(
	"defers an immediate request delayed by a %s with the original holder proof and authorization",
	async (delay) => {
		const deadline = (Math.floor(Date.now() / 1000) + 60) * 1000;
		let reads = 0;
		const shouldDefer = vi.fn(() => false);
		const issuer = await createIssuer({
			oidc4vci: {
				deferredIssuance: { shouldDefer, intervalSeconds: 2 },
				credentialClock: () => {
					if (++reads === 7) {
						if (delay === "clock read") vi.advanceTimersByTime(10);
						return deadline - 2;
					}
					return deadline - 10_000;
				},
				resolveCredentialExpiry: () => new Date(deadline),
			},
		});
		const { tokens } = await issuer.issueAccessToken();
		const { adapter } = await issuer.auth.$context;
		const statusWrite = vi.fn();
		const transaction = adapter.transaction.bind(adapter);
		const spy = vi
			.spyOn(adapter, "transaction")
			.mockImplementation((callback) =>
				transaction(async (txAdapter) => {
					const updateMany = txAdapter.updateMany.bind(txAdapter);
					vi.spyOn(txAdapter, "updateMany").mockImplementation(
						async (query) => {
							const updated = await updateMany(query);
							if (
								query.model === "oidc4vciIssuedCredential" &&
								query.update.status === PREPARED_STATUS
							) {
								statusWrite(query);
								vi.advanceTimersByTime(10);
							}
							return updated;
						},
					);
					return callback(txAdapter);
				}),
			);
		const credentialIdentifier =
			tokens.authorization_details?.[0]?.credential_identifiers?.[0];
		expect(credentialIdentifier).toBeTypeOf("string");
		const { proofJwt, jwk } = await createJwtProof({
			nonce: await issuer.nonce(),
		});
		vi.useFakeTimers({ toFake: ["Date", "performance"] });
		try {
			const response = await issuer.requestCredential({
				accessToken: tokens.access_token,
				body: {
					credential_identifier: credentialIdentifier,
					proofs: { jwt: [proofJwt] },
				},
			});
			expect(shouldDefer).toHaveBeenCalledOnce();
			if (delay === "status write") {
				expect(statusWrite).toHaveBeenCalledWith(
					expect.objectContaining({
						model: "oidc4vciIssuedCredential",
						update: expect.objectContaining({ status: PREPARED_STATUS }),
					}),
				);
			}
			expect(response.status).toBe(202);
			expect(await adapter.count({ model: "oidc4vciIssuedCredential" })).toBe(
				0,
			);
			spy.mockRestore();
			const body = await response.json();
			expect(body).toEqual({ transaction_id: expect.any(String), interval: 2 });

			const poll = await issuer.requestCredential({
				accessToken: tokens.access_token,
				url: DEFERRED_URL,
				body: { transaction_id: body.transaction_id },
			});
			expect(poll.status).toBe(200);
			const credential = readCredential(await poll.json()).split("~")[0]!;
			expect(
				JSON.parse(
					Buffer.from(credential.split(".")[1]!, "base64url").toString(),
				),
			).toMatchObject({ cnf: { jwk } });
		} finally {
			vi.useRealTimers();
		}
	},
);
