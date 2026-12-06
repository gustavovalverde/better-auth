import type { BetterAuthOptions } from "@better-auth/core";
import { createLocalJWKSet, jwtVerify } from "jose";
import { describe, expect, it, vi } from "vitest";
import type { Oidc4vciOptions } from "../src";
import { credentialIssuanceContext } from "../src";
import { PREPARED_STATUS, PROVISIONAL_STATUS } from "../src/status-list";
import {
	BASE_URL,
	CONFIG_ID,
	createIssuer,
	createJwtProof,
	createSecondaryStorage,
	DEFERRED_URL,
	readCredential,
} from "./issuer";

const lifetimeSeconds = 300;
const issuedCredentialModel = "oidc4vciIssuedCredential";
const expiryError = {
	error: "credential_request_denied",
	error_description: "credential expiry must be in the future",
};
const clockError = {
	error: "server_error",
	error_description: "could not read the credential clock",
};

describe.each(["immediate", "deferred"] as const)(
	"%s credential expiry",
	(mode) => {
		async function prepareIssuance(
			options: Partial<Oidc4vciOptions>,
			secondaryStorage?: BetterAuthOptions["secondaryStorage"],
		) {
			let ready = false;
			const issuer = await createIssuer({
				secondaryStorage,
				oidc4vci: {
					credentialExpiresInSeconds: lifetimeSeconds,
					...options,
					deferredIssuance:
						mode === "deferred"
							? { shouldDefer: () => true, isReady: () => ready }
							: undefined,
				},
			});
			const { tokens, user } = await issuer.issueAccessToken();
			const request = async () => {
				const { proofJwt } = await createJwtProof({
					nonce: await issuer.nonce(),
				});
				return issuer.requestCredential({
					accessToken: tokens.access_token,
					body: {
						credential_configuration_id: CONFIG_ID,
						proofs: { jwt: [proofJwt] },
					},
				});
			};
			let issue = request;
			let transactionId: string | undefined;
			if (mode === "deferred") {
				const deferred = await request();
				expect(deferred.status).toBe(202);
				const { transaction_id } = await deferred.json();
				transactionId = transaction_id;
				const poll = () =>
					issuer.requestCredential({
						accessToken: tokens.access_token,
						url: DEFERRED_URL,
						body: { transaction_id },
					});
				expect((await poll()).status).toBe(202);
				issue = () => {
					ready = true;
					return poll();
				};
			}
			return { issue, issuer, user, transactionId };
		}

		it.each(["evidence", "default"] as const)(
			"signs the earlier %s deadline",
			async (bound) => {
				const deadline = new Date(
					Date.now() + (bound === "evidence" ? 60_123 : 600_000),
				);
				const evidence = { version: 1 };
				const resolveCredentialExpiry = vi.fn(async () => deadline);
				const request = await prepareIssuance({
					resolveClaims: () => ({ [credentialIssuanceContext]: evidence }),
					resolveCredentialExpiry,
				});
				expect(resolveCredentialExpiry).not.toHaveBeenCalled();
				const beforeIssuance = Math.floor(Date.now() / 1000);
				const response = await request.issue();
				const afterIssuance = Math.floor(Date.now() / 1000);
				expect(response.status).toBe(200);
				const credential = readCredential(await response.json());
				const { payload } = await jwtVerify(
					credential.split("~")[0]!,
					createLocalJWKSet(await request.issuer.auth.api.getJwks()),
					{ issuer: BASE_URL },
				);
				expect(payload.iat).toBeGreaterThanOrEqual(beforeIssuance);
				expect(payload.iat).toBeLessThanOrEqual(afterIssuance);
				const defaultExpiry = payload.iat! + lifetimeSeconds;
				const { status_list } = payload.status as {
					status_list: { idx: number };
				};
				expect(resolveCredentialExpiry).toHaveBeenCalledExactlyOnceWith({
					userId: request.user.id,
					credentialConfigurationId: CONFIG_ID,
					defaultExpiresAt: new Date(defaultExpiry * 1000),
					issuanceContext: evidence,
					statusListId: "default",
					statusListIndex: status_list.idx,
				});
				expect(payload).not.toHaveProperty("issuanceContext");
				expect(payload).not.toHaveProperty("credentialIssuanceContext");
				expect(payload.exp).toBe(
					bound === "evidence"
						? Math.floor(deadline.getTime() / 1000)
						: defaultExpiry,
				);
			},
		);

		it.each([
			{ direction: "behind", offset: -120, asyncClock: true },
			{ direction: "ahead", offset: 120, asyncClock: false },
		])(
			"uses a credential clock $direction of the application clock",
			async ({ offset, asyncClock }) => {
				const iat = Math.floor(Date.now() / 1000) + offset;
				const now = iat * 1000 + 789;
				const deadline = new Date(now + 60_000);
				const resolveCredentialExpiry = vi.fn(() => deadline);
				const readClock = vi.fn(() => now + 1_000).mockReturnValueOnce(now);
				const request = await prepareIssuance({
					credentialClock: asyncClock ? async () => readClock() : readClock,
					resolveCredentialExpiry,
				});
				expect(readClock).not.toHaveBeenCalled();

				const response = await request.issue();
				expect(response.status).toBe(200);
				const credential = readCredential(await response.json());
				const { payload } = await jwtVerify(
					credential.split("~")[0]!,
					createLocalJWKSet(await request.issuer.auth.api.getJwks()),
					{ issuer: BASE_URL, currentDate: new Date(now) },
				);
				expect(payload.iat).toBe(iat);
				expect(payload.exp).toBe(iat + 60);
				expect(resolveCredentialExpiry).toHaveBeenCalledWith(
					expect.objectContaining({
						defaultExpiresAt: new Date((iat + lifetimeSeconds) * 1000),
					}),
				);
			},
		);

		it("refuses evidence that expires on the credential clock first", async () => {
			const deadline = new Date(Date.now() + 60_000);
			const resolveCredentialHeaders = vi.fn(() => ({}));
			const request = await prepareIssuance({
				credentialClock: () => deadline.getTime(),
				resolveCredentialExpiry: () => deadline,
				resolveCredentialHeaders,
			});

			const response = await request.issue();
			expect(response.status).toBe(400);
			expect(await response.json()).toMatchObject(expiryError);
			expect(resolveCredentialHeaders).not.toHaveBeenCalled();
			const { adapter } = await request.issuer.auth.$context;
			expect(await adapter.count({ model: issuedCredentialModel })).toBe(0);
		});

		/** @see https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.4 */
		it("refuses an evidence cap at iat even if the clock steps back", async () => {
			const issuedAt = Math.floor(Date.now() / 1000) * 1000;
			const credentialClock = vi
				.fn(() => issuedAt - 1_000)
				.mockReturnValueOnce(issuedAt + 500);
			const resolveCredentialHeaders = vi.fn(() => ({}));
			const request = await prepareIssuance({
				credentialClock,
				resolveCredentialExpiry: () => new Date(issuedAt + 900),
				resolveCredentialHeaders,
			});

			const response = await request.issue();
			expect(response.status).toBe(400);
			expect(await response.json()).toMatchObject(expiryError);
			expect(resolveCredentialHeaders).not.toHaveBeenCalled();
			const { adapter } = await request.issuer.auth.$context;
			expect(await adapter.count({ model: issuedCredentialModel })).toBe(0);
		});

		/** @see https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.4 */
		it("lets the wallet retry when only clock read latency crosses the deadline", async () => {
			const deadline = (Math.floor(Date.now() / 1000) + 60) * 1000;
			const finalRead = Promise.withResolvers<void>();
			const delayedSample = Promise.withResolvers<number>();
			const finalReadNumber = 5;
			let reads = 0;
			const request = await prepareIssuance({
				credentialClock() {
					if (++reads === finalReadNumber) {
						finalRead.resolve();
						return delayedSample.promise;
					}
					return deadline - 10_000;
				},
				resolveCredentialExpiry: () => new Date(deadline),
			});
			const { adapter } = await request.issuer.auth.$context;

			vi.useFakeTimers({ toFake: ["Date", "performance"] });
			try {
				const response = request.issue();
				await finalRead.promise;
				vi.advanceTimersByTime(10);
				delayedSample.resolve(deadline - 2);

				const refused = await response;
				if (mode === "deferred") {
					expect(refused.status).toBe(202);
					expect(await refused.json()).toEqual({
						transaction_id: request.transactionId,
						interval: 1,
						error: "issuance_pending",
					});
				} else {
					expect(refused.status).toBe(503);
					expect(refused.headers.get("retry-after")).toBe("1");
					expect(await refused.json()).toMatchObject({ error: "server_error" });
				}
				expect(await adapter.count({ model: issuedCredentialModel })).toBe(0);
				expect((await request.issue()).status).toBe(200);
			} finally {
				vi.useRealTimers();
			}
		});

		it.each(["before", "after"] as const)(
			"checks the credential clock again %s signing",
			async (when) => {
				const deadline = new Date(Date.now() + 60_000);
				let now = deadline.getTime() - 10_000;
				let credentialSignatures = 0;
				const request = await prepareIssuance({
					credentialClock: () => now,
					resolveCredentialExpiry: () => deadline,
					resolveCredentialHeaders() {
						const sign = crypto.subtle.sign.bind(crypto.subtle);
						vi.spyOn(crypto.subtle, "sign").mockImplementation(
							async (...args) => {
								const signature = await sign(...args);
								credentialSignatures++;
								now = deadline.getTime();
								return signature;
							},
						);
						if (when === "before") now = deadline.getTime();
						return {};
					},
				});

				const response = await request.issue();
				expect(response.status).toBe(400);
				expect(await response.json()).toMatchObject(expiryError);
				expect(credentialSignatures).toBe(when === "before" ? 0 : 1);
				const { adapter } = await request.issuer.auth.$context;
				expect(await adapter.count({ model: issuedCredentialModel })).toBe(0);
			},
		);

		it.each(["throws", "rejects", "returns NaN"] as const)(
			"returns a server error and cleans up when the credential clock %s",
			async (failure) => {
				const credentialClock =
					vi.fn<NonNullable<Oidc4vciOptions["credentialClock"]>>();
				const request = await prepareIssuance({ credentialClock });
				const { adapter } = await request.issuer.auth.$context;
				let allocatedCount: Promise<number> | undefined;
				credentialClock.mockImplementation(() => {
					allocatedCount = adapter.count({
						model: issuedCredentialModel,
					});
					if (failure === "throws") throw new Error("test clock unavailable");
					if (failure === "rejects") {
						return Promise.reject(new Error("test clock unavailable"));
					}
					return Number.NaN;
				});

				const response = await request.issue();
				expect(response.status).toBe(500);
				expect(await response.json()).toEqual(clockError);
				expect(credentialClock).toHaveBeenCalledOnce();
				expect(await allocatedCount).toBe(1);
				expect(await adapter.count({ model: issuedCredentialModel })).toBe(0);
			},
		);

		it("times out a pending clock reading and removes its provisional row", async () => {
			const clockStarted = Promise.withResolvers<void>();
			const pendingClock = Promise.withResolvers<number>();
			const request = await prepareIssuance({
				credentialClock() {
					clockStarted.resolve();
					return pendingClock.promise;
				},
			});
			const { adapter } = await request.issuer.auth.$context;

			vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
			const response = request.issue();
			try {
				await clockStarted.promise;
				expect(await adapter.count({ model: issuedCredentialModel })).toBe(1);
				await vi.advanceTimersByTimeAsync(5_000);

				expect(await adapter.count({ model: issuedCredentialModel })).toBe(0);
				const refused = await response;
				expect(refused.status).toBe(500);
				expect(await refused.json()).toEqual(clockError);
			} finally {
				pendingClock.resolve(Date.now());
				vi.useRealTimers();
				await response;
			}
		});

		/** @see https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.4 */
		it.each(
			mode === "deferred"
				? (["commit", "lease release", "cache status write"] as const)
				: (["commit"] as const),
		)(
			"keeps issuance retryable when the %s crosses the credential deadline",
			async (stage) => {
				const deadline = (Math.floor(Date.now() / 1000) + 60) * 1000;
				let reads = 0;
				const request = await prepareIssuance(
					{
						credentialClock: () =>
							++reads === 4 ? deadline - 2 : deadline - 10_000,
						resolveCredentialExpiry: () => new Date(deadline),
						maxValidCredentialsPerUser: 1,
					},
					stage === "cache status write" ? createSecondaryStorage() : undefined,
				);
				const { adapter } = await request.issuer.auth.$context;
				const delay = vi.fn(() => vi.advanceTimersByTime(10));
				if (stage === "commit") {
					const transaction = adapter.transaction.bind(adapter);
					vi.spyOn(adapter, "transaction").mockImplementation(async (fn) => {
						const result = await transaction(fn);
						if (reads === 4) delay();
						return result;
					});
				} else if (stage === "lease release") {
					const deleteMany = adapter.deleteMany.bind(adapter);
					vi.spyOn(adapter, "deleteMany").mockImplementation(async (query) => {
						const result = await deleteMany(query);
						if (
							reads === 5 &&
							query.model === "oidc4vciDeferredLease" &&
							query.where.some(({ field }) => field === "owner")
						)
							delay();
						return result;
					});
				} else {
					const transaction = adapter.transaction.bind(adapter);
					vi.spyOn(adapter, "transaction").mockImplementation((fn) =>
						transaction((tx) => {
							const updateMany = tx.updateMany.bind(tx);
							vi.spyOn(tx, "updateMany").mockImplementation(async (query) => {
								const result = await updateMany(query);
								if (
									query.model === issuedCredentialModel &&
									query.update.status === PREPARED_STATUS
								)
									delay();
								return result;
							});
							return fn(tx);
						}),
					);
				}

				vi.useFakeTimers({ toFake: ["Date", "performance"] });
				try {
					const refused = await request.issue();
					expect(delay).toHaveBeenCalledOnce();
					if (mode === "deferred") {
						expect(refused.status).toBe(202);
						expect(await refused.json()).toEqual({
							transaction_id: request.transactionId,
							interval: 1,
							error: "issuance_pending",
						});
					} else {
						expect(refused.status).toBe(503);
						expect(refused.headers.get("retry-after")).toBe("1");
					}
					expect(await adapter.count({ model: issuedCredentialModel })).toBe(0);
					const retry = await request.issue();
					expect(retry.status).toBe(200);
					expect(readCredential(await retry.json())).toBeTypeOf("string");
					if (mode === "deferred")
						expect((await request.issue()).status).toBe(400);
				} finally {
					vi.useRealTimers();
				}
			},
		);

		it("rechecks the clock after the last status transaction commits", async () => {
			const deadline = (Math.floor(Date.now() / 1000) + 60) * 1000;
			let clock = deadline - 1_000;
			const request = await prepareIssuance({
				credentialClock: () => clock,
				resolveCredentialExpiry: () => new Date(deadline),
				maxValidCredentialsPerUser: 1,
			});
			const { adapter } = await request.issuer.auth.$context;
			const transaction = adapter.transaction.bind(adapter);
			const deleteMany = adapter.deleteMany.bind(adapter);
			let delayed = false;
			let cleanupFailed = false;
			vi.spyOn(adapter, "transaction").mockImplementation(async (fn) => {
				let committedStatus = false;
				const result = await transaction((tx) => {
					const updateMany = tx.updateMany.bind(tx);
					vi.spyOn(tx, "updateMany").mockImplementation(async (query) => {
						const updated = await updateMany(query);
						if (
							query.model === issuedCredentialModel &&
							typeof query.update.status === "number" &&
							query.update.status !== PROVISIONAL_STATUS &&
							updated === 1
						)
							committedStatus = true;
						return updated;
					});
					return fn(tx);
				});
				if (!delayed && committedStatus) {
					delayed = true;
					clock = deadline;
					vi.advanceTimersByTime(1_100);
				}
				return result;
			});
			vi.spyOn(adapter, "deleteMany").mockImplementation((query) => {
				if (
					delayed &&
					!cleanupFailed &&
					query.model === issuedCredentialModel
				) {
					cleanupFailed = true;
					throw new Error("test storage unavailable during cleanup");
				}
				return deleteMany(query);
			});
			vi.useFakeTimers({ toFake: ["Date", "performance"] });
			try {
				const late = await request.issue();
				expect(delayed).toBe(true);
				expect(late.status, await late.clone().text()).toBe(
					mode === "immediate" ? 503 : 202,
				);
				expect(cleanupFailed).toBe(true);
				expect(
					await adapter.count({
						model: issuedCredentialModel,
						where: [{ field: "status", value: 0 }],
					}),
				).toBe(0);
				clock = deadline - 1_000;
				expect((await request.issue()).status).toBe(200);
			} finally {
				vi.useRealTimers();
			}
		});

		it.each(mode === "deferred" ? ["database", "cache"] : ["database"])(
			"retries a %s authorization after the publication commit crosses expiry",
			async (storage) => {
				const deadline = (Math.floor(Date.now() / 1000) + 60) * 1000;
				let clock = deadline - 1_000;
				const request = await prepareIssuance(
					{
						credentialClock: () => clock,
						resolveCredentialExpiry: () => new Date(deadline),
						maxValidCredentialsPerUser: 1,
					},
					storage === "cache" ? createSecondaryStorage() : undefined,
				);
				const { adapter } = await request.issuer.auth.$context;
				const transaction = adapter.transaction.bind(adapter);
				const delayed = vi.fn();
				vi.spyOn(adapter, "transaction").mockImplementation(
					async (callback) => {
						let published = false;
						const result = await transaction((tx) => {
							const update = tx.updateMany.bind(tx);
							vi.spyOn(tx, "updateMany").mockImplementation(async (query) => {
								const count = await update(query);
								if (
									query.model === issuedCredentialModel &&
									query.update.status === 0 &&
									count === 1
								)
									published = true;
								return count;
							});
							return callback(tx);
						});
						if (published && !delayed.mock.calls.length) {
							delayed();
							clock = deadline;
						}
						return result;
					},
				);
				const late = await request.issue();
				expect(delayed).toHaveBeenCalledOnce();
				expect(late.status, await late.clone().text()).toBe(
					mode === "immediate" ? 503 : 202,
				);
				expect(await adapter.count({ model: issuedCredentialModel })).toBe(0);
				clock = deadline - 1_000;
				const retry = await request.issue();
				expect(retry.status, await retry.clone().text()).toBe(200);
			},
		);

		it("keeps a late credential unpublished when status cleanup fails", async () => {
			const deadline = (Math.floor(Date.now() / 1000) + 60) * 1000;
			let reads = 0;
			const request = await prepareIssuance({
				credentialClock: () =>
					++reads === 4 ? deadline - 2 : deadline - 10_000,
				resolveCredentialExpiry: () => new Date(deadline),
				maxValidCredentialsPerUser: 1,
			});
			const { adapter } = await request.issuer.auth.$context;
			const transaction = adapter.transaction.bind(adapter);
			const deleteMany = adapter.deleteMany.bind(adapter);
			let delayed = false;
			let cleanupFailed = false;
			vi.spyOn(adapter, "transaction").mockImplementation(async (fn) => {
				const result = await transaction(fn);
				if (!delayed && reads === 4) {
					delayed = true;
					vi.advanceTimersByTime(10);
				}
				return result;
			});
			vi.spyOn(adapter, "deleteMany").mockImplementation((query) => {
				if (!cleanupFailed && query.model === issuedCredentialModel) {
					cleanupFailed = true;
					throw new Error("test status cleanup failed");
				}
				return deleteMany(query);
			});

			vi.useFakeTimers({ toFake: ["Date", "performance"] });
			try {
				const late = await request.issue();
				expect(delayed && cleanupFailed).toBe(true);
				expect(
					await adapter.count({
						model: issuedCredentialModel,
						where: [{ field: "status", value: 0 }],
					}),
				).toBe(0);
				expect(late.status).toBe(mode === "immediate" ? 503 : 202);
				expect((await request.issue()).status).toBe(200);
			} finally {
				vi.useRealTimers();
			}
		});

		if (mode === "deferred") {
			it("can complete an approval after deferred lease cleanup fails", async () => {
				const deadline = (Math.floor(Date.now() / 1000) + 300) * 1000;
				let reads = 0;
				const request = await prepareIssuance({
					credentialClock: () =>
						++reads === 4 ? deadline - 2 : deadline - 10_000,
					resolveCredentialExpiry: () => new Date(deadline),
				});
				const { adapter } = await request.issuer.auth.$context;
				const transaction = adapter.transaction.bind(adapter);
				const deleteMany = adapter.deleteMany.bind(adapter);
				let delayed = false;
				let releaseFailures = 0;
				vi.spyOn(adapter, "transaction").mockImplementation(async (fn) => {
					const result = await transaction(fn);
					if (!delayed && reads === 4) {
						delayed = true;
						vi.advanceTimersByTime(10);
					}
					return result;
				});
				vi.spyOn(adapter, "deleteMany").mockImplementation((query) => {
					if (
						releaseFailures < 2 &&
						delayed &&
						query.model === "oidc4vciDeferredLease" &&
						query.where.some(({ field }) => field === "owner")
					) {
						releaseFailures++;
						throw new Error("test lease cleanup failed");
					}
					return deleteMany(query);
				});

				vi.useFakeTimers({ toFake: ["Date", "performance"] });
				try {
					const late = await request.issue();
					expect(delayed).toBe(true);
					expect(releaseFailures).toBeGreaterThan(0);
					expect([202, 500]).toContain(late.status);
					expect((await request.issue()).status).toBe(200);
				} finally {
					vi.useRealTimers();
				}
			});

			it.each(["database", "cache"] as const)(
				"retains a %s approval when the final status transaction rolls back",
				async (storage) => {
					const request = await prepareIssuance(
						{},
						storage === "cache" ? createSecondaryStorage() : undefined,
					);
					const { adapter, internalAdapter } =
						await request.issuer.auth.$context;
					const consume = vi.spyOn(internalAdapter, "consumeVerificationValue");
					const transaction = adapter.transaction.bind(adapter);
					const failed = vi.fn();
					vi.spyOn(adapter, "transaction").mockImplementation((fn) =>
						transaction((tx) => {
							const updateMany = tx.updateMany.bind(tx);
							vi.spyOn(tx, "updateMany").mockImplementation(async (query) => {
								const updated = await updateMany(query);
								if (
									query.model === issuedCredentialModel &&
									typeof query.update.status === "number" &&
									query.update.status !== PROVISIONAL_STATUS &&
									!failed.mock.calls.length
								) {
									failed();
									throw new Error("test status transaction rolled back");
								}
								return updated;
							});
							return fn(tx);
						}),
					);

					const refused = await request.issue();
					expect(refused.status).toBe(500);
					expect(failed).toHaveBeenCalledOnce();
					expect(consume).not.toHaveBeenCalled();
					const retry = await request.issue();
					expect(retry.status, await retry.clone().text()).toBe(200);
				},
			);

			it.each(["returns null", "throws"] as const)(
				"returns a JSON server error and leaves the transaction when consume %s",
				async (failure) => {
					const request = await prepareIssuance({});
					const { adapter, internalAdapter } =
						await request.issuer.auth.$context;
					vi.spyOn(
						internalAdapter,
						"consumeVerificationValue",
					).mockImplementationOnce(async () => {
						if (failure === "returns null") return null;
						throw new Error("test storage unavailable");
					});

					const response = await request.issue();
					expect(response.status).toBe(500);
					expect(await response.json()).toMatchObject({
						error: "server_error",
					});
					expect(await adapter.count({ model: issuedCredentialModel })).toBe(0);
					expect((await request.issue()).status).toBe(200);
				},
			);

			it("evicts a cache approval after publication and fences overlapping polls", async () => {
				const deadline = (Math.floor(Date.now() / 1000) + 60) * 1000;
				let reads = 0;
				const request = await prepareIssuance(
					{
						credentialClock: () =>
							++reads === 4 ? deadline - 2 : deadline - 10_000,
						resolveCredentialExpiry: () => new Date(deadline),
					},
					createSecondaryStorage(),
				);
				const { adapter, internalAdapter } = await request.issuer.auth.$context;
				const committed = Promise.withResolvers<void>();
				const release = Promise.withResolvers<void>();
				const restore = vi
					.spyOn(internalAdapter, "createVerificationValue")
					.mockRejectedValue(new Error("test create hook unavailable"));
				const consume =
					internalAdapter.consumeVerificationValue.bind(internalAdapter);
				let snapshot: Awaited<ReturnType<typeof consume>>;
				let identifier: string;
				vi.spyOn(
					internalAdapter,
					"consumeVerificationValue",
				).mockImplementationOnce(async (key) => {
					identifier = key;
					snapshot = await consume(key);
					committed.resolve();
					await release.promise;
					return snapshot;
				});

				vi.useFakeTimers({ toFake: ["Date", "performance"] });
				const poll = request.issue();
				try {
					await Promise.race([committed.promise, poll]);
					expect(snapshot!).not.toBeNull();
					expect(
						await adapter.count({
							model: issuedCredentialModel,
							where: [{ field: "status", value: 0 }],
						}),
					).toBe(1);
					expect(
						await internalAdapter.findVerificationValue(identifier!),
					).toBeNull();

					const pending = {
						transaction_id: request.transactionId,
						interval: 1,
						error: "issuance_pending",
					};
					const racing = await request.issue();
					expect(racing.status).toBe(202);
					expect(await racing.json()).toEqual(pending);

					vi.advanceTimersByTime(10);
					release.resolve();
					const response = await poll;
					expect(response.status).toBe(200);
					expect(readCredential(await response.json())).toBeTypeOf("string");
					expect(restore).not.toHaveBeenCalled();
					const replay = await request.issue();
					expect(replay.status).toBe(400);
					expect(await replay.json()).toMatchObject({
						error: "invalid_transaction_id",
					});
				} finally {
					release.resolve();
					vi.useRealTimers();
					await poll;
				}
			});
		}

		it("refuses expired evidence without recording an issued credential", async () => {
			const request = await prepareIssuance({
				resolveCredentialExpiry: () => new Date(Date.now() - 1_000),
			});
			const response = await request.issue();
			expect(response.status).toBe(400);
			expect(await response.json()).toMatchObject({
				error: "credential_request_denied",
				error_description: "credential expiry must be in the future",
			});
			const { adapter } = await request.issuer.auth.$context;
			expect(await adapter.count({ model: "oidc4vciIssuedCredential" })).toBe(
				0,
			);
		});

		it("refuses issuance when evidence is revoked just before status allocation", async () => {
			const snapshot = { version: 1, verified: true };
			let evidence = snapshot;
			const resolveClaims = vi.fn(() => ({
				verified: evidence.verified,
				[credentialIssuanceContext]: evidence,
			}));
			const resolveCredentialHeaders = vi.fn(() => ({}));
			const request: Awaited<ReturnType<typeof prepareIssuance>> =
				await prepareIssuance({
					resolveClaims,
					resolveCredentialHeaders,
					async resolveCredentialExpiry({
						defaultExpiresAt,
						issuanceContext,
						statusListId,
						statusListIndex,
					}) {
						expect(evidence.version).toBe(2);
						const { adapter } = await request.issuer.auth.$context;
						const allocated = await adapter.findOne<{ status: number }>({
							model: "oidc4vciIssuedCredential",
							where: [
								{ field: "userId", value: request.user.id },
								{ field: "statusListId", value: statusListId },
								{ field: "statusListIndex", value: statusListIndex },
							],
						});
						expect(allocated?.status).toBeLessThan(0);
						expect(issuanceContext).toBe(snapshot);
						return issuanceContext === evidence
							? defaultExpiresAt
							: new Date(0);
					},
				});
			const { adapter } = await request.issuer.auth.$context;
			const model = "oidc4vciIssuedCredential";
			await adapter.create({
				model,
				data: {
					userId: request.user.id,
					credentialConfigurationId: CONFIG_ID,
					format: "dc+sd-jwt",
					statusListId: "default",
					statusListIndex: 0,
					status: 0,
					createdAt: new Date(),
				},
			});
			const create = adapter.create.bind(adapter);
			vi.spyOn(adapter, "create").mockImplementation(async (query) => {
				if (query.model === model) {
					expect(resolveClaims).toHaveBeenCalledTimes(1);
					expect(
						await adapter.updateMany({
							model,
							where: [{ field: "userId", value: request.user.id }],
							update: { status: 1 },
						}),
					).toBe(1);
					evidence = { version: 2, verified: false };
				}
				return create(query);
			});

			const response = await request.issue();
			expect(response.status).toBe(400);
			expect(await response.json()).toMatchObject({
				error: "credential_request_denied",
				error_description: "credential expiry must be in the future",
			});
			expect(resolveCredentialHeaders).not.toHaveBeenCalled();
			expect(await adapter.findMany({ model })).toEqual([
				expect.objectContaining({ status: 1, statusListIndex: 0 }),
			]);
		});
	},
);

/** @see https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.4 */
it("rolls back a provisional status write when it crosses the signed deadline", async () => {
	const deadline = (Math.floor(Date.now() / 1000) + 60) * 1000;
	let reads = 0;
	const issuer = await createIssuer({
		oidc4vci: {
			credentialClock: () => (++reads === 4 ? deadline - 2 : deadline - 10_000),
			resolveCredentialExpiry: () => new Date(deadline),
			maxValidCredentialsPerUser: 1,
		},
	});
	const { tokens } = await issuer.issueAccessToken();
	const { adapter } = await issuer.auth.$context;
	const publication = vi.spyOn(adapter, "updateMany");
	const staged = vi.fn();
	const transaction = adapter.transaction.bind(adapter);
	vi.spyOn(adapter, "transaction").mockImplementation((callback) =>
		transaction((tx) => {
			const updateMany = tx.updateMany.bind(tx);
			vi.spyOn(tx, "updateMany").mockImplementation(async (query) => {
				const updated = await updateMany(query);
				if (
					query.model === issuedCredentialModel &&
					query.update.status === PREPARED_STATUS
				) {
					staged();
					vi.advanceTimersByTime(10);
				}
				return updated;
			});
			return callback(tx);
		}),
	);
	const issue = async () => {
		const { proofJwt } = await createJwtProof({ nonce: await issuer.nonce() });
		return issuer.requestCredential({
			accessToken: tokens.access_token,
			body: {
				credential_configuration_id: CONFIG_ID,
				proofs: { jwt: [proofJwt] },
			},
		});
	};
	vi.useFakeTimers({ toFake: ["Date", "performance"] });
	try {
		const refused = await issue();
		expect(staged).toHaveBeenCalledOnce();
		expect(refused.status).toBe(503);
		expect(refused.headers.get("retry-after")).toBe("1");
		expect(await refused.json()).toMatchObject({ error: "server_error" });
		expect(await adapter.count({ model: issuedCredentialModel })).toBe(0);
		expect(publication).not.toHaveBeenCalled();
		expect((await issue()).status).toBe(200);
	} finally {
		vi.useRealTimers();
	}
});

/** @see https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.2 */
it.each(["database", "cache"] as const)(
	"lets wallets retry a %s credential identifier once after HTTP 503",
	async (storage) => {
		const deadline = (Math.floor(Date.now() / 1000) + 60) * 1000;
		let reads = 0;
		const issuer = await createIssuer({
			secondaryStorage:
				storage === "cache" ? createSecondaryStorage() : undefined,
			oidc4vci: {
				credentialClock: () => {
					if (++reads === 4) {
						vi.advanceTimersByTime(10);
						return deadline - 2;
					}
					return deadline - 10_000;
				},
				resolveCredentialExpiry: () => new Date(deadline),
			},
		});
		const { tokens } = await issuer.issueAccessToken();
		const { adapter } = await issuer.auth.$context;
		const identifier =
			tokens.authorization_details?.[0]?.credential_identifiers?.[0];
		expect(identifier).toBeTypeOf("string");
		const request = async () => {
			const { proofJwt } = await createJwtProof({
				nonce: await issuer.nonce(),
			});
			return issuer.requestCredential({
				accessToken: tokens.access_token,
				body: {
					credential_identifier: identifier,
					proofs: { jwt: [proofJwt] },
				},
			});
		};

		vi.useFakeTimers({ toFake: ["Date", "performance"] });
		try {
			const refused = await request();
			expect(refused.status).toBe(503);
			expect(refused.headers.get("retry-after")).toBe("1");
			expect(await refused.json()).toMatchObject({ error: "server_error" });
			expect(await adapter.count({ model: issuedCredentialModel })).toBe(0);
			const retries = await Promise.all([request(), request()]);
			expect(retries.map(({ status }) => status).sort()).toEqual([200, 400]);
			const issued = retries.find(({ status }) => status === 200)!;
			expect(readCredential(await issued.json())).toBeTypeOf("string");
			const rejected = retries.find(({ status }) => status === 400)!;
			expect(await rejected.json()).toMatchObject({
				error: "unknown_credential_identifier",
			});
			expect(await adapter.count({ model: issuedCredentialModel })).toBe(1);
		} finally {
			vi.useRealTimers();
		}
	},
);
