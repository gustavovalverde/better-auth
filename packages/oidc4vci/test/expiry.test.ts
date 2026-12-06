import type { BetterAuthOptions } from "@better-auth/core";
import { createLocalJWKSet, jwtVerify } from "jose";
import { describe, expect, it, vi } from "vitest";
import type { Oidc4vciOptions } from "../src";
import { credentialIssuanceContext } from "../src";
import {
	BASE_URL,
	CONFIG_ID,
	createIssuer,
	createJwtProof,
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
			const finalReadNumber = 4;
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

			vi.useFakeTimers({ toFake: ["performance"] });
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

		if (mode === "deferred") {
			/** @see https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#name-deferred-credential-endpoin */
			it.each(["vetoes", "throws"] as const)(
				"keeps the transaction if the clock fails and a restore would %s",
				async (failure) => {
					let reads = 0;
					const request = await prepareIssuance({
						credentialClock() {
							if (++reads === 4) {
								return Promise.reject(new Error("test clock unavailable"));
							}
							return Date.now();
						},
					});
					const { adapter, internalAdapter } =
						await request.issuer.auth.$context;
					const consume = vi.spyOn(internalAdapter, "consumeVerificationValue");
					const restore = vi
						.spyOn(internalAdapter, "createVerificationValue")
						.mockImplementation(async () => {
							if (failure === "vetoes") return null;
							throw new Error("test storage unavailable");
						});

					const failed = await request.issue();
					expect(failed.status).toBe(500);
					expect(await failed.json()).toEqual(clockError);
					expect(consume).not.toHaveBeenCalled();
					expect(restore).not.toHaveBeenCalled();
					expect(await adapter.count({ model: issuedCredentialModel })).toBe(0);

					const retried = await request.issue();
					expect(retried.status).toBe(200);
					expect(readCredential(await retried.json())).toBeTypeOf("string");
					expect(await adapter.count({ model: issuedCredentialModel })).toBe(1);
				},
			);

			it.each(["vetoes", "throws"] as const)(
				"rolls back a slow consume when a restore would %s",
				async (failure) => {
					const deadline = (Math.floor(Date.now() / 1000) + 60) * 1000;
					let reads = 0;
					const request = await prepareIssuance({
						credentialClock: () =>
							++reads === 4 ? deadline - 2 : deadline - 10_000,
						resolveCredentialExpiry: () => new Date(deadline),
					});
					const { adapter, internalAdapter } =
						await request.issuer.auth.$context;
					const consume =
						internalAdapter.consumeVerificationValue.bind(internalAdapter);
					const restore = vi
						.spyOn(internalAdapter, "createVerificationValue")
						.mockImplementation(async () => {
							if (failure === "vetoes") return null;
							throw new Error("test storage unavailable");
						});
					const commit = Promise.withResolvers<void>();
					const deleted = Promise.withResolvers<void>();
					vi.spyOn(
						internalAdapter,
						"consumeVerificationValue",
					).mockImplementationOnce(async (identifier) => {
						const consumed = await consume(identifier);
						deleted.resolve();
						await commit.promise;
						return consumed;
					});

					vi.useFakeTimers({ toFake: ["performance"] });
					try {
						const poll = request.issue();
						await Promise.race([deleted.promise, poll]);
						vi.advanceTimersByTime(10);
						commit.resolve();
						const response = await poll;
						expect(response.status).toBe(202);
						expect(await response.json()).toEqual({
							transaction_id: request.transactionId,
							interval: 1,
							error: "issuance_pending",
						});
						expect(restore).not.toHaveBeenCalled();
						expect(await adapter.count({ model: issuedCredentialModel })).toBe(
							0,
						);
						expect((await request.issue()).status).toBe(200);
					} finally {
						commit.resolve();
						vi.useRealTimers();
					}
				},
			);
			it.each(["vetoes", "throws"] as const)(
				"returns a JSON server error and leaves the transaction when consume %s",
				async (failure) => {
					const request = await prepareIssuance({});
					const { adapter, internalAdapter } =
						await request.issuer.auth.$context;
					vi.spyOn(
						internalAdapter,
						"consumeVerificationValue",
					).mockImplementationOnce(async () => {
						if (failure === "vetoes") return null;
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

			it.each(["database", "secondary storage"] as const)(
				"restores the original transaction after a slow %s commit without calling create hooks",
				async (storage) => {
					const deadline = (Math.floor(Date.now() / 1000) + 60) * 1000;
					const cached = new Map<string, string>();
					let reads = 0;
					const request = await prepareIssuance(
						{
							credentialClock: () =>
								++reads === 4 ? deadline - 2 : deadline - 10_000,
							resolveCredentialExpiry: () => new Date(deadline),
						},
						storage === "secondary storage"
							? {
									get: (key) => cached.get(key) ?? null,
									set: (key, value) => {
										cached.set(key, value);
									},
									delete: (key) => {
										cached.delete(key);
									},
									getAndDelete: (key) => {
										const value = cached.get(key);
										cached.delete(key);
										return value ?? null;
									},
									increment: (key) => {
										const count = Number(cached.get(key) ?? 0) + 1;
										cached.set(key, String(count));
										return count;
									},
								}
							: undefined,
					);
					const { adapter, internalAdapter } =
						await request.issuer.auth.$context;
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
						if (storage === "secondary storage") {
							committed.resolve();
							await release.promise;
						}
						return snapshot;
					});
					if (storage === "database") {
						const transact = adapter.transaction.bind(adapter);
						vi.spyOn(adapter, "transaction").mockImplementation(
							async (callback) => {
								const result = await transact(callback);
								if (snapshot === result) {
									committed.resolve();
									await release.promise;
								}
								return result;
							},
						);
					}

					vi.useFakeTimers({ toFake: ["performance"] });
					const poll = request.issue();
					try {
						await Promise.race([committed.promise, poll]);
						expect(snapshot!).not.toBeNull();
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
						expect(response.status).toBe(202);
						expect(await response.json()).toEqual(pending);
						expect(restore).not.toHaveBeenCalled();
						const restored = await internalAdapter.findVerificationValue(
							identifier!,
						);
						expect(restored?.value).toBe(snapshot!.value);
						expect(new Date(restored!.expiresAt)).toEqual(snapshot!.expiresAt);
						expect(await adapter.count({ model: issuedCredentialModel })).toBe(
							0,
						);
						expect((await request.issue()).status).toBe(200);
						expect(await adapter.count({ model: issuedCredentialModel })).toBe(
							1,
						);
					} finally {
						release.resolve();
						vi.useRealTimers();
						await poll;
					}
				},
			);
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
						expect(allocated?.status).toBe(0);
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
