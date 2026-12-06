import { oauthProvider } from "@better-auth/oauth-provider";
import type { BetterAuthOptions } from "better-auth";
import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { getAuthTables } from "better-auth/db";
import { decodeJwt } from "jose";
import { describe, expect, it, vi } from "vitest";
import type { Oidc4vciOptions } from "../src";
import { oidc4vci } from "../src";
import {
	CONFIG_ID,
	CREDENTIAL_URL,
	createIssuer,
	createJwtProof,
	DEFERRED_URL,
	readCredential,
} from "./issuer";
import { createQuotaDatabases, quotaDatabases } from "./quota-databases";

type Issuer = Awaited<ReturnType<typeof createIssuer>>;
const model = "oidc4vciIssuedCredential";

async function prepareRequest(
	issuer: Issuer,
	accessToken: string,
	credentialIdentifier?: string,
) {
	const { proofJwt } = await createJwtProof({ nonce: await issuer.nonce() });
	return () =>
		issuer.requestCredential({
			accessToken,
			body: {
				...(credentialIdentifier
					? { credential_identifier: credentialIdentifier }
					: { credential_configuration_id: CONFIG_ID }),
				proofs: { jwt: [proofJwt] },
			},
		});
}

async function startIssuer(
	databaseName: (typeof quotaDatabases)[number]["name"],
	overrides: Partial<Oidc4vciOptions> = {},
) {
	const {
		databases: [database, secondDatabase],
		migrate,
	} = await createQuotaDatabases(databaseName);
	const oidc4vciOptions = {
		credentialConfigurations: [{ id: CONFIG_ID, vct: "urn:example:kyc:v1" }],
		maxValidCredentialsPerUser: 1,
		authorizeCredentialStatusUpdate: () => true,
		...overrides,
	} satisfies Oidc4vciOptions;
	const issuer = await createIssuer({
		database,
		migrateDatabase: migrate,
		rateLimit: { enabled: false },
		oidc4vci: oidc4vciOptions,
	});
	const context = await issuer.auth.$context;
	return {
		issuer,
		adapter: context.adapter,
		fork(database: BetterAuthOptions["database"] = secondDatabase) {
			return betterAuth({
				...context.options,
				database,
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
		},
	};
}

for (const { name, enabled } of quotaDatabases) {
	describe.runIf(enabled)(`credential quota on ${name}`, () => {
		it.each([
			["immediate", "immediate"],
			["deferred", "deferred"],
			["immediate", "deferred"],
		] as const)(
			"reserves the last slot for %s against %s issuance",
			async (firstMode, secondMode) => {
				const entered = Promise.withResolvers<void>();
				const release = Promise.withResolvers<void>();
				let shouldDefer = false;
				let signingCalls = 0;
				const { issuer, adapter, fork } = await startIssuer(name, {
					deferredIssuance: { shouldDefer: () => shouldDefer },
					async resolveCredentialExpiry({ defaultExpiresAt }) {
						if (++signingCalls === 1) {
							entered.resolve();
							await release.promise;
						}
						return defaultExpiresAt;
					},
				});
				const secondIssuer = fork();
				const { tokens } = await issuer.issueAccessToken();
				const send = (target: typeof secondIssuer, url: string, body: object) =>
					target.handler(
						new Request(url, {
							method: "POST",
							headers: {
								authorization: `Bearer ${tokens.access_token}`,
								"content-type": "application/json",
							},
							body: JSON.stringify(body),
						}),
					);
				async function prepare(
					mode: "immediate" | "deferred",
					second: boolean,
				) {
					const { proofJwt } = await createJwtProof({
						nonce: await issuer.nonce(),
					});
					const request = (url: string, body: Record<string, unknown>) =>
						second
							? send(secondIssuer, url, body)
							: issuer.requestCredential({
									accessToken: tokens.access_token,
									url,
									body,
								});
					const initial = () =>
						request(CREDENTIAL_URL, {
							credential_configuration_id: CONFIG_ID,
							proofs: { jwt: [proofJwt] },
						});
					if (mode === "immediate") return initial;
					shouldDefer = true;
					const response = await initial();
					shouldDefer = false;
					expect(response.status, await response.clone().text()).toBe(202);
					const { transaction_id } = await response.json();
					return () => request(DEFERRED_URL, { transaction_id });
				}
				const first = await prepare(firstMode, false);
				const second = await prepare(secondMode, true);
				const issuing = first();
				try {
					await Promise.race([entered.promise, issuing]);
					expect(signingCalls).toBe(1);
					const competing = await second();
					expect(competing.status, await competing.clone().text()).toBe(
						secondMode === "immediate" ? 503 : 202,
					);
					expect(await competing.json()).toMatchObject(
						secondMode === "immediate"
							? {
									error: "server_error",
									error_description: expect.stringContaining("reserved"),
								}
							: { error: "issuance_pending" },
					);
					expect(signingCalls).toBe(1);
				} finally {
					release.resolve();
					await issuing;
				}
				const issued = await issuing;
				expect(issued.status, await issued.clone().text()).toBe(200);
				expect(readCredential(await issued.json())).toBeTypeOf("string");
				expect(
					await adapter.count({
						model,
						where: [{ field: "status", value: 0 }],
					}),
				).toBe(1);
			},
		);

		it("commits just one of two simultaneous claims for an empty quota", async () => {
			const bothReady = Promise.withResolvers<void>();
			let approvals = 0;
			const { issuer, adapter, fork } = await startIssuer(name, {
				async resolveClaims() {
					if (++approvals === 2) bothReady.resolve();
					await bothReady.promise;
					return {};
				},
			});
			const { tokens } = await issuer.issueAccessToken();
			const first = await prepareRequest(issuer, tokens.access_token);
			const { proofJwt } = await createJwtProof({
				nonce: await issuer.nonce(),
			});
			const second = fork();
			const responses = await Promise.all([
				first(),
				second.handler(
					new Request(CREDENTIAL_URL, {
						method: "POST",
						headers: {
							authorization: `Bearer ${tokens.access_token}`,
							"content-type": "application/json",
						},
						body: JSON.stringify({
							credential_configuration_id: CONFIG_ID,
							proofs: { jwt: [proofJwt] },
						}),
					}),
				),
			]);
			const [issued, refused] = responses.sort((a, b) => a.status - b.status);
			expect(issued!.status, await issued!.clone().text()).toBe(200);
			expect([400, 503], await refused!.clone().text()).toContain(
				refused!.status,
			);
			expect(
				await adapter.count({ model, where: [{ field: "status", value: 0 }] }),
			).toBe(1);
		});

		it("holds a slot until signed expiration when signing starts after allocation", async () => {
			const { issuer, adapter } = await startIssuer(name, {
				credentialExpiresInSeconds: 30,
			});
			const first = await issuer.issueAccessToken();
			const second = await issuer.issueAccessToken();
			const create = adapter.create.bind(adapter);
			let delayed = false;
			vi.spyOn(adapter, "create").mockImplementation(async (query) => {
				const result = await create(query);
				if (!delayed && query.model === model) {
					delayed = true;
					vi.setSystemTime(Date.now() + 3_000);
				}
				return result;
			});
			vi.useFakeTimers({ toFake: ["Date"] });
			const allocation = Date.now();
			try {
				expect(
					(await (await prepareRequest(issuer, first.tokens.access_token))())
						.status,
				).toBe(200);
				expect(delayed).toBe(true);
				vi.setSystemTime(allocation + 31_000);
				const refused = await (
					await prepareRequest(issuer, second.tokens.access_token)
				)();
				expect(refused.status).toBe(400);
				expect(await refused.json()).toMatchObject({
					error: "credential_request_denied",
				});
				vi.setSystemTime(allocation + 34_000);
				expect(
					(await (await prepareRequest(issuer, second.tokens.access_token))())
						.status,
				).toBe(200);
			} finally {
				vi.useRealTimers();
			}
		});

		it("frees a slot at a shorter signed expiry and restores an expired credential outside the guard", async () => {
			const { issuer, adapter } = await startIssuer(name, {
				credentialExpiresInSeconds: 120,
				resolveCredentialExpiry: () => new Date(Date.now() + 15_000),
			});
			const { headers, tokens: first } = await issuer.issueAccessToken();
			const { tokens: second } = await issuer.issueAccessToken();
			expect(
				(await (await prepareRequest(issuer, first.access_token))()).status,
			).toBe(200);
			const original = await adapter.findOne<{ id: string }>({
				model,
				where: [{ field: "status", value: 0 }],
			});
			expect(original).not.toBeNull();
			vi.useFakeTimers({ toFake: ["Date"] });
			try {
				vi.setSystemTime(Date.now() + 20_000);
				expect(
					(await (await prepareRequest(issuer, second.access_token))()).status,
				).toBe(200);
				const update = (status: number) =>
					issuer.auth.api.updateCredentialStatus({
						headers,
						body: { credential_id: original!.id, status },
					});
				expect(await update(1)).toMatchObject({ status: 1 });
				const checkout = vi.spyOn(adapter, "transaction");
				expect(await update(0)).toMatchObject({ status: 0 });
				expect(checkout).not.toHaveBeenCalled();
			} finally {
				vi.useRealTimers();
			}
		});

		it("counts future signed validity only where intervals overlap", async () => {
			const now = Math.floor(Date.now() / 1000);
			let nbf: number | undefined = now + 60;
			let expiry = now + 120;
			const { issuer, adapter } = await startIssuer(name, {
				resolveClaims: () => ({ nbf }),
				resolveCredentialExpiry: () => new Date(expiry * 1000),
			});
			const send = async () => {
				const { tokens } = await issuer.issueAccessToken();
				return (await prepareRequest(issuer, tokens.access_token))();
			};
			const future = await send();
			expect(future.status, await future.clone().text()).toBe(200);
			expect(
				decodeJwt(readCredential(await future.json()).split("~")[0]!),
			).toMatchObject({ nbf, exp: expiry });
			expect(
				await adapter.findOne({
					model,
					where: [{ field: "status", value: 0 }],
				}),
			).toMatchObject({
				signedNotBefore: new Date(nbf * 1000),
				signedExpiresAt: new Date(expiry * 1000),
			});

			nbf = undefined;
			expiry = now + 90;
			const overlapping = await send();
			expect(overlapping.status).toBe(400);
			expect(await overlapping.json()).toMatchObject({
				error: "credential_request_denied",
				error_description: expect.stringContaining("maximum number"),
			});

			expiry = now + 60;
			const disjoint = await send();
			expect(disjoint.status, await disjoint.clone().text()).toBe(200);
		});

		it("accepts previously supported long configuration identifiers", async () => {
			const configurationId = "identity_" + "x".repeat(300);
			const { issuer } = await startIssuer(name, {
				credentialConfigurations: [
					{ id: configurationId, vct: "urn:example:long-id" },
				],
			});
			const { tokens } = await issuer.issueAccessToken({
				offer: { credential_configuration_id: configurationId },
			});
			const identifier =
				tokens.authorization_details?.[0]?.credential_identifiers?.[0];
			expect(identifier).toBeTypeOf("string");
			const issued = await (
				await prepareRequest(issuer, tokens.access_token, identifier)
			)();
			expect(issued.status, await issued.clone().text()).toBe(200);
		});

		it("removes the quota guard when Better Auth deletes the user", async () => {
			const { issuer, adapter } = await startIssuer(name);
			const { tokens, user } = await issuer.issueAccessToken();
			const issued = await (
				await prepareRequest(issuer, tokens.access_token)
			)();
			expect(issued.status).toBe(200);
			const model = "oidc4vciCredentialQuota";
			const where = [{ field: "userId", value: user.id }];
			expect(await adapter.count({ model, where })).toBe(1);

			const { internalAdapter } = await issuer.auth.$context;
			await internalAdapter.deleteUser(user.id);
			expect(await internalAdapter.findUserById(user.id)).toBeNull();
			expect(await adapter.count({ model, where })).toBe(0);
		});

		it("counts existing valid credentials and guards status restoration", async () => {
			const { issuer, adapter } = await startIssuer(name);
			const { tokens, user, headers } = await issuer.issueAccessToken();
			const existing = await adapter.create<
				Record<string, unknown>,
				{ id: string }
			>({
				model,
				data: {
					userId: user.id,
					credentialConfigurationId: CONFIG_ID,
					format: "dc+sd-jwt",
					statusListId: "default",
					statusListIndex: 0,
					status: 0,
					createdAt: new Date(),
				},
			});
			const identifier =
				tokens.authorization_details?.[0]?.credential_identifiers?.[0];
			expect(identifier).toBeTypeOf("string");
			const denied = await (
				await prepareRequest(issuer, tokens.access_token, identifier)
			)();
			expect(denied.status, await denied.clone().text()).toBe(400);
			expect(await denied.json()).toMatchObject({
				error: "credential_request_denied",
			});
			const change = (id: string, status: number) =>
				issuer.auth.api.updateCredentialStatus({
					headers,
					body: { credential_id: id, status },
				});
			expect(await change(existing.id, 0)).toMatchObject({ status: 0 });
			expect(await change(existing.id, 1)).toMatchObject({ status: 1 });
			expect(
				(
					await (
						await prepareRequest(issuer, tokens.access_token, identifier)
					)()
				).status,
			).toBe(200);
			await expect(change(existing.id, 0)).rejects.toMatchObject({
				body: { error: "credential_request_denied" },
			});
			const current = await adapter.findOne<{ id: string }>({
				model,
				where: [{ field: "status", value: 0 }],
			});
			expect(await change(current!.id, 1)).toMatchObject({ status: 1 });
			expect(await change(existing.id, 0)).toMatchObject({ status: 0 });
		});

		it("reclaims an abandoned reservation and fences the late signer", async () => {
			const entered = Promise.withResolvers<void>();
			const release = Promise.withResolvers<void>();
			let calls = 0;
			const { issuer, adapter } = await startIssuer(name, {
				async resolveCredentialExpiry({ defaultExpiresAt }) {
					if (++calls === 1) {
						entered.resolve();
						await release.promise;
					}
					return defaultExpiresAt;
				},
			});
			const { tokens } = await issuer.issueAccessToken();
			const first = await prepareRequest(issuer, tokens.access_token);
			const abandoned = first();
			try {
				await Promise.race([entered.promise, abandoned]);
				expect(calls).toBe(1);
				vi.useFakeTimers({ toFake: ["Date"] });
				const originalTime = Date.now();
				vi.setSystemTime(originalTime + 61_000);
				const replacement = await (
					await prepareRequest(issuer, tokens.access_token)
				)();
				expect(replacement.status, await replacement.clone().text()).toBe(200);
				vi.setSystemTime(originalTime);
				release.resolve();
				const late = await abandoned;
				expect(late.status, await late.clone().text()).toBe(503);
				expect(
					await adapter.count({
						model,
						where: [{ field: "status", value: 0 }],
					}),
				).toBe(1);
			} finally {
				release.resolve();
				vi.useRealTimers();
				await abandoned;
			}
		});
	});
}

it("cleans up a rollback probe whose lock write fails", async () => {
	const issuer = await createIssuer();
	const { tokens } = await issuer.issueAccessToken();
	const { adapter } = await issuer.auth.$context;
	const guard = "oidc4vciCredentialQuota";
	vi.spyOn(adapter, "transaction").mockImplementation((callback) =>
		callback(adapter),
	);
	const update = adapter.updateMany.bind(adapter);
	vi.spyOn(adapter, "updateMany")
		.mockImplementationOnce(async (query) => {
			expect(query.model).toBe(guard);
			throw new Error("test probe lock failure");
		})
		.mockImplementation(update);
	const response = await (await prepareRequest(issuer, tokens.access_token))();
	expect(response.status).toBe(500);
	expect(await adapter.count({ model: guard })).toBe(0);
});

it("restores a credential outside its quota window without checking the guard", async () => {
	const { issuer, adapter } = await startIssuer("SQLite", {
		credentialExpiresInSeconds: 30,
	});
	const { user, headers } = await issuer.issueAccessToken();
	const expired = await adapter.create<Record<string, unknown>, { id: string }>(
		{
			model,
			data: {
				userId: user.id,
				credentialConfigurationId: CONFIG_ID,
				format: "dc+sd-jwt",
				statusListId: "default",
				statusListIndex: 0,
				status: 1,
				createdAt: new Date(Date.now() - 31_000),
			},
		},
	);
	const transaction = vi.spyOn(adapter, "transaction");
	await expect(
		issuer.auth.api.updateCredentialStatus({
			headers,
			body: { credential_id: expired.id, status: 0 },
		}),
	).resolves.toMatchObject({ status: 0 });
	expect(transaction).not.toHaveBeenCalled();
	expect(await adapter.count({ model: "oidc4vciCredentialQuota" })).toBe(0);
});

it("rejects an adapter that commits writes from a rejected transaction callback", async () => {
	const issuer = await createIssuer();
	const { tokens } = await issuer.issueAccessToken();
	const { adapter } = await issuer.auth.$context;
	vi.spyOn(adapter, "transaction").mockImplementation((callback) =>
		callback(adapter),
	);

	const refused = await (await prepareRequest(issuer, tokens.access_token))();
	expect(refused.status).toBe(500);
	expect(await refused.json()).toMatchObject({
		error: "server_error",
		error_description: expect.stringContaining("rollback"),
	});
	expect(await adapter.count({ model })).toBe(0);
});

it("gives a newly inserted provisional entry a maintenance deadline before claim", async () => {
	const issuer = await createIssuer();
	const { tokens } = await issuer.issueAccessToken();
	const { adapter } = await issuer.auth.$context;
	const inserted = Promise.withResolvers<void>();
	const proceed = Promise.withResolvers<void>();
	const create = adapter.create.bind(adapter);
	vi.spyOn(adapter, "create").mockImplementation(async (query) => {
		const entry = await create(query);
		if (query.model === model) {
			inserted.resolve();
			await proceed.promise;
		}
		return entry;
	});

	const issuing = (await prepareRequest(issuer, tokens.access_token))();
	try {
		await Promise.race([inserted.promise, issuing]);
		const row = await adapter.findOne<{
			status: number;
			quotaReservationExpiresAt?: Date;
		}>({
			model,
			where: [],
		});
		expect(row?.status).toBeLessThan(0);
		expect(row?.quotaReservationExpiresAt?.getTime()).toBeGreaterThan(
			Date.now(),
		);
	} finally {
		proceed.resolve();
		await issuing;
	}
});

it("reports an adapter whose transactions cannot serialize quota claims", async () => {
	const issuer = await createIssuer({
		database: (options) =>
			memoryAdapter(
				Object.fromEntries(
					Object.keys(getAuthTables(options)).map((model) => [model, []]),
				),
			)(options),
	});
	const { headers } = await issuer.signInWithTestUser();
	const clientId = await issuer.createWalletClient(headers);
	const { code } = await issuer.createOffer(headers, {
		client_id: clientId,
		credential_configuration_id: CONFIG_ID,
	});
	const response = await issuer.redeem({ code, clientId });
	expect(response.status).toBe(500);
	expect(await response.json()).toMatchObject({
		error: "server_error",
		error_description: expect.stringContaining("serialize writes"),
	});
});

it("lets another wallet retry its identifier while a slow commit can still fail", async () => {
	const deadline = (Math.floor(Date.now() / 1000) + 60) * 1000;
	let reads = 0;
	const issuer = await createIssuer({
		oidc4vci: {
			maxValidCredentialsPerUser: 1,
			credentialClock: () => (++reads === 4 ? deadline - 2 : deadline - 10_000),
			resolveCredentialExpiry: () => new Date(deadline),
		},
	});
	const first = await issuer.issueAccessToken();
	const second = await issuer.issueAccessToken();
	const firstRequest = await prepareRequest(issuer, first.tokens.access_token);
	const requestSecond = async () => {
		const { proofJwt } = await createJwtProof({ nonce: await issuer.nonce() });
		const identifier =
			second.tokens.authorization_details?.[0]?.credential_identifiers?.[0];
		expect(identifier).toBeTypeOf("string");
		return issuer.requestCredential({
			accessToken: second.tokens.access_token,
			body: { credential_identifier: identifier, proofs: { jwt: [proofJwt] } },
		});
	};
	const { adapter } = await issuer.auth.$context;
	const committed = Promise.withResolvers<void>();
	const release = Promise.withResolvers<void>();
	const transaction = adapter.transaction.bind(adapter);
	let delayed = false;
	vi.spyOn(adapter, "transaction").mockImplementation(async (fn) => {
		const result = await transaction(fn);
		if (!delayed && reads === 4) {
			delayed = true;
			committed.resolve();
			await release.promise;
		}
		return result;
	});
	vi.useFakeTimers({ toFake: ["Date", "performance"] });
	const issuing = firstRequest();
	try {
		await Promise.race([committed.promise, issuing]);
		expect(delayed).toBe(true);
		const blocked = await requestSecond();
		vi.advanceTimersByTime(10);
		release.resolve();
		expect((await issuing).status).toBe(503);
		const retry = await requestSecond();
		expect(retry.status, await retry.clone().text()).toBe(200);
		expect(blocked.status).toBe(503);
		expect(blocked.headers.get("retry-after")).toBe("1");
	} finally {
		release.resolve();
		vi.useRealTimers();
		await issuing;
	}
});
