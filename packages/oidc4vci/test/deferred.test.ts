import { oauthProvider } from "@better-auth/oauth-provider";
import { betterAuth } from "better-auth";
import { base64url, exportJWK, generateKeyPair, jwtVerify } from "jose";
import { describe, expect, it, vi } from "vitest";
import type { Oidc4vciOptions } from "../src";
import { oidc4vci } from "../src";
import {
	BASE_URL,
	CONFIG_ID,
	createIssuer,
	createJwtProof,
	createSecondaryStorage,
	DEFERRED_URL,
	readCredential,
} from "./issuer";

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
		expect(pending.status).toBe(202);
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
	const oidc4vciOptions = {
		credentialConfigurations: [{ id: CONFIG_ID, vct: "urn:example:kyc:v1" }],
		deferredIssuance: { shouldDefer: () => true },
		...options,
	};
	const issuer = await createIssuer({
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
	await second.$context;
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
	return { ...context, poll, pollSecond, transaction_id };
}

it.each(["returns null", "throws"] as const)(
	"keeps the approved transaction retrievable when the claim %s",
	async (failure) => {
		const { adapter, poll, pollSecond } = await startDeferred();
		const claim = vi
			.spyOn(adapter, "incrementOne")
			.mockImplementationOnce(async () => {
				if (failure === "returns null") return null;
				throw new Error("test storage unavailable");
			});
		const refused = await poll();
		expect(refused.status).toBe(500);
		expect(await refused.json()).toMatchObject({ error: "server_error" });
		expect(claim).toHaveBeenCalledOnce();
		expect(await adapter.count({ model: "oidc4vciIssuedCredential" })).toBe(0);
		expect((await pollSecond()).status).toBe(200);
	},
);

it.each(["database", "database and cache"] as const)(
	"recovers an expired lease across issuer instances using %s and fences the old owner",
	async (storage) => {
		const signing = Promise.withResolvers<void>();
		const finishSigning = Promise.withResolvers<void>();
		const resolveCredentialHeaders = vi
			.fn<NonNullable<Oidc4vciOptions["resolveCredentialHeaders"]>>()
			.mockImplementationOnce(async () => {
				signing.resolve();
				await finishSigning.promise;
				return {};
			})
			.mockReturnValue({});
		const { adapter, poll, pollSecond, transaction_id } = await startDeferred(
			{
				resolveCredentialHeaders,
			},
			storage,
		);
		const first = poll();
		try {
			await Promise.race([signing.promise, first]);
			const busy = await pollSecond();
			expect(busy.status).toBe(202);
			expect(await busy.json()).toMatchObject({ transaction_id, interval: 1 });
			expect(resolveCredentialHeaders).toHaveBeenCalledOnce();

			// Move beyond the lease without expiring the transaction or access token.
			vi.useFakeTimers({ toFake: ["Date"] });
			vi.setSystemTime(Date.now() + 61_000);
			const polls = await Promise.all([pollSecond(), pollSecond()]);
			expect(polls.filter(({ status }) => status === 200)).toHaveLength(1);
			expect(
				polls.every(({ status }) => [200, 202, 400].includes(status)),
			).toBe(true);
		} finally {
			finishSigning.resolve();
			const stale = await first;
			vi.useRealTimers();
			expect(stale.status).toBe(400);
			expect(await stale.json()).toMatchObject({
				error: "invalid_transaction_id",
			});
		}
		expect(await adapter.count({ model: "oidc4vciIssuedCredential" })).toBe(1);
		expect((await poll()).status).toBe(400);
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

it("retains the approved record when the lease release fails after a clock delay", async () => {
	const deadline = (Math.floor(Date.now() / 1000) + 60) * 1000;
	let reads = 0;
	const { adapter, poll, pollSecond, transaction_id } = await startDeferred({
		credentialClock: () => {
			if (++reads === 4) {
				vi.advanceTimersByTime(10);
				return deadline - 2;
			}
			return deadline - 10_000;
		},
		resolveCredentialExpiry: () => new Date(deadline),
	});
	const increment = adapter.incrementOne.bind(adapter);
	const claim = vi
		.spyOn(adapter, "incrementOne")
		.mockImplementationOnce(increment)
		.mockRejectedValueOnce(new Error("test storage unavailable"));
	vi.useFakeTimers({ toFake: ["Date", "performance"] });
	try {
		const refused = await poll();
		expect(refused.status).toBe(500);
		expect(await refused.json()).toMatchObject({ error: "server_error" });
		expect(claim).toHaveBeenCalledTimes(2);
		expect(await adapter.count({ model: "oidc4vciIssuedCredential" })).toBe(0);
		const pending = await pollSecond();
		expect(pending.status).toBe(202);
		expect(await pending.json()).toMatchObject({ transaction_id });
		vi.setSystemTime(Date.now() + 61_000);
		expect((await pollSecond()).status).toBe(200);
	} finally {
		vi.useRealTimers();
	}
});

/** @see https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3 */
it("defers a delayed immediate request with the original holder proof and authorization", async () => {
	const deadline = (Math.floor(Date.now() / 1000) + 60) * 1000;
	let reads = 0;
	const shouldDefer = vi.fn(() => false);
	const issuer = await createIssuer({
		oidc4vci: {
			deferredIssuance: { shouldDefer, intervalSeconds: 2 },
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
	const credentialIdentifier =
		tokens.authorization_details?.[0]?.credential_identifiers?.[0];
	expect(credentialIdentifier).toBeTypeOf("string");
	const { proofJwt, jwk } = await createJwtProof({
		nonce: await issuer.nonce(),
	});
	vi.useFakeTimers({ toFake: ["performance"] });
	try {
		const response = await issuer.requestCredential({
			accessToken: tokens.access_token,
			body: {
				credential_identifier: credentialIdentifier,
				proofs: { jwt: [proofJwt] },
			},
		});
		expect(shouldDefer).toHaveBeenCalledOnce();
		expect(response.status).toBe(202);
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
});
