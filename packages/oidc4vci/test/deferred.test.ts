import { base64url, exportJWK, generateKeyPair, jwtVerify } from "jose";
import { describe, expect, it, vi } from "vitest";
import {
	BASE_URL,
	CONFIG_ID,
	createIssuer,
	createJwtProof,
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
	const bothSigning = Promise.withResolvers<void>();
	const finishSigning = Promise.withResolvers<void>();
	let signingRetries = 0;
	const signer = vi.fn(async (data: string) => {
		if (++signingRetries === 2) bothSigning.resolve();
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
			deferredIssuance: { shouldDefer: () => true },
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

	const retries = [poll(), poll()];
	await Promise.race([bothSigning.promise, ...retries]);
	finishSigning.resolve();
	const [first, second] = (await Promise.all(retries)).sort(
		(a, b) => a.status - b.status,
	);
	expect(first!.status).toBe(200);
	expect(signer).toHaveBeenCalledTimes(3);
	const credential = readCredential(await first!.json()).split("~")[0]!;
	const { payload } = await jwtVerify<{
		status: { status_list: { idx: number } };
	}>(credential, key.publicKey, { algorithms: ["EdDSA"] });
	expect(second!.status).toBe(400);
	expect(await second!.json()).toMatchObject({
		error: "invalid_transaction_id",
	});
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
