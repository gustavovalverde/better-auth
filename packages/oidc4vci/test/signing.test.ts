import type { JWKOptions, Jwk } from "better-auth/plugins/jwt";
import { generateExportedKeyPair } from "better-auth/plugins/jwt";
import type { JWK } from "jose";
import {
	base64url,
	createLocalJWKSet,
	exportJWK,
	generateKeyPair,
	jwtVerify,
	SignJWT,
} from "jose";
import { expect, it, vi } from "vitest";
import {
	AUTH_BASE_URL,
	BASE_URL,
	CONFIG_ID,
	createIssuer,
	createJwtProof,
	readCredential,
} from "./issuer";

async function createEncryptedKeyring() {
	const key = await crypto.subtle.generateKey(
		{ name: "AES-GCM", length: 256 },
		false,
		["encrypt", "decrypt"],
	);
	const rows: Jwk[] = [];
	const adapter = {
		async getJwks() {
			return Promise.all(
				rows.map(async (row) => {
					const [iv, ciphertext] = row.privateKey.split(".");
					const plaintext = await crypto.subtle.decrypt(
						{ name: "AES-GCM", iv: new Uint8Array(base64url.decode(iv!)) },
						key,
						new Uint8Array(base64url.decode(ciphertext!)),
					);
					return { ...row, privateKey: new TextDecoder().decode(plaintext) };
				}),
			);
		},
		async createJwk(jwk: Omit<Jwk, "id">) {
			const row = { ...jwk, id: crypto.randomUUID() };
			const iv = crypto.getRandomValues(new Uint8Array(12));
			const ciphertext = await crypto.subtle.encrypt(
				{ name: "AES-GCM", iv },
				key,
				new TextEncoder().encode(row.privateKey),
			);
			rows.push({
				...row,
				privateKey: `${base64url.encode(iv)}.${base64url.encode(new Uint8Array(ciphertext))}`,
			});
			return row;
		},
	};
	return { adapter, rows };
}

async function issue(
	issuer: Awaited<ReturnType<typeof createIssuer>>,
	id: string,
	beforeRequest?: () => void,
) {
	const { tokens } = await issuer.issueAccessToken({
		offer: { credential_configuration_id: id },
	});
	const { proofJwt } = await createJwtProof({ nonce: await issuer.nonce() });
	beforeRequest?.();
	const response = await issuer.requestCredential({
		accessToken: tokens.access_token,
		body: { credential_configuration_id: id, proofs: { jwt: [proofJwt] } },
	});
	const body = await response.json();
	expect(response.status, JSON.stringify(body)).toBe(200);
	return readCredential(body).split("~")[0]!;
}

function verifier(rows: Jwk[]) {
	return createLocalJWKSet({
		keys: rows.map((row) => ({
			...(JSON.parse(row.publicKey) as JWK),
			kid: row.id,
			alg: row.alg,
		})),
	});
}

it("issues a verifiable credential when the raw signer owns the private key", async () => {
	const key = await generateKeyPair("EdDSA", { extractable: false });
	const readPrivateKey = vi.fn(() => "signer-slot-1");
	const row: Jwk = {
		id: "external-1",
		alg: "EdDSA",
		publicKey: JSON.stringify(await exportJWK(key.publicKey)),
		get privateKey() {
			return readPrivateKey();
		},
		createdAt: new Date(),
	};
	const getJwks = vi.fn(async () => [row]);
	const credentialSigner = vi.fn(async (data: string) => {
		const signature = await crypto.subtle.sign(
			"Ed25519",
			key.privateKey,
			new TextEncoder().encode(data),
		);
		return base64url.encode(new Uint8Array(signature));
	});
	const issuer = await createIssuer({
		disableOAuthJwt: true,
		jwt: {
			disableSettingJwtHeader: true,
			jwt: { issuer: BASE_URL },
			jwks: {
				disablePrivateKeyEncryption: true,
				keyPairConfig: { alg: "EdDSA" },
			},
			adapter: { getJwks },
		},
		oidc4vci: { credentialSigner },
	});

	const credential = await issue(issuer, CONFIG_ID, () => getJwks.mockClear());
	const { protectedHeader } = await jwtVerify(credential, key.publicKey, {
		algorithms: ["EdDSA"],
		issuer: BASE_URL,
	});
	expect(protectedHeader.kid).toBe(row.id);
	expect(getJwks).toHaveBeenCalledTimes(1);
	expect(readPrivateKey).not.toHaveBeenCalled();
	expect(credentialSigner).toHaveBeenCalledExactlyOnceWith(
		credential.split(".").slice(0, 2).join("."),
	);
});

it.each([
	{ case: "a missing", algorithm: "ML-DSA-65", expired: false },
	{ case: "an expired", algorithm: "EdDSA", expired: true },
] as const)(
	"refuses $case external signing key before provisioning or signing",
	async ({ algorithm, expired }) => {
		const key = await generateKeyPair("EdDSA");
		let provisioned = 0;
		const createJwk = async () => {
			provisioned++;
			throw new Error("external signing must not provision a local key");
		};
		const credentialSigner = vi.fn(async () => "unused");
		const issuer = await createIssuer({
			disableOAuthJwt: true,
			jwt: {
				disableSettingJwtHeader: true,
				jwt: { issuer: BASE_URL },
				jwks: {
					keyPairConfigs: [
						{ alg: "ML-DSA-65" },
						{ alg: "EdDSA" },
					] as JWKOptions[],
				},
				adapter: {
					getJwks: async () => [
						{
							id: "external-1",
							alg: "EdDSA",
							publicKey: JSON.stringify(await exportJWK(key.publicKey)),
							privateKey: "signer-slot-1",
							createdAt: new Date(0),
							...(expired && { expiresAt: new Date(1) }),
						},
					],
					createJwk,
				},
			},
			oidc4vci: {
				credentialConfigurations: [
					{
						id: CONFIG_ID,
						vct: "urn:example:kyc:v1",
						signingAlgorithm: algorithm,
					},
				],
				credentialSigner,
			},
		});
		const { tokens } = await issuer.issueAccessToken();
		const { proofJwt } = await createJwtProof({ nonce: await issuer.nonce() });
		const res = await issuer.requestCredential({
			accessToken: tokens.access_token,
			body: {
				credential_configuration_id: CONFIG_ID,
				proofs: { jwt: [proofJwt] },
			},
		});
		expect(provisioned).toBe(0);
		expect(credentialSigner).not.toHaveBeenCalled();
		expect(res.status).toBe(500);
		expect(await res.json()).toMatchObject({
			message: `no active ${algorithm} key for credentialSigner`,
		});
	},
);

it("uses the key selected for the credential headers even if the key rotates before signing", async () => {
	const { adapter, rows } = await createEncryptedKeyring();
	let selectedKid: string | undefined;
	let replacementKid: string | undefined;
	const issuer = await createIssuer({
		disableOAuthJwt: true,
		jwt: {
			adapter,
			disableSettingJwtHeader: true,
			jwt: { issuer: BASE_URL },
			jwks: { disablePrivateKeyEncryption: true },
		},
		oidc4vci: {
			async resolveCredentialHeaders({ kid }) {
				if (replacementKid) return { selected_kid: kid };
				selectedKid = kid;
				const selected = rows.find((row) => row.id === kid)!;
				const { publicWebKey, privateWebKey } = await generateExportedKeyPair();
				const replacement = await adapter.createJwk({
					alg: "EdDSA",
					publicKey: JSON.stringify(publicWebKey),
					privateKey: JSON.stringify(privateWebKey),
					createdAt: new Date(selected.createdAt.getTime() + 1),
				});
				selected.expiresAt = new Date();
				replacementKid = replacement.id;
				return { selected_kid: kid };
			},
		},
	});

	const credential = await issue(issuer, CONFIG_ID, () => {
		expect(rows).toHaveLength(0);
	});
	expect(replacementKid).toBeDefined();
	expect(selectedKid).not.toBe(replacementKid);
	const { protectedHeader } = await jwtVerify(
		credential,
		verifier(rows.filter((row) => row.id === selectedKid)),
		{ algorithms: ["EdDSA"], issuer: BASE_URL },
	);
	expect(protectedHeader.kid).toBe(selectedKid);
	expect(protectedHeader.selected_kid).toBe(selectedKid);

	const nextCredential = await issue(issuer, CONFIG_ID);
	const next = await jwtVerify(nextCredential, verifier(rows), {
		algorithms: ["EdDSA"],
		issuer: BASE_URL,
	});
	expect(next.protectedHeader.kid).toBe(replacementKid);
});

const supportsMlDsa = await generateKeyPair("ML-DSA-65").then(
	() => true,
	(error: unknown) => {
		if (error instanceof DOMException && error.name === "NotSupportedError") {
			return false;
		}
		throw error;
	},
);

it.each(["ES256", "EdDSA"] as const)(
	"requires the custom status-list signer to honor ES256 when it signs with %s",
	async (alg) => {
		const key = await generateKeyPair(alg);
		const issuer = await createIssuer({
			jwt: {
				jwks: {
					keyPairConfig: { alg: "EdDSA" },
					remoteUrl: `${BASE_URL}/keys`,
				},
				jwt: {
					issuer: BASE_URL,
					sign: async (payload, header, signingConfig) => {
						expect(signingConfig?.signingAlgorithm).toBe("ES256");
						return new SignJWT(payload)
							.setProtectedHeader({ ...header, alg, kid: "remote-key" })
							.sign(key.privateKey);
					},
				},
			},
			oidc4vci: {
				statusList: { signingAlgorithm: "ES256" },
				resolveCredentialHeaders: vi.fn(() => {
					throw new Error("the remote signer owns the status list headers");
				}),
			},
		});
		const response = await issuer.customFetchImpl(
			`${AUTH_BASE_URL}/oidc4vci/status-list`,
		);
		if (alg !== "ES256") {
			expect(response.status).toBe(500);
			expect(await response.json()).toMatchObject({
				message:
					"jwt.sign did not use the configured status list signing algorithm",
			});
			return;
		}
		expect(response.status).toBe(200);
		const { protectedHeader } = await jwtVerify(
			await response.text(),
			key.publicKey,
			{
				algorithms: ["ES256"],
				issuer: BASE_URL,
				typ: "statuslist+jwt",
			},
		);
		expect(protectedHeader.kid).toBe("remote-key");
	},
);

it.skipIf(!supportsMlDsa)(
	"pins each configuration and the status list to its configured algorithm",
	async () => {
		const { adapter, rows } = await createEncryptedKeyring();
		const pqId = "kyc_sdjwt_pq";
		const issuer = await createIssuer({
			disableOAuthJwt: true,
			jwt: {
				adapter,
				disableSettingJwtHeader: true,
				jwt: { issuer: BASE_URL },
				jwks: {
					disablePrivateKeyEncryption: true,
					keyPairConfig: { alg: "RS256", modulusLength: 3072 },
					keyPairConfigs: [{ alg: "ES256" }],
				},
			},
			oidc4vci: {
				credentialConfigurations: [
					{ id: CONFIG_ID, vct: "urn:example:kyc:v1" },
					{
						id: pqId,
						vct: "urn:example:kyc:pq",
						signingAlgorithm: "ML-DSA-65",
					},
				],
				statusList: { signingAlgorithm: "ES256" },
				resolveCredentialHeaders: () => ({
					alg: "EdDSA",
					kid: "different-key",
					typ: "JWT",
				}),
			},
		});
		const metadata = await issuer.auth.api.getCredentialIssuerMetadata();
		const configuration = metadata.credential_configurations_supported;
		expect(
			configuration[CONFIG_ID].credential_signing_alg_values_supported,
		).toEqual(["RS256"]);
		expect(configuration[pqId].credential_signing_alg_values_supported).toEqual(
			["ML-DSA-65"],
		);
		expect(rows).toHaveLength(0);

		const pqCredential = await issue(issuer, pqId, () => {
			expect(rows).toHaveLength(0);
		});
		const pq = await jwtVerify(pqCredential, verifier(rows), {
			algorithms: ["ML-DSA-65"],
			issuer: BASE_URL,
			typ: "dc+sd-jwt",
		});
		const pqKey = rows.find(({ id }) => id === pq.protectedHeader.kid)!;
		expect(JSON.parse(pqKey.publicKey)).toMatchObject({
			kty: "AKP",
			alg: "ML-DSA-65",
			pub: expect.any(String),
		});
		expect(JSON.parse(pqKey.publicKey)).not.toHaveProperty("priv");

		const statusUri = (pq.payload.status as { status_list: { uri: string } })
			.status_list.uri;
		expect(statusUri).toBe(`${AUTH_BASE_URL}/oidc4vci/status-list`);
		const status = await issuer.customFetchImpl(statusUri);
		expect(status.status).toBe(200);
		const statusToken = await jwtVerify(await status.text(), verifier(rows), {
			algorithms: ["ES256"],
			issuer: BASE_URL,
			typ: "statuslist+jwt",
		});
		expect(statusToken.payload.aud).toBeUndefined();
		expect(rows.at(-1)?.id).toBe(statusToken.protectedHeader.kid);

		const classical = await jwtVerify(
			await issue(issuer, CONFIG_ID),
			verifier(rows),
			{
				algorithms: ["RS256"],
				issuer: BASE_URL,
			},
		);
		expect(classical.protectedHeader.kid).toBe(
			rows.find(({ alg }) => alg === "RS256")?.id,
		);
		const nextPq = await jwtVerify(await issue(issuer, pqId), verifier(rows), {
			algorithms: ["ML-DSA-65"],
			issuer: BASE_URL,
		});
		expect(nextPq.protectedHeader.kid).toBe(pq.protectedHeader.kid);
	},
);
