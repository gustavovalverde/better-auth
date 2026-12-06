import type { GenericEndpointContext } from "@better-auth/core";
import { runWithAdapter } from "@better-auth/core/context";
import { oauthProvider } from "@better-auth/oauth-provider";
import { createAuthMiddleware } from "better-auth/api";
import type { JWKOptions, Jwk, JwtOptions } from "better-auth/plugins/jwt";
import { generateExportedKeyPair, jwt } from "better-auth/plugins/jwt";
import { getTestInstance } from "better-auth/test";
import type { JWK } from "jose";
import {
	base64url,
	createLocalJWKSet,
	exportJWK,
	generateKeyPair,
	importJWK,
	jwtVerify,
	SignJWT,
} from "jose";
import { expect, it, vi } from "vitest";
import type { CredentialSigningKey } from "../src";
import { oidc4vci } from "../src";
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

async function requestCredential(
	issuer: Awaited<ReturnType<typeof createIssuer>>,
	id: string,
	beforeRequest?: () => void,
) {
	const { tokens } = await issuer.issueAccessToken({
		offer: { credential_configuration_id: id },
	});
	const { proofJwt } = await createJwtProof({ nonce: await issuer.nonce() });
	beforeRequest?.();
	return issuer.requestCredential({
		accessToken: tokens.access_token,
		body: { credential_configuration_id: id, proofs: { jwt: [proofJwt] } },
	});
}

async function issue(
	issuer: Awaited<ReturnType<typeof createIssuer>>,
	id: string,
	beforeRequest?: () => void,
) {
	const response = await requestCredential(issuer, id, beforeRequest);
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

it("preserves the default protected header order", async () => {
	const issuer = await createIssuer();
	const credential = await issue(issuer, CONFIG_ID);
	const jwks = await issuer.auth.api.getJwks();
	const { protectedHeader } = await jwtVerify(
		credential,
		createLocalJWKSet(jwks),
	);
	const encodedHeader = credential.split(".")[0]!;
	expect(new TextDecoder().decode(base64url.decode(encodedHeader))).toBe(
		JSON.stringify({
			typ: "dc+sd-jwt",
			kid: protectedHeader.kid,
			alg: protectedHeader.alg,
		}),
	);
});

it("issues a verifiable credential when the raw signer owns the private key", async () => {
	const key = await generateKeyPair("EdDSA", { extractable: false });
	const publicJwk = await exportJWK(key.publicKey);
	const row = {
		id: "external-1",
		alg: "EdDSA",
		publicKey: JSON.stringify(publicJwk),
		createdAt: new Date(),
	} satisfies CredentialSigningKey;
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
				remoteUrl: `${BASE_URL}/keys`,
				keyPairConfig: { alg: "EdDSA" },
			},
		},
		oidc4vci: {
			credentialSigner,
			getCredentialSigningKeys: async () => [row],
			resolvePublishedJwks: () => ({ keys: [{ ...publicJwk, kid: row.id }] }),
		},
	});

	const { adapter } = await issuer.auth.$context;
	const findMany = vi.spyOn(adapter, "findMany");
	const credential = await issue(issuer, CONFIG_ID);
	const { protectedHeader } = await jwtVerify(credential, key.publicKey, {
		algorithms: ["EdDSA"],
		issuer: BASE_URL,
	});
	expect(protectedHeader.kid).toBe(row.id);
	const jwksReads = findMany.mock.calls
		.map(([query]) => query)
		.filter(({ model }) => model === "jwks");
	expect(jwksReads).toHaveLength(0);
	expect(await adapter.count({ model: "jwks" })).toBe(0);
	expect(credentialSigner).toHaveBeenCalledExactlyOnceWith(
		credential.split(".").slice(0, 2).join("."),
	);
});

it("refuses to use the ordinary JWT key table for an unconfigured external signer", async () => {
	await expect(
		createIssuer({
			oidc4vci: { credentialSigner: async () => "unused" },
		}),
	).rejects.toThrow(
		"OID4VCI credentialSigner requires getCredentialSigningKeys, jwks.remoteUrl, and resolvePublishedJwks",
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
					remoteUrl: `${BASE_URL}/keys`,
					keyPairConfig: { alg: "EdDSA" },
				},
				adapter: {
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
				resolvePublishedJwks: () => ({ keys: [] }),
				getCredentialSigningKeys: async () => [
					{
						id: "external-1",
						alg: "EdDSA",
						publicKey: JSON.stringify(await exportJWK(key.publicKey)),
						createdAt: new Date(0),
						...(expired && { expiresAt: new Date(1) }),
					},
				],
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

it("refuses an undeclared non-primary local signing algorithm at init", async () => {
	await expect(
		createIssuer({
			oidc4vci: {
				credentialConfigurations: [
					{
						id: CONFIG_ID,
						vct: "urn:example:kyc:v1",
						signingAlgorithm: "ML-DSA-65",
					},
				],
			},
		}),
	).rejects.toThrow(
		"OID4VCI local signing with ML-DSA-65 requires jwt.jwks.keyPairConfigs",
	);
});

it("refuses a signing key removed from the JWT key set before signing", async () => {
	const { adapter, rows } = await createEncryptedKeyring();
	const issuer = await createIssuer({
		disableOAuthJwt: true,
		jwt: {
			adapter,
			disableSettingJwtHeader: true,
			jwt: { issuer: BASE_URL },
			jwks: { disablePrivateKeyEncryption: true, jwksPath: "/issuer-keys" },
		},
		oidc4vci: {
			async resolveCredentialHeaders({ kid }) {
				const selected = rows.shift();
				expect(selected?.id).toBe(kid);
				const { publicWebKey, privateWebKey } = await generateExportedKeyPair();
				await adapter.createJwk({
					alg: "EdDSA",
					publicKey: JSON.stringify(publicWebKey),
					privateKey: JSON.stringify(privateWebKey),
					createdAt: new Date(),
				});
				return {};
			},
		},
	});

	const res = await requestCredential(issuer, CONFIG_ID);
	expect(res.status).toBe(500);
	expect(await res.json()).toMatchObject({
		message: "credential signing key is not available in the published JWKS",
	});
	const published = await issuer.customFetchImpl(
		`${AUTH_BASE_URL}/issuer-keys`,
	);
	expect(published.status).toBe(200);
	expect(await published.json()).toMatchObject({
		keys: [{ kid: rows[0]!.id }],
	});
	const { adapter: db } = await issuer.auth.$context;
	expect(await db.count({ model: "oidc4vciIssuedCredential" })).toBe(0);
});

it("refuses to provision a signing key beyond the JWKS row limit", async () => {
	const { publicWebKey } = await generateExportedKeyPair();
	const issuer = await createIssuer({
		disableOAuthJwt: true,
		defaultFindManyLimit: 1,
		jwt: { disableSettingJwtHeader: true, jwt: { issuer: BASE_URL } },
	});
	const { adapter } = await issuer.auth.$context;
	await adapter.create({
		model: "jwks",
		data: {
			alg: "EdDSA",
			publicKey: JSON.stringify(publicWebKey),
			privateKey: "retired",
			createdAt: new Date(0),
			expiresAt: new Date(Date.now() - 10_000),
		},
	});
	const active = await generateExportedKeyPair();
	await adapter.create({
		model: "jwks",
		data: {
			alg: "EdDSA",
			publicKey: JSON.stringify(active.publicWebKey),
			privateKey: JSON.stringify(active.privateWebKey),
			createdAt: new Date(),
		},
	});
	const res = await requestCredential(issuer, CONFIG_ID);
	expect(res.status).toBe(500);
	expect(await res.json()).toMatchObject({
		message: "credential signing key is not available in the published JWKS",
	});
	expect(await adapter.count({ model: "jwks" })).toBe(2);
	const { keys } = await issuer.auth.api.getJwks();
	expect(keys).toEqual([expect.objectContaining(publicWebKey)]);
});

it("uses each auth instance's own JWT key set", async () => {
	const first = await createIssuer();
	const second = await createIssuer();

	const firstCredential = await issue(first, CONFIG_ID);
	const secondCredential = await issue(second, CONFIG_ID);
	const firstJwks = createLocalJWKSet(await first.auth.api.getJwks());
	const secondJwks = createLocalJWKSet(await second.auth.api.getJwks());

	await jwtVerify(firstCredential, firstJwks);
	await jwtVerify(secondCredential, secondJwks);
	await jwtVerify(await issue(first, CONFIG_ID), firstJwks);
	await expect(jwtVerify(secondCredential, firstJwks)).rejects.toMatchObject({
		code: "ERR_JWKS_NO_MATCHING_KEY",
	});
});

async function createKeyRow(id: string): Promise<Jwk> {
	const { publicWebKey, privateWebKey } = await generateExportedKeyPair();
	return {
		id,
		alg: "EdDSA",
		publicKey: JSON.stringify(publicWebKey),
		privateKey: JSON.stringify(privateWebKey),
		createdAt: new Date(),
	};
}

it("rejects signing keys absent from the anonymous advertised JWKS", async () => {
	const publicKey = await createKeyRow("public");
	const tenantKey = await createKeyRow("tenant");
	const jwksPath = "/issuer-keys";
	const jwksUrl = `${AUTH_BASE_URL}${jwksPath}`;
	const getJwks = vi.fn(async ({ request, headers }: GenericEndpointContext) =>
		request?.url === jwksUrl &&
		request.method === "GET" &&
		!headers?.has("authorization") &&
		!headers?.has("cookie")
			? [publicKey]
			: [tenantKey],
	);
	const issuer = await createIssuer({
		disableOAuthJwt: true,
		jwt: {
			disableSettingJwtHeader: true,
			jwt: { issuer: BASE_URL },
			jwks: { disablePrivateKeyEncryption: true, jwksPath },
			adapter: { getJwks },
		},
	});
	const jwks = await issuer.customFetchImpl(jwksUrl);
	expect(jwks.status).toBe(200);
	expect(await jwks.json()).toMatchObject({ keys: [{ kid: publicKey.id }] });
	getJwks.mockClear();

	const credential = await requestCredential(issuer, CONFIG_ID);
	const list = await issuer.customFetchImpl(
		`${AUTH_BASE_URL}/oidc4vci/status-list`,
		{ headers: { cookie: "tenant=example" } },
	);
	for (const response of [credential, list]) {
		const body = await response.json();
		expect(response.status, JSON.stringify(body)).toBe(500);
		expect(body).toMatchObject({
			message: "credential signing key is not available in the published JWKS",
		});
	}
	const anonymousReads = getJwks.mock.calls
		.map(([ctx]) => ctx)
		.filter(({ request }) => request?.url === jwksUrl);
	expect(anonymousReads).toHaveLength(2);
	for (const { path, request, headers } of anonymousReads) {
		expect(path).toBe(jwksPath);
		expect(request?.method).toBe("GET");
		expect([...request!.headers]).toEqual([]);
		expect([...headers!]).toEqual([]);
	}
});

it("checks the anonymous JWKS for headers-only status-list calls", async () => {
	const publicKey = await createKeyRow("public");
	const tenantKey = await createKeyRow("tenant");
	const issuer = await createIssuer({
		disableOAuthJwt: true,
		jwt: {
			jwks: { disablePrivateKeyEncryption: true },
			adapter: {
				async getJwks({ path, request, headers }) {
					if (request?.url === `${AUTH_BASE_URL}/jwks`) {
						return [publicKey, tenantKey];
					}
					if (path === "/oidc4vci/status-list" && headers?.get("x-tenant")) {
						return [tenantKey];
					}
					return [publicKey];
				},
			},
		},
	});
	const jwks = await issuer.customFetchImpl(`${AUTH_BASE_URL}/jwks`);
	expect(jwks.status).toBe(200);
	const verify = createLocalJWKSet(await jwks.json());
	const list = await issuer.auth.api.statusList({
		headers: new Headers({ "x-tenant": "example" }),
		query: {},
		asResponse: true,
	});
	expect(list.status).toBe(200);
	const { protectedHeader } = await jwtVerify(await list.text(), verify);
	expect(protectedHeader.kid).toBe(tenantKey.id);
});

it("uses the registered JWT publisher after another plugin replaces it during init", async () => {
	const registered = await createKeyRow("registered");
	const replacement = await createKeyRow("replacement");
	const replacementReads = vi.fn(async () => [replacement]);
	const issuer = await createIssuer({
		disableOAuthJwt: true,
		jwt: {
			jwks: { disablePrivateKeyEncryption: true },
			adapter: { getJwks: async () => [registered] },
		},
		plugins: [
			{
				id: "replace-jwt",
				init(ctx) {
					ctx.options.plugins = ctx.options.plugins?.map((plugin) =>
						plugin.id === "jwt"
							? jwt({
									jwks: { disablePrivateKeyEncryption: true },
									adapter: { getJwks: replacementReads },
								})
							: plugin,
					);
				},
			},
		],
	});
	const jwks = await issuer.customFetchImpl(`${AUTH_BASE_URL}/jwks`);
	expect(jwks.status).toBe(200);
	const published = await jwks.json();
	expect(published).toMatchObject({ keys: [{ kid: registered.id }] });
	const list = await issuer.customFetchImpl(
		`${AUTH_BASE_URL}/oidc4vci/status-list`,
	);
	expect(list.status).toBe(200);
	const { protectedHeader } = await jwtVerify(
		await list.text(),
		createLocalJWKSet(published),
	);
	expect(protectedHeader.kid).toBe(registered.id);
	expect(replacementReads).not.toHaveBeenCalled();
});

it.each(["before", "after"] as const)(
	"checks the finalized JWKS endpoint when JWT is replaced %s OAuth Provider initializes",
	async (placement) => {
		const published = await createKeyRow("published");
		const replacement =
			placement === "after" ? await createKeyRow("replacement") : published;
		const options = { jwks: { disablePrivateKeyEncryption: true } };
		const originalJwt = jwt({
			...options,
			adapter: { getJwks: async () => [published] },
		});
		const replacementReads = vi.fn(async () => [replacement]);
		const replacementJwt = jwt({
			...options,
			adapter: { getJwks: replacementReads },
		});
		const replaceJwt = {
			id: "replace-jwt-before-vci",
			init(ctx: GenericEndpointContext["context"]) {
				ctx.options.plugins = ctx.options.plugins?.map((plugin) =>
					plugin === originalJwt ? replacementJwt : plugin,
				);
			},
		};
		const provider = oauthProvider({
			disableJwtPlugin: true,
			loginPage: "/login",
			consentPage: "/consent",
		});
		const log = vi.fn();
		const { auth } = await getTestInstance(
			{
				baseURL: BASE_URL,
				logger: { level: "error", log },
				plugins: [
					originalJwt,
					...(placement === "after"
						? [provider, replaceJwt]
						: [replaceJwt, provider]),
					oidc4vci({
						credentialConfigurations: [
							{ id: CONFIG_ID, vct: "urn:example:kyc:v1" },
						],
					}),
				],
			},
			{ disableTestUser: true },
		);
		const jwks = await auth.handler(new Request(`${AUTH_BASE_URL}/jwks`));
		expect(jwks.status).toBe(200);
		const keys = await jwks.json();
		expect(keys).toMatchObject({ keys: [{ kid: published.id }] });

		const fetchList = () =>
			auth.handler(new Request(`${AUTH_BASE_URL}/oidc4vci/status-list`));
		const list = await fetchList();
		if (placement === "before") {
			expect(list.status).toBe(200);
			await jwtVerify(await list.text(), createLocalJWKSet(keys));
			expect(replacementReads).toHaveBeenCalled();
			return;
		}

		const message =
			"OID4VCI JWT plugin does not match the finalized JWKS publisher";
		for (const response of [list, await fetchList()]) {
			expect(response.status).toBe(500);
			expect(await response.json()).toMatchObject({ message });
		}
		expect(replacementReads).not.toHaveBeenCalled();
		expect(
			log.mock.calls.filter(
				([level, text]) => level === "error" && text === message,
			),
		).toHaveLength(1);
	},
);

it.each(["static", "dynamic"] as const)(
	"uses the advertised origin for a %s base URL with a host-keyed JWT store",
	async (mode) => {
		const first = "https://first.example";
		const second = "https://second.example";
		const keysByOrigin = new Map([
			[first, await createKeyRow("first")],
			[second, await createKeyRow("second")],
		]);
		const getJwks = vi.fn(async ({ context }: GenericEndpointContext) => {
			const origin = context.options.baseURL;
			const row =
				typeof origin === "string" ? keysByOrigin.get(origin) : undefined;
			return row ? [row] : [];
		});
		const { auth } = await getTestInstance(
			{
				baseURL:
					mode === "static"
						? first
						: {
								allowedHosts: ["first.example", "second.example"],
								protocol: "https",
							},
				advanced: { trustedProxyHeaders: true },
				plugins: [
					jwt({
						jwks: { disablePrivateKeyEncryption: true },
						adapter: { getJwks },
					}),
					oauthProvider({ loginPage: "/login", consentPage: "/consent" }),
					oidc4vci({
						credentialConfigurations: [
							{ id: CONFIG_ID, vct: "urn:example:kyc:v1" },
						],
					}),
				],
			},
			{ disableTestUser: true },
		);

		for (const origin of mode === "static" ? [first] : [first, second]) {
			const baseURL = `${origin}/api/auth`;
			const { jwks_uri } = await auth.api.getOpenIdConfig({
				request: new Request(`${baseURL}/.well-known/openid-configuration`),
				asResponse: false,
			});
			expect(jwks_uri).toBe(`${baseURL}/jwks`);
			const response = await auth.handler(new Request(jwks_uri!));
			expect(response.status).toBe(200);
			const published = await response.json();
			const kid = keysByOrigin.get(origin)!.id;
			expect(published).toMatchObject({ keys: [{ kid }] });
			getJwks.mockClear();

			const listPath = "/api/auth/oidc4vci/status-list";
			const request =
				mode === "dynamic" && origin === second
					? new Request(`http://internal.example${listPath}`, {
							headers: {
								"x-forwarded-host": "second.example",
								"x-forwarded-proto": "https",
							},
						})
					: new Request(`${origin}${listPath}`);
			const list = await auth.handler(request);
			expect(list.status).toBe(200);
			const { protectedHeader } = await jwtVerify(
				await list.text(),
				createLocalJWKSet(published),
			);
			expect(protectedHeader.kid).toBe(kid);
			const projection = getJwks.mock.calls
				.map(([ctx]) => ctx)
				.find(({ path }) => path === "/jwks");
			expect(projection?.context.baseURL).toBe(baseURL);
			expect(projection?.context.options.baseURL).toBe(origin);
			expect(projection?.request?.url).toBe(jwks_uri);
			expect([...projection!.request!.headers]).toEqual([]);
		}
	},
);

it("uses the issuer key store during a direct call nested in another instance", async () => {
	const outer = await createIssuer();
	const issuer = await createIssuer();
	await outer.auth.api.getJwks();
	const published = await issuer.auth.api.getJwks();
	const { adapter } = await outer.auth.$context;
	const reads = vi.spyOn(adapter, "findMany");
	const list = await runWithAdapter(adapter, () =>
		issuer.auth.api.statusList({ query: {}, asResponse: true }),
	);
	expect(list.status).toBe(200);
	await jwtVerify(await list.text(), createLocalJWKSet(published));
	expect(reads.mock.calls.filter(([query]) => query.model === "jwks")).toEqual(
		[],
	);
});

it("aborts a stalled local adapter read at the JWKS deadline", async () => {
	const row = await createKeyRow("timeout");
	const started = Promise.withResolvers<AbortSignal | undefined>();
	const blocked = Promise.withResolvers<void>();
	let reads = 0;
	const issuer = await createIssuer({
		disableOAuthJwt: true,
		jwt: {
			jwks: { disablePrivateKeyEncryption: true },
			adapter: {
				async getJwks({ request }) {
					if (++reads === 2) {
						const signal = request?.signal;
						started.resolve(signal);
						signal?.addEventListener("abort", () => blocked.resolve(), {
							once: true,
						});
						await blocked.promise;
					}
					return [row];
				},
			},
		},
	});
	vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
	try {
		const response = issuer.customFetchImpl(
			`${AUTH_BASE_URL}/oidc4vci/status-list`,
		);
		const signal = await started.promise;
		expect(signal?.aborted).toBe(false);
		await vi.advanceTimersByTimeAsync(5_000);
		const result = await response;
		expect(result.status).toBe(500);
		expect(await result.json()).toMatchObject({
			message: "credential signing key is not available in the published JWKS",
		});
		expect(signal?.aborted).toBe(true);
	} finally {
		blocked.resolve();
		vi.useRealTimers();
	}
});

it("keeps the public JWKS quota separate from signing lookups", async () => {
	const issuer = await createIssuer({
		disableOAuthJwt: true,
		rateLimit: {
			enabled: true,
			customRules: { "/jwks": { window: 10, max: 1 } },
		},
	});
	const credential = await issue(issuer, CONFIG_ID);
	const jwks = await issuer.customFetchImpl(`${AUTH_BASE_URL}/jwks`);
	expect(jwks.status).toBe(200);
	const verify = createLocalJWKSet(await jwks.json());
	await jwtVerify(credential, verify);
	expect((await issuer.customFetchImpl(`${AUTH_BASE_URL}/jwks`)).status).toBe(
		429,
	);

	const { payload } = await jwtVerify(await issue(issuer, CONFIG_ID), verify);
	const { status_list } = payload.status as { status_list: { uri: string } };
	const status = await issuer.customFetchImpl(status_list.uri);
	expect(status.status).toBe(200);
	await jwtVerify(await status.text(), verify, { typ: "statuslist+jwt" });
});

it("uses the JWT key set when an earlier init changes the plugin list", async () => {
	const addedMiddleware = vi.fn(() => {
		throw new Error("middleware added in init is not part of the HTTP router");
	});
	const { customFetchImpl } = await getTestInstance({
		baseURL: BASE_URL,
		plugins: [
			jwt(),
			{
				id: "change-plugin-list",
				init(ctx) {
					ctx.options.plugins = [
						...(ctx.options.plugins ?? []),
						{
							id: "init-only-middleware",
							middlewares: [
								{
									path: "/jwks",
									middleware: createAuthMiddleware(addedMiddleware),
								},
							],
						},
					];
				},
			},
			oidc4vci({
				credentialConfigurations: [
					{ id: CONFIG_ID, vct: "urn:example:kyc:v1" },
				],
			}),
		],
	});

	const jwks = await customFetchImpl(`${AUTH_BASE_URL}/jwks`);
	expect(jwks.status).toBe(200);
	const statusList = await customFetchImpl(
		`${AUTH_BASE_URL}/oidc4vci/status-list`,
	);
	expect(statusList.status).toBe(200);
	await jwtVerify(
		await statusList.text(),
		createLocalJWKSet(await jwks.json()),
		{
			typ: "statuslist+jwt",
		},
	);
	expect(addedMiddleware).not.toHaveBeenCalled();
});

/** @see https://www.rfc-editor.org/rfc/rfc7515.html#section-5.2 */
it("rejects credentials and status lists signed with a mismatched private key", async () => {
	const { publicWebKey } = await generateExportedKeyPair();
	const { privateWebKey } = await generateExportedKeyPair();
	const row: Jwk = {
		id: "mismatched-key",
		alg: "EdDSA",
		publicKey: JSON.stringify(publicWebKey),
		privateKey: JSON.stringify(privateWebKey),
		createdAt: new Date(),
	};
	const issuer = await createIssuer({
		disableOAuthJwt: true,
		jwt: {
			disableSettingJwtHeader: true,
			jwt: { issuer: BASE_URL },
			jwks: { disablePrivateKeyEncryption: true },
			adapter: { getJwks: async () => [row] },
		},
	});
	const jwks = await issuer.customFetchImpl(`${AUTH_BASE_URL}/jwks`);
	expect(await jwks.json()).toMatchObject({
		keys: [{ ...publicWebKey, kid: row.id }],
	});

	const res = await requestCredential(issuer, CONFIG_ID);
	expect(res.status).toBe(500);
	const { adapter } = await issuer.auth.$context;
	expect(await adapter.count({ model: "oidc4vciIssuedCredential" })).toBe(0);

	const statusList = await issuer.customFetchImpl(
		`${AUTH_BASE_URL}/oidc4vci/status-list`,
	);
	expect(statusList.status).toBe(500);
	expect(statusList.headers.get("cache-control")).toBeNull();
});

it("times out a stalled JWKS lookup and removes the status entry", async () => {
	const key = await generateExportedKeyPair();
	const credentialSigner = vi.fn(() => {
		throw new Error("signer must not be called");
	});
	const publishedJwks = Promise.withResolvers<{ keys: JWK[] }>();
	const resolvePublishedJwks = vi.fn(
		(_ctx: GenericEndpointContext, _signal?: AbortSignal) =>
			publishedJwks.promise,
	);
	const issuer = await createIssuer({
		disableOAuthJwt: true,
		jwt: {
			disableSettingJwtHeader: true,
			jwt: { issuer: BASE_URL },
			jwks: { remoteUrl: `${BASE_URL}/keys`, keyPairConfig: { alg: "EdDSA" } },
		},
		oidc4vci: {
			credentialSigner,
			getCredentialSigningKeys: () => [
				{
					id: "stalled-publisher-key",
					publicKey: JSON.stringify(key.publicWebKey),
					createdAt: new Date(),
				},
			],
			resolvePublishedJwks,
		},
	});

	vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
	try {
		const response = requestCredential(issuer, CONFIG_ID);
		await vi.waitFor(() => expect(resolvePublishedJwks).toHaveBeenCalledOnce());
		const signal = resolvePublishedJwks.mock.calls[0]?.[1];
		const { adapter } = await issuer.auth.$context;
		expect(await adapter.count({ model: "oidc4vciIssuedCredential" })).toBe(1);

		await vi.advanceTimersByTimeAsync(5_000);
		const res = await response;
		expect(signal?.aborted).toBe(true);
		expect(res.status).toBe(500);
		expect(await res.json()).toMatchObject({
			message: "credential signing key is not available in the published JWKS",
		});
		expect(credentialSigner).not.toHaveBeenCalled();
		expect(await adapter.count({ model: "oidc4vciIssuedCredential" })).toBe(0);
	} finally {
		publishedJwks.resolve({ keys: [] });
		vi.useRealTimers();
	}
});

it.each([
	{ use: "enc" },
	{ key_ops: ["encrypt"] },
	{ alg: "ES256" },
] satisfies Partial<JWK>[])(
	"refuses a published key that cannot verify the credential (%j)",
	async (override) => {
		const { publicWebKey, privateWebKey } = await generateExportedKeyPair();
		const issuer = await createIssuer({
			disableOAuthJwt: true,
			jwt: {
				disableSettingJwtHeader: true,
				jwt: { issuer: BASE_URL },
				jwks: { disablePrivateKeyEncryption: true },
			},
		});
		const { adapter } = await issuer.auth.$context;
		await adapter.create({
			model: "jwks",
			data: {
				alg: "EdDSA",
				publicKey: JSON.stringify({ ...publicWebKey, ...override }),
				privateKey: JSON.stringify(privateWebKey),
				createdAt: new Date(),
			},
		});
		const res = await requestCredential(issuer, CONFIG_ID);
		expect(res.status).toBe(500);
		expect(await res.json()).toMatchObject({
			message: "credential signing key is not available in the published JWKS",
		});
	},
);

const supportsMlDsa = await generateKeyPair("ML-DSA-65").then(
	() => true,
	(error: unknown) => {
		if (error instanceof DOMException && error.name === "NotSupportedError") {
			return false;
		}
		throw error;
	},
);

it.skipIf(!supportsMlDsa)(
	"uses a typed public ML-DSA key and checks remote publication without calling the JWT key adapter",
	async () => {
		const key = await generateKeyPair("ML-DSA-65", { extractable: false });
		const publicJwk = await exportJWK(key.publicKey);
		const row = {
			id: "external-pq",
			alg: "ML-DSA-65",
			publicKey: JSON.stringify(publicJwk),
			createdAt: new Date(),
		} satisfies CredentialSigningKey;
		const getJwks = vi.fn(async () => {
			throw new Error("private key read");
		});
		const credentialSigner = vi.fn(async (data: string) => {
			const signature = await crypto.subtle.sign(
				"ML-DSA-65",
				key.privateKey,
				new TextEncoder().encode(data),
			);
			return base64url.encode(new Uint8Array(signature));
		});
		const resolvePublishedJwks = vi
			.fn()
			.mockReturnValueOnce({ keys: [] })
			.mockReturnValueOnce({ keys: [{ ...publicJwk, kid: row.id }] });
		const remoteUrl = `${BASE_URL}/keys`;
		const issuer = await createIssuer({
			disableOAuthJwt: true,
			jwt: {
				disableSettingJwtHeader: true,
				jwt: { issuer: BASE_URL },
				jwks: { remoteUrl, keyPairConfig: { alg: "EdDSA" } },
				adapter: { getJwks },
			},
			oidc4vci: {
				credentialConfigurations: [
					{ id: CONFIG_ID, vct: "urn:test:pq", signingAlgorithm: "ML-DSA-65" },
				],
				credentialSigner,
				getCredentialSigningKeys: async () => [row],
				resolvePublishedJwks,
			},
		});
		const fetch = vi.fn(() => {
			throw new Error("publisher has no HTTP listener");
		});
		vi.stubGlobal("fetch", fetch);
		try {
			const unpublished = await requestCredential(issuer, CONFIG_ID);
			expect(unpublished.status).toBe(500);
			expect(await unpublished.json()).toMatchObject({
				message:
					"credential signing key is not available in the published JWKS",
			});
			expect(credentialSigner).not.toHaveBeenCalled();
			const credential = await issue(issuer, CONFIG_ID);
			const { protectedHeader } = await jwtVerify(credential, key.publicKey, {
				algorithms: ["ML-DSA-65"],
			});
			expect(protectedHeader.kid).toBe(row.id);
			expect(credentialSigner).toHaveBeenCalledTimes(1);
			expect(getJwks).not.toHaveBeenCalled();
			expect(resolvePublishedJwks).toHaveBeenCalledTimes(2);
			expect(fetch).not.toHaveBeenCalled();
		} finally {
			vi.unstubAllGlobals();
		}
	},
);

it.skipIf(!supportsMlDsa)(
	"reuses a credential-only key with a capped JWT table and keeps it out of ID token discovery",
	async () => {
		const ordinaryKey = await generateExportedKeyPair();
		const ordinaryPrivateKey = await importJWK(
			ordinaryKey.privateWebKey,
			"EdDSA",
		);
		const jwtOptions: JwtOptions = {
			disableSettingJwtHeader: true,
			jwks: {
				remoteUrl: `${BASE_URL}/keys`,
				keyPairConfig: { alg: "EdDSA" },
				disablePrivateKeyEncryption: true,
			},
			jwt: {
				issuer: BASE_URL,
				sign: async (payload, header) =>
					new SignJWT(payload)
						.setProtectedHeader({ ...header, alg: "EdDSA", kid: "ordinary" })
						.sign(ordinaryPrivateKey),
			},
		};
		const oidc4vci = {
			credentialConfigurations: [
				{
					id: CONFIG_ID,
					vct: "urn:test:pq",
					signingAlgorithm: "ML-DSA-65" as const,
				},
			],
			resolvePublishedJwks: vi.fn(
				async ({ context }: GenericEndpointContext) => {
					const rows = await context.adapter.findMany<Jwk>({
						model: "jwks",
						select: ["id", "publicKey", "alg"],
						limit: 100,
					});
					return {
						keys: rows.map(({ id, publicKey, alg }) => ({
							...(JSON.parse(publicKey) as JWK),
							kid: id,
							alg,
						})),
					};
				},
			),
		};
		const discoveryIssuer = await createIssuer({ jwt: jwtOptions, oidc4vci });
		const metadata = await discoveryIssuer.auth.api.getOpenIdConfig();
		expect(metadata.id_token_signing_alg_values_supported).toEqual(["EdDSA"]);

		const issuer = await createIssuer({
			disableOAuthJwt: true,
			defaultFindManyLimit: 1,
			jwt: jwtOptions,
			oidc4vci,
		});
		const { adapter } = await issuer.auth.$context;
		await adapter.create({
			model: "jwks",
			forceAllowId: true,
			data: {
				id: "ordinary",
				alg: "EdDSA",
				publicKey: JSON.stringify(ordinaryKey.publicWebKey),
				privateKey: JSON.stringify(ordinaryKey.privateWebKey),
				createdAt: new Date(),
			},
		});
		const first = await issue(issuer, CONFIG_ID);
		const next = await issue(issuer, CONFIG_ID);
		expect(await adapter.count({ model: "jwks" })).toBe(2);
		expect(oidc4vci.resolvePublishedJwks).toHaveBeenCalledTimes(2);
		const keys = verifier(
			await adapter.findMany<Jwk>({ model: "jwks", limit: 100 }),
		);
		const firstJwt = await jwtVerify(first, keys, {
			algorithms: ["ML-DSA-65"],
		});
		const nextJwt = await jwtVerify(next, keys, { algorithms: ["ML-DSA-65"] });
		expect(nextJwt.protectedHeader.kid).toBe(firstJwt.protectedHeader.kid);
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
		const pqId = "kyc_sdjwt_pq";
		const issuer = await createIssuer({
			disableOAuthJwt: true,
			jwt: {
				disableSettingJwtHeader: true,
				jwt: { issuer: BASE_URL },
				jwks: {
					disablePrivateKeyEncryption: true,
					keyPairConfig: { alg: "RS256", modulusLength: 3072 },
					keyPairConfigs: [
						{ alg: "ES256" },
						{ alg: "ML-DSA-65" },
					] as JWKOptions[],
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
		const { adapter } = await issuer.auth.$context;
		const rows = () => adapter.findMany<Jwk>({ model: "jwks" });
		const metadata = await issuer.auth.api.getCredentialIssuerMetadata();
		const configuration = metadata.credential_configurations_supported;
		expect(
			configuration[CONFIG_ID].credential_signing_alg_values_supported,
		).toEqual(["RS256"]);
		expect(configuration[pqId].credential_signing_alg_values_supported).toEqual(
			["ML-DSA-65"],
		);
		expect(await rows()).toHaveLength(0);

		const pqCredential = await issue(issuer, pqId);
		const pq = await jwtVerify(pqCredential, verifier(await rows()), {
			algorithms: ["ML-DSA-65"],
			issuer: BASE_URL,
			typ: "dc+sd-jwt",
		});
		const pqKey = (await rows()).find(
			({ id }) => id === pq.protectedHeader.kid,
		)!;
		expect(JSON.parse(pqKey.publicKey)).toMatchObject({
			kty: "AKP",
			alg: "ML-DSA-65",
			pub: expect.any(String),
		});
		expect(JSON.parse(pqKey.publicKey)).not.toHaveProperty("priv");
		expect(await rows()).toHaveLength(1);
		const { token } = await issuer.auth.api.signJWT({
			body: { payload: { sub: "user" } },
		});
		const coreToken = await jwtVerify(token, verifier(await rows()), {
			algorithms: ["RS256"],
			issuer: BASE_URL,
		});
		expect(coreToken.protectedHeader.kid).not.toBe(pqKey.id);

		const statusUri = (pq.payload.status as { status_list: { uri: string } })
			.status_list.uri;
		expect(statusUri).toBe(`${AUTH_BASE_URL}/oidc4vci/status-list`);
		const status = await issuer.customFetchImpl(statusUri);
		expect(status.status).toBe(200);
		const statusToken = await jwtVerify(
			await status.text(),
			verifier(await rows()),
			{
				algorithms: ["ES256"],
				issuer: BASE_URL,
				typ: "statuslist+jwt",
			},
		);
		expect(statusToken.payload.aud).toBeUndefined();
		expect((await rows()).find(({ alg }) => alg === "ES256")?.id).toBe(
			statusToken.protectedHeader.kid,
		);

		const classical = await jwtVerify(
			await issue(issuer, CONFIG_ID),
			verifier(await rows()),
			{
				algorithms: ["RS256"],
				issuer: BASE_URL,
			},
		);
		expect(classical.protectedHeader.kid).toBe(
			(await rows()).find(({ alg }) => alg === "RS256")?.id,
		);
		const nextPq = await jwtVerify(
			await issue(issuer, pqId),
			verifier(await rows()),
			{
				algorithms: ["ML-DSA-65"],
				issuer: BASE_URL,
			},
		);
		expect(nextPq.protectedHeader.kid).toBe(pq.protectedHeader.kid);
	},
);
