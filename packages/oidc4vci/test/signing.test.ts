import type { AuthContext, GenericEndpointContext } from "@better-auth/core";
import {
	defineRequestState,
	hasRequestState,
	tryGetCurrentAuthEndpointContext,
} from "@better-auth/core/context";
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
	CREDENTIAL_URL,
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

it("refuses a local signing key returned only in the credential request context", async () => {
	const key = await generateExportedKeyPair();
	const row = {
		id: "credential-key",
		alg: "EdDSA" as const,
		publicKey: JSON.stringify(key.publicWebKey),
		privateKey: JSON.stringify(key.privateWebKey),
		createdAt: new Date(),
	};
	const issuer = await createIssuer({
		disableOAuthJwt: true,
		jwt: {
			disableSettingJwtHeader: true,
			jwt: { issuer: BASE_URL },
			jwks: { disablePrivateKeyEncryption: true, jwksPath: "/issuer-keys" },
			adapter: {
				getJwks: async ({ path, request }) => {
					if (path === "/oidc4vci/credential") return [row];
					expect(path).toBe("/issuer-keys");
					expect(request?.method).toBe("GET");
					return [{ ...row, id: "published-key" }];
				},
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
	expect((await published.json()).keys.map(({ kid }: JWK) => kid)).toEqual([
		"published-key",
	]);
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

it("refuses credentials when the built-in JWKS route is disabled", async () => {
	const issuer = await createIssuer({
		disabledPaths: ["/jwks"],
		disableOAuthJwt: true,
	});
	const jwks = await issuer.customFetchImpl(`${AUTH_BASE_URL}/jwks`);
	expect(jwks.status).toBe(404);
	const res = await requestCredential(issuer, CONFIG_ID);
	expect(res.status).toBe(500);
	expect(await res.json()).toMatchObject({
		message: "credential signing key is not available in the published JWKS",
	});
});

/** @see https://www.rfc-editor.org/rfc/rfc7517.html#section-5 */
it("refuses a credential key hidden by the public JWKS route", async () => {
	const issuer = await createIssuer({
		disableOAuthJwt: true,
		plugins: [
			{
				id: "filter-published-keys",
				async onRequest(request) {
					if (request.url === `${AUTH_BASE_URL}/jwks`) {
						return { response: Response.json({ keys: [] }) };
					}
				},
			},
		],
	});
	const jwks = await issuer.customFetchImpl(`${AUTH_BASE_URL}/jwks`);
	expect(await jwks.json()).toEqual({ keys: [] });

	const res = await requestCredential(issuer, CONFIG_ID);
	expect(res.status).toBe(500);
	expect(await res.json()).toMatchObject({
		message: "credential signing key is not available in the published JWKS",
	});
	const { adapter } = await issuer.auth.$context;
	expect(await adapter.count({ model: "oidc4vciIssuedCredential" })).toBe(0);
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

async function verifyStatusListPublication(
	fetch: (url: string) => Promise<Response>,
) {
	const jwks = await fetch(`${AUTH_BASE_URL}/jwks`);
	expect(jwks.status).toBe(200);
	const statusList = await fetch(`${AUTH_BASE_URL}/oidc4vci/status-list`);
	expect(statusList.status).toBe(200);
	await jwtVerify(
		await statusList.text(),
		createLocalJWKSet(await jwks.json()),
		{
			typ: "statuslist+jwt",
		},
	);
}

it("signs a status list when the root rate limit property is read-only", async () => {
	const { auth, customFetchImpl } = await createIssuer({
		rateLimit: { enabled: true },
		plugins: [
			{
				id: "lock-rate-limit",
				init(ctx) {
					Object.defineProperty(ctx, "rateLimit", {
						value: ctx.rateLimit,
						writable: false,
						configurable: false,
					});
				},
			},
		],
	});

	await verifyStatusListPublication(customFetchImpl);
	expect((await auth.$context).rateLimit.enabled).toBe(true);
});

it("preserves root publication settings when a later plugin wraps getPlugin", async () => {
	const publicationMode = Symbol("publication mode");
	const observed: unknown[] = [];
	const { customFetchImpl } = await createIssuer({
		plugins: [
			{
				id: "decorate-publication",
				init(ctx) {
					Object.defineProperty(ctx, publicationMode, { value: "current" });
					const getPlugin = ctx.getPlugin;
					ctx.getPlugin = (id) => getPlugin(id);
				},
				async onRequest(request, ctx) {
					if (request.url === `${AUTH_BASE_URL}/jwks`) {
						observed.push(Reflect.get(ctx, publicationMode));
					}
				},
			},
		],
	});

	await verifyStatusListPublication(customFetchImpl);
	expect(observed).toEqual(["current", "current"]);
});

it("omits router middleware contributed only through plugin init options", async () => {
	const middleware = vi.fn();
	const onRequest = vi.fn();
	const { customFetchImpl } = await createIssuer({
		plugins: [
			{
				id: "configure-publication",
				init() {
					return {
						options: {
							plugins: [
								{
									id: "publication-metrics",
									middlewares: [
										{
											path: "/jwks",
											middleware: createAuthMiddleware(async () => {
												middleware();
											}),
										},
									],
									async onRequest(request) {
										if (request.url === `${AUTH_BASE_URL}/jwks`) onRequest();
									},
								},
							],
						},
					};
				},
			},
		],
	});

	await verifyStatusListPublication(customFetchImpl);
	expect(middleware).not.toHaveBeenCalled();
	expect(onRequest).toHaveBeenCalledTimes(2);
});

it("keeps the static handler branch when an earlier init sets a dynamic URL", async () => {
	const dynamicConfig = {
		allowedHosts: ["localhost:3000"],
		fallback: BASE_URL,
	};
	const observed = vi.fn();
	const { customFetchImpl } = await getTestInstance({
		baseURL: BASE_URL,
		plugins: [
			{
				id: "change-publication-url",
				init(ctx) {
					ctx.options.baseURL = dynamicConfig;
				},
				async onRequest(request, ctx) {
					if (request.url === `${AUTH_BASE_URL}/jwks`) {
						observed(ctx.baseURL, ctx.options.baseURL, ctx.trustedOrigins);
					}
				},
			},
			jwt(),
			oidc4vci({
				credentialConfigurations: [
					{ id: CONFIG_ID, vct: "urn:example:kyc:v1" },
				],
			}),
		],
	});

	await verifyStatusListPublication(customFetchImpl);
	expect(observed).toHaveBeenCalledTimes(2);
	expect(observed).toHaveBeenNthCalledWith(
		1,
		AUTH_BASE_URL,
		dynamicConfig,
		expect.arrayContaining(["https://localhost:3000"]),
	);
	expect(observed.mock.calls[1]).toEqual(observed.mock.calls[0]);
});

it.each([
	{ name: "static", baseURL: BASE_URL },
	{
		name: "dynamic",
		baseURL: {
			allowedHosts: ["localhost:3000", "*.example.com"],
			fallback: BASE_URL,
		},
	},
])(
	"matches the public JWKS hook context with a $name base URL",
	async ({ baseURL }) => {
		const credentialState = defineRequestState(() => "anonymous");
		const observe = vi.fn();
		const observeCredential = vi.fn();
		const jwksContexts: AuthContext[] = [];
		const jwksURL = `${AUTH_BASE_URL}/jwks`;
		const publicationKey = Symbol("publication key");
		const prototype = { issuer: "example" };
		const pluginOptions = { publication: "enabled" };
		const storage = new Map<string, string>();
		const issuer = await createIssuer({
			baseURL,
			disableOAuthJwt: true,
			trustedOrigins(request) {
				if (request?.url === CREDENTIAL_URL) {
					return ["https://credential.example"];
				}
				return [
					"https://public.example",
					typeof this.baseURL === "string"
						? "https://static.example"
						: "https://dynamic.example",
				];
			},
			account: {
				accountLinking: {
					trustedProviders: (request) =>
						request?.url === CREDENTIAL_URL ? ["github"] : ["google"],
				},
			},
			secondaryStorage: {
				get: (key) => storage.get(key) ?? null,
				set: (key, value) => {
					storage.set(key, value);
				},
				delete: (key) => {
					storage.delete(key);
				},
				getAndDelete: (key) => {
					const value = storage.get(key) ?? null;
					storage.delete(key);
					return value;
				},
				increment: (key) => {
					const count = Number(storage.get(key) ?? 0) + 1;
					storage.set(key, String(count));
					return count;
				},
			},
			plugins: [
				{
					id: "observe-jwks-context",
					options: pluginOptions,
					init(ctx) {
						Object.setPrototypeOf(ctx, prototype);
						Object.defineProperties(ctx, {
							[publicationKey]: { value: "symbol", enumerable: true },
							publicationMode: { value: "current" },
						});
					},
					async onRequest(request, ctx) {
						if (request.url === jwksURL) {
							jwksContexts.push(ctx);
							observe({
								method: request.method,
								headers: [...request.headers],
								endpoint: tryGetCurrentAuthEndpointContext()?.path,
								requestState: await hasRequestState(),
								session: ctx.session,
								trustedOrigins: ctx.trustedOrigins,
								trustedProviders: ctx.trustedProviders,
							});
						}
					},
					hooks: {
						before: [
							{
								matcher: (ctx) => ctx.path === "/oidc4vci/credential",
								handler: createAuthMiddleware(async () => {
									await credentialState.set("credential");
								}),
							},
							{
								matcher: (ctx) => ctx.path === "/jwks",
								handler: createAuthMiddleware(async () => {
									observe(await credentialState.get());
								}),
							},
						],
						after: [
							{
								matcher: (ctx) => ctx.path === "/oidc4vci/credential",
								handler: createAuthMiddleware(async (ctx) => {
									observeCredential({
										endpoint: tryGetCurrentAuthEndpointContext()?.path,
										requestState: await credentialState.get(),
										trustedOrigins: ctx.context.trustedOrigins,
										trustedProviders: ctx.context.trustedProviders,
									});
								}),
							},
						],
					},
				},
			],
		});
		const root = await issuer.auth.$context;
		const jwks = await issuer.customFetchImpl(jwksURL);
		expect(jwks.status).toBe(200);
		const credential = await issue(issuer, CONFIG_ID);
		await jwtVerify(credential, createLocalJWKSet(await jwks.json()));
		expect(jwksContexts).toHaveLength(2);
		for (const ctx of jwksContexts) {
			expect(Object.getPrototypeOf(ctx)).toBe(prototype);
			expect(Object.getOwnPropertyDescriptor(ctx, publicationKey)).toEqual({
				value: "symbol",
				enumerable: true,
				configurable: false,
				writable: false,
			});
			expect(Object.getOwnPropertyDescriptor(ctx, "publicationMode")).toEqual({
				value: "current",
				enumerable: false,
				configurable: false,
				writable: false,
			});
			expect(ctx.baseURL).toBe(AUTH_BASE_URL);
			expect(ctx.options.baseURL).toBe(BASE_URL);
			expect(
				ctx.options.plugins?.find(({ id }) => id === "observe-jwks-context")
					?.options,
			).toBe(pluginOptions);
			expect(ctx.adapter).toBe(root.adapter);
			expect(ctx.secondaryStorage).toBeDefined();
			expect(ctx.secondaryStorage).toBe(root.secondaryStorage);
			expect(ctx.logger).toBe(root.logger);
		}
		expect(observe.mock.calls).toHaveLength(4);
		expect(observe.mock.calls.slice(0, 2)).toEqual(observe.mock.calls.slice(2));
		expect(observe).toHaveBeenNthCalledWith(1, {
			method: "GET",
			headers: [],
			endpoint: undefined,
			requestState: false,
			session: null,
			trustedOrigins: expect.arrayContaining([
				"https://public.example",
				typeof baseURL === "string"
					? "https://static.example"
					: "https://dynamic.example",
			]),
			trustedProviders: ["google"],
		});
		expect(observe).toHaveBeenNthCalledWith(2, "anonymous");
		expect(observeCredential).toHaveBeenCalledExactlyOnceWith({
			endpoint: "/oidc4vci/credential",
			requestState: "credential",
			trustedOrigins: expect.arrayContaining(["https://credential.example"]),
			trustedProviders: ["github"],
		});
	},
);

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

it("aborts the built-in JWKS request when its publication hook stalls", async () => {
	const blocked = Promise.withResolvers<void>();
	const onJwks = vi.fn((signal: AbortSignal) => {
		signal.addEventListener("abort", () => blocked.resolve(), { once: true });
		return blocked.promise;
	});
	const issuer = await createIssuer({
		disableOAuthJwt: true,
		plugins: [
			{
				id: "stalled-jwks",
				async onRequest(request) {
					if (request.url === `${AUTH_BASE_URL}/jwks`) {
						await onJwks(request.signal);
						return { response: Response.json({ keys: [] }) };
					}
				},
			},
		],
	});
	vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
	try {
		const response = requestCredential(issuer, CONFIG_ID);
		await vi.waitFor(() => expect(onJwks).toHaveBeenCalledOnce());
		const signal = onJwks.mock.calls[0]![0];
		expect(signal.aborted).toBe(false);
		await vi.advanceTimersByTimeAsync(5_000);
		expect((await response).status).toBe(500);
		expect(signal.aborted).toBe(true);
	} finally {
		blocked.resolve();
		vi.useRealTimers();
	}
});

it.each(["while reading", "before headers"])(
	"cancels the built-in JWKS body when the lookup times out %s",
	async (phase) => {
		const jwksRequest = Promise.withResolvers<Request>();
		const releaseHeaders = Promise.withResolvers<void>();
		const cancel = vi.fn();
		const stream = new ReadableStream<Uint8Array>({
			start(controller) {
				controller.enqueue(new TextEncoder().encode('{"keys":'));
			},
			cancel,
		});
		const issuer = await createIssuer({
			disableOAuthJwt: true,
			plugins: [
				{
					id: "stream-jwks",
					async onRequest(request) {
						if (request.url === `${AUTH_BASE_URL}/jwks`) {
							jwksRequest.resolve(request);
							if (phase === "before headers") await releaseHeaders.promise;
							return { response: new Response(stream) };
						}
					},
				},
			],
		});
		vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
		try {
			const response = issuer.customFetchImpl(
				`${AUTH_BASE_URL}/oidc4vci/status-list`,
			);
			const request = await jwksRequest.promise;
			if (phase === "while reading") {
				await vi.waitFor(() => expect(stream.locked).toBe(true));
			}
			await vi.advanceTimersByTimeAsync(5_000);
			const res = await response;
			expect(res.status).toBe(500);
			expect(await res.json()).toMatchObject({
				message:
					"credential signing key is not available in the published JWKS",
			});
			expect(request.signal.aborted).toBe(true);
			releaseHeaders.resolve();
			await vi.waitFor(() => {
				expect(cancel).toHaveBeenCalledExactlyOnceWith(request.signal.reason);
				expect(stream.locked).toBe(false);
			});
		} finally {
			releaseHeaders.resolve();
			vi.useRealTimers();
		}
	},
);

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
