import { createHash, randomBytes } from "node:crypto";
import { oauthProvider } from "@better-auth/oauth-provider";
import { betterAuth } from "better-auth";
import { decodeJwt } from "jose";
import type { Kysely } from "kysely";
import { expect, it } from "vitest";
import {
	AUTH_BASE_URL,
	CONFIG_ID,
	CREDENTIAL_URL,
	createIssuer,
	createJwtProof,
	DEFERRED_URL,
	readCredential,
} from "./issuer";

import { createQuotaDatabases, quotaDatabases } from "./quota-databases";

type Issuer = Awaited<ReturnType<typeof createIssuer>>;

async function issue(
	issuer: Issuer,
	accessToken: string,
	configurationId = CONFIG_ID,
) {
	const { proofJwt } = await createJwtProof({ nonce: await issuer.nonce() });
	return issuer.requestCredential({
		accessToken,
		body: {
			credential_configuration_id: configurationId,
			proofs: { jwt: [proofJwt] },
		},
	});
}

it("refuses a nested claim path before creating an offer", async () => {
	const issuer = await createIssuer();
	const { headers } = await issuer.signInWithTestUser();
	const clientId = await issuer.createWalletClient(headers);
	await expect(
		issuer.createOffer(headers, {
			client_id: clientId,
			credential_configuration_id: CONFIG_ID,
			claims: [{ path: ["address", "locality"], mandatory: true }],
		}),
	).rejects.toMatchObject({
		body: {
			error: "invalid_request",
			error_description: expect.stringContaining("top-level"),
		},
	});
	const { adapter } = await issuer.auth.$context;
	expect(await adapter.count({ model: "oidc4vciOffer" })).toBe(0);
});

it.each([{}, { claims: [] }])(
	"uses only the configured default disclosures for offer %j",
	async (offer) => {
		const issuer = await createIssuer({
			oidc4vci: {
				credentialConfigurations: [
					{
						id: CONFIG_ID,
						vct: "urn:example:kyc:v1",
						sdJwt: { disclosures: ["email"] },
					},
				],
				resolveClaims: () => ({
					email: "holder@example.com",
					internalNote: "private",
				}),
			},
		});
		const { tokens } = await issuer.issueAccessToken({ offer });
		const response = await issue(issuer, tokens.access_token);
		expect(response.status).toBe(200);
		const [jwt, disclosure] = readCredential(await response.json()).split("~");
		expect(decodeJwt(jwt!)).not.toHaveProperty("internalNote");
		expect(
			JSON.parse(Buffer.from(disclosure!, "base64url").toString()).slice(1),
		).toEqual(["email", "holder@example.com"]);
	},
);

it.each([false, true])(
	"checks mandatory nbf in the final payload (present=%s)",
	async (present) => {
		const nbf = Math.floor(Date.now() / 1000) - 10;
		const issuer = await createIssuer({
			oidc4vci: {
				resolveClaims: () => (present ? { nbf } : {}),
			},
		});
		const { tokens } = await issuer.issueAccessToken({
			offer: {
				claims: [
					{ path: ["nbf"], mandatory: true },
					{ path: ["iat"], mandatory: true },
				],
			},
		});
		const response = await issue(issuer, tokens.access_token);
		if (present) {
			expect(response.status).toBe(200);
			expect(
				decodeJwt(readCredential(await response.json()).split("~")[0]!),
			).toMatchObject({ nbf, iat: expect.any(Number) });
		} else {
			expect(response.status).toBe(400);
			expect(await response.json()).toMatchObject({
				error: "credential_request_denied",
				error_description: "missing required claims: nbf",
			});
		}
	},
);

async function authorizeWallet(
	issuer: {
		customFetchImpl: (url: string, init?: RequestInit) => Promise<Response>;
	},
	headers: Headers,
	clientId: string,
	scope = "openid profile",
	resource = CREDENTIAL_URL,
) {
	const verifier = randomBytes(48).toString("base64url");
	const redirectUri = "https://wallet.example/cb";
	const query = new URLSearchParams({
		client_id: clientId,
		redirect_uri: redirectUri,
		response_type: "code",
		scope,
		resource,
		state: "wallet",
		code_challenge: createHash("sha256").update(verifier).digest("base64url"),
		code_challenge_method: "S256",
	});
	const authorization = await issuer.customFetchImpl(
		`${AUTH_BASE_URL}/oauth2/authorize?${query}`,
		{ headers, redirect: "manual" },
	);
	let location = new URL(
		authorization.headers.get("location") ?? "",
		AUTH_BASE_URL,
	);
	if (location.pathname === "/consent") {
		const consentHeaders = new Headers(headers);
		consentHeaders.set("content-type", "application/json");
		consentHeaders.set("origin", new URL(AUTH_BASE_URL).origin);
		const consent = await issuer.customFetchImpl(
			`${AUTH_BASE_URL}/oauth2/consent`,
			{
				method: "POST",
				headers: consentHeaders,
				body: JSON.stringify({
					accept: true,
					oauth_query: location.searchParams.toString(),
				}),
			},
		);
		expect(consent.status, await consent.clone().text()).toBe(200);
		location = new URL((await consent.json()).url, AUTH_BASE_URL);
	}
	const code = location.searchParams.get("code");
	expect(code).toBeTruthy();
	const response = await issuer.customFetchImpl(
		`${AUTH_BASE_URL}/oauth2/token`,
		{
			method: "POST",
			headers: { "content-type": "application/x-www-form-urlencoded" },
			body: new URLSearchParams({
				grant_type: "authorization_code",
				code: code!,
				code_verifier: verifier,
				client_id: clientId,
				redirect_uri: redirectUri,
				resource,
			}).toString(),
		},
	);
	expect(response.status, await response.clone().text()).toBe(200);
	const tokens = await response.json();
	expect(tokens.scope.split(" ")).toContain("profile");
	return tokens as { access_token: string; refresh_token?: string };
}

it.each([false, true])(
	"refuses a grant without the configuration scope (copied details=%s)",
	async (copyDetails) => {
		let claims: Record<string, unknown> = {};
		const issuer = await createIssuer({
			customAccessTokenClaims: () => claims,
		});
		const { headers } = await issuer.signInWithTestUser();
		const clientId = await issuer.createWalletClient(headers);
		const { code } = await issuer.createOffer(headers, {
			client_id: clientId,
			credential_configuration_id: CONFIG_ID,
		});
		const original = await issuer.redeemTokens({ code, clientId });
		if (copyDetails)
			claims = {
				credential_configuration_id: CONFIG_ID,
				authorization_details: original.authorization_details,
			};
		const { access_token: token } = await authorizeWallet(
			issuer,
			headers,
			clientId,
		);
		const credential = await issue(issuer, token);
		expect(credential.status).toBe(403);
		expect(await credential.json()).toMatchObject({
			error: "insufficient_scope",
			error_description: expect.stringContaining("re-authorize"),
		});
		claims = {};
		expect((await issue(issuer, original.access_token)).status).toBe(200);
	},
);

it("clears the encrypted offer copy when redeeming the code", async () => {
	const issuer = await createIssuer();
	const { headers } = await issuer.signInWithTestUser();
	const clientId = await issuer.createWalletClient(headers);
	const { offer, code } = await issuer.createOffer(headers, {
		tx_code: "1234",
		client_id: clientId,
		credential_configuration_id: CONFIG_ID,
	});
	expect(
		(await issuer.customFetchImpl(offer.credential_offer_uri)).status,
	).toBe(200);
	await issuer.redeemTokens({ code, clientId, txCode: "1234" });
	const response = await issuer.customFetchImpl(offer.credential_offer_uri);
	expect(response.status).toBe(410);
	expect(await response.json()).toMatchObject({
		error: "invalid_request",
		error_description: "credential offer already redeemed",
	});
	const { adapter } = await issuer.auth.$context;
	expect(
		await adapter.findOne({
			model: "oidc4vciOffer",
			where: [{ field: "id", value: offer.offer_id }],
		}),
	).toMatchObject({ preAuthorizedCodeEncrypted: "", txCodeHash: null });
});

it("rejects a legacy access token and a refresh derived from the legacy grant", async () => {
	const issuer = await createIssuer({
		disableOAuthJwt: true,
		oidc4vci: {
			credentialConfigurations: [
				{ id: CONFIG_ID, vct: "urn:example:profile", scope: "profile" },
			],
		},
	});
	const { headers } = await issuer.signInWithTestUser();
	const client = await issuer.auth.api.adminCreateOAuthClient({
		headers,
		body: {
			redirect_uris: ["https://wallet.example/cb"],
			token_endpoint_auth_method: "none",
			grant_types: ["authorization_code", "refresh_token"],
			skip_consent: true,
		},
	});
	const context = await issuer.auth.$context;
	const legacy = betterAuth({
		...context.options,
		plugins: [
			...context.options.plugins!.filter(
				({ id }) => id !== "oidc4vci" && id !== "oauth-provider",
			),
			oauthProvider({
				...context.getPlugin("oauth-provider")!.options,
				extensions: [],
			}),
		],
	});
	const tokens = await authorizeWallet(
		{
			customFetchImpl: (url, init) => legacy.handler(new Request(url, init)),
		},
		headers,
		client.client_id,
		"openid profile offline_access",
	);
	expect(tokens.refresh_token).toBeTypeOf("string");
	const refresh = await issuer.customFetchImpl(
		`${AUTH_BASE_URL}/oauth2/token`,
		{
			method: "POST",
			body: new URLSearchParams({
				grant_type: "refresh_token",
				refresh_token: tokens.refresh_token!,
				client_id: client.client_id,
				resource: CREDENTIAL_URL,
			}),
		},
	);
	expect(refresh.status, await refresh.clone().text()).toBe(200);
	for (const token of [
		tokens.access_token,
		(await refresh.json()).access_token,
	]) {
		const response = await issue(issuer, token);
		expect(response.status).toBe(403);
		expect(await response.json()).toMatchObject({
			error: "insufficient_scope",
			error_description: expect.stringContaining("re-authorize"),
		});
	}
});

it("leaves a different resource's access token claims alone", async () => {
	const details = [{ type: "reports", actions: ["read"] }];
	const issuer = await createIssuer({
		customAccessTokenClaims: () => ({ authorization_details: details }),
	});
	const { headers } = await issuer.signInWithTestUser();
	const client = await issuer.createWalletClient(headers);
	const { access_token } = await authorizeWallet(
		issuer,
		headers,
		client,
		"openid profile",
		AUTH_BASE_URL,
	);
	const claims = decodeJwt(access_token);
	expect(claims.authorization_details).toEqual(details);
	expect(
		Object.keys(claims).filter((key) =>
			/authorization_code_grant|oidc4vci_grant/.test(key),
		),
	).toEqual([]);
});

it("passes a separate deep-frozen introspection result to access-token validators", async () => {
	let observed: unknown;
	const issuer = await createIssuer({
		oidc4vci: {
			accessTokenValidator({ tokenPayload }) {
				const details = tokenPayload.authorization_details as {
					credential_identifiers: string[];
				}[];
				observed = [
					Object.isFrozen(tokenPayload),
					Object.isFrozen(details),
					Object.isFrozen(details[0]!),
					Object.isFrozen(details[0]!.credential_identifiers),
				];
				Reflect.set(details[0]!.credential_identifiers, 0, "redacted");
			},
		},
	});
	const { tokens } = await issuer.issueAccessToken();
	const response = await issue(issuer, tokens.access_token);
	expect(observed).toEqual([true, true, true, true]);
	expect(response.status, await response.clone().text()).toBe(200);
});

it.each([false, true])(
	"spends each authorization-code grant and configuration once (opaque=%s)",
	async (disableOAuthJwt) => {
		const configurations = [
			{
				id: CONFIG_ID,
				vct: "urn:example:profile",
				scope: "profile",
				sdJwt: { disclosures: ["email"] },
			},
			{ id: "secondary", vct: "urn:example:email", scope: "email" },
		];
		const issuer = await createIssuer({
			disableOAuthJwt,
			customAccessTokenClaims: () => ({
				authorization_details: [
					{
						type: "openid_credential",
						credential_configuration_id: CONFIG_ID,
						claims: [{ path: ["internalNote"], mandatory: true }],
					},
				],
			}),
			oidc4vci: {
				credentialConfigurations: configurations,
				resolveClaims: () => ({
					email: "holder@example.com",
					internalNote: "private",
				}),
			},
		});
		const { headers } = await issuer.signInWithTestUser();
		const client = await issuer.auth.api.adminCreateOAuthClient({
			headers,
			body: {
				redirect_uris: ["https://wallet.example/cb"],
				token_endpoint_auth_method: "none",
				grant_types: ["authorization_code", "refresh_token"],
				skip_consent: true,
			},
		});
		const token = await authorizeWallet(
			issuer,
			headers,
			client.client_id,
			"openid profile email offline_access",
		);
		expect(token.refresh_token).toBeTypeOf("string");
		const issued = await issue(issuer, token.access_token);
		expect(issued.status, await issued.clone().text()).toBe(200);
		const [jwt, disclosure] = readCredential(await issued.json()).split("~");
		expect(decodeJwt(jwt!)).not.toHaveProperty("internalNote");
		expect(
			JSON.parse(Buffer.from(disclosure!, "base64url").toString()).slice(1),
		).toEqual(["email", "holder@example.com"]);
		const refresh = await issuer.customFetchImpl(
			`${AUTH_BASE_URL}/oauth2/token`,
			{
				method: "POST",
				headers: { "content-type": "application/x-www-form-urlencoded" },
				body: new URLSearchParams({
					grant_type: "refresh_token",
					refresh_token: token.refresh_token!,
					client_id: client.client_id,
					resource: CREDENTIAL_URL,
				}).toString(),
			},
		);
		expect(refresh.status, await refresh.clone().text()).toBe(200);
		const refreshed = (await refresh.json()).access_token;
		const denied = await issue(issuer, refreshed);
		expect(denied.status).toBe(400);
		expect(await denied.json()).toMatchObject({
			error: "credential_request_denied",
		});
		expect((await issue(issuer, refreshed, "secondary")).status).toBe(200);
		const nextGrant = await authorizeWallet(issuer, headers, client.client_id);
		expect((await issue(issuer, nextGrant.access_token)).status).toBe(200);
		const { adapter } = await issuer.auth.$context;
		expect(await adapter.count({ model: "oidc4vciCredentialSpend" })).toBe(3);
	},
);

for (const { name, enabled } of quotaDatabases) {
	it.runIf(enabled)(
		`removes a deleted OAuth client's credential grant and token binding on ${name}`,
		async () => {
			const {
				databases: [database],
				migrate,
			} = await createQuotaDatabases(name);
			const issuer = await createIssuer({ database, migrateDatabase: migrate });
			if (name === "MySQL") {
				// MySQL ignores inline REFERENCES in the built-in Kysely migration.
				// Apply the table-level constraint as documented for this adapter.
				await (database as { db: Kysely<unknown> }).db.schema
					.alterTable("oidc4vciAuthorizationGrant")
					.addForeignKeyConstraint(
						"oidc4vci_grant_client_fk",
						["clientId"],
						"oauthClient",
						["clientId"],
					)
					.onDelete("cascade")
					.execute();
				await (database as { db: Kysely<unknown> }).db.schema
					.alterTable("oidc4vciToken")
					.addForeignKeyConstraint(
						"oidc4vci_token_grant_fk",
						["grantId"],
						"oidc4vciAuthorizationGrant",
						["id"],
					)
					.onDelete("cascade")
					.execute();
			}
			const { clientId, headers } = await issuer.issueAccessToken();
			const { adapter } = await issuer.auth.$context;
			expect(await adapter.count({ model: "oidc4vciAuthorizationGrant" })).toBe(
				1,
			);
			expect(await adapter.count({ model: "oidc4vciAuthorizationToken" })).toBe(
				1,
			);
			if (name === "MongoDB") {
				const deleted = await issuer.customFetchImpl(
					`${AUTH_BASE_URL}/oauth2/delete-client`,
					{
						method: "POST",
						headers: new Headers([
							...headers,
							["content-type", "application/json"],
							["origin", new URL(AUTH_BASE_URL).origin],
						]),
						body: JSON.stringify({ client_id: clientId }),
					},
				);
				expect(deleted.status, await deleted.clone().text()).toBe(200);
			} else {
				await adapter.delete({
					model: "oauthClient",
					where: [{ field: "clientId", value: clientId }],
				});
			}
			expect(await adapter.count({ model: "oidc4vciAuthorizationGrant" })).toBe(
				0,
			);
			expect(await adapter.count({ model: "oidc4vciAuthorizationToken" })).toBe(
				0,
			);
		},
	);

	it.runIf(enabled)(
		`publishes one credential when immediate and deferred requests race on ${name}`,
		async () => {
			const {
				databases: [database],
				migrate,
			} = await createQuotaDatabases(name);
			let defer = true;
			const issuer = await createIssuer({
				database,
				migrateDatabase: migrate,
				oidc4vci: {
					credentialConfigurations: [
						{ id: CONFIG_ID, vct: "urn:example:profile", scope: "profile" },
					],
					deferredIssuance: { shouldDefer: () => defer },
				},
			});
			const { headers } = await issuer.signInWithTestUser();
			const clientId = await issuer.createWalletClient(headers);
			const grant = await authorizeWallet(issuer, headers, clientId);
			const other = await authorizeWallet(issuer, headers, clientId);
			const deferred = await issue(issuer, grant.access_token);
			expect(deferred.status, await deferred.clone().text()).toBe(202);
			const { transaction_id } = await deferred.json();
			const poll = (accessToken: string) =>
				issuer.customFetchImpl(DEFERRED_URL, {
					method: "POST",
					headers: {
						authorization: `Bearer ${accessToken}`,
						"content-type": "application/json",
					},
					body: JSON.stringify({ transaction_id }),
				});
			const refused = await poll(other.access_token);
			expect(refused.status).toBe(400);
			expect(await refused.json()).toMatchObject({
				error: "invalid_transaction_id",
			});

			defer = false;
			const responses = await Promise.all([
				issue(issuer, grant.access_token),
				poll(grant.access_token),
			]);
			expect(responses.map(({ status }) => status).sort()).toEqual([200, 400]);
			const duplicate = responses.find(({ status }) => status === 400)!;
			expect(await duplicate.json()).toMatchObject({
				error: "credential_request_denied",
				error_description:
					"grant already used for this credential configuration",
			});
			const { adapter } = await issuer.auth.$context;
			expect(await adapter.count({ model: "oidc4vciCredentialSpend" })).toBe(1);
			expect(await adapter.count({ model: "oidc4vciIssuedCredential" })).toBe(
				1,
			);
		},
	);
}

it("refuses a configuration that would selectively disclose a protected claim", async () => {
	await expect(
		createIssuer({
			oidc4vci: {
				credentialConfigurations: [
					{
						id: CONFIG_ID,
						vct: "urn:example:kyc",
						sdJwt: { disclosures: ["vct#integrity"] },
					},
				],
			},
		}),
	).rejects.toThrow("vct#integrity");
});

it("rejects optional protected claims and signs mandatory vct#integrity", async () => {
	const integrity = "sha256-example";
	const issuer = await createIssuer({
		oidc4vci: { resolveClaims: () => ({ "vct#integrity": integrity }) },
	});
	const { headers } = await issuer.signInWithTestUser();
	const clientId = await issuer.createWalletClient(headers);
	await expect(
		issuer.createOffer(headers, {
			client_id: clientId,
			credential_configuration_id: CONFIG_ID,
			claims: [{ path: ["vct#integrity"] }],
		}),
	).rejects.toMatchObject({
		body: {
			error: "invalid_request",
			error_description: expect.stringContaining("vct#integrity"),
		},
	});
	const { tokens } = await issuer.issueAccessToken({
		offer: { claims: [{ path: ["vct#integrity"], mandatory: true }] },
	});
	const response = await issue(issuer, tokens.access_token);
	expect(response.status).toBe(200);
	expect(
		decodeJwt(readCredential(await response.json()).split("~")[0]!),
	).toHaveProperty("vct#integrity", integrity);
});

it("keeps the approved selection frozen while resolving claims", async () => {
	let selectionWasFrozen = false;
	const issuer = await createIssuer({
		oidc4vci: {
			resolveClaims: ({ requestedClaims }) => {
				selectionWasFrozen =
					Object.isFrozen(requestedClaims) &&
					Object.isFrozen(requestedClaims[0]);
				Reflect.set(requestedClaims[0]!, "mandatory", false);
				return {};
			},
		},
	});
	const { tokens } = await issuer.issueAccessToken({
		offer: { claims: [{ path: ["name"], mandatory: true }] },
	});
	const response = await issue(issuer, tokens.access_token);
	expect(selectionWasFrozen).toBe(true);
	expect(response.status).toBe(400);
	expect(await response.json()).toMatchObject({
		error_description: "missing required claims: name",
	});
});

it.each([
	Symbol("missing"),
	() => "not a claim",
	new Map([["country", "US"]]),
	new Set(["US"]),
	new (class Address {
		country = "US";
	})(),
	{ address: [new Map([["country", "US"]])] },
])("refuses non-JSON mandatory values", async (name) => {
	const issuer = await createIssuer({
		oidc4vci: {
			resolveClaims: () =>
				({ name }) as unknown as import("../src").ResolveClaimsResult,
		},
	});
	const { tokens } = await issuer.issueAccessToken({
		offer: { claims: [{ path: ["name"], mandatory: true }] },
	});
	const response = await issue(issuer, tokens.access_token);
	expect(response.status).toBe(400);
	expect(await response.json()).toMatchObject({
		error_description: "missing required claims: name",
	});
});

it.each([false, true])(
	"rejects a tx_code presence mismatch without spending the code (required=%s)",
	async (required) => {
		const issuer = await createIssuer();
		const { headers } = await issuer.signInWithTestUser();
		const clientId = await issuer.createWalletClient(headers);
		const { code } = await issuer.createOffer(headers, {
			client_id: clientId,
			credential_configuration_id: CONFIG_ID,
			...(required && { tx_code: "1234" }),
		});
		const mismatched = await issuer.redeem({
			code,
			clientId,
			txCode: required ? undefined : "1234",
		});
		expect(mismatched.status).toBe(400);
		expect(await mismatched.json()).toMatchObject({ error: "invalid_request" });
		expect(
			(
				await issuer.redeem({
					code,
					clientId,
					txCode: required ? "1234" : undefined,
				})
			).status,
		).toBe(200);
	},
);

it.each([false, true])(
	"keeps offer codes and credential responses out of caches (deferred=%s)",
	async (deferred) => {
		const issuer = await createIssuer({
			oidc4vci: {
				deferredIssuance: deferred ? { shouldDefer: () => true } : undefined,
			},
		});
		const { headers } = await issuer.signInWithTestUser();
		const clientId = await issuer.createWalletClient(headers);
		const offerResponse = await issuer.customFetchImpl(
			`${AUTH_BASE_URL}/oidc4vci/credential-offer`,
			{
				method: "POST",
				headers: new Headers([
					...headers,
					["content-type", "application/json"],
				]),
				body: JSON.stringify({
					client_id: clientId,
					credential_configuration_id: CONFIG_ID,
				}),
			},
		);
		expect(offerResponse.status).toBe(200);
		expect(offerResponse.headers.get("cache-control")).toBe("no-store");
		const offer = await offerResponse.json();
		const resolved = await issuer.customFetchImpl(offer.credential_offer_uri);
		expect(resolved.status).toBe(200);
		expect(resolved.headers.get("cache-control")).toBe("no-store");
		const code =
			offer.credential_offer.grants[
				"urn:ietf:params:oauth:grant-type:pre-authorized_code"
			]["pre-authorized_code"];
		const tokens = await issuer.redeemTokens({ code, clientId });
		let credential = await issue(issuer, tokens.access_token);
		if (deferred) {
			expect(credential.status).toBe(202);
			const { transaction_id } = await credential.json();
			credential = await issuer.requestCredential({
				accessToken: tokens.access_token,
				url: `${CREDENTIAL_URL}/deferred`,
				body: { transaction_id },
			});
		}
		expect(credential.status).toBe(200);
		expect(credential.headers.get("cache-control")).toBe("no-store");
	},
);
