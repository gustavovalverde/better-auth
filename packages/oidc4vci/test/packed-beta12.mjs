import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { DatabaseSync } from "node:sqlite";
import { firstPartyApps } from "@better-auth/first-party-apps";
import { haip } from "@better-auth/haip";
import { oauthProvider } from "@better-auth/oauth-provider";
import {
	credentialIssuanceContext,
	oidc4vci,
	PRE_AUTH_GRANT_TYPE,
} from "@better-auth/oidc4vci";
import { oidc4vp } from "@better-auth/oidc4vp";
import { betterAuth } from "better-auth";
import { createAuthMiddleware } from "better-auth/api";
import { getMigrations } from "better-auth/db/migration";
import { jwt } from "better-auth/plugins/jwt";
import {
	base64url,
	createLocalJWKSet,
	exportJWK,
	generateKeyPair,
	jwtVerify,
	SignJWT,
} from "jose";

function packageJson(name) {
	return JSON.parse(
		readFileSync(
			new URL(`./node_modules/${name}/package.json`, import.meta.url),
		),
	);
}

const require = createRequire(import.meta.url);
const requireFromVci = createRequire(require.resolve("@better-auth/oidc4vci"));
for (const name of [
	"better-auth",
	"@better-auth/core",
	"@better-auth/oauth-provider",
]) {
	assert.equal(packageJson(name).version, "1.8.0-beta.12");
	assert.equal(requireFromVci.resolve(name), require.resolve(name));
}
for (const [name, plugin] of Object.entries({
	oidc4vci,
	oidc4vp,
	haip,
	"first-party-apps": firstPartyApps,
})) {
	assert.equal(typeof plugin, "function");
	assert.equal(
		packageJson(`@better-auth/${name}`).peerDependencies["better-auth"],
		"^1.8.0-beta.12",
	);
}

const baseURL = "http://localhost:3000";
const authURL = `${baseURL}/api/auth`;
const credentialURL = `${authURL}/oidc4vci/credential`;

async function createIssuer(
	configurations,
	jwtOptions = {},
	credentialOptions = {},
	plugins = [],
	extraOptions = {},
	oauthOptions = {},
) {
	const options = {
		baseURL,
		database: new DatabaseSync(":memory:"),
		secret: "packed-plugin-test-secret-that-is-long-enough",
		emailAndPassword: { enabled: true },
		rateLimit: {
			enabled: true,
			customRules: { "/jwks": { window: 10, max: 2 } },
		},
		...extraOptions,
		plugins: [
			jwt({
				disableSettingJwtHeader: true,
				jwt: { issuer: baseURL },
				...jwtOptions,
			}),
			oauthProvider({
				loginPage: "/login",
				consentPage: "/consent",
				enforcePerClientResources: false,
				resources: [authURL, credentialURL],
				disableJwtPlugin: true,
				pushedAuthorizationRequests: { enabled: true },
				grantTypes: [
					"authorization_code",
					"refresh_token",
					PRE_AUTH_GRANT_TYPE,
				],
				...oauthOptions,
			}),
			oidc4vci({
				credentialConfigurations: configurations,
				statusList: { signingAlgorithm: "EdDSA" },
				...credentialOptions,
			}),
			...plugins,
		],
	};
	await (await getMigrations(options)).runMigrations();
	const auth = betterAuth(options);
	const session = await auth.api.signUpEmail({
		body: {
			email: "holder@example.com",
			name: "Holder",
			password: "example-test-password",
		},
		asResponse: true,
	});
	assert.equal(session.status, 200);
	const cookie = session.headers
		.getSetCookie()
		.map((entry) => entry.split(";")[0])
		.join("; ");
	assert.ok(cookie);
	return {
		auth,
		headers: new Headers({ cookie }),
		fetch: (url, init) => auth.handler(new Request(url, init)),
	};
}

async function redeemOffer({ auth, fetch, headers }, id) {
	const client = await auth.api.adminCreateOAuthClient({
		headers,
		body: {
			redirect_uris: ["https://wallet.example/cb"],
			token_endpoint_auth_method: "none",
			grant_types: ["authorization_code", PRE_AUTH_GRANT_TYPE],
		},
	});
	const offer = await auth.api.createCredentialOffer({
		headers,
		body: { client_id: client.client_id, credential_configuration_id: id },
	});
	const { ["pre-authorized_code"]: code } =
		offer.credential_offer.grants[PRE_AUTH_GRANT_TYPE];
	const token = await fetch(`${authURL}/oauth2/token`, {
		method: "POST",
		body: new URLSearchParams({
			grant_type: PRE_AUTH_GRANT_TYPE,
			"pre-authorized_code": code,
			client_id: client.client_id,
		}),
	});
	assert.equal(token.status, 200, "redeem the credential offer");
	return (await token.json()).access_token;
}

async function requestCredential(issuer, id, deferred = false, token) {
	const { fetch } = issuer;
	const accessToken = token ?? (await redeemOffer(issuer, id));
	const nonce = await fetch(`${authURL}/oidc4vci/nonce`, {
		method: "POST",
	});
	assert.equal(nonce.status, 200, "issue a proof nonce");
	const { c_nonce } = await nonce.json();
	const holder = await generateKeyPair("EdDSA");
	const proof = await new SignJWT({ nonce: c_nonce })
		.setProtectedHeader({
			alg: "EdDSA",
			typ: "openid4vci-proof+jwt",
			jwk: await exportJWK(holder.publicKey),
		})
		.setAudience(baseURL)
		.setIssuedAt()
		.sign(holder.privateKey);
	const authorization = {
		authorization: `Bearer ${accessToken}`,
		"content-type": "application/json",
	};
	const response = await fetch(credentialURL, {
		method: "POST",
		headers: authorization,
		body: JSON.stringify({
			...(typeof id === "string" ? { credential_configuration_id: id } : id),
			proofs: { jwt: [proof] },
		}),
	});
	if (!deferred) return response;
	assert.equal(response.status, 202);
	const { transaction_id, interval } = await response.json();
	assert.equal(typeof transaction_id, "string");
	assert.equal(interval, 5);
	const poll = () =>
		fetch(`${credentialURL}/deferred`, {
			method: "POST",
			headers: authorization,
			body: JSON.stringify({ transaction_id }),
		});
	const issued = await poll();
	assert.equal(issued.status, 200);
	const replay = await poll();
	assert.equal(replay.status, 400);
	assert.equal((await replay.json()).error, "invalid_transaction_id");
	return issued;
}

async function issue(issuer, id) {
	const response = await requestCredential(issuer, id);
	if (!response.ok) {
		assert.fail(
			`issue credential ${id}: ${response.status} ${await response.text()}`,
		);
	}
	const { credentials } = await response.json();
	return credentials[0].credential.split("~")[0];
}

const classical = { id: "classical", vct: "urn:example:classical" };
const pq = {
	id: "pq",
	vct: "urn:example:pq",
	signingAlgorithm: "ML-DSA-65",
};
let publicJwksReads = 0;
const local = await createIssuer(
	[classical, pq],
	{ jwks: { keyPairConfigs: [{ alg: "ML-DSA-65" }] } },
	{},
	[
		{
			id: "observe-public-jwks",
			async onRequest(request) {
				if (request.url === `${authURL}/jwks`) publicJwksReads++;
			},
		},
	],
);
const pqJwt = await issue(local, pq.id);
const { token } = await local.auth.api.signJWT({
	body: { payload: { sub: "user" } },
});
const localJwt = await issue(local, classical.id);
const localJwksResponse = await local.fetch(`${authURL}/jwks`);
assert.equal(localJwksResponse.status, 200);
const localJwks = createLocalJWKSet(await localJwksResponse.json());
await jwtVerify(token, localJwks, {
	algorithms: ["EdDSA"],
	issuer: baseURL,
});
await jwtVerify(localJwt, localJwks, {
	algorithms: ["EdDSA"],
	issuer: baseURL,
});
const { payload } = await jwtVerify(pqJwt, localJwks, {
	algorithms: ["ML-DSA-65"],
	issuer: baseURL,
});
const status = await local.fetch(payload.status.status_list.uri);
assert.equal(status.status, 200);
await jwtVerify(await status.text(), localJwks, {
	algorithms: ["EdDSA"],
	issuer: baseURL,
	typ: "statuslist+jwt",
});

const localContext = await local.auth.$context;
const issuedModel = { model: "oidc4vciIssuedCredential" };
assert.equal(await localContext.adapter.count(issuedModel), 2);
assert.equal((await local.fetch(`${authURL}/jwks`)).status, 200);
assert.equal((await local.fetch(`${authURL}/jwks`)).status, 429);
await jwtVerify(await issue(local, classical.id), localJwks, {
	algorithms: ["EdDSA"],
	issuer: baseURL,
});
assert.equal(publicJwksReads, 2);
assert.equal(await localContext.adapter.count(issuedModel), 3);

const metadataOnly = betterAuth({
	baseURL,
	secret: "packed-plugin-test-secret-that-is-long-enough",
	plugins: [oidc4vci({ credentialConfigurations: [pq] })],
});
const metadata = await metadataOnly.handler(
	new Request(`${authURL}/.well-known/openid-credential-issuer`),
);
assert.equal(metadata.status, 200);
assert.deepEqual(
	(await metadata.json()).credential_configurations_supported.pq
		.credential_signing_alg_values_supported,
	["ML-DSA-65"],
);

const externalKey = await generateKeyPair("EdDSA", { extractable: false });
const externalPublicJwk = await exportJWK(externalKey.publicKey);
const externalRow = {
	id: "external-key",
	publicKey: JSON.stringify(externalPublicJwk),
	createdAt: new Date(),
};
const credentialIat = Math.floor(Date.now() / 1000) - 120;
const evidenceExpiry = credentialIat + 60;
async function resolvePublishedJwks({ adapter }) {
	const rows = await adapter.findMany({
		model: "jwks",
		select: ["id", "publicKey", "alg"],
	});
	return {
		keys: [
			{ ...externalPublicJwk, kid: externalRow.id },
			...rows.map(({ publicKey, id, alg }) => ({
				...JSON.parse(publicKey),
				kid: id,
				alg,
			})),
		],
	};
}
const external = await createIssuer(
	[classical],
	{ jwks: { remoteUrl: `${baseURL}/keys`, keyPairConfig: { alg: "EdDSA" } } },
	{
		credentialClock: async () => credentialIat * 1000,
		resolveClaims: () => ({ [credentialIssuanceContext]: "evidence" }),
		resolveCredentialExpiry: ({ issuanceContext }) => {
			assert.equal(issuanceContext, "evidence");
			return new Date(evidenceExpiry * 1000);
		},
		getCredentialSigningKeys: () => [externalRow],
		resolvePublishedJwks: ({ context }, signal) => {
			assert.ok(signal instanceof AbortSignal);
			assert.equal(signal.aborted, false);
			return resolvePublishedJwks(context);
		},
		async credentialSigner(data) {
			const signature = await crypto.subtle.sign(
				"Ed25519",
				externalKey.privateKey,
				new TextEncoder().encode(data),
			);
			return base64url.encode(new Uint8Array(signature));
		},
	},
);
const externalCredential = await jwtVerify(
	await issue(external, classical.id),
	externalKey.publicKey,
	{
		algorithms: ["EdDSA"],
		issuer: baseURL,
		currentDate: new Date(credentialIat * 1000),
	},
);
assert.equal(externalCredential.protectedHeader.kid, externalRow.id);
assert.equal(externalCredential.payload.iat, credentialIat);
assert.equal(externalCredential.payload.exp, evidenceExpiry);
const externalContext = await external.auth.$context;
assert.equal(await externalContext.adapter.count({ model: "jwks" }), 0);
const { token: ordinaryToken } = await external.auth.api.signJWT({
	body: { payload: { sub: "user" } },
});
const ordinaryJwt = await jwtVerify(
	ordinaryToken,
	createLocalJWKSet(await resolvePublishedJwks(externalContext)),
	{ algorithms: ["EdDSA"], issuer: baseURL },
);
assert.notEqual(ordinaryJwt.protectedHeader.kid, externalRow.id);
let deleteBefore = 0;
let deleteAfter = 0;
const deferred = await createIssuer(
	[classical],
	{},
	{
		deferredIssuance: { shouldDefer: () => true, intervalSeconds: 5 },
	},
	[],
	{
		databaseHooks: {
			verification: {
				delete: {
					async before(_verification, ctx) {
						if (ctx?.path === "/oidc4vci/credential/deferred") {
							deleteBefore++;
							return false;
						}
					},
					async after(_verification, ctx) {
						if (ctx?.path === "/oidc4vci/credential/deferred") deleteAfter++;
					},
				},
			},
		},
	},
);
const deferredResponse = await requestCredential(deferred, classical.id, true);
assert.equal(deleteBefore, 0);
assert.equal(deleteAfter, 0);
const { credentials } = await deferredResponse.json();
await jwtVerify(
	credentials[0].credential.split("~")[0],
	createLocalJWKSet(await deferred.auth.api.getJwks()),
	{ algorithms: ["EdDSA"], issuer: baseURL },
);

const authorizationCodeIssuer = await createIssuer(
	[
		{ ...classical, scope: "profile" },
		{ id: "secondary", vct: "urn:example:secondary", scope: "email" },
	],
	{},
	{},
	[haip({ requireDpop: false })],
);
const wallet = await authorizationCodeIssuer.auth.api.adminCreateOAuthClient({
	headers: authorizationCodeIssuer.headers,
	body: {
		redirect_uris: ["https://wallet.example/cb"],
		token_endpoint_auth_method: "none",
		grant_types: ["authorization_code", "refresh_token"],
		skip_consent: true,
	},
});
const verifier = randomBytes(48).toString("base64url");
const authQuery = new URLSearchParams({
	client_id: wallet.client_id,
	redirect_uri: "https://wallet.example/cb",
	response_type: "code",
	scope: "openid profile email offline_access",
	resource: credentialURL,
	code_challenge: createHash("sha256").update(verifier).digest("base64url"),
	code_challenge_method: "S256",
});
const authorized = await authorizationCodeIssuer.fetch(
	`${authURL}/oauth2/authorize?${authQuery}`,
	{
		headers: authorizationCodeIssuer.headers,
	},
);
const directConsent = new URL(authorized.headers.get("location"), baseURL);
const code = (
	await consentReview(authorizationCodeIssuer, directConsent)
).searchParams.get("code");
assert.ok(code);
async function exchange(parameters) {
	const response = await authorizationCodeIssuer.fetch(
		`${authURL}/oauth2/token`,
		{
			method: "POST",
			body: new URLSearchParams({
				client_id: wallet.client_id,
				resource: credentialURL,
				...parameters,
			}),
		},
	);
	assert.equal(response.status, 200, await response.clone().text());
	assert.match(response.headers.get("cache-control") ?? "", /no-store/);
	return response.json();
}
const initial = await exchange({
	grant_type: "authorization_code",
	code,
	code_verifier: verifier,
	redirect_uri: "https://wallet.example/cb",
});
assert.ok(initial.refresh_token);
const first = await requestCredential(
	authorizationCodeIssuer,
	classical.id,
	false,
	initial.access_token,
);
assert.equal(first.status, 200, await first.clone().text());
const rotated = await exchange({
	grant_type: "refresh_token",
	refresh_token: initial.refresh_token,
});
const duplicate = await requestCredential(
	authorizationCodeIssuer,
	classical.id,
	false,
	rotated.access_token,
);
assert.equal(duplicate.status, 400, await duplicate.clone().text());
assert.equal((await duplicate.json()).error, "credential_request_denied");
assert.equal(
	(
		await requestCredential(
			authorizationCodeIssuer,
			"secondary",
			false,
			rotated.access_token,
		)
	).status,
	200,
);

const rarVerifier = randomBytes(48).toString("base64url");
const rarQuery = new URLSearchParams(authQuery);
rarQuery.set("scope", "openid profile");
rarQuery.set(
	"code_challenge",
	createHash("sha256").update(rarVerifier).digest("base64url"),
);
rarQuery.set(
	"authorization_details",
	JSON.stringify([
		{
			type: "openid_credential",
			credential_configuration_id: classical.id,
			claims: [{ path: ["name"] }],
		},
	]),
);
const par = await authorizationCodeIssuer.fetch(`${authURL}/oauth2/par`, {
	method: "POST",
	body: rarQuery,
});
assert.equal(par.status, 201, await par.clone().text());
const fromPar = await authorizationCodeIssuer.fetch(
	`${authURL}/oauth2/authorize?${new URLSearchParams({
		client_id: wallet.client_id,
		request_uri: (await par.json()).request_uri,
	})}`,
	{ headers: authorizationCodeIssuer.headers },
);
const rarLocation = new URL(fromPar.headers.get("location"), baseURL);
const rarCode = (
	await consentReview(authorizationCodeIssuer, rarLocation)
).searchParams.get("code");
assert.ok(rarCode);
const rar = await exchange({
	grant_type: "authorization_code",
	code: rarCode,
	code_verifier: rarVerifier,
	redirect_uri: "https://wallet.example/cb",
});
const detail = rar.authorization_details[0];
assert.equal(detail.type, "openid_credential");
assert.equal(detail.credential_configuration_id, classical.id);
assert.deepEqual(detail.claims, [{ path: ["name"] }]);
const rarCredential = await requestCredential(
	authorizationCodeIssuer,
	{ credential_identifier: detail.credential_identifiers[0] },
	false,
	rar.access_token,
);
assert.equal(rarCredential.status, 200, await rarCredential.clone().text());

console.log(
	"Loaded 4 packed plugins with the published OAuth provider beta.12 and verified 8 credential deliveries, a refresh sharing its grant spend, a PAR claim selection, 1 status list, and 2 default JWTs.",
);

const credentialScopes = [
	{ ...classical, scope: "profile" },
	{ id: "secondary", vct: "urn:example:secondary", scope: "email" },
];
const redirectUri = "https://wallet.example/cb";
const reviewDetail = (claims) => ({
	type: "openid_credential",
	credential_configuration_id: classical.id,
	locations: [baseURL],
	claims: claims.map((name) => ({ path: [name] })),
});
const reviewIssuer = (oauthOptions = {}, credentialOptions = {}) =>
	createIssuer(
		credentialScopes,
		{},
		{ authorizationServers: [authURL], ...credentialOptions },
		[haip({ requireDpop: false })],
		{ rateLimit: { enabled: false } },
		oauthOptions,
	);
const reviewWallet = (issuer, body = {}) =>
	issuer.auth.api.adminCreateOAuthClient({
		headers: issuer.headers,
		body: {
			redirect_uris: [redirectUri],
			token_endpoint_auth_method: "none",
			grant_types: ["authorization_code", "refresh_token"],
			skip_consent: true,
			...body,
		},
	});
const countGrants = async (issuer) =>
	(await issuer.auth.$context).adapter.count({
		model: "oidc4vciAuthorizationGrant",
	});
async function pushReview(
	issuer,
	wallet,
	{
		scope = "openid profile offline_access",
		defaultTokenResource = credentialURL,
		details = [reviewDetail(["name"])],
		resources = [credentialURL],
	} = {},
) {
	const verifier = randomBytes(48).toString("base64url");
	const basic = wallet.token_endpoint_auth_method === "client_secret_basic";
	const client = basic ? {} : { client_id: wallet.client_id };
	const headers = basic
		? {
				authorization: `Basic ${btoa(wallet.client_id + ":" + wallet.client_secret)}`,
			}
		: {};
	const body = new URLSearchParams({
		...client,
		scope,
		response_type: "code",
		redirect_uri: redirectUri,
		code_challenge: createHash("sha256").update(verifier).digest("base64url"),
		code_challenge_method: "S256",
	});
	for (const resource of resources) body.append("resource", resource);
	if (details) body.set("authorization_details", JSON.stringify(details));
	const par = await issuer.fetch(`${authURL}/oauth2/par`, {
		method: "POST",
		body,
		headers,
	});
	const token = (params, extraHeaders) =>
		issuer.fetch(`${authURL}/oauth2/token`, {
			method: "POST",
			headers: { ...headers, ...extraHeaders },
			body: new URLSearchParams({
				...client,
				...(defaultTokenResource && { resource: defaultTokenResource }),
				...params,
			}),
		});
	if (!par.ok) return { par, token };
	const url = `${authURL}/oauth2/authorize?${new URLSearchParams({ client_id: wallet.client_id, request_uri: (await par.clone().json()).request_uri })}`;
	const authorization = await issuer.fetch(url, { headers: issuer.headers });
	return {
		par,
		token,
		verifier,
		location: new URL(authorization.headers.get("location"), baseURL),
	};
}
async function consentReview(issuer, location) {
	assert.equal(location.pathname, "/consent");
	const headers = new Headers(issuer.headers);
	headers.set("content-type", "application/json");
	headers.set("origin", baseURL);
	const response = await issuer.fetch(`${authURL}/oauth2/consent`, {
		method: "POST",
		headers,
		body: JSON.stringify({
			accept: true,
			oauth_query: location.searchParams.toString(),
		}),
	});
	assert.equal(response.status, 200, await response.clone().text());
	return new URL((await response.json()).url, baseURL);
}
async function redeemReview(issuer, pushed, params = {}) {
	assert.equal(pushed.par.status, 201, await pushed.par.clone().text());
	const location =
		pushed.location.pathname === "/consent"
			? await consentReview(issuer, pushed.location)
			: pushed.location;
	const code = location.searchParams.get("code");
	assert.ok(code, location.href);
	return pushed.token({
		grant_type: "authorization_code",
		code_verifier: pushed.verifier,
		redirect_uri: redirectUri,
		code,
		...params,
	});
}

const packedReview = {
	async "scope consent shows its default disclosures after claim-specific consent"() {
		const issuer = await reviewIssuer(
			{},
			{
				credentialConfigurations: [
					{ ...credentialScopes[0], sdJwt: { disclosures: ["name", "email"] } },
					credentialScopes[1],
				],
			},
		);
		const wallet = await reviewWallet(issuer, { skip_consent: false });
		const selected = await pushReview(issuer, wallet);
		assert.ok(
			(await consentReview(issuer, selected.location)).searchParams.has("code"),
		);
		const scoped = await pushReview(issuer, wallet, { details: null });
		assert.equal(scoped.location.pathname, "/consent");
		assert.deepEqual(
			JSON.parse(
				scoped.location.searchParams.get("oidc4vci_authorization_details"),
			),
			[reviewDetail(["name", "email"])],
		);
	},
	async "multi-resource access tokens can issue credentials"() {
		const issuer = await reviewIssuer();
		const wallet = await reviewWallet(issuer);
		const pushed = await pushReview(issuer, wallet, {
			resources: [authURL, credentialURL],
			defaultTokenResource: null,
		});
		const response = await redeemReview(issuer, pushed);
		assert.equal(response.status, 200, await response.clone().text());
		const token = await response.json();
		const credential = await requestCredential(
			issuer,
			{
				credential_identifier:
					token.authorization_details?.[0]?.credential_identifiers[0] ??
					"missing",
			},
			false,
			token.access_token,
		);
		assert.equal(credential.status, 200, await credential.clone().text());
	},
	async "a cached concurrent refresh returns the same credential identifiers"() {
		const reached = Promise.withResolvers();
		const release = Promise.withResolvers();
		const issuer = await createIssuer(
			credentialScopes,
			{},
			{ authorizationServers: [authURL] },
			[haip({ requireDpop: false })],
			{
				rateLimit: { enabled: false },
				hooks: {
					after: createAuthMiddleware(async (ctx) => {
						if (ctx.headers?.get("x-test-pause-refresh") === "1") {
							reached.resolve();
							await release.promise;
						}
					}),
				},
			},
			{ refreshTokenReuseInterval: 30 },
		);
		const wallet = await reviewWallet(issuer);
		const pushed = await pushReview(issuer, wallet);
		const first = await redeemReview(issuer, pushed);
		assert.equal(first.status, 200, await first.clone().text());
		const initial = await first.json();
		const params = {
			grant_type: "refresh_token",
			refresh_token: initial.refresh_token,
		};
		const normal = pushed.token(params, { "x-test-pause-refresh": "1" });
		await Promise.race([
			reached.promise,
			normal.then(() =>
				assert.fail("refresh did not pause before the issuer hook"),
			),
		]);
		try {
			const duplicate = await pushed.token(params);
			assert.equal(duplicate.status, 200, await duplicate.clone().text());
			const replayed = await duplicate.json();
			assert.deepEqual(
				replayed.authorization_details,
				initial.authorization_details,
			);
			assert.equal("oidc4vci_refresh_binding" in replayed, false);
			release.resolve();
			const finished = await normal;
			assert.equal(finished.status, 200, await finished.clone().text());
			assert.deepEqual(await finished.json(), replayed);
		} finally {
			release.resolve();
			await normal;
		}
	},
	async "database client deletion cascades to grants and token bindings"() {
		const issuer = await reviewIssuer();
		const wallet = await reviewWallet(issuer);
		const response = await redeemReview(
			issuer,
			await pushReview(issuer, wallet),
		);
		assert.equal(response.status, 200, await response.clone().text());
		assert.equal(await countGrants(issuer), 1);
		const { adapter } = await issuer.auth.$context;
		await adapter.delete({
			model: "oauthClient",
			where: [{ field: "clientId", value: wallet.client_id }],
		});
		assert.equal(await countGrants(issuer), 0);
		assert.equal(
			await adapter.count({ model: "oidc4vciAuthorizationToken" }),
			0,
		);
	},
	async "pre-authorized token details narrow the offer before redemption"() {
		const issuer = await reviewIssuer();
		const wallet = await reviewWallet(issuer, {
			grant_types: ["authorization_code", PRE_AUTH_GRANT_TYPE],
		});
		const offer = await issuer.auth.api.createCredentialOffer({
			headers: issuer.headers,
			body: {
				client_id: wallet.client_id,
				credential_configuration_id: classical.id,
				claims: reviewDetail(["name", "email"]).claims,
			},
		});
		const code =
			offer.credential_offer.grants[PRE_AUTH_GRANT_TYPE]["pre-authorized_code"];
		const exchange = (details) =>
			issuer.fetch(`${authURL}/oauth2/token`, {
				method: "POST",
				body: new URLSearchParams({
					grant_type: PRE_AUTH_GRANT_TYPE,
					client_id: wallet.client_id,
					"pre-authorized_code": code,
					authorization_details: JSON.stringify(details),
				}),
			});
		for (const bad of [
			reviewDetail(["address"]),
			{ ...reviewDetail(["name"]), locations: undefined },
			reviewDetail([]),
			{
				...reviewDetail(["name"]),
				locations: [baseURL, "https://other.example"],
			},
		]) {
			const response = await exchange([bad]);
			assert.equal(response.status, 400, await response.clone().text());
			assert.equal(
				(await response.json()).error,
				"invalid_authorization_details",
			);
			assert.equal(await countGrants(issuer), 0);
		}
		const response = await exchange([reviewDetail(["name"])]);
		assert.equal(response.status, 200, await response.clone().text());
		const token = await response.json();
		assert.deepEqual(token.authorization_details[0].claims, [
			{ path: ["name"] },
		]);
		assert.deepEqual(token.authorization_details[0].locations, [baseURL]);
	},
	async "an explicitly empty claims array is invalid at PAR and token exchange"() {
		const issuer = await reviewIssuer();
		const wallet = await reviewWallet(issuer);
		const { par } = await pushReview(issuer, wallet, {
			details: [reviewDetail([])],
		});
		const token = await redeemReview(issuer, await pushReview(issuer, wallet), {
			authorization_details: JSON.stringify([reviewDetail([])]),
		});
		for (const response of [par, token]) {
			assert.equal(response.status, 400, await response.clone().text());
			assert.equal(
				(await response.json()).error,
				"invalid_authorization_details",
			);
		}
	},
	async "authorization and refresh token details echo the issuer location"() {
		const issuer = await reviewIssuer();
		const wallet = await reviewWallet(issuer);
		const pushed = await pushReview(issuer, wallet);
		const first = await redeemReview(issuer, pushed);
		assert.equal(first.status, 200, await first.clone().text());
		const initial = await first.json();
		const next = await pushed.token({
			grant_type: "refresh_token",
			refresh_token: initial.refresh_token,
		});
		assert.equal(next.status, 200, await next.clone().text());
		assert.deepEqual(initial.authorization_details[0].locations, [baseURL]);
		assert.deepEqual(
			(await next.json()).authorization_details,
			initial.authorization_details,
		);
	},
	async "issuer DPoP denials advertise the DPoP scheme"() {
		const issuer = await reviewIssuer({
			scopes: ["openid", "profile", "email", "offline_access", "m2m:read"],
			clientPrivileges: ({ user }) => user.email === "holder@example.com",
			grantTypes: [
				"authorization_code",
				"refresh_token",
				"client_credentials",
				PRE_AUTH_GRANT_TYPE,
			],
		});
		const wallet = await reviewWallet(issuer, {
			grant_types: ["client_credentials"],
			client_credentials_scopes: ["m2m:read"],
			token_endpoint_auth_method: "client_secret_basic",
		});
		const key = await generateKeyPair("ES256");
		const jwk = await exportJWK(key.publicKey);
		const dpop = (htu, token) =>
			new SignJWT({
				htm: "POST",
				htu,
				...(token && {
					ath: createHash("sha256").update(token).digest("base64url"),
				}),
			})
				.setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk })
				.setIssuedAt()
				.setJti(crypto.randomUUID())
				.sign(key.privateKey);
		const tokenUrl = `${authURL}/oauth2/token`;
		const response = await issuer.fetch(tokenUrl, {
			method: "POST",
			headers: {
				authorization: `Basic ${btoa(wallet.client_id + ":" + wallet.client_secret)}`,
				dpop: await dpop(tokenUrl),
			},
			body: new URLSearchParams({
				grant_type: "client_credentials",
				scope: "m2m:read",
				resource: credentialURL,
			}),
		});
		assert.equal(response.status, 200, await response.clone().text());
		const { access_token, token_type } = await response.json();
		assert.equal(token_type, "DPoP");
		const deny = async (token, configuration) =>
			issuer.fetch(credentialURL, {
				method: "POST",
				headers: {
					authorization: `DPoP ${token}`,
					dpop: await dpop(credentialURL, token),
					"content-type": "application/json",
				},
				body: JSON.stringify({
					credential_configuration_id: configuration,
					proofs: { jwt: ["unused"] },
				}),
			});
		const denied = await deny(access_token, classical.id);
		assert.equal(denied.status, 401, await denied.clone().text());
		assert.match(
			denied.headers.get("www-authenticate"),
			/^DPoP .*invalid_token/,
		);
		const holder = await reviewWallet(issuer, {
			grant_types: ["authorization_code", PRE_AUTH_GRANT_TYPE],
		});
		const offer = await issuer.auth.api.createCredentialOffer({
			headers: issuer.headers,
			body: {
				client_id: holder.client_id,
				credential_configuration_id: classical.id,
			},
		});
		const redemption = await issuer.fetch(tokenUrl, {
			method: "POST",
			headers: { dpop: await dpop(tokenUrl) },
			body: new URLSearchParams({
				grant_type: PRE_AUTH_GRANT_TYPE,
				client_id: holder.client_id,
				"pre-authorized_code":
					offer.credential_offer.grants[PRE_AUTH_GRANT_TYPE][
						"pre-authorized_code"
					],
			}),
		});
		assert.equal(redemption.status, 200, await redemption.clone().text());
		const bound = await redemption.json();
		assert.equal(bound.token_type, "DPoP");
		const unapproved = await deny(bound.access_token, "secondary");
		assert.equal(unapproved.status, 403, await unapproved.clone().text());
		assert.match(
			unapproved.headers.get("www-authenticate"),
			/^DPoP .*insufficient_scope/,
		);
	},
	async "the public provider revocation callback removes the credential grant"() {
		const events = [];
		const issuer = await reviewIssuer({
			onTokenRevoked: ({ type }) => {
				events.push(type);
			},
		});
		const wallet = await reviewWallet(issuer);
		const first = await redeemReview(issuer, await pushReview(issuer, wallet));
		assert.equal(first.status, 200, await first.clone().text());
		const { refresh_token } = await first.json();
		assert.ok(refresh_token);
		const revoked = await issuer.fetch(`${authURL}/oauth2/revoke`, {
			method: "POST",
			body: new URLSearchParams({
				client_id: wallet.client_id,
				token: refresh_token,
				token_type_hint: "refresh_token",
			}),
		});
		assert.equal(revoked.status, 200, await revoked.clone().text());
		assert.deepEqual(events, ["refresh_token"]);
		assert.equal(await countGrants(issuer), 0);
		const { adapter } = await issuer.auth.$context;
		assert.equal(
			await adapter.count({ model: "oidc4vciAuthorizationToken" }),
			0,
		);
	},
	async "grant lifetime follows public provider settings"() {
		const issuer = await reviewIssuer({ refreshTokenExpiresIn: 4321 });
		const wallet = await reviewWallet(issuer);
		const ctx = await issuer.auth.$context;
		const transaction = ctx.adapter.transaction.bind(ctx.adapter);
		ctx.adapter.transaction = (callback) =>
			transaction((adapter) =>
				callback({
					...adapter,
					findMany(input) {
						assert.notEqual(
							input.model,
							"oauthRefreshToken",
							"issuer read provider storage",
						);
						return adapter.findMany(input);
					},
				}),
			);
		const first = await redeemReview(issuer, await pushReview(issuer, wallet));
		assert.equal(first.status, 200, await first.clone().text());
		assert.ok((await first.json()).refresh_token);
		const grant = await ctx.adapter.findOne({
			model: "oidc4vciAuthorizationGrant",
			where: [{ field: "clientId", value: wallet.client_id }],
		});
		assert.ok(
			Math.abs((grant.expiresAt.getTime() - Date.now()) / 1000 - 4321) < 3,
		);
	},

	async "fresh readable consent for each requested claim selection"() {
		const issuer = await reviewIssuer();
		const wallet = await reviewWallet(issuer, { skip_consent: false });
		const first = await pushReview(issuer, wallet);
		const firstReadable = first.location.searchParams.get(
			"oidc4vci_authorization_details",
		);
		assert.ok(
			(await consentReview(issuer, first.location)).searchParams.has("code"),
		);
		const second = await pushReview(issuer, wallet, {
			details: [reviewDetail(["email"])],
		});
		assert.equal(second.location.pathname, "/consent");
		assert.deepEqual(JSON.parse(firstReadable), [reviewDetail(["name"])]);
		assert.deepEqual(
			JSON.parse(
				second.location.searchParams.get("oidc4vci_authorization_details"),
			),
			[reviewDetail(["email"])],
		);
	},
	async "token-request detail narrowing and refusal of broader claims"() {
		const issuer = await reviewIssuer();
		const wallet = await reviewWallet(issuer);
		const first = await pushReview(issuer, wallet, {
			details: [reviewDetail(["name", "email"])],
		});
		const narrowed = await redeemReview(issuer, first, {
			authorization_details: JSON.stringify([reviewDetail(["name"])]),
		});
		assert.equal(narrowed.status, 200, await narrowed.clone().text());
		const result = await narrowed.json();
		const selected = result.authorization_details[0];
		assert.deepEqual(selected.claims, [{ path: ["name"] }]);
		assert.equal(
			(
				await requestCredential(
					issuer,
					{ credential_identifier: selected.credential_identifiers[0] },
					false,
					result.access_token,
				)
			).status,
			200,
		);
		const second = await pushReview(issuer, wallet);
		const broadened = await redeemReview(issuer, second, {
			authorization_details: JSON.stringify([reviewDetail(["email"])]),
		});
		assert.equal(broadened.status, 400);
		assert.equal(
			(await broadened.json()).error,
			"invalid_authorization_details",
		);
	},
	async "reserved claim cannot be injected into a credential grant"() {
		const issuer = await reviewIssuer({
			customAccessTokenClaims: () => ({ oidc4vci_grant: "deployment-value" }),
		});
		const wallet = await reviewWallet(issuer);
		const response = await redeemReview(
			issuer,
			await pushReview(issuer, wallet),
		);
		assert.equal(response.status, 400);
		assert.match(
			(await response.json()).error_description,
			/reserved.*oidc4vci_grant|oidc4vci_grant.*reserved/,
		);
		assert.equal(await countGrants(issuer), 0);
	},
	async "reserved claim on an OAuth resource refuses token delivery"() {
		const issuer = await reviewIssuer();
		await issuer.auth.api.adminUpdateOAuthResource({
			headers: issuer.headers,
			params: { identifier: credentialURL },
			body: {
				customClaims: { oidc4vci_grant: "resource-value" },
			},
		});
		const wallet = await reviewWallet(issuer);
		const response = await redeemReview(
			issuer,
			await pushReview(issuer, wallet),
		);
		assert.equal(response.status, 400, await response.clone().text());
		assert.match(
			(await response.json()).error_description,
			/reserved.*oidc4vci_grant/,
		);
		assert.equal(await countGrants(issuer), 0);
	},
	async "credential grant survives first redemption for another resource"() {
		const issuer = await reviewIssuer();
		const wallet = await reviewWallet(issuer);
		const pushed = await pushReview(issuer, wallet, {
			details: null,
			resources: [authURL, credentialURL],
		});
		const first = await redeemReview(issuer, pushed, { resource: authURL });
		assert.equal(first.status, 200, await first.clone().text());
		const { refresh_token } = await first.json();
		const next = await pushed.token({
			grant_type: "refresh_token",
			refresh_token,
		});
		assert.equal(next.status, 200, await next.clone().text());
		const { access_token } = await next.json();
		const credential = await requestCredential(
			issuer,
			classical.id,
			false,
			access_token,
		);
		assert.equal(credential.status, 200, await credential.clone().text());
		assert.equal(await countGrants(issuer), 1);
	},
	async "mixed scope and details, Basic identity, and refresh identifiers"() {
		const issuer = await reviewIssuer();
		const publicWallet = await reviewWallet(issuer);
		const mixed = await pushReview(issuer, publicWallet, {
			scope: "openid profile email offline_access",
		});
		const response = await redeemReview(issuer, mixed);
		assert.equal(response.status, 200, await response.clone().text());
		const token = await response.json();
		assert.equal(
			(await requestCredential(issuer, "secondary", false, token.access_token))
				.status,
			200,
		);
		const refresh = await mixed.token({
			grant_type: "refresh_token",
			refresh_token: token.refresh_token,
		});
		assert.equal(refresh.status, 200);
		const renewed = await refresh.json();
		assert.deepEqual(
			renewed.authorization_details,
			token.authorization_details,
		);
		const basicWallet = await reviewWallet(issuer, {
			token_endpoint_auth_method: "client_secret_basic",
		});
		const basic = await redeemReview(
			issuer,
			await pushReview(issuer, basicWallet),
		);
		assert.equal(basic.status, 200, await basic.clone().text());
	},
	async "a detail does not grant another configuration sharing its scope"() {
		const issuer = await reviewIssuer(
			{},
			{
				credentialConfigurations: [
					...credentialScopes,
					{ id: "same-scope", vct: "urn:example:same-scope", scope: "profile" },
				],
			},
		);
		const wallet = await reviewWallet(issuer);
		const pushed = await pushReview(issuer, wallet, {
			scope: "openid offline_access",
		});
		const response = await redeemReview(issuer, pushed);
		assert.equal(response.status, 200, await response.clone().text());
		const { access_token } = await response.json();
		const unrelated = await requestCredential(
			issuer,
			"same-scope",
			false,
			access_token,
		);
		assert.equal(unrelated.status, 403);
	},
	async "pre-authorized grants use the same table"() {
		const issuer = await reviewIssuer();
		assert.equal(await countGrants(issuer), 0);
		assert.equal((await requestCredential(issuer, classical.id)).status, 200);
		assert.equal(await countGrants(issuer), 1);
	},
	async "policy refusal and client deletion leave no grant records"() {
		let veto = false;
		const issuer = await reviewIssuer({
			beforeTokenIssuance() {
				if (veto) throw new Error("test policy refused");
			},
		});
		const wallet = await reviewWallet(issuer);
		assert.equal(
			(await redeemReview(issuer, await pushReview(issuer, wallet))).status,
			200,
		);
		veto = true;
		assert.equal(
			(await redeemReview(issuer, await pushReview(issuer, wallet))).status,
			500,
		);
		assert.equal(await countGrants(issuer), 1);
		const deleted = await issuer.auth.api.deleteOAuthClient({
			headers: issuer.headers,
			body: { client_id: wallet.client_id },
			asResponse: true,
		});
		assert.equal(deleted.status, 200);
		assert.equal(await countGrants(issuer), 0);
	},
	async "advertised authorization servers require issuer locations"() {
		const issuer = await reviewIssuer();
		const wallet = await reviewWallet(issuer);
		const { locations, ...unlocated } = reviewDetail(["name"]);
		const { par } = await pushReview(issuer, wallet, { details: [unlocated] });
		assert.equal(par.status, 400);
		assert.equal((await par.json()).error, "invalid_authorization_details");
	},
	async "expired grants and bindings are purged during the next exchange"() {
		const issuer = await reviewIssuer();
		const wallet = await reviewWallet(issuer);
		const first = await redeemReview(
			issuer,
			await pushReview(issuer, wallet, { scope: "openid profile" }),
		);
		assert.equal(first.status, 200);
		const { adapter } = await issuer.auth.$context;
		const grantModel = "oidc4vciAuthorizationGrant";
		const tokenModel = "oidc4vciAuthorizationToken";
		const old = await adapter.findOne({
			model: grantModel,
			where: [{ field: "clientId", value: wallet.client_id }],
		});
		const expiresAt = new Date(Date.now() - 1000);
		await adapter.updateMany({
			model: grantModel,
			where: [{ field: "id", value: old.id }],
			update: { expiresAt },
		});
		await adapter.updateMany({
			model: tokenModel,
			where: [{ field: "grantId", value: old.id }],
			update: { expiresAt },
		});
		assert.equal(
			(await redeemReview(issuer, await pushReview(issuer, wallet))).status,
			200,
		);
		assert.equal(await adapter.count({ model: grantModel }), 1);
		assert.equal(await adapter.count({ model: tokenModel }), 1);
		assert.equal(
			await adapter.findOne({
				model: grantModel,
				where: [{ field: "id", value: old.id }],
			}),
			null,
		);
	},
	async "machine tokens remain outside the user grant contract"() {
		const issuer = await reviewIssuer({
			scopes: ["openid", "profile", "email", "offline_access", "m2m:read"],
			clientPrivileges: ({ user }) => user.email === "holder@example.com",
			grantTypes: [
				"authorization_code",
				"refresh_token",
				"client_credentials",
				PRE_AUTH_GRANT_TYPE,
			],
		});
		const wallet = await reviewWallet(issuer, {
			grant_types: ["client_credentials"],
			client_credentials_scopes: ["m2m:read"],
			token_endpoint_auth_method: "client_secret_basic",
		});
		const response = await issuer.fetch(`${authURL}/oauth2/token`, {
			method: "POST",
			headers: {
				authorization: `Basic ${btoa(wallet.client_id + ":" + wallet.client_secret)}`,
			},
			body: new URLSearchParams({
				grant_type: "client_credentials",
				scope: "m2m:read",
				resource: credentialURL,
			}),
		});
		assert.equal(response.status, 200, await response.clone().text());
		const { access_token } = await response.json();
		const refused = await requestCredential(
			issuer,
			classical.id,
			false,
			access_token,
		);
		assert.equal(refused.status, 401);
		assert.equal((await refused.json()).error, "invalid_token");
		assert.equal(await countGrants(issuer), 0);
	},
	async "symbol-keyed mandatory claim is refused"() {
		const issuer = await reviewIssuer(
			{},
			{ resolveClaims: () => ({ name: { [Symbol("name")]: "Holder" } }) },
		);
		const wallet = await reviewWallet(issuer);
		const mandatory = reviewDetail(["name"]);
		mandatory.claims[0].mandatory = true;
		const response = await redeemReview(
			issuer,
			await pushReview(issuer, wallet, { details: [mandatory] }),
		);
		assert.equal(response.status, 200);
		const token = await response.json();
		const credential = await requestCredential(
			issuer,
			{
				credential_identifier:
					token.authorization_details[0].credential_identifiers[0],
			},
			false,
			token.access_token,
		);
		assert.equal(credential.status, 400);
		assert.match(
			(await credential.json()).error_description,
			/missing required claims/,
		);
	},
};
let failures = 0;
for (const [name, run] of Object.entries(packedReview)) {
	try {
		await run();
		console.log(`PASS ${name}`);
	} catch (error) {
		failures++;
		console.error(`FAIL ${name}`, error);
	}
}
assert.equal(failures, 0, "packed wallet regressions");
