import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { DatabaseSync } from "node:sqlite";
import { mock } from "node:test";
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
import { APIError, createAuthMiddleware } from "better-auth/api";
import { getMigrations } from "better-auth/db/migration";
import { jwt } from "better-auth/plugins/jwt";
import {
	base64url,
	createLocalJWKSet,
	decodeJwt,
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

const CARRIER = "__better_auth_oidc4vci_details";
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
				revocableJwtAccessTokens: true,
				loginPage: "/login",
				consentPage: "/consent",
				enforcePerClientResources: false,
				resources: [authURL, credentialURL],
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

const oauthKey = await generateKeyPair("EdDSA", { extractable: false });
const oauthJwk = {
	...(await exportJWK(oauthKey.publicKey)),
	alg: "EdDSA",
	kid: "oauth-test-key",
};
const networkFetch = globalThis.fetch;
globalThis.fetch = (input, init) =>
	String(input) === `${baseURL}/keys`
		? Promise.resolve(Response.json({ keys: [oauthJwk] }))
		: networkFetch(input, init);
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
	{
		jwks: { remoteUrl: `${baseURL}/keys`, keyPairConfig: { alg: "EdDSA" } },
		jwt: {
			issuer: baseURL,
			sign: (payload, header) =>
				new SignJWT(payload)
					.setProtectedHeader({ ...header, alg: "EdDSA", kid: oauthJwk.kid })
					.sign(oauthKey.privateKey),
		},
	},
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
	createLocalJWKSet({ keys: [oauthJwk] }),
	{ algorithms: ["EdDSA"], issuer: baseURL },
);
assert.notEqual(ordinaryJwt.protectedHeader.kid, externalRow.id);
globalThis.fetch = networkFetch;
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
	[],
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
		[],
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
		model: "oidc4vciGrantSelection",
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
async function redeemReview(issuer, pushed, params = {}, headers) {
	assert.equal(pushed.par.status, 201, await pushed.par.clone().text());
	const location =
		pushed.location.pathname === "/consent"
			? await consentReview(issuer, pushed.location)
			: pushed.location;
	const code = location.searchParams.get("code");
	assert.ok(code, location.href);
	return pushed.token(
		{
			grant_type: "authorization_code",
			code_verifier: pushed.verifier,
			redirect_uri: redirectUri,
			code,
			...params,
		},
		headers,
	);
}

const haipReviewIssuer = (oauthOptions = {}) =>
	createIssuer(
		credentialScopes,
		{},
		{},
		[haip()],
		{ rateLimit: { enabled: false } },
		{
			pushedAuthorizationRequests: { enabled: true },
			allowDynamicClientRegistration: true,
			allowUnauthenticatedClientRegistration: true,
			...oauthOptions,
		},
	);

async function directHaipReview(issuer, wallet, parameters = {}) {
	const verifier = randomBytes(48).toString("base64url");
	const query = new URLSearchParams({
		client_id: wallet.client_id,
		redirect_uri: redirectUri,
		response_type: "code",
		scope: "openid offline_access",
		resource: authURL,
		code_challenge: createHash("sha256").update(verifier).digest("base64url"),
		code_challenge_method: "S256",
		state: "haip-review",
		...parameters,
	});
	if (parameters.resource === null) query.delete("resource");
	const response = await issuer.fetch(`${authURL}/oauth2/authorize?${query}`, {
		headers: issuer.headers,
	});
	assert.equal(response.status, 302);
	const location = new URL(response.headers.get("location"), baseURL);
	const token = (params) =>
		issuer.fetch(`${authURL}/oauth2/token`, {
			method: "POST",
			body: new URLSearchParams({
				client_id: wallet.client_id,
				...(wallet.client_secret && { client_secret: wallet.client_secret }),
				resource: authURL,
				...params,
			}),
		});
	return { location, verifier, token };
}

const packedReview = {
	async "scope consent shows its default disclosures after claim-specific consent"() {
		for (const skipConsent of [false, true]) {
			const trusted = new Set();
			const issuer = await reviewIssuer(
				{ cachedTrustedClients: trusted },
				{
					credentialConfigurations: [
						{
							...credentialScopes[0],
							sdJwt: { disclosures: ["name", "email"] },
						},
						credentialScopes[1],
					],
				},
			);
			const wallet = await reviewWallet(issuer, { skip_consent: skipConsent });
			if (skipConsent) trusted.add(wallet.client_id);
			const selected = await pushReview(issuer, wallet);
			assert.ok(
				(await consentReview(issuer, selected.location)).searchParams.has(
					"code",
				),
			);
			const scoped = await pushReview(issuer, wallet, { details: null });
			assert.equal(scoped.location.pathname, "/consent");
			assert.deepEqual(
				JSON.parse(
					scoped.location.searchParams.get("oidc4vci_authorization_details"),
				),
				[reviewDetail(["name", "email"])],
			);
		}
	},
	async "multi-resource access tokens can issue credentials"() {
		const issuer = await reviewIssuer();
		for (const resources of [
			[authURL, credentialURL],
			[credentialURL, authURL],
		]) {
			const wallet = await reviewWallet(issuer);
			const pushed = await pushReview(issuer, wallet, {
				resources,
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
		}
	},
	async "a cached concurrent refresh returns the same credential identifiers"() {
		const reached = Promise.withResolvers();
		const release = Promise.withResolvers();
		const issuer = await createIssuer(
			credentialScopes,
			{},
			{ authorizationServers: [authURL] },
			[],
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
		const { adapter } = await issuer.auth.$context;
		const writes = [];
		const watch = (db) => {
			for (const method of [
				"create",
				"update",
				"updateMany",
				"delete",
				"deleteMany",
				"incrementOne",
				"consumeOne",
			]) {
				const call = db[method].bind(db);
				db[method] = (query) => {
					if (query.model.startsWith("oidc4vci"))
						writes.push([method, query.model]);
					return call(query);
				};
			}
			return db;
		};
		const transaction = adapter.transaction.bind(adapter);
		adapter.transaction = (operation) =>
			transaction((db) => operation(watch(db)));
		watch(adapter);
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
			assert.equal(CARRIER in replayed, false);
			release.resolve();
			const finished = await normal;
			assert.equal(finished.status, 200, await finished.clone().text());
			const delivered = await finished.json();
			assert.equal(CARRIER in delivered, false);
			assert.deepEqual(
				delivered.authorization_details,
				replayed.authorization_details,
			);
			assert.equal(delivered.access_token, replayed.access_token);
			const changed = await pushed.token({
				...params,
				authorization_details: JSON.stringify([reviewDetail(["name"])]),
			});
			assert.equal(changed.status, 400, await changed.clone().text());
			const refusal = await changed.json();
			assert.equal(refusal.error, "invalid_authorization_details");
			assert.equal(CARRIER in refusal, false);
			const retry = await pushed.token(params);
			assert.equal(retry.status, 200);
			const afterRefusal = await retry.json();
			assert.equal(afterRefusal.refresh_token, replayed.refresh_token);
			assert.deepEqual(
				afterRefusal.authorization_details,
				replayed.authorization_details,
			);
			assert.deepEqual(writes, []);
		} finally {
			release.resolve();
			await normal;
		}
	},
	async "client deletion makes the immutable approval inert"() {
		const issuer = await reviewIssuer();
		const wallet = await reviewWallet(issuer);
		const response = await redeemReview(
			issuer,
			await pushReview(issuer, wallet),
		);
		assert.equal(response.status, 200, await response.clone().text());
		assert.equal(await countGrants(issuer), 1);
		const { access_token } = await response.json();
		const { adapter } = await issuer.auth.$context;
		await adapter.delete({
			model: "oauthClient",
			where: [{ field: "clientId", value: wallet.client_id }],
		});
		assert.equal(await countGrants(issuer), 1);
		assert.equal(
			(await requestCredential(issuer, classical.id, false, access_token))
				.status,
			401,
		);
	},
	async "issuer startup requires revocable JWTs and durable verification"() {
		await assert.rejects(
			() => reviewIssuer({ revocableJwtAccessTokens: false }),
			/revocableJwtAccessTokens: true/,
		);
		await assert.rejects(
			() =>
				createIssuer(credentialScopes, {}, {}, [], {
					session: { storeSessionInDatabase: true },
					secondaryStorage: {
						get: () => null,
						set: () => {},
						delete: () => {},
					},
				}),
			/verification.storeInDatabase: true/,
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
	async "wrapped JSON token responses preserve credential rights on redemption and refresh"() {
		const issuer = await createIssuer(
			credentialScopes,
			{},
			{ authorizationServers: [authURL] },
			[],
			{
				rateLimit: { enabled: false },
				hooks: {
					after: createAuthMiddleware((ctx) => {
						if (ctx.path !== "/oauth2/token") return;
						const mode = ctx.headers?.get("x-test-wrap");
						const body = ctx.context.returned;
						if (mode === "response")
							return Response.json(body, {
								headers: { "x-test-wrapped": "yes", "content-length": "1" },
							});
						if (mode === "string") return JSON.stringify(body);
					}),
				},
			},
		);
		for (const [index, mode] of ["response", "string"].entries()) {
			const wallet = await reviewWallet(issuer);
			const pushed = await pushReview(issuer, wallet);
			const wrap = { "x-test-wrap": mode };
			const initial = await redeemReview(issuer, pushed, {}, wrap);
			assert.equal(initial.status, 200);
			const original = await initial.json();
			assert.equal(await countGrants(issuer), index + 1);
			assert.ok(original.authorization_details?.[0]?.credential_identifiers[0]);
			const refresh = await pushed.token(
				{ grant_type: "refresh_token", refresh_token: original.refresh_token },
				wrap,
			);
			assert.equal(refresh.status, 200);
			assert.match(refresh.headers.get("content-type"), /^application\/json/);
			if (mode === "response") {
				assert.equal(refresh.headers.get("x-test-wrapped"), "yes");
				assert.equal(refresh.headers.has("content-length"), false);
			}
			const raw = await refresh.text();
			assert.equal(raw.includes(CARRIER), false);
			const renewed = JSON.parse(raw);
			assert.deepEqual(
				renewed.authorization_details,
				original.authorization_details,
			);
			const issued = await requestCredential(
				issuer,
				{
					credential_identifier:
						renewed.authorization_details[0].credential_identifiers[0],
				},
				false,
				renewed.access_token,
			);
			assert.equal(issued.status, 200, await issued.clone().text());
		}
	},
	async "code redemption requires a top-level access token only for pending credential selections"() {
		const issuer = await createIssuer(
			credentialScopes,
			{},
			{ authorizationServers: [authURL] },
			[],
			{
				rateLimit: { enabled: false },
				hooks: {
					after: createAuthMiddleware((ctx) => {
						if (ctx.path !== "/oauth2/token") return;
						const mode = ctx.headers?.get("x-test-wrap");
						if (mode === "nested") return { data: ctx.context.returned };
						if (mode === "empty")
							return { ...ctx.context.returned, access_token: " " };
						if (mode === "text") return new Response("application response");
					}),
				},
			},
		);
		const wallet = await reviewWallet(issuer);
		for (const mode of ["nested", "empty"]) {
			const refused = await redeemReview(
				issuer,
				await pushReview(issuer, wallet),
				{},
				{ "x-test-wrap": mode },
			);
			assert.equal(refused.status, 500, mode);
			assert.equal((await refused.json()).error, "server_error");
			assert.equal(await countGrants(issuer), 0);
		}
		const unrelated = await redeemReview(
			issuer,
			await pushReview(issuer, wallet, {
				details: null,
				resources: [authURL],
				defaultTokenResource: authURL,
			}),
			{},
			{ "x-test-wrap": "text" },
		);
		assert.equal(unrelated.status, 200);
		assert.equal(await unrelated.text(), "application response");
		assert.equal(await countGrants(issuer), 0);
	},
	async "reports-only refresh retains a usable rotated token without a credential selection"() {
		const issuer = await reviewIssuer({ refreshTokenReuseInterval: 0 });
		const wallet = await reviewWallet(issuer);
		for (const resource of [authURL, credentialURL]) {
			const pushed = await pushReview(issuer, wallet, {
				scope:
					resource === authURL
						? "openid profile offline_access"
						: "openid offline_access",
				details: null,
				resources: [resource],
				defaultTokenResource: resource,
			});
			const initial = await redeemReview(issuer, pushed);
			assert.equal(initial.status, 200);
			const original = await initial.json();
			assert.equal(typeof original.refresh_token, "string");
			assert.equal(await countGrants(issuer), 0);
			const response = await pushed.token({
				grant_type: "refresh_token",
				refresh_token: original.refresh_token,
				authorization_details: JSON.stringify([
					{ type: "reports", actions: ["read"] },
				]),
			});
			assert.equal(response.status, 200, resource);
			const rotated = await response.json();
			assert.equal(typeof rotated.refresh_token, "string");
			assert.notEqual(rotated.refresh_token, original.refresh_token);
			assert.equal(rotated.authorization_details, undefined);
			const next = await pushed.token({
				grant_type: "refresh_token",
				refresh_token: rotated.refresh_token,
			});
			assert.equal(next.status, 200);
		}
		assert.equal(await countGrants(issuer), 0);
	},
	async "a fresh credential refresh can retry without authorization_details"() {
		const issuer = await reviewIssuer({ refreshTokenReuseInterval: 0 });
		const wallet = await reviewWallet(issuer);
		const pushed = await pushReview(issuer, wallet);
		const initial = await redeemReview(issuer, pushed);
		assert.equal(initial.status, 200);
		const original = await initial.json();
		const rotation = {
			grant_type: "refresh_token",
			refresh_token: original.refresh_token,
		};
		const refused = await pushed.token({
			...rotation,
			authorization_details: JSON.stringify([reviewDetail(["name"])]),
		});
		assert.equal(refused.status, 400);
		assert.equal((await refused.json()).error, "invalid_authorization_details");
		const retry = await pushed.token(rotation);
		assert.equal(retry.status, 200);
		const rotated = await retry.json();
		assert.notEqual(rotated.refresh_token, original.refresh_token);
		assert.deepEqual(
			rotated.authorization_details,
			original.authorization_details,
		);
	},
	async "unsafe token response shapes fail closed without leaking the carrier"() {
		const issuer = await createIssuer(
			credentialScopes,
			{},
			{ authorizationServers: [authURL] },
			[],
			{
				rateLimit: { enabled: false },
				hooks: {
					after: createAuthMiddleware((ctx) => {
						const mode = ctx.headers?.get("x-test-wrap");
						if (!mode) return;
						const body = ctx.context.returned;
						assert.equal(typeof body[CARRIER], "string");
						if (mode === "non-json") return new Response(JSON.stringify(body));
						if (mode === "broken") return `${JSON.stringify(body)}!`;
						if (mode === "nested") return { wrapped: body };
						if (mode === "incomplete") return { [CARRIER]: body[CARRIER] };
						if (mode === "error") {
							return Response.json(
								{ error: "invalid_grant", [CARRIER]: body[CARRIER] },
								{ status: 400 },
							);
						}
						return [body];
					}),
				},
			},
		);
		for (const mode of [
			"non-json",
			"broken",
			"array",
			"nested",
			"incomplete",
			"error",
		]) {
			const wallet = await reviewWallet(issuer);
			const pushed = await pushReview(issuer, wallet);
			const initial = await redeemReview(issuer, pushed);
			assert.equal(initial.status, 200);
			const { refresh_token } = await initial.json();
			const refresh = await pushed.token(
				{ grant_type: "refresh_token", refresh_token },
				{ "x-test-wrap": mode },
			);
			const raw = await refresh.text();
			assert.equal(raw.includes(CARRIER), false, mode);
			assert.equal(refresh.status, mode === "error" ? 400 : 500, mode);
			assert.equal(
				JSON.parse(raw).error,
				mode === "error" ? "invalid_grant" : "server_error",
			);
		}
	},
	async "cached refresh for another resource rejects authorization_details"() {
		const issuer = await reviewIssuer({ refreshTokenReuseInterval: 30 });
		const wallet = await reviewWallet(issuer);
		const pushed = await pushReview(issuer, wallet, {
			resources: [credentialURL, authURL],
		});
		const initial = await redeemReview(issuer, pushed);
		assert.equal(initial.status, 200);
		const { refresh_token } = await initial.json();
		const rotation = {
			grant_type: "refresh_token",
			refresh_token,
			resource: authURL,
		};
		const normal = await pushed.token(rotation);
		assert.equal(normal.status, 200, await normal.clone().text());
		const original = await normal.json();
		assert.equal(original.authorization_details, undefined);
		assert.equal(
			(await (await pushed.token(rotation)).json()).access_token,
			original.access_token,
		);
		const refused = await pushed.token({
			...rotation,
			authorization_details: JSON.stringify([reviewDetail(["name"])]),
		});
		assert.equal(refused.status, 400);
		assert.equal((await refused.json()).error, "invalid_authorization_details");
		const retry = await pushed.token(rotation);
		assert.equal(retry.status, 200);
		const replayed = await retry.json();
		assert.equal(replayed.access_token, original.access_token);
		assert.equal(replayed.refresh_token, original.refresh_token);
		assert.equal(replayed.authorization_details, undefined);
	},
	async "provider refresh revocation makes the approval inert"() {
		const events = [];
		const issuer = await reviewIssuer({
			onTokenRevoked: ({ type }) => {
				events.push(type);
			},
		});
		const wallet = await reviewWallet(issuer);
		const first = await redeemReview(issuer, await pushReview(issuer, wallet));
		assert.equal(first.status, 200);
		const { refresh_token, access_token } = await first.json();
		const revoked = await issuer.fetch(`${authURL}/oauth2/revoke`, {
			method: "POST",
			body: new URLSearchParams({
				client_id: wallet.client_id,
				token: refresh_token,
				token_type_hint: "refresh_token",
			}),
		});
		assert.equal(revoked.status, 200);
		assert.deepEqual(events, ["refresh_token"]);
		assert.equal(await countGrants(issuer), 1);
		assert.equal(
			(await requestCredential(issuer, classical.id, false, access_token))
				.status,
			401,
		);
	},
	async "a refresh accepted 10 ms before expiry retains the approved selection"() {
		const issuer = await reviewIssuer({ refreshTokenExpiresIn: 30 });
		const wallet = await reviewWallet(issuer);
		const start = Math.floor(Date.now() / 1000) * 1000;
		mock.timers.enable({ apis: ["Date"], now: start });
		try {
			const pushed = await pushReview(issuer, wallet);
			const first = await redeemReview(issuer, pushed);
			assert.equal(first.status, 200, await first.clone().text());
			const original = await first.json();
			assert.ok(original.refresh_token);
			mock.timers.setTime(start + 29_990);
			const rotation = await pushed.token({
				grant_type: "refresh_token",
				refresh_token: original.refresh_token,
			});
			assert.equal(rotation.status, 200, await rotation.clone().text());
			const token = await rotation.json();
			assert.deepEqual(
				token.authorization_details,
				original.authorization_details,
			);
			assert.equal(CARRIER in token, false);
			const credential = await requestCredential(
				issuer,
				{
					credential_identifier:
						token.authorization_details[0].credential_identifiers[0],
				},
				false,
				token.access_token,
			);
			assert.equal(credential.status, 200, await credential.clone().text());
		} finally {
			mock.timers.reset();
		}
	},
	async "the issuer strips the refresh carrier from errors and refuses altered or foreign carriers"() {
		let firstCarrier;
		const issuer = await createIssuer(
			credentialScopes,
			{},
			{ authorizationServers: [authURL] },
			[],
			{
				rateLimit: { enabled: false },
				hooks: {
					after: createAuthMiddleware((ctx) => {
						const mode = ctx.headers?.get("x-test-carrier");
						if (mode === "error")
							throw new APIError("BAD_REQUEST", {
								error: "invalid_grant",
								[CARRIER]: "test",
							});
						if (!mode) return;
						assert.equal(typeof ctx.context.returned[CARRIER], "string");
						if (mode === "capture")
							firstCarrier = ctx.context.returned[CARRIER];
						if (mode === "tamper") ctx.context.returned[CARRIER] = "invalid";
						if (mode === "foreign")
							ctx.context.returned[CARRIER] = firstCarrier;
					}),
				},
			},
		);
		const wallet = await reviewWallet(issuer);
		for (const mode of ["capture", "error", "tamper", "foreign"]) {
			const pushed = await pushReview(issuer, wallet);
			const first = await redeemReview(issuer, pushed);
			assert.equal(first.status, 200);
			const { refresh_token } = await first.json();
			const refreshed = await pushed.token(
				{ grant_type: "refresh_token", refresh_token },
				{ "x-test-carrier": mode },
			);
			const body = await refreshed.json();
			assert.equal(CARRIER in body, false);
			if (mode === "capture") {
				assert.equal(refreshed.status, 200);
				assert.ok(body.authorization_details?.length);
				assert.ok(firstCarrier);
			} else {
				assert.equal(refreshed.status, 400);
				assert.equal(body.error, "invalid_grant");
				assert.equal("access_token" in body, false);
			}
		}
	},
	async "an opaque resource policy is refused at the credential endpoint"() {
		const issuer = await reviewIssuer(
			{
				resources: [
					authURL,
					{ identifier: credentialURL, accessTokenFormat: "opaque" },
				],
			},
			{ deferredIssuance: { shouldDefer: () => true } },
		);
		const wallet = await reviewWallet(issuer);
		const response = await redeemReview(
			issuer,
			await pushReview(issuer, wallet, { details: null }),
		);
		assert.equal(response.status, 200);
		const { access_token } = await response.json();
		assert.equal(access_token.includes("."), false);
		for (const [suffix, body] of [
			["", { format: "malformed" }],
			["", []],
			["/deferred", { transaction_id: "unknown-transaction" }],
		]) {
			const refused = await issuer.fetch(`${credentialURL}${suffix}`, {
				method: "POST",
				headers: {
					authorization: `Bearer ${access_token}`,
					"content-type": "application/json",
				},
				body: JSON.stringify(body),
			});
			assert.equal(refused.status, 401, await refused.clone().text());
			const error = await refused.json();
			assert.equal(error.error, "invalid_token");
			assert.match(error.error_description, /revocable JWT access token/);
		}
	},
	async "beta.12 consent deletion leaves a non-refreshable authorization-code JWT active"() {
		const issuer = await reviewIssuer();
		const wallet = await reviewWallet(issuer);
		const response = await redeemReview(
			issuer,
			await pushReview(issuer, wallet, {
				scope: "openid profile",
				details: null,
			}),
		);
		assert.equal(response.status, 200);
		const { access_token, refresh_token } = await response.json();
		assert.equal(refresh_token, undefined);
		assert.equal(typeof decodeJwt(access_token).grant_id, "string");
		const consents = await issuer.auth.api.getOAuthConsents({
			headers: issuer.headers,
		});
		const consent = consents.find((row) => row.clientId === wallet.client_id);
		assert.ok(consent);
		await issuer.auth.api.deleteOAuthConsent({
			headers: issuer.headers,
			body: { id: consent.id },
		});
		assert.equal(
			(await requestCredential(issuer, classical.id, false, access_token))
				.status,
			200,
		);
		assert.equal(
			(await requestCredential(issuer, classical.id, false, access_token))
				.status,
			400,
		);
	},
	async "HAIP permits public DCR and ordinary bearer authorization and refresh with optional PAR"() {
		await assert.rejects(
			() =>
				haipReviewIssuer({ pushedAuthorizationRequests: { enabled: false } }),
			/requires pushed authorization requests/,
		);
		const issuer = await haipReviewIssuer();
		const metadata = await issuer.auth.api.getOAuthServerConfig();
		assert.equal(
			metadata.pushed_authorization_request_endpoint,
			`${authURL}/oauth2/par`,
		);
		assert.notEqual(metadata.require_pushed_authorization_requests, true);
		const registration = (grant_types) =>
			issuer.fetch(`${authURL}/oauth2/register`, {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({
					redirect_uris: [redirectUri],
					response_types: ["code"],
					token_endpoint_auth_method: "none",
					grant_types,
					scope: "openid offline_access",
				}),
			});
		const registered = await registration([
			"authorization_code",
			"refresh_token",
		]);
		assert.equal(registered.status, 201, await registered.clone().text());
		const publicClient = await registered.json();
		assert.equal(publicClient.token_endpoint_auth_method, "none");
		const refused = await registration([
			"authorization_code",
			PRE_AUTH_GRANT_TYPE,
		]);
		assert.equal(refused.status, 400);
		assert.equal((await refused.json()).error, "invalid_client_metadata");

		const confidential = await reviewWallet(issuer, {
			token_endpoint_auth_method: "client_secret_post",
		});
		for (const client of [publicClient, confidential]) {
			const { location, verifier, token } = await directHaipReview(
				issuer,
				client,
			);
			const authorized =
				location.pathname === "/consent"
					? await consentReview(issuer, location)
					: location;
			const code = authorized.searchParams.get("code");
			assert.ok(code, authorized.href);
			const response = await token({
				grant_type: "authorization_code",
				code_verifier: verifier,
				redirect_uri: redirectUri,
				code,
			});
			assert.equal(response.status, 200);
			const initial = await response.json();
			assert.equal(initial.token_type, "Bearer");
			assert.equal(typeof initial.refresh_token, "string");
			const next = await token({
				grant_type: "refresh_token",
				refresh_token: initial.refresh_token,
			});
			assert.equal(next.status, 200);
			const refreshed = await next.json();
			assert.equal(refreshed.token_type, "Bearer");
			assert.notEqual(refreshed.refresh_token, initial.refresh_token);
		}
	},
	async "HAIP confines PAR and client authentication to credential requests"() {
		const issuer = await haipReviewIssuer();
		const publicClient = await reviewWallet(issuer);
		const credentialRequests = [
			{
				authorization_details: JSON.stringify([
					{
						type: "openid_credential",
						credential_configuration_id: classical.id,
					},
				]),
				resource: null,
			},
			{ scope: "openid profile", resource: null },
			{ resource: credentialURL },
		];
		for (const parameters of credentialRequests) {
			const { location } = await directHaipReview(
				issuer,
				publicClient,
				parameters,
			);
			assert.equal(location.origin + location.pathname, redirectUri);
			assert.equal(location.searchParams.get("state"), "haip-review");
			assert.equal(location.searchParams.get("error"), "invalid_client");
		}
		const ordinaryPar = await pushReview(issuer, publicClient, {
			details: null,
			scope: "openid offline_access",
			resources: [authURL],
		});
		assert.equal(ordinaryPar.par.status, 201);
		const walletPar = await pushReview(issuer, publicClient, {
			details: null,
			scope: "openid",
			resources: [credentialURL, authURL],
		});
		assert.equal(walletPar.par.status, 400);
		assert.equal((await walletPar.par.json()).error, "invalid_client");

		const confidential = await reviewWallet(issuer, {
			token_endpoint_auth_method: "client_secret_basic",
		});
		const { location } = await directHaipReview(issuer, confidential, {
			scope: "openid profile",
			resource: credentialURL,
		});
		assert.equal(location.searchParams.get("error"), "invalid_request");
		assert.match(
			location.searchParams.get("error_description"),
			/pushed authorization request/,
		);

		for (const resource of [credentialURL, authURL]) {
			const pushed = await pushReview(issuer, confidential, {
				details: null,
				resources: [authURL, credentialURL],
			});
			const refused = await redeemReview(issuer, pushed, { resource });
			assert.equal(refused.status, 400);
			assert.equal((await refused.json()).error, "invalid_dpop_proof");
		}
	},
	async "silent credential authorization redirects through the provider"() {
		const issuer = await reviewIssuer();
		const wallet = await reviewWallet(issuer);
		const params = new URLSearchParams({
			client_id: wallet.client_id,
			redirect_uri: redirectUri,
			response_type: "code",
			scope: "openid profile",
			prompt: "none",
			state: "silent-test",
			resource: credentialURL,
			code_challenge: createHash("sha256")
				.update("x".repeat(48))
				.digest("base64url"),
			code_challenge_method: "S256",
		});
		for (const signedIn of [true, false]) {
			const response = await issuer.fetch(
				`${authURL}/oauth2/authorize?${params}`,
				{ headers: signedIn ? issuer.headers : undefined },
			);
			assert.equal(response.status, 302);
			const location = new URL(response.headers.get("location"), baseURL);
			assert.equal(location.origin + location.pathname, redirectUri);
			assert.equal(location.searchParams.get("state"), "silent-test");
			assert.equal(
				location.searchParams.get("error"),
				signedIn ? "consent_required" : "login_required",
			);
			assert.ok(location.searchParams.get("iss"));
		}
		params.set("max_age", "10");
		mock.timers.enable({ apis: ["Date"], now: Date.now() + 90_000 });
		try {
			const response = await issuer.fetch(
				`${authURL}/oauth2/authorize?${params}`,
				{
					headers: issuer.headers,
				},
			);
			assert.equal(response.status, 302);
			const location = new URL(response.headers.get("location"), baseURL);
			assert.equal(location.origin + location.pathname, redirectUri);
			assert.equal(location.searchParams.get("state"), "silent-test");
			assert.equal(location.searchParams.get("error"), "login_required");
		} finally {
			mock.timers.reset();
		}
		params.delete("max_age");
		params.set("redirect_uri", "https://unregistered.example");
		const bad = await issuer.fetch(`${authURL}/oauth2/authorize?${params}`, {
			headers: issuer.headers,
		});
		assert.notEqual(
			new URL(bad.headers.get("location"), baseURL).origin,
			"https://unregistered.example",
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
	async "plugin and resource claims cannot spoof the provider grant ID"() {
		const issuer = await reviewIssuer({
			customAccessTokenClaims: () => ({ grant_id: "deployment-value" }),
		});
		await issuer.auth.api.adminUpdateOAuthResource({
			headers: issuer.headers,
			params: { identifier: credentialURL },
			body: { customClaims: { grant_id: "resource-value" } },
		});
		const wallet = await reviewWallet(issuer);
		const response = await redeemReview(
			issuer,
			await pushReview(issuer, wallet, { details: null }),
		);
		assert.equal(response.status, 200);
		const { access_token } = await response.json();
		assert.notEqual(decodeJwt(access_token).grant_id, "resource-value");
		assert.notEqual(decodeJwt(access_token).grant_id, "deployment-value");
		assert.equal(
			(await requestCredential(issuer, classical.id, false, access_token))
				.status,
			200,
		);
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
	async "pre-authorized approvals need no authorization-code selection"() {
		const issuer = await reviewIssuer();
		assert.equal(await countGrants(issuer), 0);
		assert.equal((await requestCredential(issuer, classical.id)).status, 200);
		assert.equal(await countGrants(issuer), 0);
	},
	async "policy refusal writes no selection"() {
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
	},
	async "advertised authorization servers require issuer locations"() {
		const issuer = await reviewIssuer();
		const wallet = await reviewWallet(issuer);
		const { locations, ...unlocated } = reviewDetail(["name"]);
		const { par } = await pushReview(issuer, wallet, { details: [unlocated] });
		assert.equal(par.status, 400);
		assert.equal((await par.json()).error, "invalid_authorization_details");
	},
	async "selection retention purges only by creation age"() {
		const issuer = await reviewIssuer(
			{},
			{ grantSelectionRetentionSeconds: 30 },
		);
		const wallet = await reviewWallet(issuer);
		const first = await redeemReview(issuer, await pushReview(issuer, wallet));
		assert.equal(first.status, 200);
		const { adapter } = await issuer.auth.$context;
		const model = "oidc4vciGrantSelection";
		const old = (await adapter.findMany({ model }))[0];
		assert.equal(
			"userId" in old || "clientId" in old || "expiresAt" in old,
			false,
		);
		assert.equal(old.configurations.includes(classical.id), false);
		await adapter.updateMany({
			model,
			where: [{ field: "id", value: old.id }],
			update: { createdAt: new Date(Date.now() - 31_000) },
		});
		assert.equal(
			(await redeemReview(issuer, await pushReview(issuer, wallet))).status,
			200,
		);
		assert.equal(await adapter.count({ model }), 1);
		assert.equal(
			await adapter.findOne({ model, where: [{ field: "id", value: old.id }] }),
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
