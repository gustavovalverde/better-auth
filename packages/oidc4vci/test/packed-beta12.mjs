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
const code = new URL(authorized.headers.get("location")).searchParams.get(
	"code",
);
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
const rarCode = new URL(fromPar.headers.get("location")).searchParams.get(
	"code",
);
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
