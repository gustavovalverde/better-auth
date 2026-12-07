import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { mock } from "node:test";
import { oauthProvider } from "@better-auth/oauth-provider";
import { oidc4vci, PRE_AUTH_GRANT_TYPE } from "@better-auth/oidc4vci";
import { betterAuth } from "better-auth";
import { getMigrations } from "better-auth/db/migration";
import { jwt } from "better-auth/plugins/jwt";
import { exportJWK, generateKeyPair, SignJWT } from "jose";

const [mode, databasePath, timing, checkpoint] = process.argv.slice(2);
const url = "http://localhost:3000/api/auth";
const credentialUrl = url + "/oidc4vci/credential";
const configurationId = "worker-exit";
const model = "oidc4vciIssuedCredential";
const db = new DatabaseSync(databasePath);
db.exec("PRAGMA journal_mode = WAL");
const options = {
	baseURL: new URL(url).origin,
	secret: "test-secret-for-credential-publication-worker",
	database: db,
	emailAndPassword: { enabled: true },
	logger: { disabled: true },
	rateLimit: { enabled: false },
	plugins: [
		jwt({
			disableSettingJwtHeader: true,
			jwt: { issuer: new URL(url).origin },
		}),
		oauthProvider({
			revocableJwtAccessTokens: true,
			loginPage: "/login",
			consentPage: "/consent",
			enforcePerClientResources: false,
			resources: [url, credentialUrl],
			grantTypes: ["authorization_code", PRE_AUTH_GRANT_TYPE],
		}),
		oidc4vci({
			credentialConfigurations: [
				{ id: configurationId, vct: "urn:example:worker-exit" },
			],
			maxValidCredentialsPerUser: 1,
			...(timing === "deferred" && {
				deferredIssuance: { shouldDefer: () => true },
			}),
			resolveCredentialHeaders() {
				if (checkpoint === "signing") process.exit(71);
				return {};
			},
		}),
	],
};
if (mode === "setup") await (await getMigrations(options)).runMigrations();
if (mode === "retry")
	mock.timers.enable({ apis: ["Date"], now: Date.now() + 61_000 });
const auth = betterAuth(options);
const fetch = (path, init) => auth.handler(new Request(url + path, init));

async function setup() {
	const response = await auth.api.signUpEmail({
		body: {
			email: "holder@example.com",
			name: "Holder",
			password: "example-test-password",
		},
		asResponse: true,
	});
	assert.equal(response.status, 200);
	const headers = new Headers({
		cookie: response.headers
			.getSetCookie()
			.map((entry) => entry.split(";")[0])
			.join("; "),
	});
	const wallet = await auth.api.adminCreateOAuthClient({
		headers,
		body: {
			redirect_uris: ["https://wallet.example/cb"],
			token_endpoint_auth_method: "none",
			grant_types: ["authorization_code", PRE_AUTH_GRANT_TYPE],
		},
	});
	const { credential_offer } = await auth.api.createCredentialOffer({
		headers,
		body: {
			client_id: wallet.client_id,
			credential_configuration_id: configurationId,
		},
	});
	const redeemed = await fetch("/oauth2/token", {
		method: "POST",
		body: new URLSearchParams({
			grant_type: PRE_AUTH_GRANT_TYPE,
			"pre-authorized_code":
				credential_offer.grants[PRE_AUTH_GRANT_TYPE]["pre-authorized_code"],
			client_id: wallet.client_id,
		}),
	});
	assert.equal(redeemed.status, 200);
	const tokens = await redeemed.json();
	const state = {
		accessToken: tokens.access_token,
		identifier: tokens.authorization_details[0].credential_identifiers[0],
	};
	if (timing === "deferred") {
		const accepted = await issue(state);
		assert.equal(accepted.status, 202, await accepted.clone().text());
		state.transactionId = (await accepted.json()).transaction_id;
	}
	return state;
}

async function issue(state) {
	const headers = {
		authorization: `Bearer ${state.accessToken}`,
		"content-type": "application/json",
	};
	if (state.transactionId) {
		return fetch("/oidc4vci/credential/deferred", {
			method: "POST",
			headers,
			body: JSON.stringify({ transaction_id: state.transactionId }),
		});
	}
	const nonce = await fetch("/oidc4vci/nonce", { method: "POST" });
	assert.equal(nonce.status, 200);
	const { c_nonce } = await nonce.json();
	const { privateKey, publicKey } = await generateKeyPair("EdDSA");
	const proof = await new SignJWT({ nonce: c_nonce })
		.setProtectedHeader({
			alg: "EdDSA",
			typ: "openid4vci-proof+jwt",
			jwk: await exportJWK(publicKey),
		})
		.setAudience(options.baseURL)
		.setIssuedAt()
		.sign(privateKey);
	return fetch("/oidc4vci/credential", {
		method: "POST",
		headers,
		body: JSON.stringify({
			credential_identifier: state.identifier,
			proofs: { jwt: [proof] },
		}),
	});
}

if (mode === "setup") {
	console.log(JSON.stringify(await setup()));
} else {
	const state = JSON.parse(readFileSync(0, "utf8"));
	if (mode === "crash") {
		const { adapter } = await auth.$context;
		const create = adapter.create.bind(adapter);
		adapter.create = async (query) => {
			const row = await create(query);
			if (checkpoint === "allocation" && query.model === model)
				process.exit(71);
			return row;
		};
		function intercept(target, onWrite) {
			const create = target.create.bind(target);
			target.create = async (query) => {
				const row = await create(query);
				if (checkpoint === "spend" && query.model === "oidc4vciCredentialSpend")
					process.exit(71);
				return row;
			};
			const consume = target.consumeOne.bind(target);
			target.consumeOne = async (query) => {
				const approved = await consume(query);
				if (
					checkpoint === "authorization" &&
					query.model === "oidc4vciApproval" &&
					approved?.value.includes(
						timing === "deferred"
							? "oidc4vci_deferred_credential"
							: "oidc4vci_credential_identifier",
					)
				)
					process.exit(71);
				return approved;
			};
			const update = target.updateMany.bind(target);
			target.updateMany = async (query) => {
				const status = query.model === model ? query.update.status : undefined;
				if (status === 0 && checkpoint === "before publish") process.exit(71);
				const written = await update(query);
				if (status === 0 && checkpoint === "during publish" && written)
					process.exit(71);
				if (status !== undefined && written) onWrite(status);
				return written;
			};
		}
		intercept(adapter, () => {});
		const transact = adapter.transaction.bind(adapter);
		adapter.transaction = async (fn) => {
			let committed;
			const result = await transact((tx) => {
				intercept(tx, (status) => {
					committed = status;
				});
				return fn(tx);
			});
			if (
				(checkpoint === "reservation" && committed === -1) ||
				(checkpoint === "prepared" && committed === -3)
			)
				process.exit(71);
			return result;
		};
		const response = await issue(state);
		throw new Error(
			`Checkpoint was not reached: ${checkpoint} (${response.status}): ${await response.text()}`,
		);
	}
	const response = await issue(state);
	const body = await response.json();
	assert.equal(response.status, 200, JSON.stringify(body));
	assert.equal(typeof body.credentials[0].credential, "string");
}
db.close();
