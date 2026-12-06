import { oauthProvider } from "@better-auth/oauth-provider";
import { oidc4vci } from "@better-auth/oidc4vci";
import { jwt } from "better-auth/plugins/jwt";
import { getTestInstance } from "better-auth/test";
import { decodeJwt, importX509, jwtVerify } from "jose";
import { describe, expect, it } from "vitest";
import { createX5cHeaders, haip } from "../src";
import { certificatePublicJwk } from "../src/x5c";
import {
	AUTH_BASE_URL,
	CONFIG_ID,
	createDpopKey,
	createDpopProof,
	createHaipServer,
	createJwtProof,
	PRE_AUTH,
	TOKEN_URL,
} from "./haip-server";
import { caCert, leafCert, leafKey, rogueLeafCert } from "./x509-fixtures";

it("omits a certificate for a different key on the same curve", async () => {
	const resolve = createX5cHeaders([leafCert, caCert]);
	await expect(
		resolve({ publicJwk: certificatePublicJwk(rogueLeafCert) }),
	).resolves.toEqual({});
});

it("omits a certificate when the issuer does not provide the signing key", async () => {
	const resolve = createX5cHeaders([leafCert, caCert]);
	await expect(resolve({ kid: "unknown-key" })).resolves.toEqual({});
});

describe("haip - plugin setup", () => {
	it("requires its peer plugins", async () => {
		await expect(
			getTestInstance({ baseURL: "http://localhost:3000", plugins: [haip()] }),
		).rejects.toThrow('@better-auth/haip requires the "oauth-provider" plugin');
	});

	it("requires pushed authorization requests on the provider", async () => {
		await expect(
			getTestInstance({
				baseURL: "http://localhost:3000",
				plugins: [
					jwt(),
					oauthProvider({ loginPage: "/login", consentPage: "/consent" }),
					oidc4vci({ credentialConfigurations: [{ id: "c", vct: "v" }] }),
					haip(),
				],
			}),
		).rejects.toThrow(
			"@better-auth/haip requires pushed authorization requests",
		);
	});

	it("requires an issuance scope on each credential configuration", async () => {
		await expect(
			createHaipServer({
				oidc4vci: {
					credentialConfigurations: [
						{ id: "scoped", vct: "urn:example:scoped", scope: "profile" },
						{ id: "missing", vct: "urn:example:missing" },
					],
				},
			}),
		).rejects.toThrow("credential configuration missing requires a scope");
	});

	it("requires trusted issuers for wallet attestation", () => {
		expect(() => haip({ walletAttestation: { trustedIssuers: [] } })).toThrow(
			"trusted issuer",
		);
		expect(() =>
			haip({
				walletAttestation: { trustedIssuers: [{ issuer: "https://w" }] },
			}),
		).toThrow("must configure jwks, jwksUri, or trustAnchors");
		expect(() =>
			haip({
				walletAttestation: {
					trustedIssuers: [{ jwksUri: "http://wallet.example/jwks" }],
				},
			}),
		).toThrow("https");
	});
});

describe("haip - profile", async () => {
	const server = await createHaipServer({
		jwt: {
			jwks: {
				keyPairConfig: { alg: "ES256" },
				disablePrivateKeyEncryption: true,
			},
			adapter: {
				getJwks: async () => [
					{
						id: "issuer-certificate",
						alg: "ES256",
						publicKey: JSON.stringify(certificatePublicJwk(leafCert)),
						privateKey: JSON.stringify(leafKey),
						createdAt: new Date(),
					},
				],
			},
		},
		oidc4vci: {
			resolveCredentialHeaders: createX5cHeaders([leafCert, caCert]),
		},
	});

	it("advertises PAR and authorization_details in AS metadata", async () => {
		const metadata = (await server.auth.api.getOAuthServerConfig()) as Record<
			string,
			unknown
		>;
		expect(metadata.pushed_authorization_request_endpoint).toBe(
			`${AUTH_BASE_URL}/oauth2/par`,
		);
		expect(metadata.require_pushed_authorization_requests).toBe(true);
		expect(metadata.authorization_details_types_supported).toEqual([
			"openid_credential",
		]);
		expect(metadata.dpop_signing_alg_values_supported).toEqual(["ES256"]);
		expect(metadata).not.toHaveProperty("challenge_endpoint");
	});

	it("requires DPoP-bound tokens at the credential endpoint", async () => {
		const { headers } = await server.signInWithTestUser();
		const client = await server.createClient(headers);
		const code = await server.createOffer(headers, client.client_id);
		const tokenRes = await server.postForm(`${AUTH_BASE_URL}/oauth2/token`, {
			grant_type: "urn:ietf:params:oauth:grant-type:pre-authorized_code",
			"pre-authorized_code": code,
			client_id: client.client_id,
		});
		const { access_token } = (await tokenRes.json()) as {
			access_token: string;
		};
		const { proofJwt } = await createJwtProof(await server.nonce());
		const res = await server.requestCredential({
			accessToken: access_token,
			body: {
				credential_configuration_id: CONFIG_ID,
				proofs: { jwt: [proofJwt] },
			},
		});
		expect(res.status).toBe(401);
		expect((await res.json()).error).toBe("invalid_token");
	});

	it("issues credentials with authorization_details and x5c headers", async () => {
		const { accessToken } = await server.issueAccessToken();
		const claims = decodeJwt(accessToken) as {
			authorization_details?: Array<{
				type: string;
				credential_identifiers?: string[];
			}>;
		};
		expect(claims.authorization_details?.[0]?.type).toBe("openid_credential");
		expect(
			claims.authorization_details?.[0]?.credential_identifiers,
		).toHaveLength(1);

		const { credential } = await server.issueCredential();
		const key = await importX509(
			`-----BEGIN CERTIFICATE-----\n${leafCert}\n-----END CERTIFICATE-----`,
			"ES256",
		);
		const { protectedHeader: header } = await jwtVerify(
			credential.split("~")[0]!,
			key,
			{ algorithms: ["ES256"], typ: "dc+sd-jwt" },
		);
		expect(header.x5c).toEqual([leafCert, caCert]);
		expect(header.kid).toBe("issuer-certificate");

		const statusRes = await server.customFetchImpl(
			`${AUTH_BASE_URL}/oidc4vci/status-list`,
		);
		expect(statusRes.status).toBe(200);
		const { protectedHeader: statusHeader } = await jwtVerify(
			await statusRes.text(),
			key,
			{ algorithms: ["ES256"], typ: "statuslist+jwt" },
		);
		expect(statusHeader.x5c).toEqual([leafCert, caCert]);
		expect(statusHeader.kid).toBe("issuer-certificate");
	});
});

describe("haip - DPoP algorithms at the credential endpoint", async () => {
	// The provider accepts EdDSA proofs; HAIP's profile narrows the credential
	// endpoints to ES256 even though the provider verifies the proof.
	const server = await createHaipServer({
		dpop: { signingAlgorithms: ["ES256", "EdDSA"] },
	});

	it("refuses a DPoP proof that is not ES256", async () => {
		const { headers } = await server.signInWithTestUser();
		const client = await server.createClient(headers);
		const code = await server.createOffer(headers, client.client_id);
		const dpop = await createDpopKey("EdDSA");
		const tokenRes = await server.postForm(
			TOKEN_URL,
			{
				grant_type: PRE_AUTH,
				"pre-authorized_code": code,
				client_id: client.client_id,
			},
			{ dpop: await createDpopProof(dpop, { url: TOKEN_URL }) },
		);
		expect(tokenRes.status).toBe(200);
		const { access_token } = (await tokenRes.json()) as {
			access_token: string;
		};

		const { proofJwt } = await createJwtProof(await server.nonce());
		const res = await server.requestCredential({
			accessToken: access_token,
			dpop,
			body: {
				credential_configuration_id: CONFIG_ID,
				proofs: { jwt: [proofJwt] },
			},
		});
		expect(res.status).toBe(401);
		expect((await res.json()).error).toBe("invalid_dpop_proof");
		expect(res.headers.get("www-authenticate")).toContain('algs="ES256"');
	});
});
