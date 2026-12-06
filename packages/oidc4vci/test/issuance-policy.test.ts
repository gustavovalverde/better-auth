import { createHash, randomBytes } from "node:crypto";
import { decodeJwt } from "jose";
import { expect, it } from "vitest";
import {
	AUTH_BASE_URL,
	CONFIG_ID,
	CREDENTIAL_URL,
	createIssuer,
	createJwtProof,
	readCredential,
} from "./issuer";

type Issuer = Awaited<ReturnType<typeof createIssuer>>;

async function issue(issuer: Issuer, accessToken: string) {
	const { proofJwt } = await createJwtProof({ nonce: await issuer.nonce() });
	return issuer.requestCredential({
		accessToken,
		body: {
			credential_configuration_id: CONFIG_ID,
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
	issuer: Issuer,
	headers: Headers,
	clientId: string,
) {
	const verifier = randomBytes(48).toString("base64url");
	const redirectUri = "https://wallet.example/cb";
	const query = new URLSearchParams({
		client_id: clientId,
		redirect_uri: redirectUri,
		response_type: "code",
		scope: "openid profile",
		resource: CREDENTIAL_URL,
		state: "wallet",
		code_challenge: createHash("sha256").update(verifier).digest("base64url"),
		code_challenge_method: "S256",
	});
	const authorization = await issuer.customFetchImpl(
		`${AUTH_BASE_URL}/oauth2/authorize?${query}`,
		{ headers, redirect: "manual" },
	);
	const code = new URL(
		authorization.headers.get("location") ?? "",
		AUTH_BASE_URL,
	).searchParams.get("code");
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
				resource: CREDENTIAL_URL,
			}).toString(),
		},
	);
	expect(response.status, await response.clone().text()).toBe(200);
	const tokens = await response.json();
	expect(tokens.scope.split(" ")).toContain("profile");
	return tokens.access_token as string;
}

it.each([false, true])(
	"requires a token minted by a pre-authorized grant (copied details=%s)",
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
		const token = await authorizeWallet(issuer, headers, clientId);
		const credential = await issue(issuer, token);
		expect(credential.status).toBe(403);
		expect(await credential.json()).toMatchObject({
			error: "insufficient_scope",
			error_description:
				"credential issuance requires a pre-authorized code grant",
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
		client_id: clientId,
		credential_configuration_id: CONFIG_ID,
	});
	expect(
		(await issuer.customFetchImpl(offer.credential_offer_uri)).status,
	).toBe(200);
	await issuer.redeemTokens({ code, clientId });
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
	).toMatchObject({ preAuthorizedCodeEncrypted: "" });
});
