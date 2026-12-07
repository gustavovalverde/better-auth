import { oauthProvider } from "@better-auth/oauth-provider";
import { betterAuth } from "better-auth";
import { getMigrations } from "better-auth/db/migration";
import { expect, it } from "vitest";
import {
	createQuotaDatabases,
	quotaDatabases,
} from "../../oidc4vci/test/quota-databases";
import { haip } from "../src";
import {
	AUTH_BASE_URL,
	BASE_URL,
	CREDENTIAL_URL,
	createHaipServer,
	PRE_AUTH,
	sha256,
	TOKEN_URL,
} from "./haip-server";

const redirectUri = "https://wallet.example/cb";

async function authorize(
	fetch: (request: Request) => Promise<Response>,
	headers: Headers,
	clientId: string,
	scope: string,
	resources: string[],
) {
	const codeVerifier = crypto.randomUUID() + crypto.randomUUID();
	const query = new URLSearchParams({
		client_id: clientId,
		redirect_uri: redirectUri,
		response_type: "code",
		scope,
		code_challenge: await sha256(codeVerifier),
		code_challenge_method: "S256",
	});
	for (const resource of resources) query.append("resource", resource);
	const response = await fetch(
		new Request(`${AUTH_BASE_URL}/oauth2/authorize?${query}`, { headers }),
	);
	expect(response.status).toBe(302);
	let location = new URL(response.headers.get("location")!, BASE_URL);
	if (location.pathname === "/consent") {
		const consentHeaders = new Headers(headers);
		consentHeaders.set("content-type", "application/json");
		consentHeaders.set("origin", BASE_URL);
		const consent = await fetch(
			new Request(`${AUTH_BASE_URL}/oauth2/consent`, {
				method: "POST",
				headers: consentHeaders,
				body: JSON.stringify({
					accept: true,
					oauth_query: location.searchParams.toString(),
				}),
			}),
		);
		expect(consent.status, await consent.clone().text()).toBe(200);
		location = new URL((await consent.json()).url);
	}
	const code = location.searchParams.get("code");
	expect(code, location.href).toBeTruthy();
	return {
		grant_type: "authorization_code",
		code: code!,
		code_verifier: codeVerifier,
		redirect_uri: redirectUri,
		client_id: clientId,
	};
}

function tokenRequest(body: Record<string, string>) {
	return new Request(TOKEN_URL, {
		method: "POST",
		body: new URLSearchParams(body),
	});
}

for (const { name, enabled } of quotaDatabases) {
	it.runIf(enabled)(
		`preserves ordinary OAuth and enforces DPoP across credential rotations on ${name}`,
		async () => {
			const {
				databases: [database],
				migrate,
			} = await createQuotaDatabases(name);
			const legacy = await createHaipServer({
				haip: false,
				database,
				migrateDatabase: migrate,
				oauth: {
					grantTypes: ["authorization_code", "refresh_token", PRE_AUTH],
					pushedAuthorizationRequests: { enabled: true },
					allowDynamicClientRegistration: true,
					allowUnauthenticatedClientRegistration: true,
				},
			});
			const { headers } = await legacy.signInWithTestUser();
			const wallet = await legacy.createClient(headers, {
				grant_types: ["authorization_code", "refresh_token"],
			});
			const credentialGrant = await authorize(
				legacy.handler,
				headers,
				wallet.client_id,
				"openid profile offline_access",
				[AUTH_BASE_URL, CREDENTIAL_URL],
			);
			const original = await legacy.postForm(TOKEN_URL, {
				...credentialGrant,
				client_secret: wallet.client_secret!,
				resource: AUTH_BASE_URL,
			});
			expect(original.status, await original.clone().text()).toBe(200);
			const approval = await original.json();
			expect(approval.token_type).toBe("Bearer");
			expect(approval.refresh_token).toBeTypeOf("string");

			const context = await legacy.auth.$context;
			const provider = oauthProvider({
				...context.getPlugin("oauth-provider")!.options,
				extensions: [],
			});
			const profiled = betterAuth({
				...context.options,
				plugins: [
					...(context.options.plugins ?? []).map((plugin) =>
						plugin.id === provider.id ? provider : plugin,
					),
					haip(),
				],
			});
			if (migrate)
				await (await getMigrations(profiled.options)).runMigrations();

			for (const resource of [CREDENTIAL_URL, AUTH_BASE_URL]) {
				const refused = await profiled.handler(
					tokenRequest({
						grant_type: "refresh_token",
						client_id: wallet.client_id,
						client_secret: wallet.client_secret!,
						refresh_token: approval.refresh_token,
						resource,
					}),
				);
				expect(refused.status).toBe(400);
				expect(await refused.json()).toMatchObject({
					error: "invalid_dpop_proof",
					error_description: "HAIP requires a DPoP-bound token",
				});
			}

			const registration = await profiled.handler(
				new Request(`${AUTH_BASE_URL}/oauth2/register`, {
					method: "POST",
					headers: { "content-type": "application/json" },
					body: JSON.stringify({
						redirect_uris: [redirectUri],
						response_types: ["code"],
						grant_types: ["authorization_code", "refresh_token"],
						token_endpoint_auth_method: "none",
						scope: "openid offline_access",
					}),
				}),
			);
			expect(registration.status, await registration.clone().text()).toBe(201);
			const { client_id: clientId } = await registration.json();
			const ordinaryGrant = await authorize(
				profiled.handler,
				headers,
				clientId,
				"openid offline_access",
				[AUTH_BASE_URL],
			);
			const tokens = await profiled.handler(
				tokenRequest({ ...ordinaryGrant, resource: AUTH_BASE_URL }),
			);
			expect(tokens.status).toBe(200);
			const ordinary = await tokens.json();
			expect(ordinary.token_type).toBe("Bearer");
			expect(ordinary.refresh_token).toBeTypeOf("string");
			const refreshed = await profiled.handler(
				tokenRequest({
					grant_type: "refresh_token",
					client_id: clientId,
					refresh_token: ordinary.refresh_token,
					resource: AUTH_BASE_URL,
				}),
			);
			expect(refreshed.status).toBe(200);
			expect(await refreshed.json()).toMatchObject({ token_type: "Bearer" });
		},
	);
}
