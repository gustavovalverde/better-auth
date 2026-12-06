import { createLocalJWKSet, jwtVerify } from "jose";
import { describe, expect, it, vi } from "vitest";
import {
	BASE_URL,
	CONFIG_ID,
	createIssuer,
	createJwtProof,
	DEFERRED_URL,
	readCredential,
} from "./issuer";

const lifetimeSeconds = 300;

describe.each(["immediate", "deferred"] as const)(
	"%s credential expiry",
	(mode) => {
		async function prepareIssuance(initialDeadline: Date) {
			let deadline = initialDeadline;
			let ready = false;
			const resolveCredentialExpiry = vi.fn(async () => deadline);
			const issuer = await createIssuer({
				oidc4vci: {
					credentialExpiresInSeconds: lifetimeSeconds,
					resolveCredentialExpiry,
					deferredIssuance:
						mode === "deferred"
							? { shouldDefer: () => true, isReady: () => ready }
							: undefined,
				},
			});
			const { tokens, user } = await issuer.issueAccessToken();
			const { proofJwt } = await createJwtProof({
				nonce: await issuer.nonce(),
			});
			const request = () =>
				issuer.requestCredential({
					accessToken: tokens.access_token,
					body: {
						credential_configuration_id: CONFIG_ID,
						proofs: { jwt: [proofJwt] },
					},
				});
			let issue = request;
			if (mode === "deferred") {
				const deferred = await request();
				expect(deferred.status).toBe(202);
				const { transaction_id } = await deferred.json();
				const poll = () =>
					issuer.requestCredential({
						accessToken: tokens.access_token,
						url: DEFERRED_URL,
						body: { transaction_id },
					});
				expect((await poll()).status).toBe(202);
				expect(resolveCredentialExpiry).not.toHaveBeenCalled();
				issue = () => {
					ready = true;
					return poll();
				};
			}
			return {
				issue,
				issuer,
				user,
				resolveCredentialExpiry,
				setDeadline: (value: Date) => {
					deadline = value;
				},
			};
		}

		it.each(["evidence", "default"] as const)(
			"signs the earlier %s deadline",
			async (bound) => {
				const request = await prepareIssuance(new Date(Date.now() + 180_000));
				const deadline = new Date(
					Date.now() + (bound === "evidence" ? 60_123 : 600_000),
				);
				request.setDeadline(deadline);
				const response = await request.issue();
				expect(response.status).toBe(200);
				const credential = readCredential(await response.json());
				const { payload } = await jwtVerify(
					credential.split("~")[0]!,
					createLocalJWKSet(await request.issuer.auth.api.getJwks()),
					{ issuer: BASE_URL },
				);
				const defaultExpiry = payload.iat! + lifetimeSeconds;
				expect(request.resolveCredentialExpiry).toHaveBeenCalledExactlyOnceWith(
					{
						userId: request.user.id,
						credentialConfigurationId: CONFIG_ID,
						defaultExpiresAt: new Date(defaultExpiry * 1000),
					},
				);
				expect(payload.exp).toBe(
					bound === "evidence"
						? Math.floor(deadline.getTime() / 1000)
						: defaultExpiry,
				);
			},
		);

		it("refuses expired evidence without recording an issued credential", async () => {
			const request = await prepareIssuance(new Date(Date.now() + 180_000));
			request.setDeadline(new Date(Date.now() - 1_000));
			const response = await request.issue();
			expect(response.status).toBe(400);
			expect(await response.json()).toMatchObject({
				error: "credential_request_denied",
				error_description: "credential expiry must be in the future",
			});
			const { adapter } = await request.issuer.auth.$context;
			expect(await adapter.count({ model: "oidc4vciIssuedCredential" })).toBe(
				0,
			);
		});
	},
);
