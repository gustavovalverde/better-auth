import { createLocalJWKSet, jwtVerify } from "jose";
import { describe, expect, it, vi } from "vitest";
import type { Oidc4vciOptions } from "../src";
import { credentialIssuanceContext } from "../src";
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
		async function prepareIssuance(options: Partial<Oidc4vciOptions>) {
			let ready = false;
			const issuer = await createIssuer({
				oidc4vci: {
					credentialExpiresInSeconds: lifetimeSeconds,
					...options,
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
				issue = () => {
					ready = true;
					return poll();
				};
			}
			return { issue, issuer, user };
		}

		it.each(["evidence", "default"] as const)(
			"signs the earlier %s deadline",
			async (bound) => {
				const deadline = new Date(
					Date.now() + (bound === "evidence" ? 60_123 : 600_000),
				);
				const evidence = { version: 1 };
				const resolveCredentialExpiry = vi.fn(async () => deadline);
				const request = await prepareIssuance({
					resolveClaims: () => ({ [credentialIssuanceContext]: evidence }),
					resolveCredentialExpiry,
				});
				expect(resolveCredentialExpiry).not.toHaveBeenCalled();
				const response = await request.issue();
				expect(response.status).toBe(200);
				const credential = readCredential(await response.json());
				const { payload } = await jwtVerify(
					credential.split("~")[0]!,
					createLocalJWKSet(await request.issuer.auth.api.getJwks()),
					{ issuer: BASE_URL },
				);
				const defaultExpiry = payload.iat! + lifetimeSeconds;
				const { status_list } = payload.status as {
					status_list: { idx: number };
				};
				expect(resolveCredentialExpiry).toHaveBeenCalledExactlyOnceWith({
					userId: request.user.id,
					credentialConfigurationId: CONFIG_ID,
					defaultExpiresAt: new Date(defaultExpiry * 1000),
					issuanceContext: evidence,
					statusListId: "default",
					statusListIndex: status_list.idx,
				});
				expect(payload).not.toHaveProperty("issuanceContext");
				expect(payload).not.toHaveProperty("credentialIssuanceContext");
				expect(payload.exp).toBe(
					bound === "evidence"
						? Math.floor(deadline.getTime() / 1000)
						: defaultExpiry,
				);
			},
		);

		it("refuses expired evidence without recording an issued credential", async () => {
			const request = await prepareIssuance({
				resolveCredentialExpiry: () => new Date(Date.now() - 1_000),
			});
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

		it("refuses issuance when evidence is revoked just before status allocation", async () => {
			const snapshot = { version: 1, verified: true };
			let evidence = snapshot;
			const resolveClaims = vi.fn(() => ({
				verified: evidence.verified,
				[credentialIssuanceContext]: evidence,
			}));
			const resolveCredentialHeaders = vi.fn(() => ({}));
			const request: Awaited<ReturnType<typeof prepareIssuance>> =
				await prepareIssuance({
					resolveClaims,
					resolveCredentialHeaders,
					async resolveCredentialExpiry({
						defaultExpiresAt,
						issuanceContext,
						statusListId,
						statusListIndex,
					}) {
						expect(evidence.version).toBe(2);
						const { adapter } = await request.issuer.auth.$context;
						const allocated = await adapter.findOne<{ status: number }>({
							model: "oidc4vciIssuedCredential",
							where: [
								{ field: "userId", value: request.user.id },
								{ field: "statusListId", value: statusListId },
								{ field: "statusListIndex", value: statusListIndex },
							],
						});
						expect(allocated?.status).toBe(0);
						expect(issuanceContext).toBe(snapshot);
						return issuanceContext === evidence
							? defaultExpiresAt
							: new Date(0);
					},
				});
			const { adapter } = await request.issuer.auth.$context;
			const model = "oidc4vciIssuedCredential";
			await adapter.create({
				model,
				data: {
					userId: request.user.id,
					credentialConfigurationId: CONFIG_ID,
					format: "dc+sd-jwt",
					statusListId: "default",
					statusListIndex: 0,
					status: 0,
					createdAt: new Date(),
				},
			});
			const create = adapter.create.bind(adapter);
			vi.spyOn(adapter, "create").mockImplementation(async (query) => {
				if (query.model === model) {
					expect(resolveClaims).toHaveBeenCalledTimes(1);
					expect(
						await adapter.updateMany({
							model,
							where: [{ field: "userId", value: request.user.id }],
							update: { status: 1 },
						}),
					).toBe(1);
					evidence = { version: 2, verified: false };
				}
				return create(query);
			});

			const response = await request.issue();
			expect(response.status).toBe(400);
			expect(await response.json()).toMatchObject({
				error: "credential_request_denied",
				error_description: "credential expiry must be in the future",
			});
			expect(resolveCredentialHeaders).not.toHaveBeenCalled();
			expect(await adapter.findMany({ model })).toEqual([
				expect.objectContaining({ status: 1, statusListIndex: 0 }),
			]);
		});
	},
);
