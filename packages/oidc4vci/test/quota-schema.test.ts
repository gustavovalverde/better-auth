import { oauthProvider } from "@better-auth/oauth-provider";
import { betterAuth } from "better-auth";
import { getMigrations } from "better-auth/db/migration";
import { jwt } from "better-auth/plugins/jwt";
import { expect, it } from "vitest";
import { oidc4vci, schema } from "../src";
import { createQuotaDatabases, quotaDatabases } from "./quota-databases";

const model = "oidc4vciIssuedCredential";

for (const { name, enabled } of quotaDatabases) {
	if (name === "MongoDB") continue;
	it.runIf(enabled)(
		`upgrades an existing ${name} credential store`,
		async () => {
			const {
				databases: [database],
			} = await createQuotaDatabases(name);
			const plugin = oidc4vci({ credentialConfigurations: [] });
			const {
				oidc4vciCredentialQuota: _quota,
				oidc4vciApproval: _approval,
				oidc4vciCredentialSpend: _spend,
				oidc4vciAuthorizationGrant: _grant,
				oidc4vciAuthorizationToken: _accessToken,
				oidc4vciIssuedCredential: issued,
				...legacy
			} = schema;
			const {
				quotaReservationExpiresAt: _deadline,
				signedNotBefore: _notBefore,
				signedExpiresAt: _expires,
				...fields
			} = issued.fields;
			const provider = () =>
				oauthProvider({
					loginPage: "/login",
					consentPage: "/consent",
				});
			const keys = jwt();
			const oldConfig = {
				baseURL: "http://localhost:3000",
				database,
				secret: "test-secret-for-upgrading-the-credential-quota",
				plugins: [
					keys,
					provider(),
					{
						...plugin,
						schema: {
							...legacy,
							oidc4vciIssuedCredential: { ...issued, fields },
						},
					},
				],
			};
			await (await getMigrations(oldConfig)).runMigrations();
			const { adapter } = await betterAuth(oldConfig).$context;
			const now = new Date();
			const user = await adapter.create<
				Record<string, unknown>,
				{ id: string }
			>({
				model: "user",
				data: {
					name: "Holder",
					email: "holder@example.com",
					createdAt: now,
					updatedAt: now,
				},
			});
			const credential = await adapter.create<
				Record<string, unknown>,
				{ id: string }
			>({
				model,
				data: {
					userId: user.id,
					credentialConfigurationId: "identity",
					format: "dc+sd-jwt",
					statusListId: "default",
					statusListIndex: 0,
					status: 0,
					createdAt: now,
				},
			});

			const currentConfig = {
				...oldConfig,
				plugins: [keys, provider(), plugin],
			};
			const migration = await getMigrations(currentConfig);
			const sql = await migration.compileMigrations();
			expect(sql).toContain("oidc4vciCredentialQuota");
			expect(sql).toContain("oidc4vciApproval");
			expect(sql).toContain("oidc4vciCredentialSpend");
			expect(sql).toContain("oidc4vciAuthorizationGrant");
			expect(sql).toContain("oidc4vciToken");
			expect(sql).toContain("quotaReservationExpiresAt");
			expect(sql).toContain("signedNotBefore");
			expect(sql).toContain("signedExpiresAt");
			await migration.runMigrations();
			expect(
				(await (await getMigrations(currentConfig)).compileMigrations()).trim(),
			).toBe(";");

			const current = (await betterAuth(currentConfig).$context).adapter;
			expect(
				await current.findOne({
					model,
					where: [{ field: "id", value: credential.id }],
				}),
			).toMatchObject({
				status: 0,
				quotaReservationExpiresAt: null,
				signedNotBefore: null,
				signedExpiresAt: null,
			});
			const createApproval = () =>
				current.create({
					model: "oidc4vciApproval",
					data: { identifier: "approval", value: "{}", expiresAt: now },
				});
			await createApproval();
			await expect(createApproval()).rejects.toThrow();
			const createSpend = (configuration: string) =>
				current.create({
					model: "oidc4vciCredentialSpend",
					data: {
						grantReference: "grant",
						credentialConfigurationId: configuration,
					},
				});
			await createSpend("identity");
			await createSpend("address");
			await expect(createSpend("identity")).rejects.toThrow();

			const createGuard = () =>
				current.create({
					model: "oidc4vciCredentialQuota",
					data: {
						userId: user.id,
						credentialConfigurationId: "identity",
						revision: crypto.randomUUID(),
					},
				});
			await createGuard();
			await expect(createGuard()).rejects.toThrow();
		},
	);
}
