import { DatabaseSync } from "node:sqlite";
import type { DBTransactionAdapter } from "@better-auth/core/db/adapter";
import { oauthProvider } from "@better-auth/oauth-provider";
import { betterAuth } from "better-auth";
import { Pool } from "pg";
import { expect, it } from "vitest";
import type { Oidc4vciOptions } from "../src";
import { oidc4vci } from "../src";
import {
	AUTH_BASE_URL,
	CONFIG_ID,
	createIssuer,
	createJwtProof,
} from "./issuer";
import { createQuotaDatabases } from "./quota-databases";

const connectionString = process.env.VCI_TEST_POSTGRES_URL;

it.runIf(!!connectionString)(
	"reads database time with a one-connection PostgreSQL pool",
	async () => {
		const admin = new Pool({ connectionString });
		const schema = `vci_clock_${crypto.randomUUID().replaceAll("-", "")}`;
		const pool = new Pool({
			connectionString,
			max: 1,
			options: `-c search_path=${schema},public`,
		});

		try {
			await admin.query(`CREATE SCHEMA ${schema}`);
			const issuer = await createIssuer({
				database: pool,
				migrateDatabase: true,
				plugins: [
					{
						id: "test-database-clock",
						schema: {
							databaseClock: {
								fields: { sampledAt: { type: "date", required: true } },
							},
						},
					},
				],
				oidc4vci: {
					async credentialClock(...connections: DBTransactionAdapter[]) {
						const [adapter] = connections;
						if (!adapter) {
							const {
								rows: [row],
							} = await pool.query<{ sampledAt: Date }>(
								'SELECT clock_timestamp() AS "sampledAt"',
							);
							return row!.sampledAt.getTime();
						}
						const row = await adapter.findOne<{ sampledAt: Date }>({
							model: "databaseClock",
							where: [{ field: "id", value: "clock" }],
						});
						return row!.sampledAt.getTime();
					},
				},
			});
			await pool.query('DROP TABLE "databaseClock"');
			await pool.query(
				'CREATE VIEW "databaseClock" AS SELECT \'clock\'::text AS id, clock_timestamp() AS "sampledAt"',
			);
			const { tokens } = await issuer.issueAccessToken();
			const { proofJwt } = await createJwtProof({
				nonce: await issuer.nonce(),
			});
			const response = await issuer.requestCredential({
				accessToken: tokens.access_token,
				body: {
					credential_configuration_id: CONFIG_ID,
					proofs: { jwt: [proofJwt] },
				},
			});
			expect(response.status, await response.clone().text()).toBe(200);
		} finally {
			await pool.end();
			await admin.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
			await admin.end();
		}
	},
	15_000,
);

it("retries an offer with a stale SQLite WAL snapshot using a new transaction", async () => {
	const {
		databases: [database, secondDatabase],
		migrate,
	} = await createQuotaDatabases("SQLite");
	if (!(database instanceof DatabaseSync)) throw new Error("expected SQLite");
	const entered = Promise.withResolvers<void>();
	const committed = Promise.withResolvers<void>();
	let samples = 0;
	const clockPlugin = {
		id: "test-database-clock",
		schema: {
			databaseClock: {
				disableMigration: true,
				fields: { sampledAt: { type: "date" as const, required: true } },
			},
		},
	};
	const options = {
		credentialConfigurations: [{ id: CONFIG_ID, vct: "urn:example:kyc" }],
		credentialClock: async (adapter: DBTransactionAdapter) => {
			const row = await adapter.findOne<{ sampledAt: Date }>({
				model: "databaseClock",
				where: [],
			});
			if (++samples === 1) {
				entered.resolve();
				await committed.promise;
			}
			return row!.sampledAt.getTime();
		},
	} satisfies Oidc4vciOptions;
	const issuer = await createIssuer({
		database,
		migrateDatabase: migrate,
		plugins: [clockPlugin],
		oidc4vci: options,
	});
	database.exec(
		"CREATE VIEW databaseClock AS SELECT id, strftime('%Y-%m-%dT%H:%M:%fZ','now') AS sampledAt FROM user LIMIT 1",
	);
	const context = await issuer.auth.$context;
	const second = betterAuth({
		...context.options,
		database: secondDatabase,
		plugins: [
			...(context.options.plugins ?? []).filter(
				({ id }) => id !== "oidc4vci" && id !== "oauth-provider",
			),
			oauthProvider({
				...context.getPlugin("oauth-provider")!.options,
				extensions: [],
			}),
			oidc4vci(options),
		],
	});
	const { headers } = await issuer.signInWithTestUser();
	const clientId = await issuer.createWalletClient(headers);
	const url = `${AUTH_BASE_URL}/oidc4vci/credential-offer`;
	const request = {
		method: "POST",
		headers: new Headers([...headers, ["content-type", "application/json"]]),
		body: JSON.stringify({
			client_id: clientId,
			credential_configuration_id: CONFIG_ID,
		}),
	};
	const first = issuer.customFetchImpl(url, request);
	try {
		await Promise.race([entered.promise, first]);
		const other = await second.handler(new Request(url, request));
		expect(other.status, await other.clone().text()).toBe(200);
		committed.resolve();
		const last = await first;
		expect(last.status, await last.clone().text()).toBe(200);
		expect(samples).toBe(3);
	} finally {
		committed.resolve();
		await first;
	}
}, 15_000);
