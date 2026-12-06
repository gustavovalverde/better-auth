import type { DBTransactionAdapter } from "@better-auth/core/db/adapter";
import { Pool } from "pg";
import { expect, it } from "vitest";
import { CONFIG_ID, createIssuer, createJwtProof } from "./issuer";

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
