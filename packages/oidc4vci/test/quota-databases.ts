import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { BetterAuthOptions } from "better-auth";
import { mongodbAdapter } from "better-auth/adapters/mongodb";
import { Kysely, MysqlDialect } from "kysely";
import { MongoClient } from "mongodb";
import { createPool } from "mysql2";
import { Pool } from "pg";
import { onTestFinished } from "vitest";

type Database = NonNullable<BetterAuthOptions["database"]>;

export const quotaDatabases = [
	{ name: "SQLite", enabled: true },
	{ name: "PostgreSQL", enabled: !!process.env.VCI_TEST_POSTGRES_URL },
	{ name: "MongoDB", enabled: !!process.env.VCI_TEST_MONGO_URL },
	{ name: "MySQL", enabled: !!process.env.VCI_TEST_MYSQL_URL },
] as const;

export async function createQuotaDatabases(
	name: (typeof quotaDatabases)[number]["name"],
): Promise<{ databases: [Database, Database]; migrate: boolean }> {
	const namespace = `vci_quota_${crypto.randomUUID().replaceAll("-", "")}`;
	if (name === "PostgreSQL") {
		const url = process.env.VCI_TEST_POSTGRES_URL;
		const pools = [0, 1].map(
			() =>
				new Pool({
					connectionString: url,
					options: `-c search_path=${namespace},public`,
				}),
		) as [Pool, Pool];
		onTestFinished(async () => {
			await pools[0].query(`DROP SCHEMA IF EXISTS ${namespace} CASCADE`);
			await Promise.all(pools.map((pool) => pool.end()));
		});
		await pools[0].query(`CREATE SCHEMA ${namespace}`);
		return { databases: pools, migrate: true };
	}
	if (name === "MongoDB") {
		const clients = [0, 1].map(
			() =>
				new MongoClient(process.env.VCI_TEST_MONGO_URL!, {
					serverSelectionTimeoutMS: 2000,
				}),
		);
		const [first, second] = clients as [MongoClient, MongoClient];
		onTestFinished(async () => {
			await first.db(namespace).dropDatabase();
			await Promise.all(clients.map((client) => client.close()));
		});
		await Promise.all(clients.map((client) => client.connect()));
		return {
			databases: [
				mongodbAdapter(first.db(namespace), { client: first }),
				mongodbAdapter(second.db(namespace), { client: second }),
			],
			migrate: false,
		};
	}
	if (name === "MySQL") {
		const url = new URL(process.env.VCI_TEST_MYSQL_URL!);
		const control = createPool(url.href).promise();
		url.pathname = namespace;
		const databases = [0, 1].map(
			() =>
				new Kysely({
					dialect: new MysqlDialect({ pool: createPool(url.href) }),
				}),
		);
		const [first, second] = databases as [Kysely<unknown>, Kysely<unknown>];
		onTestFinished(async () => {
			await control.query(`DROP DATABASE IF EXISTS ${namespace}`);
			await control.end();
			await Promise.all(databases.map((database) => database.destroy()));
		});
		await control.query(`CREATE DATABASE ${namespace}`);
		return {
			databases: [
				{ db: first, type: "mysql", transaction: true },
				{ db: second, type: "mysql", transaction: true },
			],
			migrate: true,
		};
	}

	const directory = await mkdtemp(join(tmpdir(), "vci-quota-"));
	const filename = join(directory, "issuer.sqlite");
	const first = new DatabaseSync(filename);
	const second = new DatabaseSync(filename);
	onTestFinished(async () => {
		first.close();
		second.close();
		await rm(directory, { recursive: true, force: true });
	});
	first.exec("PRAGMA journal_mode = WAL");
	return { databases: [first, second], migrate: true };
}
