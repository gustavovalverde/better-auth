import { spawnSync } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import type { GenericEndpointContext } from "@better-auth/core";
import { decodeJwt, exportJWK, generateKeyPair } from "jose";
import { expect, it, vi } from "vitest";
import { APPROVAL_MODEL, findIssuanceApproval } from "../src/approval";
import { VERIFICATION_TYPES } from "../src/constants";
import {
	ISSUED_CREDENTIAL_MODEL,
	PREPARED_STATUS,
	PROVISIONAL_STATUS,
} from "../src/status-list";
import { hashIssuerToken } from "../src/utils/token";
import {
	CONFIG_ID,
	createIssuer,
	createJwtProof,
	createSecondaryStorage,
	DEFERRED_URL,
	readCredential,
} from "./issuer";

type Issuer = Awaited<ReturnType<typeof createIssuer>>;

async function credentialRequest(issuer: Issuer) {
	const { tokens } = await issuer.issueAccessToken();
	const identifier =
		tokens.authorization_details?.[0]?.credential_identifiers?.[0];
	expect(identifier).toBeTypeOf("string");
	const request = async () => {
		const { proofJwt } = await createJwtProof({ nonce: await issuer.nonce() });
		return issuer.requestCredential({
			accessToken: tokens.access_token,
			body: { credential_identifier: identifier, proofs: { jwt: [proofJwt] } },
		});
	};
	const startDeferred = async () => {
		const accepted = await request();
		expect(accepted.status).toBe(202);
		const { transaction_id } = await accepted.json();
		return () =>
			issuer.requestCredential({
				accessToken: tokens.access_token,
				url: DEFERRED_URL,
				body: { transaction_id },
			});
	};
	return { request, startDeferred };
}

it.each([false, true])(
	"retries the same authorization after JWKS publication is restored, deferred=%s",
	async (deferred) => {
		const { privateKey, publicKey } = await generateKeyPair("EdDSA", {
			extractable: true,
		});
		const publicJwk = await exportJWK(publicKey);
		const key = {
			id: "publication-test",
			alg: "EdDSA" as const,
			publicKey: JSON.stringify(publicJwk),
			privateKey: JSON.stringify(await exportJWK(privateKey)),
			createdAt: new Date(),
		};
		vi.spyOn(globalThis, "fetch").mockImplementation(async () =>
			Response.json({ keys: [{ ...publicJwk, kid: key.id, alg: key.alg }] }),
		);
		let published = true;
		const issuer = await createIssuer({
			disableOAuthJwt: true,
			jwt: {
				jwt: { issuer: "http://localhost:3000" },
				jwks: {
					disablePrivateKeyEncryption: true,
					keyPairConfig: { alg: "EdDSA" },
					remoteUrl: `http://localhost:3000/api/auth/keys-${deferred}`,
				},
				adapter: { getJwks: async () => [key] },
			},
			oidc4vci: {
				resolvePublishedJwks: () => ({
					keys: published ? [{ ...publicJwk, kid: key.id, alg: key.alg }] : [],
				}),
				...(deferred && { deferredIssuance: { shouldDefer: () => true } }),
			},
		});
		const wallet = await credentialRequest(issuer);
		const issue = deferred ? await wallet.startDeferred() : wallet.request;
		published = false;
		const failed = await issue();
		expect(failed.status).toBe(500);
		expect(await failed.json()).toMatchObject({
			message: expect.stringContaining("published JWKS"),
		});
		published = true;
		const issued = await issue();
		expect(issued.status, await issued.clone().text()).toBe(200);
		expect(readCredential(await issued.json())).toBeTypeOf("string");
	},
);

it.each([false, true])(
	"keeps the authorization on publication rollback, deferred=%s",
	async (deferred) => {
		const issuer = await createIssuer({
			oidc4vci: {
				...(deferred && { deferredIssuance: { shouldDefer: () => true } }),
			},
		});
		const wallet = await credentialRequest(issuer);
		const issue = deferred ? await wallet.startDeferred() : wallet.request;
		const { adapter } = await issuer.auth.$context;
		const consumeType = deferred
			? VERIFICATION_TYPES.DEFERRED_CREDENTIAL
			: VERIFICATION_TYPES.CREDENTIAL_IDENTIFIER;
		const transaction = adapter.transaction.bind(adapter);
		const write = adapter.updateMany.bind(adapter);
		let authSurvived = false;
		const interruptPublication = async (
			target: Pick<typeof adapter, "findMany" | "updateMany">,
			query: Parameters<typeof adapter.updateMany>[0],
		) => {
			if (query.model !== ISSUED_CREDENTIAL_MODEL || query.update.status !== 0)
				return null;
			const rows = await target.findMany<{ value: string }>({
				model: APPROVAL_MODEL,
			});
			authSurvived = rows.some(
				({ value }) => JSON.parse(value).type === consumeType,
			);
			throw new Error("publication interrupted");
		};
		vi.spyOn(adapter, "updateMany").mockImplementation(async (query) => {
			await interruptPublication(adapter, query);
			return write(query);
		});
		vi.spyOn(adapter, "transaction").mockImplementation((callback) =>
			transaction((tx) => {
				const update = tx.updateMany.bind(tx);
				vi.spyOn(tx, "updateMany").mockImplementation(async (query) => {
					await interruptPublication(tx, query);
					return update(query);
				});
				return callback(tx);
			}),
		);
		const failed = await issue();
		expect(failed.status).toBe(500);
		expect(authSurvived).toBe(true);
		expect(
			await adapter.count({
				model: ISSUED_CREDENTIAL_MODEL,
				where: [{ field: "status", value: 0 }],
			}),
		).toBe(0);
		for (const type of [PROVISIONAL_STATUS, PREPARED_STATUS]) {
			expect(
				await adapter.count({
					model: ISSUED_CREDENTIAL_MODEL,
					where: [{ field: "status", value: type }],
				}),
			).toBe(0);
		}
	},
);

it.each([false, true])(
	"completes with secondary storage configured without caching approvals, deferred=%s",
	async (deferred) => {
		const storage = createSecondaryStorage();
		const issuer = await createIssuer({
			secondaryStorage: storage,
			oidc4vci: {
				...(deferred && { deferredIssuance: { shouldDefer: () => true } }),
			},
		});
		const wallet = await credentialRequest(issuer);
		const issue = deferred ? await wallet.startDeferred() : wallet.request;
		const target = deferred
			? VERIFICATION_TYPES.DEFERRED_CREDENTIAL
			: VERIFICATION_TYPES.CREDENTIAL_IDENTIFIER;
		const remove = storage.getAndDelete!.bind(storage);
		const interrupted = vi.fn();
		vi.spyOn(storage, "getAndDelete").mockImplementation(async (key) => {
			const value = await storage.get(key);
			if (typeof value === "string" && value.includes(target)) {
				interrupted();
				throw new Error("test cache eviction failed");
			}
			return remove(key);
		});
		const issued = await issue();
		expect(issued.status, await issued.clone().text()).toBe(200);
		expect(interrupted).not.toHaveBeenCalled();
		const repeated = await issue();
		expect(repeated.status).toBe(400);
		expect(await repeated.json()).toMatchObject({
			error: deferred
				? "invalid_transaction_id"
				: "unknown_credential_identifier",
		});
		const { adapter } = await issuer.auth.$context;
		expect(
			await adapter.count({
				model: ISSUED_CREDENTIAL_MODEL,
				where: [{ field: "status", value: 0 }],
			}),
		).toBe(1);
	},
);

it.each(["configuration", "identifier"] as const)(
	"spends the grant once when the first request uses its %s",
	async (first) => {
		const issuer = await createIssuer();
		const { tokens } = await issuer.issueAccessToken();
		const identifier =
			tokens.authorization_details![0]!.credential_identifiers![0]!;
		const request = async (form: "configuration" | "identifier") =>
			issuer.requestCredential({
				accessToken: tokens.access_token,
				body: {
					...(form === "configuration"
						? { credential_configuration_id: CONFIG_ID }
						: { credential_identifier: identifier }),
					proofs: {
						jwt: [
							(await createJwtProof({ nonce: await issuer.nonce() })).proofJwt,
						],
					},
				},
			});
		expect((await request(first)).status).toBe(200);
		const replay = await request(
			first === "configuration" ? "identifier" : "configuration",
		);
		expect(replay.status).toBe(400);
		expect(await replay.json()).toMatchObject({
			error: "unknown_credential_identifier",
		});
	},
);

it.each([false, true])(
	"requires a deferred transaction bound to the grant (legacy=%s)",
	async (legacy) => {
		const issuer = await createIssuer({
			oidc4vci: { deferredIssuance: { shouldDefer: () => true } },
		});
		const { tokens } = await issuer.issueAccessToken();
		const request = async (target: Record<string, unknown>) => {
			const { proofJwt } = await createJwtProof({
				nonce: await issuer.nonce(),
			});
			return issuer.requestCredential({
				accessToken: tokens.access_token,
				body: { ...target, proofs: { jwt: [proofJwt] } },
			});
		};
		const accepted = await request({ credential_configuration_id: CONFIG_ID });
		expect(accepted.status).toBe(202);
		const { transaction_id } = await accepted.json();
		if (legacy) {
			const context = await issuer.auth.$context;
			const identifier = await hashIssuerToken(
				{ context } as GenericEndpointContext,
				transaction_id,
				"transaction_id",
			);
			const record = await findIssuanceApproval(context.adapter, identifier);
			expect(record).not.toBeNull();
			const {
				grantReference,
				requestedClaims: _selection,
				...value
			} = JSON.parse(record!.value);
			expect(grantReference).toMatch(/^pre_authorized_code:/);
			await context.adapter.update({
				model: APPROVAL_MODEL,
				where: [{ field: "id", value: record!.id }],
				update: {
					value: JSON.stringify({
						...value,
						consumeCredentialIdentifier: false,
					}),
				},
			});
		}
		const published = await issuer.requestCredential({
			accessToken: tokens.access_token,
			url: DEFERRED_URL,
			body: { transaction_id },
		});
		if (legacy) {
			expect(published.status).toBe(400);
			expect(await published.json()).toMatchObject({
				error: "invalid_transaction_id",
			});
			return;
		}
		expect(published.status).toBe(200);
		const replay = await request({
			credential_identifier:
				tokens.authorization_details![0]!.credential_identifiers![0]!,
		});
		expect(replay.status).toBe(400);
		expect(await replay.json()).toMatchObject({
			error: "unknown_credential_identifier",
		});
	},
);

it("limits a pre-authorized grant to its approved configuration", async () => {
	const issuer = await createIssuer({
		oidc4vci: {
			credentialConfigurations: [
				{ id: CONFIG_ID, vct: "urn:example:approved" },
				{ id: "other", vct: "urn:example:other" },
			],
		},
	});
	const { tokens } = await issuer.issueAccessToken();
	const proof = await createJwtProof({ nonce: await issuer.nonce() });
	const request = (configuration: string) =>
		issuer.requestCredential({
			accessToken: tokens.access_token,
			body: {
				credential_configuration_id: configuration,
				proofs: { jwt: [proof.proofJwt] },
			},
		});
	expect((await request("other")).status).toBe(403);
	expect((await request(CONFIG_ID)).status).toBe(200);
});

it("keeps the issuer's nbf and required claims when the offer requests only a user claim", async () => {
	const nbf = Math.floor(Date.now() / 1000) + 10;
	const issuer = await createIssuer({
		oidc4vci: {
			resolveClaims: () => ({
				nbf,
				name: "Holder",
				email: "holder@example.com",
			}),
		},
	});
	const { tokens } = await issuer.issueAccessToken({
		offer: { claims: [{ path: ["name"] }] },
	});
	const proof = await createJwtProof({ nonce: await issuer.nonce() });
	const response = await issuer.requestCredential({
		accessToken: tokens.access_token,
		body: {
			credential_configuration_id: CONFIG_ID,
			proofs: { jwt: [proof.proofJwt] },
		},
	});
	expect(response.status).toBe(200);
	const [jwt, disclosure] = readCredential(await response.json()).split("~");
	const claims = decodeJwt(jwt!);
	expect(claims).toMatchObject({
		nbf,
		iss: expect.any(String),
		iat: expect.any(Number),
		exp: expect.any(Number),
		cnf: { jwk: proof.jwk },
		status: expect.any(Object),
		vct: expect.any(String),
	});
	expect(claims).not.toHaveProperty("email");
	expect(
		JSON.parse(Buffer.from(disclosure!, "base64url").toString()).slice(1),
	).toEqual(["name", "Holder"]);
});

it.each(["immediate", "deferred"] as const)(
	"preserves %s authorization across worker exits before publication commits",
	async (timing) => {
		const directory = await mkdtemp(join(tmpdir(), "vci-worker-exit-"));
		const worker = fileURLToPath(
			new URL("./publication-worker.mjs", import.meta.url),
		);
		const approvalType =
			timing === "deferred"
				? VERIFICATION_TYPES.DEFERRED_CREDENTIAL
				: VERIFICATION_TYPES.CREDENTIAL_IDENTIFIER;
		const checkpoints = [
			"allocation",
			"reservation",
			"signing",
			"prepared",
			"before publish",
			"during publish",
			"authorization",
			"spend",
		];
		try {
			for (const [index, checkpoint] of checkpoints.entries()) {
				const path = join(directory, `case-${index}.sqlite`);
				const setup = spawnSync(
					process.execPath,
					[worker, "setup", path, timing],
					{ encoding: "utf8", timeout: 10_000 },
				);
				expect(
					setup.status,
					`${checkpoint}: ${setup.error ?? setup.stderr}`,
				).toBe(0);
				const exited = spawnSync(
					process.execPath,
					[worker, "crash", path, timing, checkpoint],
					{ encoding: "utf8", input: setup.stdout, timeout: 10_000 },
				);
				expect(
					exited.status,
					`${checkpoint}: ${exited.error ?? exited.stderr}`,
				).toBe(71);
				const db = new DatabaseSync(path);
				try {
					const approvals = db
						.prepare("SELECT value FROM oidc4vciApproval")
						.all();
					expect(
						approvals.some(
							({ value }) => JSON.parse(String(value)).type === approvalType,
						),
						checkpoint,
					).toBe(true);
					const spends = db
						.prepare("SELECT COUNT(*) AS count FROM oidc4vciCredentialSpend")
						.get();
					expect(spends?.count, checkpoint).toBe(0);
					const statuses = db
						.prepare(
							"SELECT status, quotaReservationExpiresAt FROM oidc4vciIssuedCredential",
						)
						.all();
					expect(
						statuses.every(
							({ status, quotaReservationExpiresAt }) =>
								Number(status) < 0 && quotaReservationExpiresAt !== null,
						),
						checkpoint,
					).toBe(true);
				} finally {
					db.close();
				}
				const retry = spawnSync(
					process.execPath,
					[worker, "retry", path, timing],
					{ encoding: "utf8", input: setup.stdout, timeout: 10_000 },
				);
				expect(
					retry.status,
					`${checkpoint}: ${retry.error ?? retry.stderr}`,
				).toBe(0);
			}
		} finally {
			await rm(directory, { recursive: true, force: true });
		}
	},
	75_000,
);
