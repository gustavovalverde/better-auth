import type { DBTransactionAdapter } from "@better-auth/core/db/adapter";
import { APIError } from "better-auth/api";
import type { Oidc4vciOptions } from "./types";

const CREDENTIAL_CLOCK_TIMEOUT_MS = 5_000;

export async function readCredentialClock(
	options: Oidc4vciOptions,
	adapter: DBTransactionAdapter,
) {
	const startedAt = performance.now();
	if (!options.credentialClock) {
		return { now: Date.now(), startedAt };
	}

	let timeout: ReturnType<typeof setTimeout> | undefined;
	try {
		const deadline = new Promise<never>((_, reject) => {
			timeout = setTimeout(
				() => reject(new Error("credential clock timed out")),
				CREDENTIAL_CLOCK_TIMEOUT_MS,
			);
		});
		const now = await Promise.race([
			options.credentialClock(adapter),
			deadline,
		]);
		if (
			!Number.isFinite(now) ||
			!Number.isFinite(new Date(now).getTime()) ||
			performance.now() - startedAt >= CREDENTIAL_CLOCK_TIMEOUT_MS
		) {
			throw new Error("invalid credential clock reading");
		}
		return { now, startedAt };
	} catch {
		throw new APIError("INTERNAL_SERVER_ERROR", {
			error: "server_error",
			error_description: "could not read the credential clock",
		});
	} finally {
		clearTimeout(timeout);
	}
}
