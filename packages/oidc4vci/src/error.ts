import { APIError, isAPIError } from "better-auth/api";
import type { Oidc4vciCredentialErrorCode } from "./types";

export function throwOidc4vciCredentialError(
	error: Oidc4vciCredentialErrorCode,
	errorDescription?: string,
	extra?: Record<string, unknown>,
): never {
	throw new APIError(
		"BAD_REQUEST",
		{
			error,
			...(errorDescription ? { error_description: errorDescription } : {}),
			...extra,
		},
		{
			"Cache-Control": "no-store",
			Pragma: "no-cache",
		},
	);
}

export async function withCredentialStorage<T>(operation: () => Promise<T>) {
	try {
		return await operation();
	} catch (error) {
		if (isAPIError(error)) throw error;
		throw new APIError("INTERNAL_SERVER_ERROR", {
			error: "server_error",
			error_description: "could not access credential issuance storage",
		});
	}
}

export function throwAccessTokenError(input: {
	scheme: "Bearer" | "DPoP";
	status: "UNAUTHORIZED" | "FORBIDDEN";
	error: "invalid_token" | "insufficient_scope";
	errorDescription?: string;
	headers?: HeadersInit;
}): never {
	const safeDescription = input.errorDescription?.replaceAll('"', "'");
	const wwwAuthenticateParts = [
		`${input.scheme} error="${input.error}"`,
		safeDescription ? `error_description="${safeDescription}"` : undefined,
	].filter(Boolean);

	throw new APIError(
		input.status,
		{
			error: input.error,
			...(input.errorDescription
				? { error_description: input.errorDescription }
				: {}),
		},
		{
			"Cache-Control": "no-store",
			Pragma: "no-cache",
			"WWW-Authenticate": wwwAuthenticateParts.join(", "),
			...input.headers,
		},
	);
}
