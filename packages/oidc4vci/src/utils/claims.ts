import type { User } from "better-auth/types";
import { PROTECTED_CREDENTIAL_CLAIMS } from "../constants";
import type {
	Oidc4vciOptions,
	RequestedClaim,
	ResolveClaimsInput,
	ResolveClaimsResult,
} from "../types";

export function resolveRequestedClaims(
	selection: { path: string[]; mandatory?: boolean }[],
): RequestedClaim[] {
	const claims = new Map<string, boolean>();
	for (const { path, mandatory } of selection) {
		const name = path[0]!;
		claims.set(name, claims.get(name) === true || mandatory === true);
	}
	return Array.from(claims, ([name, mandatory]) => ({ name, mandatory }));
}

export function filterClaimsForRequest(
	claims: Record<string, unknown>,
	requestedClaims: RequestedClaim[],
) {
	return Object.fromEntries(
		requestedClaims
			.filter(
				({ name }) =>
					!PROTECTED_CREDENTIAL_CLAIMS.has(name) && Object.hasOwn(claims, name),
			)
			.map(({ name }) => [name, claims[name]]),
	);
}

export function missingRequiredClaims(
	payload: Record<string, unknown>,
	requestedClaims: RequestedClaim[],
) {
	return requestedClaims
		.filter(
			({ name, mandatory }) =>
				mandatory &&
				(!Object.hasOwn(payload, name) || payload[name] === undefined),
		)
		.map(({ name }) => name);
}

function extractDefaultClaims(user: User) {
	return {
		name: user.name,
		email: user.email,
		email_verified: user.emailVerified,
	};
}

export async function resolveClaimsForUser(
	options: Oidc4vciOptions,
	input: ResolveClaimsInput,
): Promise<ResolveClaimsResult> {
	if (typeof options.resolveClaims === "function") {
		const resolved = await options.resolveClaims(input);
		if (resolved && typeof resolved === "object") {
			return resolved;
		}
		return {};
	}
	return extractDefaultClaims(input.user);
}
