import type { User } from "better-auth/types";
import {
	DEFAULT_SD_DISCLOSURES,
	PROTECTED_CREDENTIAL_CLAIMS,
} from "../constants";
import type {
	CredentialClaimValue,
	CredentialConfiguration,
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

export function defaultRequestedClaims(cfg: CredentialConfiguration) {
	return resolveRequestedClaims(
		(cfg.sdJwt?.disclosures ?? DEFAULT_SD_DISCLOSURES).map((name) => ({
			path: [name],
		})),
	);
}

function copyJsonClaim(
	value: unknown,
	visiting: Set<object>,
): CredentialClaimValue {
	if (value === null || typeof value === "boolean" || typeof value === "string")
		return value;
	if (typeof value === "number" && Number.isFinite(value)) return value;
	if (typeof value !== "object" || visiting.has(value))
		throw new TypeError("invalid credential claim");

	const array = Array.isArray(value);
	const prototype = Object.getPrototypeOf(value);
	if (
		array
			? prototype !== Array.prototype
			: prototype !== null && prototype !== Object.prototype
	)
		throw new TypeError("credential claim must use plain JSON values");

	if (Object.getOwnPropertySymbols(value).length)
		throw new TypeError("credential claim must use string keys");
	visiting.add(value);
	const copy = array
		? Array.from(value, (item) => copyJsonClaim(item, visiting))
		: Object.fromEntries(
				Object.entries(value).map(([name, item]) => [
					name,
					copyJsonClaim(item, visiting),
				]),
			);
	visiting.delete(value);
	return copy;
}

function jsonClaim(value: unknown): CredentialClaimValue | undefined {
	try {
		return copyJsonClaim(value, new Set());
	} catch {
		return undefined;
	}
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
			.map(({ name }) => [name, jsonClaim(claims[name])]),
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
