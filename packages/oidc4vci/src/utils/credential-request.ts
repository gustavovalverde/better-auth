import type { GenericEndpointContext } from "@better-auth/core";
import { parseAccessTokenAuthorization } from "@better-auth/core/oauth2";
import type { CredentialApprovalValue, IssuanceApproval } from "../approval";
import { findIssuanceApproval, parseApproval } from "../approval";
import { parseScopes } from "../authorization-details";
import { readGrantSelection } from "../authorization-grant";
import { VERIFICATION_TYPES } from "../constants";
import {
	throwAccessTokenError,
	throwOidc4vciCredentialError,
	withCredentialStorage,
} from "../error";
import type {
	CredentialConfiguration,
	Oidc4vciOptions,
	RequestedClaim,
} from "../types";
import { hashCredentialAccessToken, hashIssuerToken } from "./token";

function rejectCredentialConfiguration(scheme: "Bearer" | "DPoP"): never {
	throwAccessTokenError({
		scheme,
		status: "FORBIDDEN",
		error: "insufficient_scope",
		errorDescription:
			"access token not authorized for requested credential configuration",
	});
}

type AuthorizedCredentialGrant = {
	cfg: CredentialConfiguration;
	reference: string;
	requestedClaims: RequestedClaim[];
	approval?: IssuanceApproval;
};

function requireConfiguration(options: Oidc4vciOptions, id: string) {
	const cfg = options.credentialConfigurations.find(
		(candidate) => candidate.id === id,
	);
	if (!cfg) {
		throwOidc4vciCredentialError(
			"unknown_credential_configuration",
			"unsupported credential configuration",
		);
	}
	return cfg;
}

function hasCredentialIdentifier(value: unknown, identifier: string) {
	return Array.isArray(value) && value.includes(identifier);
}

/** Matches the provider-verified token to the holder’s immutable approval. */
export async function authorizeCredentialGrant(
	ctx: GenericEndpointContext,
	options: Oidc4vciOptions,
	tokenPayload: Record<string, unknown>,
	userId: string,
	clientId: string | undefined,
	request: { configurationId?: string; identifier?: string },
	reject: () => never,
): Promise<AuthorizedCredentialGrant> {
	const authorization = parseAccessTokenAuthorization(
		ctx.headers?.get("authorization"),
	);
	const scheme = authorization?.scheme === "DPoP" ? "DPoP" : "Bearer";
	// The provider reserves jti and only exposes it on a verified access JWT.
	const invalidToken = () =>
		throwAccessTokenError({
			scheme,
			status: "UNAUTHORIZED",
			error: "invalid_token",
			errorDescription:
				"credential issuance requires a revocable JWT access token",
		});
	if (!authorization || typeof tokenPayload.jti !== "string")
		return invalidToken();
	const grantId = tokenPayload.grant_id;
	if (typeof grantId === "string" && clientId) {
		const selection = await withCredentialStorage(() =>
			readGrantSelection(ctx, { grantId, userId, clientId }),
		);
		if (!selection) {
			throwAccessTokenError({
				scheme,
				status: "FORBIDDEN",
				error: "insufficient_scope",
				errorDescription:
					"access token has no credential grant reference; re-authorize to issue a credential",
			});
		}
		const approved = selection.configurations.find((configuration) =>
			request.identifier
				? configuration.credentialIdentifier === request.identifier
				: configuration.id === request.configurationId &&
					!configuration.credentialIdentifier,
		);
		if (
			!approved ||
			!approved.scope ||
			!parseScopes(tokenPayload.scope).includes(approved.scope)
		) {
			if (!approved && request.identifier) reject();
			if (request.configurationId)
				requireConfiguration(options, request.configurationId);
			rejectCredentialConfiguration(scheme);
		}
		return {
			cfg: requireConfiguration(options, approved.id),
			reference: `authorization_code:${selection.key}`,
			requestedClaims: approved.requestedClaims,
		};
	}

	// Pre-authorized JWTs have no provider grant ID. The identifier only
	// locates the approval. Its token hash binds it to this verified JWT.
	const details = tokenPayload.authorization_details;
	if (!Array.isArray(details)) return invalidToken();
	const detail = details.find(
		(entry: unknown) =>
			!!entry &&
			typeof entry === "object" &&
			Reflect.get(entry, "type") === "openid_credential" &&
			(request.identifier
				? hasCredentialIdentifier(
						Reflect.get(entry, "credential_identifiers"),
						request.identifier,
					)
				: Reflect.get(entry, "credential_configuration_id") ===
					request.configurationId),
	) as Record<string, unknown> | undefined;
	if (!detail) {
		if (request.identifier) reject();
		if (request.configurationId)
			requireConfiguration(options, request.configurationId);
		return rejectCredentialConfiguration(scheme);
	}
	const identifiers = detail.credential_identifiers;
	const credentialIdentifier = Array.isArray(identifiers)
		? identifiers[0]
		: undefined;
	if (typeof credentialIdentifier !== "string") return invalidToken();
	const identifier = await hashIssuerToken(
		ctx,
		credentialIdentifier,
		"credential_identifier",
	);
	const record = await withCredentialStorage(() =>
		findIssuanceApproval(ctx.context.adapter, identifier),
	);
	const value = parseApproval<CredentialApprovalValue>(record);
	if (!record || value?.type !== VERIFICATION_TYPES.CREDENTIAL_IDENTIFIER)
		reject();
	if (
		value.tokenHash !== (await hashCredentialAccessToken(authorization.token))
	)
		return invalidToken();
	const approved = value.configuration;
	if (
		approved.credentialIdentifier !== credentialIdentifier ||
		approved.id !== detail.credential_configuration_id ||
		approved.id !== tokenPayload.credential_configuration_id ||
		value.issuerState !== tokenPayload.issuer_state
	)
		rejectCredentialConfiguration(scheme);
	return {
		cfg: requireConfiguration(options, approved.id),
		reference: `pre_authorized_code:${record.identifier}`,
		requestedClaims: approved.requestedClaims,
		approval: { record, reject },
	};
}
