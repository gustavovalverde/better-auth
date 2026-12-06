import type { GenericEndpointContext } from "@better-auth/core";
import { parseAccessTokenAuthorization } from "@better-auth/core/oauth2";
import type { CredentialApprovalValue, IssuanceApproval } from "../approval";
import { findIssuanceApproval, parseApproval } from "../approval";
import { parseScopes } from "../authorization-details";
import {
	assertReservedGrantClaim,
	findCredentialGrant,
	grantConfigurations,
} from "../authorization-grant";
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
import { hashIssuerToken } from "./token";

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

/** Authorizes a request using only provider-owned grant state. */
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
	assertReservedGrantClaim(tokenPayload);
	const grant =
		authorization &&
		(await withCredentialStorage(() =>
			findCredentialGrant(ctx.context.adapter, authorization.token),
		));
	if (!grant?.expiresAt) {
		throwAccessTokenError({
			scheme,
			status: "FORBIDDEN",
			error: "insufficient_scope",
			errorDescription:
				"access token has no credential grant reference; re-authorize to issue a credential",
		});
	}
	if (grant.userId !== userId || grant.clientId !== clientId)
		rejectCredentialConfiguration(scheme);

	const approved = grantConfigurations(grant).find((configuration) =>
		request.identifier
			? configuration.credentialIdentifier === request.identifier
			: configuration.id === request.configurationId &&
				(!configuration.scope || !configuration.credentialIdentifier),
	);
	if (!approved) {
		if (request.identifier) reject();
		if (request.configurationId)
			requireConfiguration(options, request.configurationId);
		rejectCredentialConfiguration(scheme);
	}
	const cfg = requireConfiguration(options, approved.id);
	const selection = {
		cfg,
		reference: `${approved.scope ? "authorization_code" : "pre_authorized_code"}:${grant.id}`,
		requestedClaims: approved.requestedClaims,
	};
	if (approved.scope) {
		if (!parseScopes(tokenPayload.scope).includes(approved.scope))
			rejectCredentialConfiguration(scheme);
		return selection;
	}
	if (tokenPayload.credential_configuration_id !== cfg.id)
		rejectCredentialConfiguration(scheme);
	const identifier = await hashIssuerToken(
		ctx,
		approved.credentialIdentifier!,
		"credential_identifier",
	);
	const record = await withCredentialStorage(() =>
		findIssuanceApproval(ctx.context.adapter, identifier),
	);
	const value = parseApproval<CredentialApprovalValue>(record);
	if (!record || value?.type !== VERIFICATION_TYPES.CREDENTIAL_IDENTIFIER)
		reject();
	if (value.issuerState !== tokenPayload.issuer_state)
		rejectCredentialConfiguration(scheme);
	return { ...selection, approval: { record, reject } };
}
