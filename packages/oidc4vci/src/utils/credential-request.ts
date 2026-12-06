import type { GenericEndpointContext } from "@better-auth/core";
import { parseAccessTokenAuthorization } from "@better-auth/core/oauth2";
import type { CredentialApprovalValue } from "../approval";
import { findIssuanceApproval, parseApproval } from "../approval";
import { VERIFICATION_TYPES } from "../constants";
import { throwBearerTokenError, withCredentialStorage } from "../error";
import { hashCredentialAccessToken, hashIssuerToken } from "./token";

export function rejectCredentialConfiguration(): never {
	throwBearerTokenError({
		status: "FORBIDDEN",
		error: "insufficient_scope",
		errorDescription:
			"access token not authorized for requested credential configuration",
	});
}

function requirePreAuthorizedGrant(): never {
	throwBearerTokenError({
		status: "FORBIDDEN",
		error: "insufficient_scope",
		errorDescription:
			"credential issuance requires a pre-authorized code grant",
	});
}

/** Uses the provider's protected authorization details to locate the grant. */
export async function requireCredentialApproval(
	ctx: GenericEndpointContext,
	tokenPayload: Record<string, unknown>,
	userId: string,
	clientId: string | undefined,
	reject: () => never,
) {
	const details = Array.isArray(tokenPayload.authorization_details)
		? tokenPayload.authorization_details.filter(
				(detail) => detail?.type === "openid_credential",
			)
		: [];
	const detail = details[0];
	const handles = detail?.credential_identifiers;
	const handle =
		Array.isArray(handles) && handles.length === 1 ? handles[0] : null;
	if (details.length !== 1 || typeof handle !== "string") {
		requirePreAuthorizedGrant();
	}
	if (
		detail.credential_configuration_id !==
		tokenPayload.credential_configuration_id
	) {
		rejectCredentialConfiguration();
	}
	const identifier = await hashIssuerToken(
		ctx,
		handle,
		"credential_identifier",
	);
	const record = await withCredentialStorage(() =>
		findIssuanceApproval(ctx.context.adapter, identifier),
	);
	const value = parseApproval<CredentialApprovalValue>(record);
	if (!record || value?.type !== VERIFICATION_TYPES.CREDENTIAL_IDENTIFIER)
		reject();
	const authorization = parseAccessTokenAuthorization(
		ctx.headers?.get("authorization"),
	);
	if (
		!authorization ||
		value.tokenHash !== (await hashCredentialAccessToken(authorization.token))
	) {
		requirePreAuthorizedGrant();
	}
	if (!Array.isArray(value.requestedClaims)) reject();
	if (
		value.userId !== userId ||
		value.clientId !== clientId ||
		value.credentialConfigurationId !== detail.credential_configuration_id ||
		value.issuerState !== tokenPayload.issuer_state
	)
		rejectCredentialConfiguration();

	return { record, value, handle, reject };
}
