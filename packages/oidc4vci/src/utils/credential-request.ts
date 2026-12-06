import type { GenericEndpointContext } from "@better-auth/core";
import { parseAccessTokenAuthorization } from "@better-auth/core/oauth2";
import { AUTHORIZATION_CODE_GRANT_CLAIM } from "@better-auth/oauth-provider/internal";
import * as z from "zod";
import type { CredentialApprovalValue, IssuanceApproval } from "../approval";
import { findIssuanceApproval, parseApproval } from "../approval";
import {
	DEFAULT_SD_DISCLOSURES,
	PROTECTED_CREDENTIAL_CLAIMS,
	VERIFICATION_TYPES,
} from "../constants";
import {
	throwBearerTokenError,
	throwOidc4vciCredentialError,
	withCredentialStorage,
} from "../error";
import type {
	CredentialConfiguration,
	Oidc4vciOptions,
	RequestedClaim,
} from "../types";
import { resolveRequestedClaims } from "./claims";
import { hashCredentialAccessToken, hashIssuerToken } from "./token";

function rejectCredentialConfiguration(): never {
	throwBearerTokenError({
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

type CredentialAuthorizationDetail = {
	type: "openid_credential";
	credential_configuration_id?: unknown;
	credential_identifiers?: unknown;
	claims?: unknown;
};

const claimSelection = z.array(
	z.object({
		path: z.tuple([z.string().min(1)]),
		mandatory: z.boolean().optional(),
	}),
);

function getCredentialDetails(payload: Record<string, unknown>) {
	return Array.isArray(payload.authorization_details)
		? payload.authorization_details.filter(
				(detail: unknown): detail is CredentialAuthorizationDetail =>
					!!detail &&
					typeof detail === "object" &&
					"type" in detail &&
					detail.type === "openid_credential",
			)
		: [];
}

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

function authorizationCodeSelection(
	cfg: CredentialConfiguration,
	details: CredentialAuthorizationDetail[],
	payload: Record<string, unknown>,
) {
	const defaults = () =>
		resolveRequestedClaims(
			(cfg.sdJwt?.disclosures ?? DEFAULT_SD_DISCLOSURES).map((name) => ({
				path: [name],
			})),
		);
	if (!details.length) {
		const scopes =
			typeof payload.scope === "string" ? payload.scope.split(" ") : [];
		if (!cfg.scope || !scopes.includes(cfg.scope))
			rejectCredentialConfiguration();
		return defaults();
	}

	const matching = details.filter(
		(detail) => detail.credential_configuration_id === cfg.id,
	);
	if (matching.length !== 1) rejectCredentialConfiguration();
	const selection = claimSelection.safeParse(matching[0]?.claims ?? []);
	if (
		!selection.success ||
		selection.data.some(
			({ path, mandatory }) =>
				!mandatory && PROTECTED_CREDENTIAL_CLAIMS.has(path[0]),
		)
	)
		rejectCredentialConfiguration();
	return selection.data.length
		? resolveRequestedClaims(selection.data)
		: defaults();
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
	const details = getCredentialDetails(tokenPayload);
	const grantId = tokenPayload[AUTHORIZATION_CODE_GRANT_CLAIM];
	if (typeof grantId === "string" && grantId) {
		if (request.identifier || !request.configurationId) reject();
		const cfg = requireConfiguration(options, request.configurationId);
		return {
			cfg,
			reference: `authorization_code:${grantId}`,
			requestedClaims: authorizationCodeSelection(cfg, details, tokenPayload),
		};
	}
	const detail = details[0];
	const handles = detail?.credential_identifiers;
	const handle =
		Array.isArray(handles) && handles.length === 1 ? handles[0] : null;
	if (details.length !== 1 || typeof handle !== "string") {
		rejectCredentialConfiguration();
	}
	if (
		detail?.credential_configuration_id !==
		tokenPayload.credential_configuration_id
	) {
		rejectCredentialConfiguration();
	}
	if (!detail || (request.identifier && request.identifier !== handle))
		reject();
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
		rejectCredentialConfiguration();
	}
	if (!Array.isArray(value.requestedClaims)) reject();
	if (
		value.userId !== userId ||
		value.clientId !== clientId ||
		value.credentialConfigurationId !== detail.credential_configuration_id ||
		value.issuerState !== tokenPayload.issuer_state
	)
		rejectCredentialConfiguration();

	if (
		request.configurationId &&
		request.configurationId !== value.credentialConfigurationId
	) {
		requireConfiguration(options, request.configurationId);
		rejectCredentialConfiguration();
	}
	return {
		cfg: requireConfiguration(options, value.credentialConfigurationId),
		reference: `pre_authorized_code:${record.id}`,
		requestedClaims: value.requestedClaims,
		approval: { record, reject },
	};
}
