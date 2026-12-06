import type {
	OAuthExtensionGrantHandler,
	OAuthProviderApi,
} from "@better-auth/oauth-provider";
import { getOAuthProviderApi } from "@better-auth/oauth-provider";
import { APIError } from "better-auth/api";
import { constantTimeEqual, generateRandomString } from "better-auth/crypto";
import type { CredentialApprovalValue } from "./approval";
import {
	commitIssuanceApprovals,
	createIssuanceApproval,
	findIssuanceApproval,
} from "./approval";
import { narrowCredentialSelection } from "./authorization-details";
import {
	assertReservedGrantClaim,
	bindCredentialAccessToken,
	credentialDetails,
	purgeExpiredCredentialGrants,
	registerCredentialGrant,
	requireGrantClient,
} from "./authorization-grant";
import { readCredentialClock } from "./clock";
import { VERIFICATION_TYPES } from "./constants";
import {
	requireCredentialTransactions,
	withCredentialTransaction,
} from "./quota";
import type { Oidc4vciOptions } from "./types";
import { resolveRequestedClaims } from "./utils/claims";

const PRE_AUTH_GRANT_TYPE =
	"urn:ietf:params:oauth:grant-type:pre-authorized_code";

type ResolvedClient = NonNullable<
	Awaited<ReturnType<OAuthProviderApi["getClient"]>>
>;

type PreAuthorizedCodeValue = {
	type: "pre_authorized_code";
	clientId: string;
	userId: string;
	credentialConfigurationId: string;
	issuerState?: string;
	txCodeHash?: string;
	offerId: string;
	claims: { path: string[]; mandatory?: boolean }[];
	credentialAudience?: string;
};

function invalidGrant(description: string): never {
	throw new APIError("BAD_REQUEST", {
		error: "invalid_grant",
		error_description: description,
	});
}

function parseCodeValue(raw: string): PreAuthorizedCodeValue | null {
	try {
		const value = JSON.parse(raw) as PreAuthorizedCodeValue;
		return value?.type === VERIFICATION_TYPES.PRE_AUTH_CODE &&
			typeof value.offerId === "string" &&
			Array.isArray(value.claims)
			? value
			: null;
	} catch {
		return null;
	}
}

/**
 * Token-endpoint handler for the pre-authorized code grant (OID4VCI 1.0 §6.1).
 *
 * Everything that can refuse the request runs before the one-time code is
 * claimed, so a rejected `tx_code`, client, resource, or DPoP proof leaves the
 * code for a corrected retry. The code is then claimed atomically, so two
 * concurrent redemptions yield exactly one token response. Proof nonces come
 * from the Nonce Endpoint, so the token response carries no `c_nonce`.
 */
export function createPreAuthorizedCodeHandler(
	options: Oidc4vciOptions,
): OAuthExtensionGrantHandler {
	return async ({ ctx, provider, opts, grantType }) => {
		const body = (ctx.body ?? {}) as {
			client_id?: string;
			resource?: string | string[];
			tx_code?: string;
			client_assertion?: string;
			"pre-authorized_code"?: string;
		};
		const preAuthorizedCode = body["pre-authorized_code"];
		if (!preAuthorizedCode) {
			throw new APIError("BAD_REQUEST", {
				error_description: "pre-authorized_code is required",
				error: "invalid_request",
			});
		}

		const identifier = await provider.hashToken(
			preAuthorizedCode,
			"pre_authorized_code",
		);
		const verification = await findIssuanceApproval(
			ctx.context.adapter,
			identifier,
		);
		const value = verification ? parseCodeValue(verification.value) : null;
		if (!verification || !value) {
			invalidGrant("invalid pre-authorized code");
		}
		if (body.client_id && value.clientId !== body.client_id) {
			invalidGrant("pre-authorized code was issued to another client");
		}

		if (Boolean(value.txCodeHash) !== (body.tx_code !== undefined)) {
			throw new APIError("BAD_REQUEST", {
				error: "invalid_request",
				error_description: value.txCodeHash
					? "tx_code required"
					: "tx_code was not requested for this offer",
			});
		}
		if (value.txCodeHash && body.tx_code !== undefined) {
			const txCodeHash = await provider.hashToken(body.tx_code, "tx_code");
			if (!constantTimeEqual(txCodeHash, value.txCodeHash)) {
				invalidGrant("invalid tx_code");
			}
		}

		// The pre-authorized code binds the client. Authenticate the caller when
		// it presents a client credential (public clients pass without a
		// secret); otherwise this is anonymous access (OID4VCI 1.0 §6.1) and the
		// code's own client is used. Anonymous access is open only to a public
		// client: a client issued credentials must authenticate at the token
		// endpoint (RFC 6749 §3.2.1), so its code is no bearer secret.
		const hasClientCredential =
			Boolean(body.client_id) ||
			Boolean(ctx.request?.headers.get("authorization")) ||
			Boolean(body.client_assertion);
		let client: ResolvedClient;
		let proven: Awaited<
			ReturnType<OAuthProviderApi["authenticateClient"]>
		>["confirmation"];
		if (hasClientCredential) {
			const authenticated = await provider.authenticateClient({
				scopes: ["openid"],
				requireCredentials: false,
			});
			client = authenticated.client;
			proven = authenticated.confirmation;
		} else {
			const resolved = await provider.getClient(value.clientId);
			if (!resolved || resolved.disabled) {
				throw new APIError("BAD_REQUEST", {
					error_description: "client_id is required",
					error: "invalid_request",
				});
			}
			if (resolved.tokenEndpointAuthMethod !== "none") {
				throw new APIError("BAD_REQUEST", {
					error_description: "client authentication is required",
					error: "invalid_client",
				});
			}
			// authenticateClient enforces these for an identified client.
			if (!resolved.grantTypes?.includes(PRE_AUTH_GRANT_TYPE)) {
				throw new APIError("BAD_REQUEST", {
					error_description: `client is not authorized to use grant type ${PRE_AUTH_GRANT_TYPE}`,
					error: "unauthorized_client",
				});
			}
			if (resolved.scopes && !resolved.scopes.includes("openid")) {
				throw new APIError("BAD_REQUEST", {
					error: "invalid_scope",
					error_description: "client does not allow scope openid",
				});
			}
			client = resolved;
		}
		if (client.clientId !== value.clientId) {
			invalidGrant("pre-authorized code was issued to another client");
		}

		const user = await ctx.context.internalAdapter.findUserById(value.userId);
		if (!user) {
			throw new APIError("BAD_REQUEST", {
				error_description: "user not found",
				error: "invalid_grant",
			});
		}

		// The token's audience is the credential endpoint the offer was made
		// for. A `resource` parameter may only name that audience: issueTokens
		// does not re-check resources, and the code must not mint user tokens
		// for another protected resource.
		const credentialAudience =
			value.credentialAudience ?? `${ctx.context.baseURL}/oidc4vci/credential`;
		const requestedResources =
			typeof body.resource === "string"
				? [body.resource]
				: (body.resource ?? []);
		if (
			requestedResources.some((resource) => resource !== credentialAudience)
		) {
			throw new APIError("BAD_REQUEST", {
				error: "invalid_target",
				error_description:
					"resource must be the credential endpoint this offer was issued for",
			});
		}
		const resources = [credentialAudience];
		const scopes = ["openid"];

		// A rejected DPoP proof refuses here, before the code is claimed.
		const confirmation = await provider.resolveConfirmation({
			client,
			scopes,
			resources,
			confirmation: proven,
		});

		const credentialIdentifier = generateRandomString(32, "a-z", "A-Z", "0-9");

		const configurations = narrowCredentialSelection(ctx, options, [
			{
				id: value.credentialConfigurationId,
				requestedClaims: resolveRequestedClaims(value.claims),
				credentialIdentifier,
			},
		]);
		const details = credentialDetails(ctx, options, configurations, scopes);
		const approval = {
			type: VERIFICATION_TYPES.CREDENTIAL_IDENTIFIER,
			issuerState: value.issuerState,
		} satisfies CredentialApprovalValue;
		const approvalIdentifier = await provider.hashToken(
			credentialIdentifier,
			"credential_identifier",
		);

		await requireCredentialTransactions(ctx, user.id);
		const codeApproval = {
			record: verification,
			reject: () => invalidGrant("invalid pre-authorized code"),
		};
		const tokens = await withCredentialTransaction(ctx, async (adapter) => {
			const { now } = await readCredentialClock(options, adapter);
			await commitIssuanceApprovals(adapter, [codeApproval], new Date(now));
			const cleared = await adapter.updateMany({
				model: "oidc4vciOffer",
				where: [{ field: "id", value: value.offerId }],
				update: { preAuthorizedCodeEncrypted: "", txCodeHash: null },
			});
			if (cleared !== 1)
				invalidGrant("pre-authorized code has no active offer");
			// The provider writes token records directly through the context adapter.
			const transactionalProvider = getOAuthProviderApi(
				{
					...ctx,
					context: {
						...ctx.context,
						adapter: {
							...adapter,
							transaction: (callback) => callback(adapter),
						},
					},
				},
				opts,
				grantType,
			);
			const tokens = await transactionalProvider.issueTokens({
				client,
				scopes,
				user,
				resources,
				confirmation,
				// beta.12 interprets locations as access-token audiences. OID4VCI
				// uses the issuer URL here and the credential endpoint as the audience.
				authorizationDetails: details.map(
					({ locations: _locations, ...detail }) => detail,
				),
				accessTokenClaims: {
					credential_configuration_id: value.credentialConfigurationId,
					issuer_state: value.issuerState,
				},
			});
			const payload = await transactionalProvider.validateAccessToken(
				tokens.access_token,
				client.clientId,
			);
			assertReservedGrantClaim(payload);
			const expiresAt = new Date(
				(Math.floor(now / 1000) + tokens.expires_in) * 1000,
			);
			const grant = await registerCredentialGrant(
				adapter,
				{
					providerGrant: `pre_authorized_code:${verification.id}`,
					userId: user.id,
					clientId: client.clientId,
					configurations,
				},
				expiresAt,
			);
			await bindCredentialAccessToken(
				adapter,
				grant,
				tokens.access_token,
				expiresAt,
			);
			await purgeExpiredCredentialGrants(adapter, new Date(now));
			await createIssuanceApproval(
				adapter,
				approvalIdentifier,
				approval,
				expiresAt,
			);
			return tokens;
		});
		await requireGrantClient(ctx, client.clientId);
		return { ...tokens, authorization_details: details };
	};
}

export { PRE_AUTH_GRANT_TYPE };
