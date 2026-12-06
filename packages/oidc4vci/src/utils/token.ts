import type { GenericEndpointContext } from "@better-auth/core";
import type {
	OAuthProviderApi,
	StoreTokenType,
} from "@better-auth/oauth-provider";
import { getOAuthProviderApi } from "@better-auth/oauth-provider";
import { APIError } from "better-auth/api";
import type { Verification } from "better-auth/types";
import { withCredentialStorage } from "../error";

/**
 * The oauth-provider capability surface for this request. Issuer state (offer
 * codes, `c_nonce`, credential identifiers, transaction ids) is keyed by the
 * provider's own token hash so it follows the provider's `storeTokens` policy.
 */
export function getProviderApi(ctx: GenericEndpointContext): OAuthProviderApi {
	const provider = ctx.context.getPlugin("oauth-provider");
	if (!provider) {
		throw new APIError("INTERNAL_SERVER_ERROR", {
			error: "server_error",
			error_description: "oidc4vci requires the oauth-provider plugin",
		});
	}
	return getOAuthProviderApi(ctx, provider.options);
}

export async function hashIssuerToken(
	ctx: GenericEndpointContext,
	token: string,
	type: StoreTokenType,
) {
	return getProviderApi(ctx).hashToken(token, type);
}

// Only the winning consumer may restore its snapshot. Retain the stored
// identifier and deadline without running hooks for a new authorization.
export async function restoreConsumedVerification(
	ctx: GenericEndpointContext,
	verification: Verification,
): Promise<boolean> {
	const { adapter, secondaryStorage, options } = ctx.context;
	const remaining = verification.expiresAt.getTime() - Date.now();
	if (remaining <= 0) return false;

	await withCredentialStorage(async () => {
		if (secondaryStorage && !options.verification?.storeInDatabase) {
			await secondaryStorage.set(
				`verification:${verification.identifier}`,
				JSON.stringify(verification),
				Math.ceil(remaining / 1000),
			);
		} else {
			const restored = await adapter.create({
				model: "verification",
				data: verification,
				forceAllowId: true,
			});
			if (!restored) throw new Error("could not restore the verification");
		}
	});
	return true;
}
