import type { OAuthProviderExtension } from "@better-auth/oauth-provider";
import { APIError, createAuthMiddleware, isAPIError } from "better-auth/api";
import { symmetricDecrypt, symmetricEncrypt } from "better-auth/crypto";
import { invalidDetails } from "./authorization-details";
import {
	credentialDetails,
	includesCredentialAudience,
	readGrantSelection,
} from "./authorization-grant";
import type { Oidc4vciOptions } from "./types";
import { getProviderApi } from "./utils/token";

const CARRIER = "__better_auth_oidc4vci_details";

// Interim: the provider strips authorization_details on refresh.
export function credentialRefreshResponseFields(
	options: Oidc4vciOptions,
): NonNullable<OAuthProviderExtension["tokenResponseFields"]> {
	return async ({
		ctx,
		grantType,
		grantId,
		client,
		user,
		scopes,
		resources,
	}) => {
		if (
			grantType !== "refresh_token" ||
			!grantId ||
			!user ||
			!includesCredentialAudience(ctx, options, resources)
		)
			return {};
		const selection = await readGrantSelection(ctx, {
			grantId,
			userId: user.id,
			clientId: client.clientId,
		});
		const details =
			selection &&
			credentialDetails(ctx, options, selection.configurations, scopes);
		if (!details) return {};
		return {
			[CARRIER]: await symmetricEncrypt({
				key: ctx.context.secret,
				data: JSON.stringify({ grantId, details }),
			}),
		};
	};
}

export const finishCredentialRefresh = createAuthMiddleware(async (ctx) => {
	const returned: unknown = ctx.context.returned;
	if (isAPIError(returned)) {
		if (returned.body && Object.hasOwn(returned.body, CARRIER)) {
			const { [CARRIER]: _carrier, ...body } = returned.body;
			returned.body = body;
		}
		return;
	}
	const rawResponse = returned instanceof Response ? returned : undefined;
	const response: unknown = rawResponse
		? await rawResponse
				.clone()
				.json()
				.catch(() => undefined)
		: returned;
	if (
		!response ||
		typeof response !== "object" ||
		!Object.hasOwn(response, CARRIER)
	)
		return;
	const { [CARRIER]: carrier, ...publicResponse } = response as Record<
		string,
		unknown
	>;
	if (rawResponse) {
		const headers = new Headers(rawResponse.headers);
		headers.delete("content-length");
		ctx.context.returned = new Response(JSON.stringify(publicResponse), {
			status: rawResponse.status,
			headers,
		});
		return;
	}
	ctx.context.returned = publicResponse;
	if (
		ctx.body?.grant_type !== "refresh_token" ||
		typeof publicResponse.access_token !== "string"
	)
		return;
	if (ctx.body.authorization_details !== undefined)
		invalidDetails(
			"refresh uses the credential selection approved at code redemption",
		);
	try {
		if (typeof carrier !== "string") throw new Error();
		const data: unknown = JSON.parse(
			await symmetricDecrypt({ key: ctx.context.secret, data: carrier }),
		);
		const payload = await getProviderApi(ctx).validateAccessToken(
			publicResponse.access_token,
		);
		if (
			!data ||
			typeof data !== "object" ||
			!("grantId" in data) ||
			typeof payload.grant_id !== "string" ||
			data.grantId !== payload.grant_id ||
			!("details" in data) ||
			!Array.isArray(data.details)
		)
			throw new Error();
		return ctx.json({
			...publicResponse,
			...(data.details.length && { authorization_details: data.details }),
		});
	} catch {
		throw new APIError("BAD_REQUEST", {
			error: "invalid_grant",
			error_description:
				"could not verify refreshed credential authorization details",
		});
	}
});
