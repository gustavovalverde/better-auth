import type { GenericEndpointContext } from "@better-auth/core";
import type {
	OAuthAuthorizationDetail,
	OAuthProviderExtension,
} from "@better-auth/oauth-provider";
import { APIError, createAuthMiddleware, isAPIError } from "better-auth/api";
import { symmetricDecrypt, symmetricEncrypt } from "better-auth/crypto";
import { invalidDetails } from "./authorization-details";
import {
	credentialDetails,
	finishCredentialAuthorization,
	includesCredentialAudience,
	readGrantSelection,
	readPendingCredentialSelection,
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

function unexpectedTokenResponse(): never {
	throw new APIError("INTERNAL_SERVER_ERROR", {
		error: "server_error",
		error_description: "could not process the token response",
	});
}

async function normalizeTokenResponse(returned: unknown) {
	const response = returned instanceof Response ? returned : undefined;
	if (
		response &&
		!/^application\/(?:[\w.+-]+\+)?json(?:\s*;|$)/i.test(
			response.headers.get("content-type") ?? "",
		)
	)
		return unexpectedTokenResponse();

	let body: unknown = returned;
	try {
		if (response) body = await response.clone().json();
		else if (typeof returned === "string") body = JSON.parse(returned);
	} catch {
		return unexpectedTokenResponse();
	}
	if (
		!body ||
		typeof body !== "object" ||
		![Object.prototype, null].includes(Object.getPrototypeOf(body))
	)
		return unexpectedTokenResponse();
	return { body: body as Record<string, unknown>, response };
}

function separateCarrier(body: Record<string, unknown>) {
	const { [CARRIER]: carrier, ...publicBody } = body;
	try {
		JSON.stringify(publicBody, (key, value: unknown) => {
			if (key === CARRIER) throw new Error();
			return value;
		});
	} catch {
		return unexpectedTokenResponse();
	}
	return { carrier, publicBody };
}

async function readRefreshDetails(
	ctx: GenericEndpointContext,
	accessToken: string,
	carrier: unknown,
) {
	try {
		if (typeof carrier !== "string") throw new Error();
		const data: unknown = JSON.parse(
			await symmetricDecrypt({ key: ctx.context.secret, data: carrier }),
		);
		const payload = await getProviderApi(ctx).validateAccessToken(accessToken);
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
		return data.details;
	} catch {
		throw new APIError("BAD_REQUEST", {
			error: "invalid_grant",
			error_description:
				"could not verify refreshed credential authorization details",
		});
	}
}

async function rejectRefreshDetailsForCredentialGrant(
	ctx: GenericEndpointContext,
	accessToken: string,
) {
	const { active, grant_id, sub, client_id } =
		await getProviderApi(ctx).validateAccessToken(accessToken);
	if (
		active === true &&
		typeof grant_id === "string" &&
		typeof sub === "string" &&
		typeof client_id === "string" &&
		(await readGrantSelection(ctx, {
			grantId: grant_id,
			userId: sub,
			clientId: client_id,
		}))
	)
		invalidDetails(
			"refresh uses the credential selection approved at code redemption",
		);
}

export function finishCredentialTokenResponse(options: Oidc4vciOptions) {
	return createAuthMiddleware(async (ctx) => {
		const refreshing = ctx.body?.grant_type === "refresh_token";
		const pending = await readPendingCredentialSelection();
		if (!refreshing && !pending) return;

		const returned: unknown = ctx.context.returned;
		if (isAPIError(returned)) {
			if (refreshing && returned.body)
				returned.body = separateCarrier(returned.body).publicBody;
			return;
		}
		if (!refreshing && returned instanceof Response && !returned.ok) return;

		const { body, response } = await normalizeTokenResponse(returned);
		const { carrier, publicBody } = separateCarrier(body);
		const hasCarrier = Object.hasOwn(body, CARRIER);
		let details: OAuthAuthorizationDetail[] | undefined;
		if ((!response || response.ok) && !("error" in publicBody)) {
			const accessToken = publicBody.access_token;
			if (typeof accessToken !== "string" || !accessToken.trim()) {
				if (pending || hasCarrier) unexpectedTokenResponse();
			} else if (pending) {
				details = await finishCredentialAuthorization(
					ctx,
					options,
					pending,
					publicBody.scope,
				);
			} else if (refreshing) {
				if (ctx.body.authorization_details !== undefined)
					await rejectRefreshDetailsForCredentialGrant(ctx, accessToken);
				if (hasCarrier)
					details = await readRefreshDetails(ctx, accessToken, carrier);
			}
		}

		if (!hasCarrier && !details?.length) return;
		if (details?.length) publicBody.authorization_details = details;
		if (response) {
			const headers = new Headers(response.headers);
			headers.delete("content-length");
			ctx.context.returned = new Response(JSON.stringify(publicBody), {
				status: response.status,
				statusText: response.statusText,
				headers,
			});
		} else {
			ctx.context.returned = publicBody;
		}
	});
}
