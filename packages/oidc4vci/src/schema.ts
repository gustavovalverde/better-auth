import type { BetterAuthPluginDBSchema } from "@better-auth/core/db";

export const schema = {
	oidc4vciOffer: {
		modelName: "oidc4vciOffer",
		fields: {
			walletClientId: {
				type: "string",
				required: true,
			},
			userId: {
				type: "string",
				required: true,
				references: {
					model: "user",
					field: "id",
					onDelete: "cascade",
				},
				index: true,
			},
			credentialConfigurationId: {
				type: "string",
				required: true,
			},
			preAuthorizedCodeEncrypted: {
				type: "string",
				required: true,
			},
			txCodeHash: {
				type: "string",
				required: false,
			},
			txCodeInputMode: {
				type: "string",
				required: false,
			},
			txCodeLength: {
				type: "number",
				required: false,
			},
			issuerState: {
				type: "string",
				required: false,
			},
			expiresAt: {
				type: "date",
				required: true,
				index: true,
			},
			createdAt: {
				type: "date",
				required: true,
			},
		},
	},
	oidc4vciApproval: {
		modelName: "oidc4vciApproval",
		fields: {
			identifier: { type: "string", required: true },
			value: { type: "string", required: true },
			expiresAt: { type: "date", required: true, index: true },
			leaseOwner: { type: "string", required: false },
			leaseTakeoverAt: { type: "date", required: false },
		},
		indexes: [{ fields: ["identifier"], unique: true }],
	},
	oidc4vciAuthorizationGrant: {
		fields: {
			providerGrant: { type: "string", required: true },
			userId: {
				type: "string",
				required: true,
				references: { model: "user", field: "id", onDelete: "cascade" },
				index: true,
			},
			clientId: {
				type: "string",
				required: true,
				references: {
					model: "oauthClient",
					field: "clientId",
					onDelete: "cascade",
				},
				index: true,
			},
			expiresAt: { type: "date", required: false, index: true },
			configurations: { type: "string", required: true },
		},
		indexes: [{ fields: ["providerGrant"], unique: true }],
	},
	oidc4vciAuthorizationToken: {
		modelName: "oidc4vciToken",
		fields: {
			tokenHash: { type: "string", required: true },
			clientId: { type: "string", required: true, index: true },
			grantId: {
				type: "string",
				required: true,
				references: {
					model: "oidc4vciAuthorizationGrant",
					field: "id",
					onDelete: "cascade",
				},
				index: true,
			},
			expiresAt: { type: "date", required: true, index: true },
		},
		indexes: [{ fields: ["tokenHash"], unique: true }],
	},
	oidc4vciCredentialSpend: {
		fields: {
			grantReference: { type: "string", required: true },
			credentialConfigurationId: { type: "string", required: true },
		},
		indexes: [
			{ fields: ["grantReference", "credentialConfigurationId"], unique: true },
		],
	},
	oidc4vciCredentialQuota: {
		modelName: "oidc4vciCredentialQuota",
		fields: {
			userId: {
				type: "string",
				required: true,
				references: {
					model: "user",
					field: "id",
					onDelete: "cascade",
				},
			},
			credentialConfigurationId: {
				type: "string",
				required: true,
			},
			revision: {
				type: "string",
				required: true,
			},
		},
		indexes: [
			{ fields: ["userId", "credentialConfigurationId"], unique: true },
		],
	},
	oidc4vciIssuedCredential: {
		modelName: "oidc4vciIssuedCredential",
		fields: {
			userId: {
				type: "string",
				required: true,
				references: {
					model: "user",
					field: "id",
					onDelete: "cascade",
				},
				index: true,
			},
			credentialConfigurationId: {
				type: "string",
				required: true,
			},
			format: {
				type: "string",
				required: true,
			},
			statusListId: {
				type: "string",
				required: true,
			},
			statusListIndex: {
				type: "number",
				required: true,
			},
			status: {
				type: "number",
				required: true,
				defaultValue: 0,
			},
			quotaReservationExpiresAt: {
				type: "date",
				required: false,
				index: true,
			},
			signedNotBefore: {
				type: "date",
				required: false,
			},
			signedExpiresAt: {
				type: "date",
				required: false,
				index: true,
			},
			revokedAt: {
				type: "date",
				required: false,
			},
			createdAt: {
				type: "date",
				required: true,
				index: true,
			},
		},
		// One record per status list entry: a shared index would let revoking
		// one credential revoke another.
		indexes: [{ fields: ["statusListId", "statusListIndex"], unique: true }],
	},
} satisfies BetterAuthPluginDBSchema;
