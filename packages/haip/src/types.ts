import type { HaipVerifierOptions } from "./vp-request";
import type { WalletAttestationOptions } from "./wallet-attestation";

export type Awaitable<T> = T | Promise<T>;

export type HaipOptions = {
	/**
	 * JWS algorithms accepted for DPoP proofs at the oidc4vci credential
	 * endpoints when the issuer has not set its own signing algorithms.
	 *
	 * @default ["ES256"]
	 */
	dpopSigningAlgorithms?: string[];
	/**
	 * VP request object lifetime in seconds.
	 *
	 * @default 300
	 */
	vpRequestExpiresInSeconds?: number;
	/**
	 * Attestation-Based Client Authentication (`attest_jwt_client_auth`).
	 * Registered only when configured; `trustedIssuers` is required.
	 */
	walletAttestation?: WalletAttestationOptions;
	/**
	 * Verifier identity for signed OpenID4VP request objects (HAIP §5.1).
	 * Required to create VP requests.
	 */
	verifier?: HaipVerifierOptions;
};
