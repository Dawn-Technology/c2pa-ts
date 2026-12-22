import { X509Certificate } from '@peculiar/x509';

/** Default timeout for an online OCSP request in milliseconds. */
export const DEFAULT_OCSP_TIMEOUT_MS = 5000;

/** Default maximum age after producedAt of an OCSP response without nextUpdate. Based on c2pa-rs (24 hours). */
export const DEFAULT_OCSP_MAX_AGE_MS = 24 * 60 * 60 * 1000;

/**
 * Default tolerance for clock differences between this validator and an OCSP responder, in milliseconds (5 minutes).
 * c2pa-rs applies none (it requires `now >= thisUpdate` strictly, sdk/src/crypto/ocsp/mod.rs), so a response from a
 * responder whose clock runs slightly ahead is rejected there. The tolerance is applied to the online freshness window only.
 */
export const DEFAULT_OCSP_CLOCK_SKEW_MS = 5 * 60 * 1000;

/**
 * Options for signature validation.
 *
 * Trust anchors are resolved independently per option: an option that is not provided falls back to the global
 * (deprecated) `TrustList`. Providing only `trustAnchors` therefore still uses `TrustList.timestampTrustAnchors`
 * for timestamp validation, and vice versa. Pass an empty array to explicitly trust nothing.
 */
export interface ValidationOptions {
    /**
     * Trust anchors (root certificates) to use for chain validation.
     * Accepts PEM strings, DER bytes, or X509Certificate instances.
     * If not provided, defaults to TrustList.trustAnchors for backwards compatibility.
     */
    trustAnchors?: (string | Uint8Array | X509Certificate)[];

    /** Dedicated trust anchors for timestamp authority chains */
    timestampTrustAnchors?: (string | Uint8Array | X509Certificate)[];

    /** Online OCSP revocation checks */
    ocsp?: OcspOptions;
}

/**
 * Options for online OCSP revocation checks.
 */
export interface OcspOptions {
    /** Query the OCSP responder of the signing certificate when no stapled response can be used. Default false. */
    checkOnline?: boolean;

    /** Overrides the AuthorityInfoAccess responder URL. Only http(s) is used and redirects are refused. Private network addresses are not blocked. */
    responderUrl?: string;

    /** Sends an OCSP request and returns the DER encoded response. Defaults to `fetch`. */
    transport?: (url: string, request: Uint8Array, signal: AbortSignal) => Promise<Uint8Array>;

    /** HTTP method of the default transport. GET (RFC 6960 A.1.1) allows caching; long requests fall back to POST. Default POST. */
    method?: 'POST' | 'GET';

    /** Timeout for an online OCSP request in milliseconds. Default 5000. */
    timeoutMs?: number;

    /** Maximum age after producedAt of a response without nextUpdate, in milliseconds. Default 24 hours, as in c2pa-rs. */
    maxAgeMs?: number;

    /** Tolerated clock difference between validator and responder when checking online freshness, in milliseconds. Default 5 minutes. c2pa-rs has no tolerance. */
    clockSkewMs?: number;
}

/**
 * Options for validating CAWG identity assertions.
 */
export interface CawgValidationOptions extends ValidationOptions {
    /** Trust configuration  */
    cawg?: CawgTrustConfiguration;
}

/**
 * Configuration for CAWG trust model
 */
export interface CawgTrustConfiguration {
    /** List of X.509 certificate trust anchors */
    trustAnchors?: (string | Uint8Array | X509Certificate)[];
    /** List of trusted identity claims aggregator DIDs */
    trustedIcaIssuers?: string[];
    /** Current time for validation (defaults to now) */
    validationTime?: Date;
    /** TODO List of accepted Extended Key Usage (EKU) OID values */
    // acceptedEkus: string[];
    /** TODO For each EKU, list of accepted Certificate Policy OID values */
    // acceptedCertificatePolicies: Map<string, string[]>;
}
