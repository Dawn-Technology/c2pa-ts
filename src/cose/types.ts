import { X509Certificate } from '@peculiar/x509';
import * as pkijs from 'pkijs';
import type { ValidationOptions } from '../manifest';

export interface TstContainer {
    tstTokens: {
        val: Uint8Array;
    }[];
}

export interface HeaderBucket {
    [key: string]: unknown;
    '1'?: number; // alg
    '33'?: Uint8Array[] | Uint8Array; // x5chain
    x5chain?: Uint8Array[] | Uint8Array; // legacy named x5chain
    sigTst?: TstContainer;
    sigTst2?: TstContainer;
    rVals?: {
        ocspVals?: Uint8Array[];
    };
}

export type ProtectedBucket = HeaderBucket;

export type UnprotectedBucket = HeaderBucket & {
    pad?: Uint8Array;
};

export type CoseSignature = [
    Uint8Array, // Protected bucket (CBOR encoded)
    UnprotectedBucket,
    Uint8Array | null, // External AAD
    Uint8Array, // Signature
];

export enum AdditionalEKU {
    any = '2.5.29.37.0',
    documentSigning = '1.3.6.1.5.5.7.3.36',
}

export enum TimestampVersion {
    V1 = 1,
    V2 = 2,
}

export interface TimestampToken {
    version: TimestampVersion;
    status?: pkijs.PKIStatusInfo;
    response: pkijs.ContentInfo;
}

export type TrustListImportType = string | Uint8Array | X509Certificate;

/** Options for fetching an OCSP response to staple at signing time. */
export type OcspStaplingOptions = Omit<NonNullable<ValidationOptions['ocsp']>, 'checkOnline'>;

export interface OcspEvaluationInput {
    /** Attested time from the time-stamp, or the current time when the manifest has no valid time-stamp */
    attestedTime: Date;
    /** True when `attestedTime` is backed by a validated time-stamp */
    hasTimestamp: boolean;
    /** Time at which a response must be fresh, independent of `attestedTime`. Defaults to the time of evaluation, after any online request. */
    validationTime?: Date;
    /** DER encoded OCSP responses from the rVals header */
    stapledResponses: Uint8Array[];
}

export type CertStatus =
    { state: 'good' } | { state: 'unknown' } | { state: 'revoked'; revocationTime?: Date; reason?: number };

/** CRLReason removeFromCRL (RFC 5280 section 5.3.1) */
export const REASON_REMOVE_FROM_CRL = 8;
