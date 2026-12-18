import { id_RSASSA_PSS, RsaSaPssParams } from '@peculiar/asn1-rsa';
import { AsnConvert } from '@peculiar/asn1-schema';
import {
    AuthorityInfoAccessExtension,
    BasicConstraintsExtension,
    ExtendedKeyUsage,
    ExtendedKeyUsageExtension,
    X509Certificate,
} from '@peculiar/x509';
import * as asn1js from 'asn1js';
import * as pkijs from 'pkijs';
import { Crypto } from '../crypto';
import type { HashAlgorithm, SigningAlgorithm } from '../crypto/types';
import { ValidationOptions, ValidationStatusCode } from '../manifest';
import { BinaryHelper } from '../util';

/** CRLReason removeFromCRL (RFC 5280 section 5.3.1) */
const REASON_REMOVE_FROM_CRL = 8;
const DEFAULT_OCSP_TIMEOUT_MS = 5000;

const CERT_ID_HASH_NAMES: Record<string, string> = {
    '1.3.14.3.2.26': 'SHA-1',
    '2.16.840.1.101.3.4.2.1': 'SHA-256',
    '2.16.840.1.101.3.4.2.2': 'SHA-384',
    '2.16.840.1.101.3.4.2.3': 'SHA-512',
};

const SIGNATURE_HASH_ALGORITHMS: Record<string, HashAlgorithm> = {
    '1.2.840.113549.1.1.11': 'SHA-256',
    '1.2.840.113549.1.1.12': 'SHA-384',
    '1.2.840.113549.1.1.13': 'SHA-512',
    '1.2.840.10045.4.3.2': 'SHA-256',
    '1.2.840.10045.4.3.3': 'SHA-384',
    '1.2.840.10045.4.3.4': 'SHA-512',
};

const ACCESS_METHOD_OCSP = '1.3.6.1.5.5.7.48.1';

/** Options for fetching an OCSP response to staple at signing time. */
export type OcspStaplingOptions = Omit<NonNullable<ValidationOptions['ocsp']>, 'checkOnline'>;

export interface OcspEvaluationInput {
    certificate: X509Certificate;
    issuer: X509Certificate;
    /** Attested time from the time-stamp, or the current time when the manifest has no valid time-stamp */
    attestedTime: Date;
    /** True when `attestedTime` is backed by a validated time-stamp */
    hasTimestamp: boolean;
    options: ValidationOptions;
    /** DER encoded OCSP responses from the rVals header */
    stapledResponses: Uint8Array[];
}

/**
 * Determines the revocation status of the signing certificate: C2PA 15.9 entry point, 15.9.1 for stapled and 15.9.2 for online responses.
 * @returns The status code to report, or `undefined` when the certificate has no revocation information
 */
export async function evaluateRevocationStatus(input: OcspEvaluationInput): Promise<ValidationStatusCode | undefined> {
    if (input.hasTimestamp && input.stapledResponses.length) {
        for (const response of input.stapledResponses) {
            const code = await evaluateResponse(response, input, true);
            if (code) return code;
        }
        return ValidationStatusCode.SigningCredentialOCSPRevoked;
    }

    const url = input.options.ocsp?.responderUrl ?? getOcspUrl(input.certificate);
    if (!url) return undefined;
    if (!input.options.ocsp?.checkOnline) return ValidationStatusCode.SigningCredentialOCSPSkipped;

    let response: Uint8Array;
    try {
        const request = await createOcspRequest(input.certificate, input.issuer);
        const transport = input.options.ocsp?.transport ?? defaultTransport(input.options.ocsp?.method);
        const signal = AbortSignal.timeout(input.options.ocsp?.timeoutMs ?? DEFAULT_OCSP_TIMEOUT_MS);
        response = await transport(url, request, signal);
    } catch {
        return ValidationStatusCode.SigningCredentialOCSPInaccessible;
    }

    return (await evaluateResponse(response, input, false)) ?? ValidationStatusCode.SigningCredentialOCSPInaccessible;
}

/**
 * Fetches the OCSP response for a signing certificate to staple per C2PA 10.3.2.6.
 * @throws Error when no responder is available or the response does not report the certificate as good
 */
export async function fetchStapledResponse(
    certificate: X509Certificate,
    issuer: X509Certificate,
    options: OcspStaplingOptions,
): Promise<Uint8Array> {
    const url = options.responderUrl ?? getOcspUrl(certificate);
    if (!url) throw new Error('Signing certificate has no OCSP responder URL');

    const request = await createOcspRequest(certificate, issuer);
    const transport = options.transport ?? defaultTransport(options.method);
    const response = await transport(url, request, AbortSignal.timeout(options.timeoutMs ?? DEFAULT_OCSP_TIMEOUT_MS));

    const input: OcspEvaluationInput = {
        certificate,
        issuer,
        attestedTime: new Date(),
        hasTimestamp: false,
        options: {},
        stapledResponses: [],
    };
    if ((await evaluateResponse(response, input, false)) !== ValidationStatusCode.SigningCredentialNotRevoked) {
        throw new Error('OCSP response does not report the signing certificate as good');
    }
    return response;
}

/** Builds the OCSP query of C2PA 15.9.2 per RFC 6960 section 4.1, with SHA-1 CertID as RFC 6960 recommends. */
export async function createOcspRequest(certificate: X509Certificate, issuer: X509Certificate): Promise<Uint8Array> {
    const request = new pkijs.OCSPRequest();
    await request.createForCertificate(toPkiCertificate(certificate), {
        hashAlgorithm: 'SHA-1',
        issuerCertificate: toPkiCertificate(issuer),
    });
    // toSchema(true) encodes the parsed values; the default (false) returns an unfilled schema.
    return new Uint8Array(request.toSchema(true).toBER());
}

/** Reads the responder URL from the AIA extension (C2PA 14.5.2, RFC 5280 section 4.2.2.1). */
function getOcspUrl(certificate: X509Certificate): string | undefined {
    const aia = certificate.getExtension(AuthorityInfoAccessExtension);
    return aia?.ocsp.find(name => name.type === 'url')?.value;
}

/** RFC 6960 A.1.1: a GET request is only allowed when the complete encoded request stays below this size */
const MAX_GET_REQUEST_LENGTH = 255;

function defaultTransport(method: 'POST' | 'GET' = 'POST') {
    return method === 'GET' ? getOcspRequest : postOcspRequest;
}

/** Sends the query over HTTP GET (RFC 6960 A.1.1), falling back to POST when the encoded request is too long. */
async function getOcspRequest(url: string, request: Uint8Array, signal: AbortSignal): Promise<Uint8Array> {
    const encoded = encodeURIComponent(Buffer.from(request).toString('base64'));
    if (encoded.length >= MAX_GET_REQUEST_LENGTH) return postOcspRequest(url, request, signal);

    const response = await fetch(`${url.replace(/\/$/, '')}/${encoded}`, {
        method: 'GET',
        headers: { accept: 'application/ocsp-response' },
        signal,
    });
    if (!response.ok) throw new Error(`OCSP responder returned HTTP ${response.status}`);
    return new Uint8Array(await response.arrayBuffer());
}

/** Sends the query over HTTP POST to the responder (C2PA 15.9.2, RFC 6960 Appendix A.1). */
async function postOcspRequest(url: string, request: Uint8Array, signal: AbortSignal): Promise<Uint8Array> {
    const response = await fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/ocsp-request', accept: 'application/ocsp-response' },
        body: toArrayBuffer(request),
        signal,
    });
    if (!response.ok) throw new Error(`OCSP responder returned HTTP ${response.status}`);
    return new Uint8Array(await response.arrayBuffer());
}

/**
 * Evaluates one DER encoded response per C2PA 15.9.1 and 15.9.2, using RFC 6960 section 3.
 * @returns The status code, or `undefined` when the response is not accepted or does not cover the certificate
 */
async function evaluateResponse(
    der: Uint8Array,
    input: OcspEvaluationInput,
    stapled: boolean,
): Promise<ValidationStatusCode | undefined> {
    const basic = parseBasicResponse(der);
    if (!basic) return undefined;
    if (!(await verifyResponder(basic, input.issuer))) return undefined;

    const single = await findSingleResponse(basic, input.certificate, input.issuer);
    if (!single) return undefined;

    return decideStatus(single, basic.tbsResponseData.producedAt, input, stapled);
}

/** Decodes the response and its BasicOCSPResponse per RFC 6960 section 3 and 4.2.1, required by C2PA 15.9.1. */
function parseBasicResponse(der: Uint8Array): pkijs.BasicOCSPResponse | undefined {
    try {
        const outer = asn1js.fromBER(toArrayBuffer(der));
        if (outer.offset === -1) return undefined;

        const response = new pkijs.OCSPResponse({ schema: outer.result });
        // responseStatus 0 is successful
        if (response.responseStatus.valueBlock.valueDec !== 0 || !response.responseBytes) return undefined;
        if (response.responseBytes.responseType !== ACCESS_METHOD_OCSP + '.1') return undefined;

        const inner = asn1js.fromBER(
            toArrayBuffer(new Uint8Array(response.responseBytes.response.valueBlock.valueHexView)),
        );
        if (inner.offset === -1) return undefined;
        return new pkijs.BasicOCSPResponse({ schema: inner.result });
    } catch {
        return undefined;
    }
}

/** Accepts the response when signed by the issuer or by a delegated responder certificate with only the OCSP signing EKU. Authorized responder per C2PA 15.9.1 and RFC 6960 section 4.2.2.2. */
async function verifyResponder(basic: pkijs.BasicOCSPResponse, issuer: X509Certificate): Promise<boolean> {
    const { producedAt } = basic.tbsResponseData;
    const responderID: unknown = basic.tbsResponseData.responderID;
    const delegated = (basic.certs ?? []).map(cert => new X509Certificate(cert.toSchema().toBER()));
    const candidates = [issuer];
    for (const cert of delegated) {
        if (await isDelegatedResponder(cert, issuer, producedAt)) candidates.push(cert);
    }

    for (const signer of candidates) {
        if (!hasAcceptableKey(signer)) continue;
        if (!(await matchesResponderId(responderID, signer))) continue;
        if (await verifyResponseSignature(basic, signer)) return true;
    }
    return false;
}

/** Checks a delegated responder certificate per C2PA 15.9.1 and RFC 6960 section 4.2.2.2. */
async function isDelegatedResponder(
    cert: X509Certificate,
    issuer: X509Certificate,
    producedAt: Date,
): Promise<boolean> {
    const eku = cert.getExtension(ExtendedKeyUsageExtension);
    if (eku?.usages.length !== 1 || eku.usages[0] !== ExtendedKeyUsage.ocspSigning) return false;
    if (cert.getExtension(BasicConstraintsExtension)?.ca) return false;
    if (producedAt < cert.notBefore || producedAt > cert.notAfter) return false;
    return cert.verify({ publicKey: issuer.publicKey, signatureOnly: true });
}

/** Matches the ResponderID to the signer per C2PA 15.9.1: byName is the subject, byKey the SHA-1 of the public key (RFC 6960 section 4.2.1). */
async function matchesResponderId(responderID: unknown, signer: X509Certificate): Promise<boolean> {
    const pkiSigner = toPkiCertificate(signer);
    if (responderID instanceof pkijs.RelativeDistinguishedNames) {
        const subject = (pkiSigner.subject.toSchema() as asn1js.BaseBlock).toBER();
        return BinaryHelper.bufEqual(
            new Uint8Array((responderID.toSchema() as asn1js.BaseBlock).toBER()),
            new Uint8Array(subject),
        );
    }
    if (responderID instanceof asn1js.OctetString) {
        const keyBytes = new Uint8Array(pkiSigner.subjectPublicKeyInfo.subjectPublicKey.valueBlock.valueHexView);
        const keyHash = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-1', keyBytes));
        return BinaryHelper.bufEqual(octets(responderID), keyHash);
    }
    return false;
}

/** Verifies the signature over tbsResponseData, required for an accepted response by C2PA 15.9.1 (RFC 6960 section 4.2.1). */
async function verifyResponseSignature(basic: pkijs.BasicOCSPResponse, signer: X509Certificate): Promise<boolean> {
    try {
        const spki = toPkiCertificate(signer).subjectPublicKeyInfo;
        const params: unknown = spki.algorithm.algorithmParams;
        const namedCurveOID: string | undefined =
            params instanceof asn1js.ObjectIdentifier ? params.getValue() : undefined;

        const sigOid = basic.signatureAlgorithm.algorithmId;
        const algorithm =
            sigOid === id_RSASSA_PSS ?
                getPssAlgorithm(basic.signatureAlgorithm)
            :   Crypto.getSigningAlgorithmByOID(
                    spki.algorithm.algorithmId,
                    SIGNATURE_HASH_ALGORITHMS[sigOid],
                    namedCurveOID,
                );
        if (!algorithm) return false;

        const tbs = (basic.tbsResponseData.toSchema() as asn1js.BaseBlock).toBER();
        const publicKey = (spki.toSchema() as asn1js.BaseBlock).toBER();
        return await Crypto.verifySignature(
            new Uint8Array(tbs),
            new Uint8Array(basic.signature.valueBlock.valueHexView),
            new Uint8Array(publicKey),
            algorithm,
        );
    } catch {
        return false;
    }
}

/** Maps RSASSA-PSS-params (RFC 4055 section 3.1) to a signing algorithm. Explicit parameters are required. */
function getPssAlgorithm(signatureAlgorithm: pkijs.AlgorithmIdentifier): SigningAlgorithm | undefined {
    if (!signatureAlgorithm.algorithmParams) return undefined;
    const paramsBytes = (signatureAlgorithm.algorithmParams as asn1js.BaseBlock).toBER();
    const params = AsnConvert.parse(new Uint8Array(paramsBytes), RsaSaPssParams);
    const hashName = CERT_ID_HASH_NAMES[params.hashAlgorithm.algorithm];
    // The C2PA certificate profile (14.5.1.1) only allows SHA-256, SHA-384 and SHA-512 for RSASSA-PSS
    if (!hashName || hashName === 'SHA-1') return undefined;
    return { name: 'RSA-PSS', hash: hashName as HashAlgorithm, saltLength: params.saltLength };
}

/** C2PA 14.5.1.1: RSA keys need a modulus of at least 2048 bits. */
function hasAcceptableKey(certificate: X509Certificate): boolean {
    const algorithm = certificate.publicKey.algorithm;
    if (algorithm.name !== 'RSASSA-PKCS1-v1_5' && algorithm.name !== 'RSA-PSS') return true;
    return (algorithm as RsaHashedKeyAlgorithm).modulusLength >= 2048;
}

/** Finds the SingleResponse for the certificate by CertID, as required by C2PA 15.9.1 (RFC 6960 section 4.1.1). */
async function findSingleResponse(
    basic: pkijs.BasicOCSPResponse,
    certificate: X509Certificate,
    issuer: X509Certificate,
): Promise<pkijs.SingleResponse | undefined> {
    const pkiCertificate = toPkiCertificate(certificate);
    const pkiIssuer = toPkiCertificate(issuer);

    for (const single of basic.tbsResponseData.responses) {
        const hashName = CERT_ID_HASH_NAMES[single.certID.hashAlgorithm.algorithmId];
        if (!hashName) continue;

        const expected = new pkijs.CertID();
        await expected.createForCertificate(pkiCertificate, { hashAlgorithm: hashName, issuerCertificate: pkiIssuer });
        if (certIdsMatch(expected, single.certID)) return single;
    }
    return undefined;
}

/** Compares the CertID serialNumber and issuer hashes per RFC 6960 section 4.1.1. */
function certIdsMatch(expected: pkijs.CertID, actual: pkijs.CertID): boolean {
    return (
        expected.serialNumber.isEqual(actual.serialNumber) &&
        BinaryHelper.bufEqual(octets(expected.issuerNameHash), octets(actual.issuerNameHash)) &&
        BinaryHelper.bufEqual(octets(expected.issuerKeyHash), octets(actual.issuerKeyHash))
    );
}

type CertStatus =
    { state: 'good' } | { state: 'unknown' } | { state: 'revoked'; revocationTime?: Date; reason?: number };

/** Reads the CertStatus choice (good, revoked, unknown) per RFC 6960 section 4.2.1, used by C2PA 15.9.1 and 15.9.2. */
function parseCertStatus(certStatus: asn1js.BaseBlock): CertStatus {
    switch (certStatus.idBlock.tagNumber) {
        case 0:
            return { state: 'good' };
        case 2:
            return { state: 'unknown' };
        default: {
            const parts = childBlocks(certStatus);
            const revocationTime = parts[0] instanceof asn1js.GeneralizedTime ? parts[0].toDate() : undefined;
            const reasonBlock = parts.find(part => part.idBlock.tagClass === 3 && part.idBlock.tagNumber === 0);
            const reasonValue = reasonBlock ? childBlocks(reasonBlock)[0] : undefined;
            const reason = reasonValue ? (reasonValue.valueBlock as { valueDec?: number }).valueDec : undefined;
            return { state: 'revoked', revocationTime, reason };
        }
    }
}

/**
 * Applies the status rules of C2PA 15.9.1 (stapled) and 15.9.2 (online).
 * Responses that do not establish a status are rejected as revoked, per the specification.
 */
function decideStatus(
    single: pkijs.SingleResponse,
    producedAt: Date,
    input: OcspEvaluationInput,
    stapled: boolean,
): ValidationStatusCode {
    const status = parseCertStatus(single.certStatus as asn1js.BaseBlock);
    const removedFromCrl = status.state === 'revoked' && status.reason === REASON_REMOVE_FROM_CRL;
    const { attestedTime } = input;
    // Without nextUpdate, online windows are open-ended (RFC 6960 4.2.2); stapled windows end at producedAt (C2PA 15.9.1)
    const upperBound = stapled ? (single.nextUpdate ?? producedAt) : single.nextUpdate;
    const insideInterval = attestedTime > single.thisUpdate && (upperBound === undefined || attestedTime < upperBound);

    if (stapled) {
        const established =
            (status.state === 'good' || removedFromCrl) && (attestedTime < single.thisUpdate || insideInterval);
        return established ?
                ValidationStatusCode.SigningCredentialNotRevoked
            :   ValidationStatusCode.SigningCredentialOCSPRevoked;
    }

    if (status.state === 'unknown') return ValidationStatusCode.SigningCredentialOCSPUnknown;
    if (status.state === 'good' || removedFromCrl) {
        return insideInterval ?
                ValidationStatusCode.SigningCredentialNotRevoked
            :   ValidationStatusCode.SigningCredentialOCSPRevoked;
    }

    const revokedAfterSigning =
        input.hasTimestamp &&
        insideInterval &&
        status.revocationTime !== undefined &&
        status.revocationTime > attestedTime;
    return revokedAfterSigning ?
            ValidationStatusCode.SigningCredentialNotRevoked
        :   ValidationStatusCode.SigningCredentialOCSPRevoked;
}

function toPkiCertificate(certificate: X509Certificate): pkijs.Certificate {
    return pkijs.Certificate.fromBER(certificate.rawData);
}

function childBlocks(block: asn1js.BaseBlock): asn1js.BaseBlock[] {
    return (block.valueBlock as { value?: asn1js.BaseBlock[] }).value ?? [];
}

function octets(block: asn1js.OctetString): Uint8Array {
    return new Uint8Array(block.valueBlock.valueHexView);
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
    return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}
