import {
    AuthorityInfoAccessExtension,
    BasicConstraintsExtension,
    ExtendedKeyUsage,
    ExtendedKeyUsageExtension,
    KeyUsageFlags,
    KeyUsagesExtension,
    X509Certificate,
} from '@peculiar/x509';
import * as asn1js from 'asn1js';
import * as pkijs from 'pkijs';
import { CERT_ID_HASH_NAMES, Crypto, OID_OCSP_BASIC, resolveSignatureAlgorithm } from '../crypto';
import {
    DEFAULT_OCSP_CLOCK_SKEW_MS,
    DEFAULT_OCSP_MAX_AGE_MS,
    DEFAULT_OCSP_TIMEOUT_MS,
    OcspOptions,
    ValidationStatusCode,
} from '../manifest';
import { BinaryHelper, CertificateHelper } from '../util';
import { REASON_REMOVE_FROM_CRL } from './types';
import type { CertStatus, OcspEvaluationInput, OcspStaplingOptions } from './types';

/** RFC 6960 A.1.1: a GET request is only allowed when the complete encoded request stays below this size */
const MAX_GET_REQUEST_LENGTH = 255;

/** Upper bound for an OCSP response body; larger bodies are rejected while streaming */
const MAX_OCSP_RESPONSE_BYTES = 1024 * 1024;

/** Certificate extensions this implementation processes: KeyUsage, BasicConstraints and ExtendedKeyUsage */
const UNDERSTOOD_CERT_EXTENSIONS = new Set(['2.5.29.15', '2.5.29.19', '2.5.29.37']);

/** OCSP revocation checks (C2PA 15.9) and response stapling (C2PA 10.3.2.6) for one certificate. */
export class Ocsp {
    constructor(
        private readonly certificate: X509Certificate,
        private readonly issuer: X509Certificate,
        private readonly ocspOptions: OcspOptions,
    ) {}

    /**
     * Determines the revocation status of the signing certificate: C2PA 15.9 entry point, 15.9.1 for stapled and 15.9.2 for online responses.
     * @returns The status code to report, or `undefined` when the certificate has no revocation information
     */
    async evaluateRevocationStatus(input: OcspEvaluationInput): Promise<ValidationStatusCode | undefined> {
        if (input.hasTimestamp && input.stapledResponses.length) {
            let good = false;
            for (const response of input.stapledResponses) {
                if (await this.isRevokedAtSigning(response, input.attestedTime)) {
                    return ValidationStatusCode.SigningCredentialOCSPRevoked;
                }
                if (
                    (await this.evaluateResponse(response, input, true)) ===
                    ValidationStatusCode.SigningCredentialNotRevoked
                ) {
                    good = true;
                }
            }
            return good ?
                    ValidationStatusCode.SigningCredentialNotRevoked
                :   ValidationStatusCode.SigningCredentialOCSPRevoked;
        }

        const url = this.ocspOptions?.responderUrl ?? this.getOcspUrl();
        if (!url) return undefined;
        if (!this.ocspOptions?.checkOnline) return ValidationStatusCode.SigningCredentialOCSPSkipped;

        let response: Uint8Array;
        try {
            const request = await this.createOcspRequest();
            const transport = this.ocspOptions?.transport ?? Ocsp.defaultTransport(this.ocspOptions?.method);
            const signal = AbortSignal.timeout(this.ocspOptions?.timeoutMs ?? DEFAULT_OCSP_TIMEOUT_MS);
            response = await transport(url, request, signal);
        } catch {
            return ValidationStatusCode.SigningCredentialOCSPInaccessible;
        }

        const code = await this.evaluateResponse(response, input, false);
        return code ?? ValidationStatusCode.SigningCredentialOCSPInaccessible;
    }

    /**
     * Fetches the OCSP response for a signing certificate to staple per C2PA 10.3.2.6.
     * @throws Error when no responder is available or the response does not report the certificate as good
     */
    async fetchStapledResponse(options: OcspStaplingOptions, attestedTime: Date): Promise<Uint8Array> {
        const url = options.responderUrl ?? this.getOcspUrl();
        if (!url) throw new Error('Signing certificate has no OCSP responder URL');

        const request = await this.createOcspRequest();
        const transport = options.transport ?? Ocsp.defaultTransport(options.method);
        const response = await transport(
            url,
            request,
            AbortSignal.timeout(options.timeoutMs ?? DEFAULT_OCSP_TIMEOUT_MS),
        );

        // The responder answers after attestedTime, so freshness is judged at fetch time, not at attestedTime
        const input: OcspEvaluationInput = {
            attestedTime,
            hasTimestamp: true,
            stapledResponses: [],
        };
        // The response must also pass the stapled rules it is validated with later, so a revocation after signing is rejected
        const online = await this.evaluateResponse(response, input, false);
        const stapledRules = await this.evaluateResponse(response, input, true);
        if (online !== ValidationStatusCode.SigningCredentialNotRevoked || stapledRules !== online) {
            throw new Error('OCSP response does not report the signing certificate as good');
        }
        return response;
    }

    /** Builds the OCSP query of C2PA 15.9.2 per RFC 6960 section 4.1, with SHA-1 CertID as RFC 6960 recommends. */
    async createOcspRequest(): Promise<Uint8Array> {
        const request = new pkijs.OCSPRequest();
        await request.createForCertificate(CertificateHelper.toPkiCertificate(this.certificate), {
            hashAlgorithm: 'SHA-1',
            issuerCertificate: CertificateHelper.toPkiCertificate(this.issuer),
        });
        // toSchema(true) encodes the parsed values; the default (false) returns an unfilled schema.
        return new Uint8Array(request.toSchema(true).toBER());
    }

    /** Reads the responder URL from the AIA extension (C2PA 14.5.2, RFC 5280 section 4.2.2.1). */
    private getOcspUrl(): string | undefined {
        const aia = this.certificate.getExtension(AuthorityInfoAccessExtension);
        return aia?.ocsp.find(name => name.type === 'url')?.value;
    }

    private static defaultTransport(method: 'POST' | 'GET' = 'POST') {
        return method === 'GET' ? Ocsp.getOcspRequest : Ocsp.postOcspRequest;
    }

    /** The responder URL comes from the untrusted certificate AIA, so only http and https targets are allowed. */
    private static httpUrl(url: string): URL {
        const parsed = new URL(url);
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
            throw new Error(`Unsupported OCSP responder scheme: ${parsed.protocol}`);
        }
        return parsed;
    }

    /** Sends the query over HTTP GET (RFC 6960 A.1.1), falling back to POST when the encoded request is too long. */
    private static async getOcspRequest(
        this: void,
        url: string,
        request: Uint8Array,
        signal: AbortSignal,
    ): Promise<Uint8Array> {
        const encoded = encodeURIComponent(BinaryHelper.bytesToBase64(request));
        if (encoded.length >= MAX_GET_REQUEST_LENGTH) return Ocsp.postOcspRequest(url, request, signal);

        // Append to the path only, so a '?' or '#' in the responder URL cannot move the request out of the path
        const target = Ocsp.httpUrl(url);
        target.pathname = `${target.pathname.replace(/\/$/, '')}/${encoded}`;
        const response = await fetch(target, {
            method: 'GET',
            headers: { accept: 'application/ocsp-response' },
            redirect: 'error',
            signal,
        });
        if (!response.ok) throw new Error(`OCSP responder returned HTTP ${response.status}`);
        return Ocsp.readBounded(response);
    }

    /** Reads the body incrementally and cancels the stream as soon as the size limit is exceeded. */
    private static async readBounded(this: void, response: Response): Promise<Uint8Array> {
        const tooLarge = () => new Error(`OCSP response exceeds ${MAX_OCSP_RESPONSE_BYTES} bytes`);
        const declared = Number(response.headers.get('content-length'));
        if (declared > MAX_OCSP_RESPONSE_BYTES) {
            await response.body?.cancel();
            throw tooLarge();
        }
        if (!response.body) return new Uint8Array(0);

        const reader = response.body.getReader();
        const chunks: Uint8Array[] = [];
        let total = 0;
        for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            total += value.length;
            if (total > MAX_OCSP_RESPONSE_BYTES) {
                await reader.cancel();
                throw tooLarge();
            }
            chunks.push(value);
        }
        const result = new Uint8Array(total);
        let offset = 0;
        for (const chunk of chunks) {
            result.set(chunk, offset);
            offset += chunk.length;
        }
        return result;
    }

    /** Sends the query over HTTP POST to the responder (C2PA 15.9.2, RFC 6960 Appendix A.1). */
    private static async postOcspRequest(
        this: void,
        url: string,
        request: Uint8Array,
        signal: AbortSignal,
    ): Promise<Uint8Array> {
        const response = await fetch(Ocsp.httpUrl(url), {
            method: 'POST',
            headers: { 'content-type': 'application/ocsp-request', accept: 'application/ocsp-response' },
            body: BinaryHelper.toArrayBuffer(request),
            redirect: 'error',
            signal,
        });
        if (!response.ok) throw new Error(`OCSP responder returned HTTP ${response.status}`);
        return Ocsp.readBounded(response);
    }

    /**
     * Evaluates one DER encoded response per C2PA 15.9.1 and 15.9.2, using RFC 6960 section 3.
     * @returns The status code, or `undefined` when the response is not accepted or does not cover the certificate
     */
    private async evaluateResponse(
        der: Uint8Array,
        input: OcspEvaluationInput,
        stapled: boolean,
    ): Promise<ValidationStatusCode | undefined> {
        try {
            const basic = Ocsp.parseBasicResponse(der);
            if (!basic) return undefined;
            if (!(await this.verifyResponder(basic))) return undefined;

            const single = await this.findSingleResponse(basic);
            if (!single) return undefined;
            if (Ocsp.hasCriticalExtensions(basic, single)) return undefined;

            const maxAgeMs: number = this.ocspOptions?.maxAgeMs ?? DEFAULT_OCSP_MAX_AGE_MS;
            const skewMs: number = this.ocspOptions?.clockSkewMs ?? DEFAULT_OCSP_CLOCK_SKEW_MS;
            return Ocsp.decideStatus(single, basic.tbsResponseData.producedAt, input, stapled, maxAgeMs, skewMs);
        } catch {
            return undefined;
        }
    }

    /** A verified staple that revokes the certificate at or before the attested time overrides any good response. */
    private async isRevokedAtSigning(der: Uint8Array, attestedTime: Date): Promise<boolean> {
        try {
            const basic = Ocsp.parseBasicResponse(der);
            if (!basic || !(await this.verifyResponder(basic))) return false;
            const single = await this.findSingleResponse(basic);
            if (!single || Ocsp.hasCriticalExtensions(basic, single)) return false;
            const status = Ocsp.parseCertStatus(single.certStatus as asn1js.BaseBlock);
            return (
                status.state === 'revoked' &&
                status.reason !== REASON_REMOVE_FROM_CRL &&
                status.revocationTime !== undefined &&
                status.revocationTime <= attestedTime
            );
        } catch {
            return false;
        }
    }

    /** This implementation processes no OCSP extensions, so a critical one makes the response unusable (RFC 6960 4.2.1). */
    private static hasCriticalExtensions(basic: pkijs.BasicOCSPResponse, single: pkijs.SingleResponse): boolean {
        const extensions = [...(basic.tbsResponseData.responseExtensions ?? []), ...(single.singleExtensions ?? [])];
        return extensions.some(extension => extension.critical);
    }

    /** Decodes the response and its BasicOCSPResponse per RFC 6960 section 3 and 4.2.1, required by C2PA 15.9.1. */
    private static parseBasicResponse(der: Uint8Array): pkijs.BasicOCSPResponse | undefined {
        try {
            const outer = asn1js.fromBER(BinaryHelper.toArrayBuffer(der));
            if (outer.offset === -1) return undefined;

            const response = new pkijs.OCSPResponse({ schema: outer.result });
            // responseStatus 0 is successful
            if (response.responseStatus.valueBlock.valueDec !== 0 || !response.responseBytes) return undefined;
            if (response.responseBytes.responseType !== OID_OCSP_BASIC) return undefined;

            const inner = asn1js.fromBER(
                BinaryHelper.toArrayBuffer(new Uint8Array(response.responseBytes.response.valueBlock.valueHexView)),
            );
            if (inner.offset === -1) return undefined;
            return new pkijs.BasicOCSPResponse({ schema: inner.result });
        } catch {
            return undefined;
        }
    }

    /** Accepts the response when signed by the issuer or by a delegated responder certificate with only the OCSP signing EKU. Authorized responder per C2PA 15.9.1 and RFC 6960 section 4.2.2.2. */
    private async verifyResponder(basic: pkijs.BasicOCSPResponse): Promise<boolean> {
        const { producedAt } = basic.tbsResponseData;
        const responderID: unknown = basic.tbsResponseData.responderID;
        const delegated = (basic.certs ?? []).map(cert => new X509Certificate(cert.toSchema().toBER()));
        const candidates = [this.issuer];
        for (const cert of delegated) {
            if (await Ocsp.isDelegatedResponder(cert, this.issuer, producedAt)) candidates.push(cert);
        }

        for (const signer of candidates) {
            if (!Ocsp.hasAcceptableKey(signer)) continue;
            if (!(await Ocsp.matchesResponderId(responderID, signer))) continue;
            if (await Ocsp.verifyResponseSignature(basic, signer)) return true;
        }
        return false;
    }

    /** Checks a delegated responder certificate per C2PA 15.9.1 and RFC 6960 section 4.2.2.2. */
    private static async isDelegatedResponder(
        cert: X509Certificate,
        issuer: X509Certificate,
        producedAt: Date,
    ): Promise<boolean> {
        // RFC 5280 4.2: a certificate with an unrecognised critical extension must be rejected
        if (cert.extensions.some(extension => extension.critical && !UNDERSTOOD_CERT_EXTENSIONS.has(extension.type))) {
            return false;
        }
        const eku = cert.getExtension(ExtendedKeyUsageExtension);
        if (eku?.usages.length !== 1 || eku.usages[0] !== ExtendedKeyUsage.ocspSigning) return false;
        if (cert.getExtension(BasicConstraintsExtension)?.ca) return false;
        // The responder signs the response, so its KeyUsage must allow digitalSignature (RFC 6960 4.2.2.2)
        const keyUsages = cert.getExtension(KeyUsagesExtension);
        if (
            !keyUsages ||
            !(keyUsages.usages & KeyUsageFlags.digitalSignature) ||
            keyUsages.usages & KeyUsageFlags.keyCertSign
        ) {
            return false;
        }
        if (producedAt < cert.notBefore || producedAt > cert.notAfter) return false;
        const responderIssuer = CertificateHelper.toPkiCertificate(cert).issuer;
        const issuerSubject = CertificateHelper.toPkiCertificate(issuer).subject;
        if (!responderIssuer.isEqual(issuerSubject)) return false;
        return cert.verify({ publicKey: issuer.publicKey, signatureOnly: true });
    }

    /** Matches the ResponderID to the signer per C2PA 15.9.1: byName is the subject, byKey the SHA-1 of the public key (RFC 6960 section 4.2.1). */
    private static async matchesResponderId(responderID: unknown, signer: X509Certificate): Promise<boolean> {
        const pkiSigner = CertificateHelper.toPkiCertificate(signer);
        if (responderID instanceof pkijs.RelativeDistinguishedNames) {
            return pkiSigner.subject.isEqual(responderID);
        }
        if (responderID instanceof asn1js.OctetString) {
            const keyBytes = new Uint8Array(pkiSigner.subjectPublicKeyInfo.subjectPublicKey.valueBlock.valueHexView);
            const keyHash = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-1', keyBytes));
            return CertificateHelper.octetsEqual(responderID, {
                valueBlock: { valueHexView: keyHash },
            } as asn1js.OctetString);
        }
        return false;
    }

    /** Verifies the signature over tbsResponseData, required for an accepted response by C2PA 15.9.1 (RFC 6960 section 4.2.1). */
    private static async verifyResponseSignature(
        basic: pkijs.BasicOCSPResponse,
        signer: X509Certificate,
    ): Promise<boolean> {
        try {
            const spki = CertificateHelper.toPkiCertificate(signer).subjectPublicKeyInfo;
            const params: unknown = spki.algorithm.algorithmParams;
            const namedCurveOID: string | undefined =
                params instanceof asn1js.ObjectIdentifier ? params.getValue() : undefined;

            const algorithm = resolveSignatureAlgorithm(
                basic.signatureAlgorithm,
                spki.algorithm.algorithmId,
                namedCurveOID,
                undefined,
                spki.algorithm.algorithmParams,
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

    /** C2PA 14.5.1.1: RSA keys need a modulus of at least 2048 bits. */
    private static hasAcceptableKey(certificate: X509Certificate): boolean {
        const algorithm = certificate.publicKey.algorithm;
        if (algorithm.name !== 'RSASSA-PKCS1-v1_5' && algorithm.name !== 'RSA-PSS') return true;
        return (algorithm as RsaHashedKeyAlgorithm).modulusLength >= 2048;
    }

    /** Finds the SingleResponse for the certificate by CertID, as required by C2PA 15.9.1 (RFC 6960 section 4.1.1). */
    private async findSingleResponse(basic: pkijs.BasicOCSPResponse): Promise<pkijs.SingleResponse | undefined> {
        const pkiCertificate = CertificateHelper.toPkiCertificate(this.certificate);
        const pkiIssuer = CertificateHelper.toPkiCertificate(this.issuer);

        let match: pkijs.SingleResponse | undefined;
        for (const single of basic.tbsResponseData.responses) {
            const hashName = CERT_ID_HASH_NAMES[single.certID.hashAlgorithm.algorithmId];
            if (!hashName) continue;

            const expected = new pkijs.CertID();
            await expected.createForCertificate(pkiCertificate, {
                hashAlgorithm: hashName,
                issuerCertificate: pkiIssuer,
            });
            if (Ocsp.certIdsMatch(expected, single.certID)) {
                if (match) return undefined;
                match = single;
            }
        }
        return match;
    }

    /** Compares the CertID serialNumber and issuer hashes per RFC 6960 section 4.1.1. */
    private static certIdsMatch(expected: pkijs.CertID, actual: pkijs.CertID): boolean {
        return (
            expected.serialNumber.isEqual(actual.serialNumber) &&
            CertificateHelper.octetsEqual(expected.issuerNameHash, actual.issuerNameHash) &&
            CertificateHelper.octetsEqual(expected.issuerKeyHash, actual.issuerKeyHash)
        );
    }

    /** Reads the CertStatus choice (good, revoked, unknown) per RFC 6960 section 4.2.1, used by C2PA 15.9.1 and 15.9.2. */
    private static parseCertStatus(certStatus: asn1js.BaseBlock): CertStatus {
        switch (certStatus.idBlock.tagNumber) {
            case 0:
                return { state: 'good' };
            case 2:
                return { state: 'unknown' };
            default: {
                const parts = CertificateHelper.childBlocks(certStatus);
                const revocationTime = parts[0] instanceof asn1js.GeneralizedTime ? parts[0].toDate() : undefined;
                const reasonBlock = parts.find(part => part.idBlock.tagClass === 3 && part.idBlock.tagNumber === 0);
                const reasonValue = reasonBlock ? CertificateHelper.childBlocks(reasonBlock)[0] : undefined;
                const reason = reasonValue ? (reasonValue.valueBlock as { valueDec?: number }).valueDec : undefined;
                return { state: 'revoked', revocationTime, reason };
            }
        }
    }

    /**
     * Applies the status rules of C2PA 15.9.1 (stapled) and 15.9.2 (online).
     * Responses that do not establish a status are rejected as revoked, per the specification.
     */
    private static decideStatus(
        single: pkijs.SingleResponse,
        producedAt: Date,
        input: OcspEvaluationInput,
        stapled: boolean,
        maxAgeMs: number,
        skewMs: number,
    ): ValidationStatusCode {
        const status = Ocsp.parseCertStatus(single.certStatus as asn1js.BaseBlock);
        const removedFromCrl = status.state === 'revoked' && status.reason === REASON_REMOVE_FROM_CRL;
        const { attestedTime } = input;

        if (stapled) {
            const insideInterval =
                attestedTime >= single.thisUpdate && attestedTime < (single.nextUpdate ?? producedAt);
            const established =
                (status.state === 'good' || removedFromCrl) && (attestedTime < single.thisUpdate || insideInterval);
            return established ?
                    ValidationStatusCode.SigningCredentialNotRevoked
                :   ValidationStatusCode.SigningCredentialOCSPRevoked;
        }

        if (status.state === 'unknown') return ValidationStatusCode.SigningCredentialOCSPUnknown;

        // Freshness is judged at validation time with a clock-skew tolerance; attestedTime only orders the revocation
        // against the signing time. Unlike c2pa-rs, which compares strictly, a thisUpdate slightly ahead is tolerated.
        // Read after any transport call, so a thisUpdate produced while the request was in flight is not too new
        const validationTime = input.validationTime ?? new Date();
        const upperBound = (single.nextUpdate ?? new Date(producedAt.getTime() + maxAgeMs)).getTime() + skewMs;
        const fresh =
            validationTime.getTime() >= single.thisUpdate.getTime() - skewMs && validationTime.getTime() < upperBound;
        if (status.state === 'good' || removedFromCrl) {
            return fresh ?
                    ValidationStatusCode.SigningCredentialNotRevoked
                :   ValidationStatusCode.SigningCredentialOCSPRevoked;
        }

        const revokedAfterSigning =
            input.hasTimestamp && fresh && status.revocationTime !== undefined && status.revocationTime > attestedTime;
        return revokedAfterSigning ?
                ValidationStatusCode.SigningCredentialNotRevoked
            :   ValidationStatusCode.SigningCredentialOCSPRevoked;
    }
}
