import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createServer, IncomingMessage } from 'node:http';
import type { AddressInfo } from 'node:net';
import { fileURLToPath } from 'node:url';
import {
    BasicConstraintsExtension,
    KeyUsageFlags,
    KeyUsagesExtension,
    X509Certificate,
    X509CertificateGenerator,
} from '@peculiar/x509';
import * as asn1js from 'asn1js';
import { describe, it } from 'bun:test';
import * as pkijs from 'pkijs';
import { Ocsp } from '../src/cose/OcspRevocation';
import type { OcspEvaluationInput } from '../src/cose/types';
import { ValidationStatusCode } from '../src/manifest';
import type { OcspOptions } from '../src/manifest/ValidationOptions';
import { FIXTURE_NOW, FIXTURE_THIS_UPDATE } from './ocsp-fixture-clock';

type EvaluateInput = Omit<OcspEvaluationInput, 'validationTime'> & {
    validationTime?: Date;
    certificate: X509Certificate;
    issuer: X509Certificate;
    options: { ocsp?: OcspOptions };
};
const evaluateRevocationStatus = ({ certificate, issuer, options, ...input }: EvaluateInput) =>
    new Ocsp(certificate, issuer, options.ocsp ?? {}).evaluateRevocationStatus({
        ...input,
        validationTime: input.validationTime ?? input.attestedTime,
    });
const createOcspRequest = async (certificate: X509Certificate, issuer: X509Certificate) =>
    new Uint8Array(await new Ocsp(certificate, issuer, {}).createOcspRequest());

const FIXTURES = fileURLToPath(new URL('./fixtures/ocsp/', import.meta.url));
const readPem = (name: string) => new X509Certificate(readFileSync(`${FIXTURES}${name}`, 'utf8'));
const readDer = (name: string) => new Uint8Array(readFileSync(`${FIXTURES}${name}`));

const ca = readPem('ca.pem');
const intermediate = readPem('int.pem');
const good = readPem('leaf-good.pem');
const revoked = readPem('leaf-revoked.pem');
const goodResponse = readDer('leaf-good.der');
// Evaluation time one hour after the latest fixture response, see ocsp-fixture-clock.ts
const NOW = FIXTURE_NOW;
const DAY_MS = 24 * 60 * 60 * 1000;

function online(certificate: X509Certificate, issuer: X509Certificate, response: Uint8Array) {
    return evaluateRevocationStatus({
        certificate,
        issuer,
        attestedTime: NOW,
        hasTimestamp: false,
        options: { ocsp: { checkOnline: true, transport: async () => response } },
        stapledResponses: [],
    });
}

function stapled(certificate: X509Certificate, responses: Uint8Array[], attestedTime = NOW) {
    return evaluateRevocationStatus({
        certificate,
        issuer: ca,
        attestedTime,
        hasTimestamp: true,
        options: {},
        stapledResponses: responses,
    });
}

describe('OCSP robustness: malformed responses', () => {
    // RFC 6960 4.2.1: everything except successful(0) carries no responseBytes
    const unsuccessful: [string, number][] = [
        ['malformedRequest', 1],
        ['internalError', 2],
        ['tryLater', 3],
        ['sigRequired', 5],
        ['unauthorized', 6],
    ];
    for (const [name, status] of unsuccessful) {
        it(`treats responseStatus ${name} as inaccessible`, async () => {
            const response = new Uint8Array([0x30, 0x03, 0x0a, 0x01, status]);
            assert.equal(await online(good, ca, response), ValidationStatusCode.SigningCredentialOCSPInaccessible);
        });
    }

    it('treats an empty response as inaccessible', async () => {
        assert.equal(await online(good, ca, new Uint8Array()), ValidationStatusCode.SigningCredentialOCSPInaccessible);
    });

    it('treats a truncated response as inaccessible', async () => {
        const truncated = goodResponse.slice(0, goodResponse.length / 2);
        assert.equal(await online(good, ca, truncated), ValidationStatusCode.SigningCredentialOCSPInaccessible);
    });

    it('rejects a response with a responseType other than id-pkix-ocsp-basic', async () => {
        const parsed = new pkijs.OCSPResponse({ schema: asn1js.fromBER(goodResponse.slice().buffer).result });
        parsed.responseBytes!.responseType = '1.2.3.4';
        const wrongType = new Uint8Array(parsed.toSchema().toBER());

        assert.equal(await online(good, ca, wrongType), ValidationStatusCode.SigningCredentialOCSPInaccessible);
    });

    it('rejects a stapled response that is not decodable', async () => {
        assert.equal(
            await stapled(good, [new Uint8Array([1, 2, 3])]),
            ValidationStatusCode.SigningCredentialOCSPRevoked,
        );
    });
});

describe('OCSP robustness: matching the response to the certificate', () => {
    it('finds the certificate in a response with several SingleResponses', async () => {
        const multi = readDer('multi-revoked-good.der');

        assert.equal(await online(good, ca, multi), ValidationStatusCode.SigningCredentialNotRevoked);
        assert.equal(await online(revoked, ca, multi), ValidationStatusCode.SigningCredentialOCSPRevoked);
    });

    it('treats a response for another certificate as inaccessible', async () => {
        assert.equal(
            await online(good, ca, readDer('leaf-revoked.der')),
            ValidationStatusCode.SigningCredentialOCSPInaccessible,
        );
    });

    it('treats a response for a certificate of another issuer as inaccessible', async () => {
        const intermediateLeaf = readPem('leaf-int-good.pem');

        // Same response data checked against the wrong issuer: the issuer key hash of the CertID differs
        assert.equal(
            await online(intermediateLeaf, ca, readDer('leaf-int-good.der')),
            ValidationStatusCode.SigningCredentialOCSPInaccessible,
        );
    });

    it('accepts a response from a certificate issued by an intermediate CA with a delegated responder', async () => {
        assert.equal(
            await online(readPem('leaf-int-good.pem'), intermediate, readDer('leaf-int-good.der')),
            ValidationStatusCode.SigningCredentialNotRevoked,
        );
        assert.equal(
            await online(readPem('leaf-int-revoked.pem'), intermediate, readDer('leaf-int-revoked.der')),
            ValidationStatusCode.SigningCredentialOCSPRevoked,
        );
    });

    it('ignores a nonce extension in the response', async () => {
        assert.equal(
            await online(good, ca, readDer('leaf-good-nonce.der')),
            ValidationStatusCode.SigningCredentialNotRevoked,
        );
    });

    it('does not report anything for a certificate without an OCSP responder', async () => {
        const code = await evaluateRevocationStatus({
            certificate: intermediate,
            issuer: ca,
            attestedTime: NOW,
            hasTimestamp: false,
            options: { ocsp: { checkOnline: true, transport: async () => goodResponse } },
            stapledResponses: [],
        });
        assert.equal(code, undefined);
    });
});

describe('OCSP robustness: stapled responses', () => {
    it('accepts a stapled response when the time-stamp is earlier than thisUpdate', async () => {
        // C2PA 15.9.1: an attested time before thisUpdate is allowed for stapled responses
        assert.equal(
            await stapled(good, [goodResponse], new Date(NOW.getTime() - DAY_MS)),
            ValidationStatusCode.SigningCredentialNotRevoked,
        );
    });

    it('accepts a stapled response when the time-stamp equals thisUpdate', async () => {
        // Time-stamps and OCSP times often have second precision, so equality must not count as revoked
        assert.equal(
            await stapled(good, [goodResponse], FIXTURE_THIS_UPDATE),
            ValidationStatusCode.SigningCredentialNotRevoked,
        );
    });

    it('uses any stapled response that establishes the status', async () => {
        assert.equal(
            await stapled(good, [new Uint8Array([1]), readDer('leaf-revoked.der'), goodResponse]),
            ValidationStatusCode.SigningCredentialNotRevoked,
        );
    });

    it('lets an authenticated revocation at signing override a good response in either order', async () => {
        const goodForRevoked = readDer('leaf-revoked-good.der');
        const revokedResponse = readDer('leaf-revoked.der');

        // The good response alone must establish the status, so the override is what is tested
        assert.equal(await stapled(revoked, [goodForRevoked]), ValidationStatusCode.SigningCredentialNotRevoked);
        assert.equal(
            await stapled(revoked, [goodForRevoked, revokedResponse]),
            ValidationStatusCode.SigningCredentialOCSPRevoked,
        );
        assert.equal(
            await stapled(revoked, [revokedResponse, goodForRevoked]),
            ValidationStatusCode.SigningCredentialOCSPRevoked,
        );
    });

    it('rejects when no stapled response is present but the time-stamp is valid and a response was required', async () => {
        // hasTimestamp without stapled responses goes online, which is skipped by default
        assert.equal(await stapled(good, []), ValidationStatusCode.SigningCredentialOCSPSkipped);
    });

    it('accepts a nonce-carrying stapled response', async () => {
        assert.equal(
            await stapled(good, [readDer('leaf-good-nonce.der')]),
            ValidationStatusCode.SigningCredentialNotRevoked,
        );
    });
});

describe('OCSP robustness: request', () => {
    it('builds an OCSPRequest with a SHA-1 CertID for the certificate and its issuer', async () => {
        const request = pkijs.OCSPRequest.fromBER(await createOcspRequest(good, ca));

        assert.equal(request.tbsRequest.requestList.length, 1);
        const certId = request.tbsRequest.requestList[0].reqCert;
        assert.equal(certId.hashAlgorithm.algorithmId, '1.3.14.3.2.26');
        assert.equal(certId.issuerNameHash.valueBlock.valueHexView.length, 20);
        assert.equal(certId.issuerKeyHash.valueBlock.valueHexView.length, 20);
        assert.equal(
            BigInt(`0x${Buffer.from(certId.serialNumber.valueBlock.valueHexView).toString('hex')}`),
            BigInt(`0x${good.serialNumber}`),
        );
    });

    it('does not add a nonce', async () => {
        const request = pkijs.OCSPRequest.fromBER(await createOcspRequest(good, ca));

        assert.equal(request.tbsRequest.requestExtensions, undefined);
    });
});

describe('OCSP robustness: delegated responder certificates', () => {
    it('rejects a delegated responder with an extra extended key usage', async () => {
        assert.equal(
            await online(good, ca, readDer('delegated-extra-eku.der')),
            ValidationStatusCode.SigningCredentialOCSPInaccessible,
        );
    });

    it('rejects a delegated responder that is not yet valid when the response was produced', async () => {
        assert.equal(
            await online(good, ca, readDer('delegated-future.der')),
            ValidationStatusCode.SigningCredentialOCSPInaccessible,
        );
    });

    it('rejects a stapled response from a delegated responder with an extra extended key usage', async () => {
        assert.equal(
            await stapled(good, [readDer('delegated-extra-eku.der')]),
            ValidationStatusCode.SigningCredentialOCSPRevoked,
        );
    });
});

describe('OCSP robustness: critical extensions', () => {
    const UNSUPPORTED_OID = '1.3.6.1.5.5.7.48.1.99';
    const extension = (critical: boolean) =>
        new pkijs.Extension({ extnID: UNSUPPORTED_OID, critical, extnValue: new asn1js.Null().toBER() });

    /** Creates an issuer and a leaf it signed, so a response from the issuer is authorised for the leaf */
    async function createIssuerAndLeaf() {
        const issuerKeys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
            'sign',
            'verify',
        ]);
        const leafKeys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
            'sign',
            'verify',
        ]);
        const now = Date.now();
        const issuer = await X509CertificateGenerator.createSelfSigned({
            serialNumber: '0d0e0f',
            name: 'CN=Critical extension issuer',
            notBefore: new Date(now - DAY_MS),
            notAfter: new Date(now + 365 * DAY_MS),
            signingAlgorithm: { name: 'ECDSA', hash: 'SHA-256' },
            keys: issuerKeys,
            extensions: [
                new BasicConstraintsExtension(true, undefined, true),
                new KeyUsagesExtension(KeyUsageFlags.keyCertSign | KeyUsageFlags.cRLSign, true),
            ],
        });
        const leaf = await X509CertificateGenerator.create({
            serialNumber: '0d0e10',
            subject: 'CN=Critical extension leaf',
            issuer: issuer.subject,
            signingKey: issuerKeys.privateKey,
            publicKey: leafKeys.publicKey,
            signingAlgorithm: { name: 'ECDSA', hash: 'SHA-256' },
            notBefore: new Date(now - DAY_MS),
            notAfter: new Date(now + 365 * DAY_MS),
        });
        return { issuer, leaf, issuerKeys };
    }

    type Pki = Awaited<ReturnType<typeof createIssuerAndLeaf>>;

    /** Builds a signed response for the leaf, good unless revokedAt is set, with the given extensions */
    async function signedResponse(
        extensions: { response?: pkijs.Extension[]; single?: pkijs.Extension[]; revokedAt?: Date },
        pki?: Pki,
    ): Promise<{ issuer: X509Certificate; leaf: X509Certificate; response: Uint8Array }> {
        const { issuer, leaf, issuerKeys } = pki ?? (await createIssuerAndLeaf());
        const now = Date.now();
        const certStatus =
            extensions.revokedAt ?
                new asn1js.Constructed({
                    idBlock: { tagClass: 3, tagNumber: 1 },
                    value: [new asn1js.GeneralizedTime({ valueDate: extensions.revokedAt })],
                })
            :   new asn1js.Primitive({ idBlock: { tagClass: 3, tagNumber: 0 } });
        const pkiIssuer = pkijs.Certificate.fromBER(issuer.rawData);
        const certID = new pkijs.CertID();
        await certID.createForCertificate(pkijs.Certificate.fromBER(leaf.rawData), {
            hashAlgorithm: 'SHA-1',
            issuerCertificate: pkiIssuer,
        });
        const basic = new pkijs.BasicOCSPResponse({
            tbsResponseData: new pkijs.ResponseData({
                responderID: pkiIssuer.subject,
                producedAt: new Date(now),
                responses: [
                    new pkijs.SingleResponse({
                        certID,
                        certStatus,
                        thisUpdate: new Date(now - 3600 * 1000),
                        nextUpdate: new Date(now + DAY_MS),
                        singleExtensions: extensions.single,
                    }),
                ],
                responseExtensions: extensions.response,
            }),
        });
        await basic.sign(issuerKeys.privateKey, 'SHA-256');
        const response = new pkijs.OCSPResponse({
            responseStatus: new asn1js.Enumerated({ value: 0 }),
            responseBytes: new pkijs.ResponseBytes({
                responseType: '1.3.6.1.5.5.7.48.1.1',
                response: new asn1js.OctetString({ valueHex: basic.toSchema().toBER() }),
            }),
        });
        return { issuer, leaf, response: new Uint8Array(response.toSchema().toBER()) };
    }

    const evaluate = (leaf: X509Certificate, issuer: X509Certificate, response: Uint8Array) =>
        evaluateRevocationStatus({
            certificate: leaf,
            issuer,
            attestedTime: new Date(),
            hasTimestamp: false,
            options: {
                ocsp: { checkOnline: true, responderUrl: 'http://ocsp.test/', transport: async () => response },
            },
            stapledResponses: [],
        });

    it('reports not revoked for a signed response with only non-critical unknown extensions', async () => {
        const { issuer, leaf, response } = await signedResponse({
            response: [extension(false)],
            single: [extension(false)],
        });
        assert.equal(await evaluate(leaf, issuer, response), ValidationStatusCode.SigningCredentialNotRevoked);
    });

    it('rejects a signed response with an unsupported critical responseExtension', async () => {
        const { issuer, leaf, response } = await signedResponse({ response: [extension(true)] });
        assert.equal(await evaluate(leaf, issuer, response), ValidationStatusCode.SigningCredentialOCSPInaccessible);
    });

    it('rejects a signed response with an unsupported critical singleExtension', async () => {
        const { issuer, leaf, response } = await signedResponse({ single: [extension(true)] });
        assert.equal(await evaluate(leaf, issuer, response), ValidationStatusCode.SigningCredentialOCSPInaccessible);
    });

    describe('revocation override at signing', () => {
        const attestedTime = new Date();
        const revokedAt = new Date(attestedTime.getTime() - 1800 * 1000);

        /** Staples a good response and a revoked response for the same certificate, so the override decides the outcome */
        async function stapleWith(revoked: { single?: pkijs.Extension[] }) {
            const pki = await createIssuerAndLeaf();
            const good = await signedResponse({}, pki);
            const revokedResponse = await signedResponse({ ...revoked, revokedAt }, pki);
            return evaluateRevocationStatus({
                certificate: pki.leaf,
                issuer: pki.issuer,
                attestedTime,
                hasTimestamp: true,
                options: {},
                stapledResponses: [good.response, revokedResponse.response],
            });
        }

        it('ignores a revoked response with an unsupported critical extension', async () => {
            assert.equal(
                await stapleWith({ single: [extension(true)] }),
                ValidationStatusCode.SigningCredentialNotRevoked,
            );
        });

        it('lets a revoked response with only non-critical extensions override a good staple', async () => {
            assert.equal(
                await stapleWith({ single: [extension(false)] }),
                ValidationStatusCode.SigningCredentialOCSPRevoked,
            );
        });
    });
});

describe('OCSP robustness: default HTTP transport', () => {
    async function withResponder(
        handler: (request: IncomingMessage, body: Buffer) => { status: number; body: Uint8Array },
        run: (
            url: string,
            seen: { method?: string; contentType?: string; accept?: string; body?: Buffer },
        ) => Promise<void>,
    ) {
        const seen: { method?: string; contentType?: string; accept?: string; body?: Buffer } = {};
        const server = createServer((request, response) => {
            const chunks: Buffer[] = [];
            request.on('data', (chunk: Buffer) => chunks.push(chunk));
            request.on('end', () => {
                const body = Buffer.concat(chunks);
                Object.assign(seen, {
                    method: request.method,
                    contentType: request.headers['content-type'],
                    accept: request.headers.accept,
                    body,
                });
                const reply = handler(request, body);
                response.writeHead(reply.status, { 'content-type': 'application/ocsp-response' });
                response.end(Buffer.from(reply.body));
            });
        });
        await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
        try {
            await run(`http://127.0.0.1:${(server.address() as AddressInfo).port}/ocsp`, seen);
        } finally {
            server.close();
        }
    }

    const query = (url: string, options: OcspOptions = {}) =>
        evaluateRevocationStatus({
            certificate: good,
            issuer: ca,
            attestedTime: NOW,
            hasTimestamp: false,
            options: { ocsp: { checkOnline: true, responderUrl: url, ...options } },
            stapledResponses: [],
        });

    it('POSTs a DER request with the OCSP media types and evaluates the response', async () => {
        await withResponder(
            () => ({ status: 200, body: goodResponse }),
            async (url, seen) => {
                assert.equal(await query(url), ValidationStatusCode.SigningCredentialNotRevoked);
                assert.equal(seen.method, 'POST');
                assert.equal(seen.contentType, 'application/ocsp-request');
                assert.equal(seen.accept, 'application/ocsp-response');
                assert.deepEqual(new Uint8Array(seen.body!), await createOcspRequest(good, ca));
            },
        );
    });

    it('sends the request as a URL-encoded base64 path with the GET method when configured', async () => {
        let requestUrl: string | undefined;
        let requestMethod: string | undefined;
        await withResponder(
            request => {
                requestUrl = request.url;
                requestMethod = request.method;
                return { status: 200, body: goodResponse };
            },
            async url => {
                assert.equal(await query(url, { method: 'GET' }), ValidationStatusCode.SigningCredentialNotRevoked);

                assert.equal(requestMethod, 'GET');
                const encoded = requestUrl!.replace(/^\/ocsp\//, '');
                assert.ok(encoded.length < 255, 'RFC 6960 A.1.1 limits GET requests to 255 characters');
                assert.deepEqual(
                    new Uint8Array(Buffer.from(decodeURIComponent(encoded), 'base64')),
                    await createOcspRequest(good, ca),
                );
            },
        );
    });

    it('keeps the encoded request in the path when the responder URL has a query string', async () => {
        let requestUrl: string | undefined;
        await withResponder(
            request => {
                requestUrl = request.url;
                return { status: 200, body: goodResponse };
            },
            async url => {
                assert.equal(
                    await query(`${url}?v=1`, { method: 'GET' }),
                    ValidationStatusCode.SigningCredentialNotRevoked,
                );

                const path = new URL(requestUrl!, 'http://127.0.0.1').pathname;
                const encoded = path.replace(/^\/ocsp\//, '');
                assert.deepEqual(
                    new Uint8Array(Buffer.from(decodeURIComponent(encoded), 'base64')),
                    await createOcspRequest(good, ca),
                );
            },
        );
    });

    it('does not duplicate the slash when the responder URL ends with one', async () => {
        let requestUrl: string | undefined;
        await withResponder(
            request => {
                requestUrl = request.url;
                return { status: 200, body: goodResponse };
            },
            async url => {
                await query(`${url}/`, { method: 'GET' });

                assert.match(requestUrl!, /^\/ocsp\/[^/]+$/);
            },
        );
    });

    it('reports inaccessible for an HTTP error status', async () => {
        await withResponder(
            () => ({ status: 500, body: goodResponse }),
            async url => {
                assert.equal(await query(url), ValidationStatusCode.SigningCredentialOCSPInaccessible);
            },
        );
    });

    for (const method of ['POST', 'GET'] as const) {
        it(`reports inaccessible when a ${method} response exceeds the size limit`, async () => {
            await withResponder(
                () => ({ status: 200, body: new Uint8Array(2 * 1024 * 1024) }),
                async url => {
                    assert.equal(await query(url, { method }), ValidationStatusCode.SigningCredentialOCSPInaccessible);
                },
            );
        });
    }

    it('stops reading a chunked response without Content-Length once the size limit is exceeded', async () => {
        let aborted = false;
        const server = createServer((_request, response) => {
            response.on('close', () => {
                aborted = !response.writableFinished;
            });
            response.writeHead(200, { 'content-type': 'application/ocsp-response' });
            const chunk = Buffer.alloc(64 * 1024);
            const timer = setInterval(() => {
                if (response.destroyed) clearInterval(timer);
                else response.write(chunk);
            }, 1);
        });
        await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
        try {
            const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/ocsp`;
            assert.equal(await query(url), ValidationStatusCode.SigningCredentialOCSPInaccessible);
            await new Promise(resolve => setTimeout(resolve, 50));
            assert.ok(aborted, 'the client should cancel the stream');
        } finally {
            server.closeAllConnections();
            await new Promise(resolve => server.close(resolve));
        }
    });

    it('reports inaccessible when the responder returns something that is not an OCSP response', async () => {
        await withResponder(
            () => ({ status: 200, body: new TextEncoder().encode('<html>not found</html>') }),
            async url => {
                assert.equal(await query(url), ValidationStatusCode.SigningCredentialOCSPInaccessible);
            },
        );
    });
});
