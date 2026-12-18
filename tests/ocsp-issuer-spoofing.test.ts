import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
    BasicConstraintsExtension,
    KeyUsageFlags,
    KeyUsagesExtension,
    SubjectKeyIdentifierExtension,
    X509Certificate,
    X509CertificateGenerator,
} from '@peculiar/x509';
import * as asn1js from 'asn1js';
import { describe, it } from 'bun:test';
import * as pkijs from 'pkijs';
import { CoseAlgorithmIdentifier, LocalSigner } from '../src/cose';
import { Signature } from '../src/cose/Signature';
import { SigStructure } from '../src/cose/SigStructure';
import { CBORBox } from '../src/jumbf';
import { ValidationStatusCode } from '../src/manifest';
import { loadTestCertificate } from './utils/testCertificates';

const FIXTURES = fileURLToPath(new URL('./fixtures/ocsp/', import.meta.url));
const readPem = (name: string) => new X509Certificate(readFileSync(`${FIXTURES}${name}`, 'utf8'));
const pemToDer = (pem: string) =>
    new Uint8Array(Buffer.from(pem.replace(/-{5}(BEGIN|END) .*-{5}/gm, '').replace(/\s/gm, ''), 'base64'));

const ca = readPem('ca.pem');
const revoked = readPem('leaf-revoked.pem');
const revokedKey = pemToDer(readFileSync(`${FIXTURES}leaf-revoked.key`, 'utf8'));
const payload = new Uint8Array([1, 2, 3, 4]);

/** Self-signed CA that copies the subject and SKI of the real issuer, but holds a different key. */
async function createRogueIssuer() {
    const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const now = Date.now();
    const certificate = await X509CertificateGenerator.createSelfSigned({
        serialNumber: '0a0b0c',
        name: ca.subject,
        notBefore: new Date(now - 24 * 3600 * 1000),
        notAfter: new Date(now + 365 * 24 * 3600 * 1000),
        signingAlgorithm: { name: 'ECDSA', hash: 'SHA-256' },
        keys,
        extensions: [
            new BasicConstraintsExtension(true, undefined, true),
            new KeyUsagesExtension(KeyUsageFlags.keyCertSign | KeyUsageFlags.cRLSign, true),
            new SubjectKeyIdentifierExtension(ca.getExtension(SubjectKeyIdentifierExtension)!.keyId),
        ],
    });
    return { certificate, privateKey: keys.privateKey };
}

/** Fabricates a "good" OCSP response for the revoked leaf, signed by the rogue issuer. */
async function forgeGoodResponse(rogue: X509Certificate, rogueKey: CryptoKey): Promise<Uint8Array> {
    const pkiRogue = pkijs.Certificate.fromBER(rogue.rawData);
    const certID = new pkijs.CertID();
    await certID.createForCertificate(pkijs.Certificate.fromBER(revoked.rawData), {
        hashAlgorithm: 'SHA-1',
        issuerCertificate: pkiRogue,
    });

    const now = Date.now();
    const basic = new pkijs.BasicOCSPResponse({
        tbsResponseData: new pkijs.ResponseData({
            responderID: pkiRogue.subject,
            producedAt: new Date(now),
            responses: [
                new pkijs.SingleResponse({
                    certID,
                    certStatus: new asn1js.Primitive({ idBlock: { tagClass: 3, tagNumber: 0 } }),
                    thisUpdate: new Date(now - 3600 * 1000),
                    nextUpdate: new Date(now + 24 * 3600 * 1000),
                }),
            ],
        }),
    });
    await basic.sign(rogueKey, 'SHA-256');

    const response = new pkijs.OCSPResponse({
        responseStatus: new asn1js.Enumerated({ value: 0 }),
        responseBytes: new pkijs.ResponseBytes({
            responseType: '1.3.6.1.5.5.7.48.1.1',
            response: new asn1js.OctetString({ valueHex: basic.toSchema().toBER() }),
        }),
    });
    return new Uint8Array(response.toSchema().toBER());
}

describe('OCSP issuer authentication', () => {
    it('does not accept OCSP responses signed by an unverified chain certificate with a copied SKI', async () => {
        const rogue = await createRogueIssuer();
        const forged = await forgeGoodResponse(rogue.certificate, rogue.privateKey);

        const { timestampProvider } = await loadTestCertificate({
            name: 'ES256 sample certificate',
            certificateFile: 'tests/fixtures/sample_es256.pem',
            privateKeyFile: 'tests/fixtures/sample_es256.key',
            algorithm: CoseAlgorithmIdentifier.ES256,
        });
        const signer = new LocalSigner(revokedKey, revoked, [rogue.certificate, ca]);
        const protectedBytes = CBORBox.encoder.encode({
            1: CoseAlgorithmIdentifier.ES256,
            33: [revoked.rawData, rogue.certificate.rawData, ca.rawData],
        });
        const mock = await signer.sign(new SigStructure('Signature1', protectedBytes, payload).encode());
        const signature = Signature.readFromJUMBFData([protectedBytes, {}, null, mock]);

        await signature.sign(signer, payload, timestampProvider);
        signature.ocspResponses = [forged];

        const result = await Signature.readFromJUMBFData(signature.writeJUMBFData()).validate(payload, undefined, {
            trustAnchors: [ca],
        });

        const codes = result.statusEntries.map(e => e.code);
        assert.ok(codes.includes(ValidationStatusCode.SigningCredentialTrusted), 'chain should still be trusted');
        assert.ok(!codes.includes(ValidationStatusCode.SigningCredentialNotRevoked), 'forged staple was accepted');
        assert.ok(codes.includes(ValidationStatusCode.SigningCredentialOCSPRevoked));
    });
});
