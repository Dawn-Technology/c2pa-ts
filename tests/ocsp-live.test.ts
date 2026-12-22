import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createServer, type AddressInfo } from 'node:net';
import { fileURLToPath } from 'node:url';
import { X509Certificate } from '@peculiar/x509';
import { describe, it } from 'bun:test';
import { CoseAlgorithmIdentifier, LocalSigner } from '../src/cose';
import { Ocsp } from '../src/cose/OcspRevocation';
import { Signature } from '../src/cose/Signature';
import { SigStructure } from '../src/cose/SigStructure';
import type { OcspEvaluationInput } from '../src/cose/types';
import { CBORBox } from '../src/jumbf';
import { ValidationStatusCode } from '../src/manifest';
import type { OcspOptions } from '../src/manifest/ValidationOptions';
import { loadTestCertificate } from './utils/testCertificates';

/**
 * Live OCSP tests. Start responders first (see tests/fixtures/ocsp/run-responder.sh), then run:
 *   OCSP_LIVE_URL=http://127.0.0.1:2560/ocsp OCSP_LIVE_INT_URL=http://127.0.0.1:2561/ocsp bun test tests/ocsp-live.test.ts
 * Without these variables the live suites are skipped.
 */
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

const LIVE_URL = process.env.OCSP_LIVE_URL;
const LIVE_INT_URL = process.env.OCSP_LIVE_INT_URL;
const FIXTURES = fileURLToPath(new URL('./fixtures/ocsp/', import.meta.url));
const readPem = (name: string) => new X509Certificate(readFileSync(`${FIXTURES}${name}`, 'utf8'));
// Test-only PKCS#8 key (PEM) converted to DER.
const readPkcs8 = (name: string) =>
    new Uint8Array(
        Buffer.from(
            readFileSync(`${FIXTURES}${name}`, 'utf8')
                .replace(/-{5}(BEGIN|END) .*-{5}/gm, '')
                .replace(/\s/gm, ''),
            'base64',
        ),
    );

describe.skipIf(!LIVE_URL)('OCSP revocation: live responder', () => {
    const ca = readPem('ca.pem');

    it('reports a good certificate as not revoked', async () => {
        const code = await evaluateRevocationStatus({
            certificate: readPem('leaf-good.pem'),
            issuer: ca,
            attestedTime: new Date(),
            hasTimestamp: false,
            options: { ocsp: { checkOnline: true, responderUrl: LIVE_URL, timeoutMs: 10000 } },
            stapledResponses: [],
        });
        assert.equal(code, ValidationStatusCode.SigningCredentialNotRevoked);
    });

    it('reports a revoked certificate as revoked', async () => {
        const code = await evaluateRevocationStatus({
            certificate: readPem('leaf-revoked.pem'),
            issuer: ca,
            attestedTime: new Date(),
            hasTimestamp: false,
            options: { ocsp: { checkOnline: true, responderUrl: LIVE_URL, timeoutMs: 10000 } },
            stapledResponses: [],
        });
        assert.equal(code, ValidationStatusCode.SigningCredentialOCSPRevoked);
    });

    it('reports an unreachable responder as inaccessible', async () => {
        const code = await evaluateRevocationStatus({
            certificate: readPem('leaf-good.pem'),
            issuer: ca,
            attestedTime: new Date(),
            hasTimestamp: false,
            options: { ocsp: { checkOnline: true, responderUrl: 'http://127.0.0.1:1/ocsp', timeoutMs: 2000 } },
            stapledResponses: [],
        });
        assert.equal(code, ValidationStatusCode.SigningCredentialOCSPInaccessible);
    });
});

describe.skipIf(!LIVE_INT_URL)('OCSP revocation: live intermediate responder', () => {
    const int = readPem('int.pem');

    it('reports an intermediate-issued good certificate as not revoked', async () => {
        const code = await evaluateRevocationStatus({
            certificate: readPem('leaf-int-good.pem'),
            issuer: int,
            attestedTime: new Date(),
            hasTimestamp: false,
            options: { ocsp: { checkOnline: true, responderUrl: LIVE_INT_URL, timeoutMs: 10000 } },
            stapledResponses: [],
        });
        assert.equal(code, ValidationStatusCode.SigningCredentialNotRevoked);
    });

    it('reports an intermediate-issued revoked certificate as revoked', async () => {
        const code = await evaluateRevocationStatus({
            certificate: readPem('leaf-int-revoked.pem'),
            issuer: int,
            attestedTime: new Date(),
            hasTimestamp: false,
            options: { ocsp: { checkOnline: true, responderUrl: LIVE_INT_URL, timeoutMs: 10000 } },
            stapledResponses: [],
        });
        assert.equal(code, ValidationStatusCode.SigningCredentialOCSPRevoked);
    });
});

describe.skipIf(!LIVE_URL)('OCSP stapling: live responder', () => {
    it('fetches a stapled response from the live responder and validates it as not revoked', async () => {
        const ca = readPem('ca.pem');
        const leaf = readPem('leaf-good.pem');
        const { timestampProvider } = await loadTestCertificate({
            name: 'ES256 sample certificate',
            certificateFile: 'tests/fixtures/sample_es256.pem',
            privateKeyFile: 'tests/fixtures/sample_es256.key',
            algorithm: CoseAlgorithmIdentifier.ES256,
        });
        const signer = new LocalSigner(readPkcs8('leaf-good.key'), leaf, [ca]);

        const protectedBytes = CBORBox.encoder.encode({
            1: CoseAlgorithmIdentifier.ES256,
            33: [leaf.rawData, ca.rawData],
        });
        const payload = new Uint8Array([1, 2, 3, 4]);
        const mockSignature = await signer.sign(new SigStructure('Signature1', protectedBytes, payload).encode());
        const signature = Signature.readFromJUMBFData([protectedBytes, {}, null, mockSignature]);

        await signature.sign(signer, payload, timestampProvider, undefined, {
            responderUrl: LIVE_URL,
            timeoutMs: 10000,
        });
        assert.equal(signature.ocspResponses.length, 1);

        const roundTripped = Signature.readFromJUMBFData(signature.writeJUMBFData());
        const result = await roundTripped.validate(payload, undefined, { trustAnchors: [ca] });
        assert.ok(result.statusEntries.some(e => e.code === ValidationStatusCode.SigningCredentialNotRevoked));
    });
});

describe('OCSP revocation: unresponsive responder', () => {
    it('reports inaccessible when the responder accepts the connection but never answers', async () => {
        const server = createServer(socket => socket.resume());
        await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
        const { port } = server.address() as AddressInfo;
        try {
            const code = await evaluateRevocationStatus({
                certificate: readPem('leaf-good.pem'),
                issuer: readPem('ca.pem'),
                attestedTime: new Date(),
                hasTimestamp: false,
                options: { ocsp: { checkOnline: true, responderUrl: `http://127.0.0.1:${port}/ocsp`, timeoutMs: 500 } },
                stapledResponses: [],
            });
            assert.equal(code, ValidationStatusCode.SigningCredentialOCSPInaccessible);
        } finally {
            server.close();
        }
    });
});
