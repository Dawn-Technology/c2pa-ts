import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { X509Certificate } from '@peculiar/x509';
import { describe, it } from 'bun:test';
import { CoseAlgorithmIdentifier, LocalSigner } from '../src/cose';
import { Signature } from '../src/cose/Signature';
import { SigStructure } from '../src/cose/SigStructure';
import { CBORBox } from '../src/jumbf';
import { ValidationStatusCode } from '../src/manifest';
import { loadTestCertificate } from './utils/testCertificates';

const FIXTURES = fileURLToPath(new URL('./fixtures/ocsp/', import.meta.url));
const readPem = (name: string) => new X509Certificate(readFileSync(`${FIXTURES}${name}`, 'utf8'));
const readDer = (name: string) => new Uint8Array(readFileSync(`${FIXTURES}${name}`));

const ca = readPem('ca.pem');
const leaf = readPem('leaf-good.pem');
const stapled = readDer('leaf-good.der');

// Test-only PKCS#8 key matching leaf-good.pem
const privateKeyPem = readFileSync(`${FIXTURES}leaf-good.key`, 'utf8');
const privateKey = new Uint8Array(
    Buffer.from(privateKeyPem.replace(/-{5}(BEGIN|END) .*-{5}/gm, '').replace(/\s/gm, ''), 'base64'),
);

const payload = new Uint8Array([1, 2, 3, 4]);

async function createSignature() {
    const { timestampProvider } = await loadTestCertificate({
        name: 'ES256 sample certificate',
        certificateFile: 'tests/fixtures/sample_es256.pem',
        privateKeyFile: 'tests/fixtures/sample_es256.key',
        algorithm: CoseAlgorithmIdentifier.ES256,
    });
    const signer = new LocalSigner(privateKey, leaf, [ca]);

    const protectedBytes = CBORBox.encoder.encode({
        1: CoseAlgorithmIdentifier.ES256,
        33: [leaf.rawData, ca.rawData],
    });
    const mockSignature = await signer.sign(new SigStructure('Signature1', protectedBytes, payload).encode());
    const signature = Signature.readFromJUMBFData([protectedBytes, {}, null, mockSignature]);
    return { signature, signer, timestampProvider };
}

describe('OCSP stapling: signing round trip', () => {
    it('refuses to staple without a timestamp provider', async () => {
        const { signature, signer } = await createSignature();

        await assert.rejects(
            signature.sign(signer, payload, undefined, undefined, { transport: async () => stapled }),
            /requires a timestamp provider/,
        );
    });

    it('reports a stapled response for another certificate as revoked', async () => {
        const { signature, signer, timestampProvider } = await createSignature();
        const wrongResponse = new Uint8Array(readFileSync(`${FIXTURES}leaf-revoked.der`));

        // Stapling validates the response, so inject it after signing
        await signature.sign(signer, payload, timestampProvider);
        signature.ocspResponses = [wrongResponse];

        const result = await Signature.readFromJUMBFData(signature.writeJUMBFData()).validate(payload, undefined, {
            trustAnchors: [ca],
        });
        assert.ok(result.statusEntries.some(e => e.code === ValidationStatusCode.SigningCredentialOCSPRevoked));
        assert.equal(result.isValid, false);
    });

    it('reports ocsp.skipped when nothing is stapled and online checks are off', async () => {
        const { signature, signer, timestampProvider } = await createSignature();
        await signature.sign(signer, payload, timestampProvider);

        const result = await signature.validate(payload, undefined, { trustAnchors: [ca] });
        assert.ok(result.statusEntries.some(e => e.code === ValidationStatusCode.SigningCredentialOCSPSkipped));
    });

    it('reports ocsp.inaccessible when the online responder fails', async () => {
        const { signature, signer, timestampProvider } = await createSignature();
        await signature.sign(signer, payload, timestampProvider);

        const result = await signature.validate(payload, undefined, {
            trustAnchors: [ca],
            ocsp: {
                checkOnline: true,
                transport: async () => {
                    throw new Error('network down');
                },
            },
        });
        assert.ok(result.statusEntries.some(e => e.code === ValidationStatusCode.SigningCredentialOCSPInaccessible));
    });

    it('embeds the stapled response in rVals and validates it as not revoked', async () => {
        const { signature, signer, timestampProvider } = await createSignature();

        await signature.sign(signer, payload, timestampProvider, undefined, { transport: async () => stapled });
        assert.deepEqual(signature.ocspResponses, [stapled]);

        const roundTripped = Signature.readFromJUMBFData(signature.writeJUMBFData());
        assert.deepEqual(roundTripped.ocspResponses, [stapled]);

        const result = await roundTripped.validate(payload, undefined, { trustAnchors: [ca] });
        assert.ok(result.statusEntries.some(e => e.code === ValidationStatusCode.SigningCredentialNotRevoked));
    });
});
