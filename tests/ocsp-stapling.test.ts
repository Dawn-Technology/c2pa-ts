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

describe('OCSP stapling: signing round trip', () => {
    it('embeds the stapled response in rVals and validates it as not revoked', async () => {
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
        const payload = new Uint8Array([1, 2, 3, 4]);
        const mockSignature = await signer.sign(new SigStructure('Signature1', protectedBytes, payload).encode());
        const signature = Signature.readFromJUMBFData([protectedBytes, {}, null, mockSignature]);

        await signature.sign(signer, payload, timestampProvider, undefined, { transport: async () => stapled });
        assert.deepEqual(signature.ocspResponses, [stapled]);

        const roundTripped = Signature.readFromJUMBFData(signature.writeJUMBFData());
        assert.deepEqual(roundTripped.ocspResponses, [stapled]);

        const result = await roundTripped.validate(payload, undefined, { trustAnchors: [ca] });
        assert.ok(result.statusEntries.some(e => e.code === ValidationStatusCode.SigningCredentialNotRevoked));
    });
});
