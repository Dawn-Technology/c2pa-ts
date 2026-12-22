import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
    AuthorityKeyIdentifierExtension,
    BasicConstraintsExtension,
    GeneralNames,
    KeyUsageFlags,
    KeyUsagesExtension,
    SubjectKeyIdentifierExtension,
    X509Certificate,
    X509CertificateGenerator,
} from '@peculiar/x509';
import { describe, it } from 'bun:test';
import { CoseAlgorithmIdentifier, LocalSigner } from '../src/cose';
import { Signature } from '../src/cose/Signature';
import { SigStructure } from '../src/cose/SigStructure';
import { CBORBox } from '../src/jumbf';
import { ValidationStatusCode } from '../src/manifest';
import { MalformedContentError } from '../src/util';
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

    it('does not contact the responder when the signature is invalid', async () => {
        const { signature, signer, timestampProvider } = await createSignature();
        await signature.sign(signer, payload, timestampProvider);

        let calls = 0;
        const result = await signature.validate(new Uint8Array([9, 9, 9]), undefined, {
            trustAnchors: [ca],
            ocsp: {
                checkOnline: true,
                transport: async () => {
                    calls++;
                    return stapled;
                },
            },
        });
        assert.equal(calls, 0);
        assert.ok(result.statusEntries.some(e => e.code === ValidationStatusCode.ClaimSignatureMismatch));
    });

    it('reports an authenticated unknown response as an error, not informational', () => {
        const isInformational = (
            Signature as unknown as { isInformationalRevocationCode(code: ValidationStatusCode): boolean }
        ).isInformationalRevocationCode;
        assert.equal(isInformational(ValidationStatusCode.SigningCredentialOCSPUnknown), false);
        assert.equal(isInformational(ValidationStatusCode.SigningCredentialOCSPInaccessible), true);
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

describe('OCSP stapling: malformed and unusual inputs', () => {
    it('reports malformed content when ocspVals is not an array of byte strings', () => {
        const protectedBytes = CBORBox.encoder.encode({
            1: CoseAlgorithmIdentifier.ES256,
            33: [leaf.rawData, ca.rawData],
        });
        const mock = new Uint8Array([0]);
        const isMalformedOcsp = (error: unknown) =>
            error instanceof MalformedContentError && error.message === 'Malformed OCSP responses';
        assert.throws(
            () => Signature.readFromJUMBFData([protectedBytes, { rVals: { ocspVals: [1] } }, null, mock]),
            isMalformedOcsp,
        );
        assert.throws(
            () => Signature.readFromJUMBFData([protectedBytes, { rVals: { ocspVals: { length: 1 } } }, null, mock]),
            isMalformedOcsp,
        );
    });

    it('finds the issuer when the authority key identifier has no keyId', async () => {
        const issuerKeys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
            'sign',
            'verify',
        ]);
        const leafKeys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
            'sign',
            'verify',
        ]);
        const now = Date.now();
        const validity = { notBefore: new Date(now - 86_400_000), notAfter: new Date(now + 86_400_000) };
        const issuer = await X509CertificateGenerator.createSelfSigned({
            serialNumber: '0a0b0c',
            name: 'CN=Name-identified issuer',
            ...validity,
            signingAlgorithm: { name: 'ECDSA', hash: 'SHA-256' },
            keys: issuerKeys,
            extensions: [
                new BasicConstraintsExtension(true, undefined, true),
                new KeyUsagesExtension(KeyUsageFlags.keyCertSign | KeyUsageFlags.cRLSign, true),
                await SubjectKeyIdentifierExtension.create(issuerKeys.publicKey),
            ],
        });
        const leaf = await X509CertificateGenerator.create({
            serialNumber: '0a0b0d',
            subject: 'CN=Name-identified leaf',
            issuer: issuer.subject,
            signingKey: issuerKeys.privateKey,
            publicKey: leafKeys.publicKey,
            signingAlgorithm: { name: 'ECDSA', hash: 'SHA-256' },
            extensions: [
                new AuthorityKeyIdentifierExtension({
                    name: new GeneralNames([{ type: 'dn', value: issuer.subject }]),
                    serialNumber: issuer.serialNumber,
                }),
            ],
            ...validity,
        });

        const { signature } = await createSignature();
        // findIssuer is private; calling it directly isolates the issuer lookup from the OCSP transport
        const finder = signature as unknown as {
            findIssuer(certificate: X509Certificate, candidates: X509Certificate[], at: Date): Promise<X509Certificate>;
        };
        const found = await finder.findIssuer(leaf, [issuer], new Date(now));
        assert.deepEqual(new Uint8Array(found.rawData), new Uint8Array(issuer.rawData));
    });
});
