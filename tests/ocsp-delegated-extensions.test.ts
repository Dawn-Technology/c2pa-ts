import assert from 'node:assert/strict';
import {
    BasicConstraintsExtension,
    ExtendedKeyUsage,
    ExtendedKeyUsageExtension,
    Extension,
    KeyUsageFlags,
    KeyUsagesExtension,
    X509Certificate,
    X509CertificateGenerator,
} from '@peculiar/x509';
import { describe, it } from 'bun:test';
import { Ocsp } from '../src/cose/OcspRevocation';

type DelegatedCheck = (cert: X509Certificate, issuer: X509Certificate, producedAt: Date) => Promise<boolean>;
const isDelegatedResponder = (Ocsp as unknown as { isDelegatedResponder: DelegatedCheck }).isDelegatedResponder;

/** Issuer and delegated responder certificate, the responder signed by the issuer. */
async function createResponder(extraExtensions: Extension[]) {
    const issuerKeys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
        'sign',
        'verify',
    ]);
    const issuer = await X509CertificateGenerator.createSelfSigned({
        serialNumber: '01',
        name: 'CN=Test Issuer',
        notBefore: new Date(Date.now() - 3600_000),
        notAfter: new Date(Date.now() + 3600_000 * 24),
        signingAlgorithm: { name: 'ECDSA', hash: 'SHA-256' },
        keys: issuerKeys,
        extensions: [
            new BasicConstraintsExtension(true, undefined, true),
            new KeyUsagesExtension(KeyUsageFlags.keyCertSign | KeyUsageFlags.cRLSign, true),
        ],
    });
    const responderKeys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
        'sign',
        'verify',
    ]);
    const responder = await X509CertificateGenerator.create({
        serialNumber: '02',
        subject: 'CN=Test Responder',
        issuer: issuer.subject,
        notBefore: new Date(Date.now() - 3600_000),
        notAfter: new Date(Date.now() + 3600_000 * 24),
        signingAlgorithm: { name: 'ECDSA', hash: 'SHA-256' },
        signingKey: issuerKeys.privateKey,
        publicKey: responderKeys.publicKey,
        extensions: [
            new BasicConstraintsExtension(false, undefined, true),
            new KeyUsagesExtension(KeyUsageFlags.digitalSignature, true),
            new ExtendedKeyUsageExtension([ExtendedKeyUsage.ocspSigning], true),
            ...extraExtensions,
        ],
    });
    return { issuer, responder, producedAt: new Date() };
}

describe('OCSP delegated responder: critical extensions', () => {
    it('accepts a delegated responder without unrecognised extensions', async () => {
        const { issuer, responder, producedAt } = await createResponder([]);
        assert.equal(await isDelegatedResponder(responder, issuer, producedAt), true);
    });

    it('rejects a delegated responder with an unrecognised critical extension', async () => {
        const critical = new Extension('1.3.6.1.4.1.99999.1', true, new Uint8Array([0x05, 0x00]));
        const { issuer, responder, producedAt } = await createResponder([critical]);
        assert.equal(await isDelegatedResponder(responder, issuer, producedAt), false);
    });

    it('accepts a delegated responder with an unrecognised non-critical extension', async () => {
        const nonCritical = new Extension('1.3.6.1.4.1.99999.1', false, new Uint8Array([0x05, 0x00]));
        const { issuer, responder, producedAt } = await createResponder([nonCritical]);
        assert.equal(await isDelegatedResponder(responder, issuer, producedAt), true);
    });
});
