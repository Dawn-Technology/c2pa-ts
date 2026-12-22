import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { X509Certificate } from '@peculiar/x509';
import { describe, it } from 'bun:test';
import { Ocsp } from '../src/cose/OcspRevocation';
import type { OcspEvaluationInput } from '../src/cose/types';
import { ValidationStatusCode } from '../src/manifest';
import type { OcspOptions } from '../src/manifest/ValidationOptions';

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

const FIXTURES = fileURLToPath(new URL('./fixtures/ocsp/algorithms/', import.meta.url));
const readPem = (name: string) => new X509Certificate(readFileSync(`${FIXTURES}${name}`, 'utf8'));
const readDer = (name: string) => new Uint8Array(readFileSync(`${FIXTURES}${name}`));

// Regenerate with fixtures/ocsp/generate-algorithms.sh
const SUPPORTED_CASES: [name: string, description: string][] = [
    ['ec-p256-sha384', 'ECDSA P-256 key, ecdsa-with-SHA384'],
    ['ec-p384-sha384', 'ECDSA P-384 key, ecdsa-with-SHA384'],
    ['ec-p521-sha512', 'ECDSA P-521 key, ecdsa-with-SHA512'],
    ['rsa-sha256', 'RSA key, sha256WithRSAEncryption'],
    ['rsa-sha384', 'RSA key, sha384WithRSAEncryption'],
    ['rsa-sha512', 'RSA key, sha512WithRSAEncryption'],
    ['rsa-pss-sha256', 'RSA key, RSASSA-PSS with SHA-256'],
    ['rsa-pss-sha384', 'RSA key, RSASSA-PSS with SHA-384'],
    ['ed25519', 'Ed25519 key'],
    ['certid-sha256', 'CertID hashed with SHA-256'],
    ['certid-sha384', 'CertID hashed with SHA-384'],
    ['certid-sha512', 'CertID hashed with SHA-512'],
];

async function online(name: string, status: 'good' | 'revoked', der = readDer(`${name}-${status}.der`)) {
    return evaluateRevocationStatus({
        certificate: readPem(`${name}-${status}.pem`),
        issuer: readPem(`${name}-ca.pem`),
        attestedTime: new Date(),
        hasTimestamp: false,
        options: { ocsp: { checkOnline: true, transport: async () => der } },
        stapledResponses: [],
    });
}

/** Changes a digit of the first GeneralizedTime (producedAt) so the structure stays valid but the signature breaks */
function tamper(der: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer> {
    const copy = new Uint8Array(der);
    for (let i = 0; i < copy.length - 17; i++) {
        if (copy[i] === 0x18 && copy[i + 1] === 0x0f) {
            const digit = i + 2 + 13;
            copy[digit] = ((copy[digit] - 0x30 + 1) % 10) + 0x30;
            return copy;
        }
    }
    throw new Error('No GeneralizedTime found');
}

describe('OCSP algorithms: supported response signatures and CertID hashes', () => {
    for (const [name, description] of SUPPORTED_CASES) {
        describe(description, () => {
            it('reports a good certificate as not revoked', async () => {
                assert.equal(await online(name, 'good'), ValidationStatusCode.SigningCredentialNotRevoked);
            });

            it('reports a revoked certificate as revoked', async () => {
                assert.equal(await online(name, 'revoked'), ValidationStatusCode.SigningCredentialOCSPRevoked);
            });

            it('accepts a stapled response when the time-stamp is inside the validity window', async () => {
                const code = await evaluateRevocationStatus({
                    certificate: readPem(`${name}-good.pem`),
                    issuer: readPem(`${name}-ca.pem`),
                    attestedTime: new Date(),
                    hasTimestamp: true,
                    options: {},
                    stapledResponses: [readDer(`${name}-good.der`)],
                });
                assert.equal(code, ValidationStatusCode.SigningCredentialNotRevoked);
            });

            it('rejects a response with a modified body', async () => {
                assert.equal(
                    await online(name, 'good', tamper(readDer(`${name}-good.der`))),
                    ValidationStatusCode.SigningCredentialOCSPInaccessible,
                );
            });

            it('rejects a stapled response with a modified body', async () => {
                const code = await evaluateRevocationStatus({
                    certificate: readPem(`${name}-good.pem`),
                    issuer: readPem(`${name}-ca.pem`),
                    attestedTime: new Date(),
                    hasTimestamp: true,
                    options: {},
                    stapledResponses: [tamper(readDer(`${name}-good.der`))],
                });
                assert.equal(code, ValidationStatusCode.SigningCredentialOCSPRevoked);
            });

            it('rejects a response signed by another responder key', async () => {
                // Wrong issuer: the response was signed by a different key than the one that is checked
                const otherIssuer = name === 'ed25519' ? 'ec-p384-sha384-ca.pem' : 'ed25519-ca.pem';
                const code = await evaluateRevocationStatus({
                    certificate: readPem(`${name}-good.pem`),
                    issuer: readPem(otherIssuer),
                    attestedTime: new Date(),
                    hasTimestamp: false,
                    options: {
                        ocsp: { checkOnline: true, transport: async () => readDer(`${name}-good.der`) },
                    },
                    stapledResponses: [],
                });
                assert.equal(code, ValidationStatusCode.SigningCredentialOCSPInaccessible);
            });
        });
    }
});

/** Relabels the Ed25519 signatureAlgorithm OID (1.3.101.112) of the response as Ed448 (1.3.101.113), keeping the DER length */
function relabelEd25519AsEd448(der: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer> {
    const copy = new Uint8Array(der);
    const ed25519Oid = [0x06, 0x03, 0x2b, 0x65, 0x70];
    // The signatureAlgorithm is directly followed by the 64 byte signature BIT STRING
    const signatureBits = [0x03, 0x41, 0x00];
    for (let i = 0; i < copy.length - 8; i++) {
        if (ed25519Oid.every((b, j) => copy[i + j] === b) && signatureBits.every((b, j) => copy[i + 5 + j] === b)) {
            copy[i + 4] = 0x71;
            return copy;
        }
    }
    throw new Error('No Ed25519 signatureAlgorithm found');
}

describe('OCSP algorithms: the response signature OID must match the signer key', () => {
    it('rejects an Ed25519 signer whose response declares a different signature algorithm', async () => {
        assert.equal(
            await online('ed25519', 'good', relabelEd25519AsEd448(readDer('ed25519-good.der'))),
            ValidationStatusCode.SigningCredentialOCSPInaccessible,
        );
    });
});

describe('OCSP algorithms: responders outside the C2PA certificate profile', () => {
    const REJECTED_CASES: [name: string, description: string][] = [
        ['ec-p256-sha1', 'an ecdsa-with-SHA1 response signature'],
        ['rsa-pss-sha1', 'an RSASSA-PSS response signature with SHA-1'],
        ['rsa1024-sha256', 'a response signed with a 1024 bit RSA key'],
    ];

    for (const [name, description] of REJECTED_CASES) {
        it(`rejects ${description}`, async () => {
            assert.equal(await online(name, 'good'), ValidationStatusCode.SigningCredentialOCSPInaccessible);
        });

        it(`rejects a stapled response with ${description}`, async () => {
            const code = await evaluateRevocationStatus({
                certificate: readPem(`${name}-good.pem`),
                issuer: readPem(`${name}-ca.pem`),
                attestedTime: new Date(),
                hasTimestamp: true,
                options: {},
                stapledResponses: [readDer(`${name}-good.der`)],
            });
            assert.equal(code, ValidationStatusCode.SigningCredentialOCSPRevoked);
        });
    }
});
