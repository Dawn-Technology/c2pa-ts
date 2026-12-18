import { describe, expect, it } from 'bun:test';
import type { AlgorithmIdentifier } from 'pkijs';
import {
    OID_ECDSAwithSHA256,
    OID_ECPublicKey,
    OID_Ed25519,
    OID_RSAEncryption,
    OID_SECP256r1,
} from '../src/crypto/OIDMap';
import { resolveSignatureAlgorithm } from '../src/crypto/SignatureAlgorithm';

const alg = (algorithmId: string) => ({ algorithmId }) as AlgorithmIdentifier;
const OID_SHA256_WITH_RSA = '1.2.840.113549.1.1.11';

describe('resolveSignatureAlgorithm', () => {
    it('rejects an ECDSA signature OID declared on an RSA key', () => {
        expect(resolveSignatureAlgorithm(alg(OID_ECDSAwithSHA256), OID_RSAEncryption, undefined)).toBeUndefined();
    });

    it('rejects an RSA signature OID declared on an EC key', () => {
        expect(resolveSignatureAlgorithm(alg(OID_SHA256_WITH_RSA), OID_ECPublicKey, OID_SECP256r1)).toBeUndefined();
    });

    it('rejects an unknown signature OID on an Ed25519 key', () => {
        expect(resolveSignatureAlgorithm(alg('1.2.3.4'), OID_Ed25519, undefined)).toBeUndefined();
    });

    it('rejects a generic rsaEncryption signature OID on an EC key', () => {
        expect(
            resolveSignatureAlgorithm(alg(OID_RSAEncryption), OID_ECPublicKey, OID_SECP256r1, 'SHA-256'),
        ).toBeUndefined();
    });

    it('uses the digest hash for a generic rsaEncryption signature OID on an RSA key', () => {
        const algorithm = resolveSignatureAlgorithm(alg(OID_RSAEncryption), OID_RSAEncryption, undefined, 'SHA-256');
        expect(algorithm).toEqual({ name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' });
    });

    it('rejects a generic rsaEncryption signature OID without a digest hash', () => {
        expect(resolveSignatureAlgorithm(alg(OID_RSAEncryption), OID_RSAEncryption, undefined)).toBeUndefined();
    });

    it('uses the declared ECDSA signature OID on a matching EC key', () => {
        const algorithm = resolveSignatureAlgorithm(alg(OID_ECDSAwithSHA256), OID_ECPublicKey, OID_SECP256r1);
        expect(algorithm).toEqual({ name: 'ECDSA', hash: 'SHA-256', namedCurve: 'P-256' });
    });
});
