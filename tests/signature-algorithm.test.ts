import { id_mgf1, id_RSASSA_PSS, RsaSaPssParams } from '@peculiar/asn1-rsa';
import { AsnConvert } from '@peculiar/asn1-schema';
import { AlgorithmIdentifier as AsnAlgorithmIdentifier } from '@peculiar/asn1-x509';
import * as asn1js from 'asn1js';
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
const OID_SHA256 = '2.16.840.1.101.3.4.2.1';
const OID_SHA384 = '2.16.840.1.101.3.4.2.2';

/** RSASSA-PSS-params over the given hash with MGF1 over the same hash, salt 32 and trailer 1, with overrides */
function pssParams(overrides: Partial<RsaSaPssParams> = {}, hashOid = OID_SHA256): RsaSaPssParams {
    const hashAlgorithm = new AsnAlgorithmIdentifier({ algorithm: hashOid });
    return new RsaSaPssParams({
        hashAlgorithm,
        maskGenAlgorithm: new AsnAlgorithmIdentifier({
            algorithm: id_mgf1,
            parameters: AsnConvert.serialize(hashAlgorithm),
        }),
        saltLength: 32,
        trailerField: 1,
        ...overrides,
    });
}

function encodedPssParams(params: RsaSaPssParams) {
    return asn1js.fromBER(AsnConvert.serialize(params)).result;
}

/** RSASSA-PSS AlgorithmIdentifier with SHA-256 parameters, with overrides */
function pssAlgorithm(overrides: Partial<RsaSaPssParams> = {}): AlgorithmIdentifier {
    return {
        algorithmId: id_RSASSA_PSS,
        algorithmParams: encodedPssParams(pssParams(overrides)),
    } as AlgorithmIdentifier;
}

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

    it('uses RSASSA-PSS parameters that match WebCrypto (MGF1 over the message hash, trailer 1)', () => {
        const algorithm = resolveSignatureAlgorithm(pssAlgorithm(), OID_RSAEncryption, undefined);
        expect(algorithm).toEqual({ name: 'RSA-PSS', hash: 'SHA-256', saltLength: 32 });
    });

    it('rejects RSASSA-PSS parameters whose MGF1 hash differs from the message hash', () => {
        const mgf1OverSha384 = new AsnAlgorithmIdentifier({
            algorithm: id_mgf1,
            parameters: AsnConvert.serialize(new AsnAlgorithmIdentifier({ algorithm: OID_SHA384 })),
        });
        expect(
            resolveSignatureAlgorithm(pssAlgorithm({ maskGenAlgorithm: mgf1OverSha384 }), OID_RSAEncryption, undefined),
        ).toBeUndefined();
    });

    it('rejects RSASSA-PSS parameters with a mask generation function other than MGF1', () => {
        const otherMgf = new AsnAlgorithmIdentifier({ algorithm: '1.2.3.4' });
        expect(
            resolveSignatureAlgorithm(pssAlgorithm({ maskGenAlgorithm: otherMgf }), OID_RSAEncryption, undefined),
        ).toBeUndefined();
    });

    it('rejects RSASSA-PSS parameters without MGF1 parameters', () => {
        const mgf1WithoutHash = new AsnAlgorithmIdentifier({ algorithm: id_mgf1 });
        expect(
            resolveSignatureAlgorithm(
                pssAlgorithm({ maskGenAlgorithm: mgf1WithoutHash }),
                OID_RSAEncryption,
                undefined,
            ),
        ).toBeUndefined();
    });

    it('rejects RSASSA-PSS parameters with a trailer field other than 1', () => {
        expect(
            resolveSignatureAlgorithm(pssAlgorithm({ trailerField: 2 }), OID_RSAEncryption, undefined),
        ).toBeUndefined();
    });

    it('uses the declared ECDSA signature OID on a matching EC key', () => {
        const algorithm = resolveSignatureAlgorithm(alg(OID_ECDSAwithSHA256), OID_ECPublicKey, OID_SECP256r1);
        expect(algorithm).toEqual({ name: 'ECDSA', hash: 'SHA-256', namedCurve: 'P-256' });
    });
});

describe('resolveSignatureAlgorithm with RSASSA-PSS key parameters', () => {
    const keyParams = (overrides: Partial<RsaSaPssParams> = {}, hashOid = OID_SHA256) =>
        encodedPssParams(pssParams(overrides, hashOid));

    it('accepts a signature that matches the key parameters', () => {
        const algorithm = resolveSignatureAlgorithm(pssAlgorithm(), id_RSASSA_PSS, undefined, undefined, keyParams());
        expect(algorithm).toEqual({ name: 'RSA-PSS', hash: 'SHA-256', saltLength: 32 });
    });

    it('accepts a signature salt at least as long as the key salt', () => {
        const algorithm = resolveSignatureAlgorithm(
            pssAlgorithm(),
            id_RSASSA_PSS,
            undefined,
            undefined,
            keyParams({ saltLength: 20 }),
        );
        expect(algorithm).toEqual({ name: 'RSA-PSS', hash: 'SHA-256', saltLength: 32 });
    });

    it('rejects a signature hash that differs from the key hash', () => {
        expect(
            resolveSignatureAlgorithm(pssAlgorithm(), id_RSASSA_PSS, undefined, undefined, keyParams({}, OID_SHA384)),
        ).toBeUndefined();
    });

    it('rejects a signature salt shorter than the key salt', () => {
        expect(
            resolveSignatureAlgorithm(
                pssAlgorithm({ saltLength: 20 }),
                id_RSASSA_PSS,
                undefined,
                undefined,
                keyParams({ saltLength: 32 }),
            ),
        ).toBeUndefined();
    });

    it('ignores key parameters on an rsaEncryption key', () => {
        const algorithm = resolveSignatureAlgorithm(
            pssAlgorithm({ saltLength: 20 }),
            OID_RSAEncryption,
            undefined,
            undefined,
            keyParams({ saltLength: 32 }),
        );
        expect(algorithm).toEqual({ name: 'RSA-PSS', hash: 'SHA-256', saltLength: 20 });
    });
});
