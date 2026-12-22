import { id_mgf1, id_RSASSA_PSS, RsaSaPssParams } from '@peculiar/asn1-rsa';
import { AsnConvert } from '@peculiar/asn1-schema';
import { AlgorithmIdentifier as AsnAlgorithmIdentifier } from '@peculiar/asn1-x509';
import type * as asn1js from 'asn1js';
import type { AlgorithmIdentifier } from 'pkijs';
import { Crypto } from './Crypto';
import {
    CERT_ID_HASH_NAMES,
    OID_ECPublicKey,
    OID_Ed25519,
    OID_RSAEncryption,
    SIGNATURE_HASH_ALGORITHMS,
    SIGNATURE_KEY_OIDS,
} from './OIDMap';
import type { HashAlgorithm, SigningAlgorithm } from './types';

/**
 * Resolves the verification algorithm from a declared signatureAlgorithm and checks that the signer key matches it.
 * The signature OID selects the scheme; the key must be of the type that scheme requires (RFC 4055, RFC 5758, RFC 8410).
 * Unknown signature OIDs and mismatched keys return `undefined`; the key's scheme is never substituted.
 * @param digestHash Hash of the digest algorithm, used only by the generic rsaEncryption and id-ecPublicKey signature OIDs (RFC 5652 section 5.3)
 * @param keyAlgorithmParams Key's algorithm parameters; for an RSASSA-PSS key they are RSASSA-PSS-params that the signature must respect
 */
export function resolveSignatureAlgorithm(
    signatureAlgorithm: AlgorithmIdentifier,
    keyOid: string,
    namedCurveOID: string | undefined,
    digestHash?: HashAlgorithm,
    keyAlgorithmParams?: AlgorithmIdentifier['algorithmParams'],
): SigningAlgorithm | undefined {
    const sigOid = signatureAlgorithm.algorithmId;
    if (sigOid === id_RSASSA_PSS) {
        const isRsaKey = keyOid === OID_RSAEncryption || keyOid === id_RSASSA_PSS;
        if (!isRsaKey) return undefined;
        return getPssAlgorithm(signatureAlgorithm, keyOid === id_RSASSA_PSS ? keyAlgorithmParams : undefined);
    }
    if (sigOid === OID_Ed25519) {
        return keyOid === OID_Ed25519 ? Crypto.getSigningAlgorithmByOID(OID_Ed25519) : undefined;
    }

    const isGenericOid = sigOid === OID_RSAEncryption || sigOid === OID_ECPublicKey;
    const hash = SIGNATURE_HASH_ALGORITHMS[sigOid] ?? (isGenericOid ? digestHash : undefined);
    if (!hash || SIGNATURE_KEY_OIDS[sigOid] !== keyOid) return undefined;
    // The key type is checked above, so the hash selects the scheme for that key type
    return Crypto.getSigningAlgorithmByOID(keyOid, hash, namedCurveOID);
}

interface PssParams {
    hash: HashAlgorithm;
    hashOid: string;
    saltLength: number;
}

/**
 * Parses RSASSA-PSS-params (RFC 4055 section 3.1) into the subset WebCrypto can apply.
 * WebCrypto always applies MGF1 with the message hash and a trailer field of 1, so any other declaration is rejected.
 */
function parsePssParams(algorithmParams: unknown): PssParams | undefined {
    const paramsBytes = (algorithmParams as asn1js.BaseBlock).toBER();
    const params = AsnConvert.parse(new Uint8Array(paramsBytes), RsaSaPssParams);
    const hashName = CERT_ID_HASH_NAMES[params.hashAlgorithm.algorithm];
    // The C2PA certificate profile (14.5.1.1) only allows SHA-256, SHA-384 and SHA-512 for RSASSA-PSS
    if (!hashName || hashName === 'SHA-1') return undefined;
    if (params.trailerField !== 1 || params.maskGenAlgorithm.algorithm !== id_mgf1) return undefined;
    if (!params.maskGenAlgorithm.parameters) return undefined;
    const maskHash = AsnConvert.parse(params.maskGenAlgorithm.parameters, AsnAlgorithmIdentifier).algorithm;
    if (maskHash !== params.hashAlgorithm.algorithm) return undefined;
    return { hash: hashName as HashAlgorithm, hashOid: params.hashAlgorithm.algorithm, saltLength: params.saltLength };
}

/**
 * Maps the signature's RSASSA-PSS-params to a signing algorithm. Explicit parameters are required.
 * A key that declares RSASSA-PSS-params only accepts the same hash, and a salt at least as long as its own.
 */
function getPssAlgorithm(
    signatureAlgorithm: AlgorithmIdentifier,
    keyAlgorithmParams: AlgorithmIdentifier['algorithmParams'],
): SigningAlgorithm | undefined {
    if (!signatureAlgorithm.algorithmParams) return undefined;
    const sig = parsePssParams(signatureAlgorithm.algorithmParams);
    if (!sig) return undefined;
    if (keyAlgorithmParams) {
        const key = parsePssParams(keyAlgorithmParams);
        if (key?.hashOid !== sig.hashOid || sig.saltLength < (key?.saltLength ?? Infinity)) return undefined;
    }

    return { name: 'RSA-PSS', hash: sig.hash, saltLength: sig.saltLength };
}
