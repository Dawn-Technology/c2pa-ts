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
 */
export function resolveSignatureAlgorithm(
    signatureAlgorithm: AlgorithmIdentifier,
    keyOid: string,
    namedCurveOID: string | undefined,
    digestHash?: HashAlgorithm,
): SigningAlgorithm | undefined {
    const sigOid = signatureAlgorithm.algorithmId;
    if (sigOid === id_RSASSA_PSS) {
        const isRsaKey = keyOid === OID_RSAEncryption || keyOid === id_RSASSA_PSS;
        return isRsaKey ? getPssAlgorithm(signatureAlgorithm) : undefined;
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

/**
 * Maps RSASSA-PSS-params (RFC 4055 section 3.1) to a signing algorithm. Explicit parameters are required.
 * WebCrypto always applies MGF1 with the message hash and a trailer field of 1, so any other declaration is rejected.
 */
function getPssAlgorithm(signatureAlgorithm: AlgorithmIdentifier): SigningAlgorithm | undefined {
    if (!signatureAlgorithm.algorithmParams) return undefined;
    const paramsBytes = (signatureAlgorithm.algorithmParams as asn1js.BaseBlock).toBER();
    const params = AsnConvert.parse(new Uint8Array(paramsBytes), RsaSaPssParams);
    const hashName = CERT_ID_HASH_NAMES[params.hashAlgorithm.algorithm];
    // The C2PA certificate profile (14.5.1.1) only allows SHA-256, SHA-384 and SHA-512 for RSASSA-PSS
    if (!hashName || hashName === 'SHA-1') return undefined;
    if (params.trailerField !== 1 || params.maskGenAlgorithm.algorithm !== id_mgf1) return undefined;
    if (!params.maskGenAlgorithm.parameters) return undefined;
    const maskHash = AsnConvert.parse(params.maskGenAlgorithm.parameters, AsnAlgorithmIdentifier).algorithm;
    if (maskHash !== params.hashAlgorithm.algorithm) return undefined;
    return { name: 'RSA-PSS', hash: hashName as HashAlgorithm, saltLength: params.saltLength };
}
