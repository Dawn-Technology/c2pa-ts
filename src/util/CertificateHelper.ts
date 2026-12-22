import { X509Certificate } from '@peculiar/x509';
import * as asn1js from 'asn1js';
import * as pkijs from 'pkijs';
import { BinaryHelper } from './BinaryHelper';

export class CertificateHelper {
    public static toPkiCertificate(certificate: X509Certificate): pkijs.Certificate {
        return pkijs.Certificate.fromBER(certificate.rawData);
    }

    public static childBlocks(block: asn1js.BaseBlock): asn1js.BaseBlock[] {
        return (block.valueBlock as { value?: asn1js.BaseBlock[] }).value ?? [];
    }

    public static octets(block: asn1js.OctetString): Uint8Array {
        return new Uint8Array(block.valueBlock.valueHexView);
    }

    public static octetsEqual(expected: asn1js.OctetString, actual: asn1js.OctetString): boolean {
        return BinaryHelper.bufEqual(CertificateHelper.octets(expected), CertificateHelper.octets(actual));
    }
}
