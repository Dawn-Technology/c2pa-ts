import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { X509Certificate } from '@peculiar/x509';
import { describe, it } from 'bun:test';
import { evaluateRevocationStatus } from '../src/cose/OcspRevocation';
import { ValidationStatusCode } from '../src/manifest';

/**
 * Live OCSP tests. Start a responder first (see tests/fixtures/ocsp/run-responder.sh), then run:
 *   OCSP_LIVE_URL=http://127.0.0.1:2560/ocsp bun test tests/ocsp-live.test.ts
 * Without OCSP_LIVE_URL the suite is skipped.
 */
const LIVE_URL = process.env.OCSP_LIVE_URL;
const FIXTURES = fileURLToPath(new URL('./fixtures/ocsp/', import.meta.url));
const readPem = (name: string) => new X509Certificate(readFileSync(`${FIXTURES}${name}`, 'utf8'));

describe.skipIf(!LIVE_URL)('OCSP revocation: live responder', () => {
    const ca = readPem('ca.pem');

    it('reports a good certificate as not revoked', async () => {
        const code = await evaluateRevocationStatus({
            certificate: readPem('leaf-good.pem'),
            issuer: ca,
            attestedTime: new Date(),
            hasTimestamp: false,
            options: { ocsp: { checkOnline: true, responderUrl: LIVE_URL, timeoutMs: 10000 } },
            stapledResponses: [],
        });
        assert.equal(code, ValidationStatusCode.SigningCredentialNotRevoked);
    });

    it('reports a revoked certificate as revoked', async () => {
        const code = await evaluateRevocationStatus({
            certificate: readPem('leaf-revoked.pem'),
            issuer: ca,
            attestedTime: new Date(),
            hasTimestamp: false,
            options: { ocsp: { checkOnline: true, responderUrl: LIVE_URL, timeoutMs: 10000 } },
            stapledResponses: [],
        });
        assert.equal(code, ValidationStatusCode.SigningCredentialOCSPRevoked);
    });

    it('reports an unreachable responder as inaccessible', async () => {
        const code = await evaluateRevocationStatus({
            certificate: readPem('leaf-good.pem'),
            issuer: ca,
            attestedTime: new Date(),
            hasTimestamp: false,
            options: { ocsp: { checkOnline: true, responderUrl: 'http://127.0.0.1:1/ocsp', timeoutMs: 2000 } },
            stapledResponses: [],
        });
        assert.equal(code, ValidationStatusCode.SigningCredentialOCSPInaccessible);
    });
});
