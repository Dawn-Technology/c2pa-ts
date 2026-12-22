import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { X509Certificate } from '@peculiar/x509';
import { afterEach, describe, it, setSystemTime } from 'bun:test';
import { Ocsp } from '../src/cose/OcspRevocation';
import type { OcspEvaluationInput, OcspStaplingOptions } from '../src/cose/types';
import { ValidationStatusCode } from '../src/manifest';
import type { OcspOptions } from '../src/manifest/ValidationOptions';
import { FIXTURE_NOW, FIXTURE_THIS_UPDATE } from './ocsp-fixture-clock';

const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;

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
const fetchStapledResponse = (certificate: X509Certificate, issuer: X509Certificate, options: OcspStaplingOptions) =>
    new Ocsp(certificate, issuer, options).fetchStapledResponse(options, new Date());

const FIXTURES = fileURLToPath(new URL('./fixtures/ocsp/', import.meta.url));

const readPem = (name: string) => new X509Certificate(readFileSync(`${FIXTURES}${name}`, 'utf8'));
const readDer = (name: string) => new Uint8Array(readFileSync(`${FIXTURES}${name}`));

const ca = readPem('ca.pem');
const good = readPem('leaf-good.pem');
const revoked = readPem('leaf-revoked.pem');
const removed = readPem('leaf-removed.pem');
const unknown = readPem('leaf-unknown.pem');

const responses = {
    good: readDer('leaf-good.der'),
    revoked: readDer('leaf-revoked.der'),
    removed: readDer('leaf-removed.der'),
    unknown: readDer('leaf-unknown.der'),
    rogue: readDer('rogue-signed.der'),
    lateRevoked: readDer('leaf-revoked-late.der'),
    noNextUpdate: readDer('leaf-good-no-nextupdate.der'),
    delegatedGood: readDer('delegated-good.der'),
    delegatedGoodByKey: readDer('delegated-good-bykey.der'),
    delegatedExpired: readDer('delegated-expired.der'),
    delegatedCaFlag: readDer('delegated-ca.der'),
    delegatedNoDigitalSignature: readDer('delegated-no-digsig.der'),
};

const NOW = FIXTURE_NOW;
const FAR_FUTURE = new Date('2100-01-01T00:00:00Z');

/** Transport that answers with a fixed response and records the request */
function fixedTransport(response: Uint8Array) {
    const calls: { url: string; request: Uint8Array }[] = [];
    const transport: NonNullable<OcspOptions['transport']> = async (url, request) => {
        calls.push({ url, request });
        return response;
    };
    return { transport, calls };
}

const failingTransport: NonNullable<OcspOptions['transport']> = async () => {
    throw new Error('network down');
};

async function online(
    certificate: X509Certificate,
    der: Uint8Array,
    attestedTime: Date = NOW,
): Promise<ValidationStatusCode | undefined> {
    return evaluateRevocationStatus({
        certificate,
        issuer: ca,
        attestedTime,
        hasTimestamp: false,
        options: { ocsp: { checkOnline: true, transport: fixedTransport(der).transport } },
        stapledResponses: [],
    });
}

async function signedOnline(
    certificate: X509Certificate,
    der: Uint8Array,
    attestedTime: Date,
): Promise<ValidationStatusCode | undefined> {
    return evaluateRevocationStatus({
        certificate,
        issuer: ca,
        attestedTime,
        hasTimestamp: true,
        options: { ocsp: { checkOnline: true, transport: fixedTransport(der).transport } },
        stapledResponses: [],
    });
}

describe('OCSP revocation: online responses', () => {
    it('reports a good certificate as not revoked', async () => {
        assert.equal(await online(good, responses.good), ValidationStatusCode.SigningCredentialNotRevoked);
    });

    it('reports a revoked certificate as revoked', async () => {
        assert.equal(await online(revoked, responses.revoked), ValidationStatusCode.SigningCredentialOCSPRevoked);
    });

    it('treats removeFromCRL as not revoked', async () => {
        assert.equal(await online(removed, responses.removed), ValidationStatusCode.SigningCredentialNotRevoked);
    });

    it('reports an unknown certificate as unknown', async () => {
        assert.equal(await online(unknown, responses.unknown), ValidationStatusCode.SigningCredentialOCSPUnknown);
    });

    it('rejects a good status outside the validity window', async () => {
        assert.equal(await online(good, responses.good, FAR_FUTURE), ValidationStatusCode.SigningCredentialOCSPRevoked);
    });

    it('reports inaccessible when the response is signed by an untrusted responder', async () => {
        assert.equal(await online(good, responses.rogue), ValidationStatusCode.SigningCredentialOCSPInaccessible);
    });

    it('accepts a good status when the response has no nextUpdate', async () => {
        assert.equal(
            await online(good, responses.noNextUpdate, new Date(FIXTURE_THIS_UPDATE.getTime() + HOUR_MS)),
            ValidationStatusCode.SigningCredentialNotRevoked,
        );
    });

    it('accepts a response signed by a delegated responder (byName)', async () => {
        assert.equal(await online(good, responses.delegatedGood), ValidationStatusCode.SigningCredentialNotRevoked);
    });

    it('accepts a response signed by a delegated responder (byKey)', async () => {
        assert.equal(
            await online(good, responses.delegatedGoodByKey),
            ValidationStatusCode.SigningCredentialNotRevoked,
        );
    });

    it('reports inaccessible when the delegated responder certificate is expired', async () => {
        assert.equal(
            await online(good, responses.delegatedExpired),
            ValidationStatusCode.SigningCredentialOCSPInaccessible,
        );
    });

    it('reports inaccessible when the delegated responder certificate has the CA flag set', async () => {
        assert.equal(
            await online(good, responses.delegatedCaFlag),
            ValidationStatusCode.SigningCredentialOCSPInaccessible,
        );
    });

    it('reports inaccessible when the delegated responder KeyUsage lacks digitalSignature', async () => {
        assert.equal(
            await online(good, responses.delegatedNoDigitalSignature),
            ValidationStatusCode.SigningCredentialOCSPInaccessible,
        );
    });

    it('reports inaccessible when the transport fails', async () => {
        const code = await evaluateRevocationStatus({
            certificate: good,
            issuer: ca,
            attestedTime: NOW,
            hasTimestamp: false,
            options: { ocsp: { checkOnline: true, transport: failingTransport } },
            stapledResponses: [],
        });
        assert.equal(code, ValidationStatusCode.SigningCredentialOCSPInaccessible);
    });

    it('rejects a non-http responder URL without contacting it', async () => {
        const code = await evaluateRevocationStatus({
            certificate: good,
            issuer: ca,
            attestedTime: NOW,
            hasTimestamp: false,
            options: { ocsp: { checkOnline: true, responderUrl: 'file:///etc/passwd' } },
            stapledResponses: [],
        });
        assert.equal(code, ValidationStatusCode.SigningCredentialOCSPInaccessible);
    });

    it('reports inaccessible when the transport returns garbage', async () => {
        assert.equal(
            await online(good, new Uint8Array([1, 2, 3])),
            ValidationStatusCode.SigningCredentialOCSPInaccessible,
        );
    });

    it('is skipped by default (online checks are opt-in)', async () => {
        const code = await evaluateRevocationStatus({
            certificate: good,
            issuer: ca,
            attestedTime: NOW,
            hasTimestamp: false,
            options: {},
            stapledResponses: [],
        });
        assert.equal(code, ValidationStatusCode.SigningCredentialOCSPSkipped);
    });

    it('sends the request to the AIA responder URL', async () => {
        const { transport, calls } = fixedTransport(responses.good);
        await evaluateRevocationStatus({
            certificate: good,
            issuer: ca,
            attestedTime: NOW,
            hasTimestamp: false,
            options: { ocsp: { checkOnline: true, transport } },
            stapledResponses: [],
        });
        assert.equal(calls.length, 1);
        assert.equal(calls[0].url, 'http://127.0.0.1:2560/ocsp');
        assert.equal(calls[0].request[0], 0x30, 'request must be a DER SEQUENCE');
    });

    it('uses ocsp.responderUrl instead of the AIA URL', async () => {
        const { transport, calls } = fixedTransport(responses.good);
        await evaluateRevocationStatus({
            certificate: good,
            issuer: ca,
            attestedTime: NOW,
            hasTimestamp: false,
            options: { ocsp: { checkOnline: true, transport, responderUrl: 'http://localhost:9999/' } },
            stapledResponses: [],
        });
        assert.equal(calls[0].url, 'http://localhost:9999/');
    });
});

describe('OCSP revocation: stapled responses', () => {
    it('accepts a good stapled response when a timestamp is valid', async () => {
        const code = await evaluateRevocationStatus({
            certificate: good,
            issuer: ca,
            attestedTime: NOW,
            hasTimestamp: true,
            options: {},
            stapledResponses: [responses.good],
        });
        assert.equal(code, ValidationStatusCode.SigningCredentialNotRevoked);
    });

    it('rejects a revoked stapled response as revoked', async () => {
        const code = await evaluateRevocationStatus({
            certificate: revoked,
            issuer: ca,
            attestedTime: NOW,
            hasTimestamp: true,
            options: {},
            stapledResponses: [responses.revoked],
        });
        assert.equal(code, ValidationStatusCode.SigningCredentialOCSPRevoked);
    });

    it('rejects a stapled response outside the window as revoked', async () => {
        const code = await evaluateRevocationStatus({
            certificate: good,
            issuer: ca,
            attestedTime: FAR_FUTURE,
            hasTimestamp: true,
            options: {},
            stapledResponses: [responses.good],
        });
        assert.equal(code, ValidationStatusCode.SigningCredentialOCSPRevoked);
    });

    it('ignores stapled responses without a valid timestamp and falls back to online', async () => {
        const code = await evaluateRevocationStatus({
            certificate: good,
            issuer: ca,
            attestedTime: NOW,
            hasTimestamp: false,
            options: {},
            stapledResponses: [responses.good],
        });
        assert.equal(code, ValidationStatusCode.SigningCredentialOCSPSkipped);
    });

    it('rejects a stapled response from an untrusted responder as revoked', async () => {
        const code = await evaluateRevocationStatus({
            certificate: good,
            issuer: ca,
            attestedTime: NOW,
            hasTimestamp: true,
            options: {},
            stapledResponses: [responses.rogue],
        });
        assert.equal(code, ValidationStatusCode.SigningCredentialOCSPRevoked);
    });

    it('rejects a stapled response without nextUpdate outside the producedAt bound', async () => {
        const code = await evaluateRevocationStatus({
            certificate: good,
            issuer: ca,
            attestedTime: FAR_FUTURE,
            hasTimestamp: true,
            options: {},
            stapledResponses: [responses.noNextUpdate],
        });
        assert.equal(code, ValidationStatusCode.SigningCredentialOCSPRevoked);
    });
});

describe('OCSP revocation: fetching a response to staple', () => {
    it('returns the responder bytes for a good certificate', async () => {
        const { transport, calls } = fixedTransport(responses.good);
        const stapled = await fetchStapledResponse(good, ca, { transport, responderUrl: 'http://localhost:9999/' });
        assert.deepEqual(stapled, responses.good);
        assert.equal(calls[0].url, 'http://localhost:9999/');
    });

    it('rejects a response that does not report the certificate as good', async () => {
        await assert.rejects(
            fetchStapledResponse(revoked, ca, { transport: fixedTransport(responses.revoked).transport }),
            /does not report the signing certificate as good/,
        );
    });

    it('rejects when no responder URL is available', async () => {
        await assert.rejects(
            fetchStapledResponse(ca, ca, { transport: failingTransport }),
            /has no OCSP responder URL|network down/,
        );
    });

    it('accepts a good response generated after the attested time', async () => {
        // thisUpdate is after the attested time, as when the responder answers after the time-stamp
        const options = { transport: fixedTransport(responses.good).transport };
        const stapled = await new Ocsp(good, ca, options).fetchStapledResponse(
            options,
            new Date(FIXTURE_THIS_UPDATE.getTime() - HOUR_MS * 1.5),
        );
        assert.deepEqual(stapled, responses.good);
    });

    it('rejects a response revoked after the attested time, which the stapled rules reject', async () => {
        const lateRevoked = readPem('leaf-revoked-late.pem');
        const options = { transport: fixedTransport(responses.lateRevoked).transport };
        await assert.rejects(
            new Ocsp(lateRevoked, ca, options).fetchStapledResponse(options, NOW),
            /does not report the signing certificate as good/,
        );
    });
});

describe('OCSP revocation: revoked after signing (online, time-stamped)', () => {
    const lateRevoked = readPem('leaf-revoked-late.pem');
    const AFTER_REVOCATION = new Date('2031-01-01T00:00:00Z');

    it('accepts a revoked status when the attested time precedes the revocation time', async () => {
        assert.equal(
            await signedOnline(lateRevoked, responses.lateRevoked, NOW),
            ValidationStatusCode.SigningCredentialNotRevoked,
        );
    });

    it('rejects a revoked status when the attested time follows the revocation time', async () => {
        assert.equal(
            await signedOnline(lateRevoked, responses.lateRevoked, AFTER_REVOCATION),
            ValidationStatusCode.SigningCredentialOCSPRevoked,
        );
    });

    it('rejects a revoked status without a time-stamp', async () => {
        assert.equal(
            await online(lateRevoked, responses.lateRevoked, NOW),
            ValidationStatusCode.SigningCredentialOCSPRevoked,
        );
    });

    it('accepts a fresh good status when the attested time precedes thisUpdate', async () => {
        const code = await evaluateRevocationStatus({
            certificate: good,
            issuer: ca,
            attestedTime: new Date(FIXTURE_THIS_UPDATE.getTime() - HOUR_MS * 1.5),
            hasTimestamp: true,
            validationTime: NOW,
            options: { ocsp: { checkOnline: true, transport: fixedTransport(responses.good).transport } },
            stapledResponses: [],
        });
        assert.equal(code, ValidationStatusCode.SigningCredentialNotRevoked);
    });
});

describe('OCSP revocation: freshness at validation time with clock skew', () => {
    const freshAt = (validationTime: Date, attestedTime: Date = NOW, clockSkewMs?: number) =>
        evaluateRevocationStatus({
            certificate: good,
            issuer: ca,
            attestedTime,
            hasTimestamp: true,
            validationTime,
            options: { ocsp: { checkOnline: true, clockSkewMs, transport: fixedTransport(responses.good).transport } },
            stapledResponses: [],
        });
    const MINUTE_MS = 60 * 1000;

    it('accepts a thisUpdate slightly after validation time (responder clock ahead)', async () => {
        assert.equal(
            await freshAt(new Date(FIXTURE_THIS_UPDATE.getTime() - MINUTE_MS)),
            ValidationStatusCode.SigningCredentialNotRevoked,
        );
    });

    it('rejects a thisUpdate beyond the clock skew tolerance', async () => {
        assert.equal(
            await freshAt(new Date(FIXTURE_THIS_UPDATE.getTime() - 10 * MINUTE_MS)),
            ValidationStatusCode.SigningCredentialOCSPRevoked,
        );
    });

    it('honours a custom clock skew tolerance', async () => {
        const validationTime = new Date(FIXTURE_THIS_UPDATE.getTime() - 10 * MINUTE_MS);
        assert.equal(
            await freshAt(validationTime, NOW, 15 * MINUTE_MS),
            ValidationStatusCode.SigningCredentialNotRevoked,
        );
    });

    it('does not judge freshness by the signing time', async () => {
        assert.equal(
            await freshAt(NOW, new Date(FIXTURE_THIS_UPDATE.getTime() - 30 * DAY_MS)),
            ValidationStatusCode.SigningCredentialNotRevoked,
        );
    });
});

// Pins the c2pa-rs window: a good status without nextUpdate is valid for 24 hours after producedAt.
describe('OCSP revocation: c2pa-rs alignment (pinned)', () => {
    it('treats a good status without nextUpdate as outside the window after 24 hours', async () => {
        assert.equal(
            await online(good, responses.noNextUpdate, new Date(FIXTURE_THIS_UPDATE.getTime() + 2 * DAY_MS)),
            ValidationStatusCode.SigningCredentialOCSPRevoked,
        );
    });

    it('reports a good status before thisUpdate as revoked', async () => {
        assert.equal(
            await online(good, responses.good, new Date(FIXTURE_THIS_UPDATE.getTime() - HOUR_MS)),
            ValidationStatusCode.SigningCredentialOCSPRevoked,
        );
    });
});

describe('OCSP revocation: freshness clock', () => {
    afterEach(() => setSystemTime());

    // The clock is before thisUpdate when the request starts and after it once the responder has answered
    const slowTransport = async () => {
        setSystemTime(new Date(FIXTURE_THIS_UPDATE.getTime() + 1000));
        return responses.good;
    };
    const startBeforeThisUpdate = () => setSystemTime(new Date(FIXTURE_THIS_UPDATE.getTime() - 1000));

    it('judges an online response at the time it arrived', async () => {
        startBeforeThisUpdate();
        const code = await new Ocsp(good, ca, {
            checkOnline: true,
            clockSkewMs: 0,
            responderUrl: 'http://localhost:9999/',
            transport: slowTransport,
        }).evaluateRevocationStatus({ attestedTime: new Date(), hasTimestamp: false, stapledResponses: [] });
        assert.equal(code, ValidationStatusCode.SigningCredentialNotRevoked);
    });

    it('judges a response to staple at the time it arrived', async () => {
        startBeforeThisUpdate();
        const options = { clockSkewMs: 0, transport: slowTransport, responderUrl: 'http://localhost:9999/' };
        const stapled = await new Ocsp(good, ca, options).fetchStapledResponse(options, new Date());
        assert.deepEqual(stapled, responses.good);
    });
});
