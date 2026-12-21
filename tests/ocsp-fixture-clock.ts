import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import * as pkijs from 'pkijs';

const FIXTURES = fileURLToPath(new URL('./fixtures/ocsp/', import.meta.url));
const HOUR_MS = 60 * 60 * 1000;

function thisUpdateOf(name: string): Date {
    const ocsp = pkijs.OCSPResponse.fromBER(new Uint8Array(readFileSync(`${FIXTURES}${name}`)));
    const basic = pkijs.BasicOCSPResponse.fromBER(ocsp.responseBytes!.response.valueBlock.valueHexView.slice().buffer);
    return basic.tbsResponseData.responses[0].thisUpdate;
}

/**
 * generate.sh stamps thisUpdate and producedAt from the wall clock, so regenerating the fixtures moves them.
 * The OCSP tests take their evaluation times from the committed fixtures instead of a fixed date.
 */
export const FIXTURE_THIS_UPDATE = thisUpdateOf('leaf-good.der');

// Latest thisUpdate across all fixture responses, so every fixture is already produced at FIXTURE_NOW
const LATEST_THIS_UPDATE = readdirSync(FIXTURES)
    .filter(name => name.endsWith('.der'))
    .map(thisUpdateOf)
    .reduce((latest, date) => (date > latest ? date : latest), FIXTURE_THIS_UPDATE);

export const FIXTURE_NOW = new Date(LATEST_THIS_UPDATE.getTime() + HOUR_MS);
