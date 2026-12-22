import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as fs from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { X509Certificate } from '@peculiar/x509';
import { beforeAll, describe, it } from 'bun:test';
import { JPEG } from '../src/asset';
import { CoseAlgorithmIdentifier, LocalSigner } from '../src/cose';
import { SuperBox } from '../src/jumbf';
import {
    DataHashAssertion,
    IngredientAssertion,
    ManifestStore,
    RelationshipType,
    ValidationStatusCode,
} from '../src/manifest';
import type { OcspOptions } from '../src/manifest/ValidationOptions';
import { loadTestCertificate } from './utils/testCertificates';

const FIXTURES = fileURLToPath(new URL('./fixtures/ocsp/', import.meta.url));
const readPem = (name: string) => new X509Certificate(readFileSync(`${FIXTURES}${name}`, 'utf8'));
const readDer = (name: string) => new Uint8Array(readFileSync(`${FIXTURES}${name}`));

const ca = readPem('ca.pem');
const leaf = readPem('leaf-good.pem');
const stapled = readDer('leaf-good.der');
const tsaCertificate = new X509Certificate(readFileSync('tests/fixtures/sample_es256.pem'));

const readKey = (name: string) =>
    new Uint8Array(
        Buffer.from(
            readFileSync(`${FIXTURES}${name}`, 'utf8')
                .replace(/-{5}(BEGIN|END) .*-{5}/gm, '')
                .replace(/\s/gm, ''),
            'base64',
        ),
    );

const goodIngredient = { certificate: leaf, privateKey: readKey('leaf-good.key') };
const revokedIngredient = { certificate: readPem('leaf-revoked.pem'), privateKey: readKey('leaf-revoked.key') };

/** Signs an ingredient manifest without a stapled response and an active manifest with one, and embeds both in a JPEG. */
async function createAsset(
    ingredientSigner: { certificate: X509Certificate; privateKey: Uint8Array },
    tamper?: (reference: { uri: string; hash: Uint8Array; algorithm: string }) => void,
    omitClaimSignature = false,
) {
    const { timestampProvider } = await loadTestCertificate({
        name: 'ES256 sample certificate',
        certificateFile: 'tests/fixtures/sample_es256.pem',
        privateKeyFile: 'tests/fixtures/sample_es256.key',
        algorithm: CoseAlgorithmIdentifier.ES256,
    });
    const signer = new LocalSigner(goodIngredient.privateKey, leaf, [ca]);
    const ingredientManifestSigner = new LocalSigner(ingredientSigner.privateKey, ingredientSigner.certificate, [ca]);

    const asset = await JPEG.create(await fs.readFile('tests/fixtures/trustnxt-icon.jpg'));
    const store = new ManifestStore();
    const options = { assetFormat: 'image/jpeg', defaultHashAlgorithm: 'SHA-256' } as const;

    const ingredientManifest = store.createManifest({
        ...options,
        instanceID: 'ingredient-instance',
        signer: ingredientManifestSigner,
    });
    ingredientManifest.addAssertion(DataHashAssertion.create('SHA-256'));

    const activeManifest = store.createManifest({ ...options, instanceID: 'active-instance', signer });
    const dataHash = DataHashAssertion.create('SHA-256');
    activeManifest.addAssertion(dataHash);

    const ingredient = IngredientAssertion.createV3(RelationshipType.ParentOf);
    ingredient.activeManifest = {
        uri: `self#jumbf=/c2pa/${ingredientManifest.label}`,
        hash: new Uint8Array(32),
        algorithm: 'SHA-256',
    };
    if (!omitClaimSignature) {
        ingredient.claimSignature = {
            uri: `self#jumbf=/c2pa/${ingredientManifest.label}/c2pa.signature`,
            hash: new Uint8Array(32),
            algorithm: 'SHA-256',
        };
    }
    ingredient.validationResults = { activeManifest: { success: [], informational: [], failure: [] } };
    activeManifest.addAssertion(ingredient);

    await asset.ensureManifestSpace(store.measureSize());
    await dataHash.updateWithAsset(asset);

    await ingredientManifest.sign(ingredientManifestSigner, timestampProvider);
    if (ingredient.claimSignature) {
        await ingredientManifest.updateHashedReference(ingredient.claimSignature);
        tamper?.(ingredient.claimSignature);
    }
    await activeManifest.sign(signer, timestampProvider, { transport: async () => stapled });

    await asset.writeManifestJUMBF(store.getBytes());
    return JPEG.create(await asset.getDataRange());
}

async function validate(asset: JPEG, ocsp?: OcspOptions) {
    const jumbf = await asset.getManifestJUMBF();
    assert.ok(jumbf, 'no JUMBF found');
    const store = ManifestStore.read(SuperBox.fromBuffer(jumbf));
    return store.validate(asset, { trustAnchors: [ca], timestampTrustAnchors: [tsaCertificate], ocsp });
}

describe('OCSP revocation: ingredient manifests', () => {
    let asset: JPEG;
    let revokedAsset: JPEG;
    beforeAll(async () => {
        asset = await createAsset(goodIngredient);
        revokedAsset = await createAsset(revokedIngredient);
    });

    it('queries the OCSP responder for the ingredient claim signature when online checks are enabled', async () => {
        const requests: string[] = [];
        const result = await validate(asset, {
            checkOnline: true,
            transport: async url => {
                requests.push(url);
                return stapled;
            },
        });

        // The active manifest uses its stapled response, so the only online query is made for the ingredient
        assert.equal(requests.length, 1);
        assert.ok(
            result.statusEntries.some(e => e.code === ValidationStatusCode.IngredientClaimSignatureValidated),
            JSON.stringify(result.statusEntries),
        );
        assert.ok(result.isValid, 'Validation result invalid');
    });

    it('does not query the responder unless online checks are enabled', async () => {
        let requests = 0;
        const result = await validate(asset, {
            transport: async () => {
                requests++;
                return stapled;
            },
        });

        assert.equal(requests, 0);
        assert.ok(result.isValid, 'Validation result invalid');
    });

    it('rejects the asset when the ingredient signing credential is revoked', async () => {
        const result = await validate(revokedAsset, {
            checkOnline: true,
            transport: async () => readDer('leaf-revoked.der'),
        });

        const failures = result.statusEntries.filter(e => !e.success).map(e => e.code);
        assert.ok(failures.includes(ValidationStatusCode.SigningCredentialOCSPRevoked), failures.join());
        assert.ok(failures.includes(ValidationStatusCode.IngredientClaimSignatureMismatch), failures.join());
        assert.equal(result.isValid, false);
    });

    it('accepts the revoked ingredient when online checks are disabled', async () => {
        const result = await validate(revokedAsset);

        assert.ok(result.isValid, 'Validation result invalid');
    });

    it('rejects a mismatching claim signature digest', async () => {
        const result = await validate(await createAsset(goodIngredient, ref => (ref.hash = new Uint8Array(32))));

        const codes = result.statusEntries.filter(e => !e.success).map(e => e.code);
        assert.ok(codes.includes(ValidationStatusCode.IngredientClaimSignatureMismatch), codes.join());
        assert.ok(!result.statusEntries.some(e => e.code === ValidationStatusCode.IngredientClaimSignatureValidated));
    });

    it('rejects a v3 ingredient with an active manifest but no claim signature reference', async () => {
        const result = await validate(await createAsset(goodIngredient, undefined, true));

        const codes = result.statusEntries.filter(e => !e.success).map(e => e.code);
        assert.ok(codes.includes(ValidationStatusCode.IngredientClaimSignatureMissing), codes.join());
    });

    it('rejects a claim signature reference that does not identify the claim signature', async () => {
        const result = await validate(
            await createAsset(goodIngredient, ref => (ref.uri = ref.uri.replace('c2pa.signature', 'c2pa.signaturX'))),
        );

        const codes = result.statusEntries.filter(e => !e.success).map(e => e.code);
        assert.ok(codes.includes(ValidationStatusCode.IngredientClaimSignatureMissing), codes.join());
        assert.ok(!result.statusEntries.some(e => e.code === ValidationStatusCode.IngredientClaimSignatureValidated));
    });
});
