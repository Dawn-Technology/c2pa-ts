import { Asset } from '../asset';
import { IdentityClaimsAggregation, IdentitySigner, SignatureType } from '../cawg';
import { DataHashAssertion, IdentityAssertion, Manifest } from '../manifest';
import { TimestampProvider } from '../rfc3161';

export class IdentityAssertionFactory {
    /**
     * Create a manifest hard-binding assertion plus one CAWG identity assertion.
     *
     * Use this overload when a single identity signer should be attached.
     *
     * @param manifest - Manifest being populated and signed
     * @param asset - Asset the manifest is bound to
     * @param identitySigners - Single identity signer used to produce ICA credential
     * @returns Created hard-binding assertion and identity assertion
     */
    public static async add(
        manifest: Manifest,
        asset: Asset,
        identitySigners: IdentitySigner,
    ): Promise<{ dataHashAssertion: DataHashAssertion; identityAssertion: IdentityAssertion }>;

    /**
     * Create a manifest hard-binding assertion plus multiple CAWG identity assertions.
     *
     * Use this overload when multiple identity signers should be attached.
     *
     * @param manifest - Manifest being populated and signed
     * @param asset - Asset the manifest is bound to
     * @param identitySigners - Identity signers used to produce ICA credentials
     * @returns Created hard-binding assertion and identity assertions
     */
    public static async add(
        manifest: Manifest,
        asset: Asset,
        identitySigners: IdentitySigner[],
        timestampProvider?: TimestampProvider,
    ): Promise<{ dataHashAssertion: DataHashAssertion; identityAssertion: IdentityAssertion[] }>;

    /**
     * Create CAWG identity assertions and bind them to the active hard-binding assertion.
     *
     * Flow:
     * 1. Add hard-binding assertion placeholder.
     * 2. Add identity assertion placeholder(s) with reserved space.
     * 3. Sign manifest once to materialize claim assertion hashes.
     * 4. Replace placeholder hard-binding hash with actual hash.
     * 5. Build and sign ICA credential(s) and resize assertion padding.
     *
     * @param manifest - Manifest being populated and signed
     * @param asset - Asset the manifest is bound to
     * @param identitySigners - One or more identity signers
     * @returns Created hard-binding assertion and identity assertion(s)
     */
    public static async add(
        manifest: Manifest,
        asset: Asset,
        identitySigners: IdentitySigner | IdentitySigner[],
    ): Promise<{ dataHashAssertion: DataHashAssertion; identityAssertion: IdentityAssertion | IdentityAssertion[] }> {
        const signers: IdentitySigner[] = Array.isArray(identitySigners) ? identitySigners : [identitySigners];
        if (signers.some(signer => signer.signatureType !== SignatureType.IdentityClaimsAggregation)) {
            throw new Error('IdentityAssertion.create only supports identity claims aggregation signatures');
        }

        // Create a data hash assertion (hard binding)
        const dataHashAssertion = DataHashAssertion.create('SHA-256');
        manifest.addAssertion(dataHashAssertion);

        const isSingleSigner = !Array.isArray(identitySigners);
        const identityAssertions: IdentityAssertion[] = [];
        for (const [i, identitySigner] of signers.entries()) {
            // Create an ICA (identity claims aggregation) assertion with placeholder values
            const identityAssertion = new IdentityAssertion();
            // Set preliminary values with placeholder hash
            identityAssertion.setSignerPayload(
                [
                    {
                        url: `self#jumbf=c2pa.assertions/c2pa.hash.data`,
                        hash: new Uint8Array(32).fill(0x00),
                    },
                ],
                identitySigner.signatureType,
                identitySigner.roles,
            );
            // Reserve enough space up-front for the real COSE_Sign1 ICA credential.
            identityAssertion.setSignature(
                new Uint8Array(4096).fill(0xaa),
                new Uint8Array(256).fill(0x00),
                undefined,
                manifest,
            );

            if (i > 0) {
                identityAssertion.labelSuffix = i;
            }
            manifest.addAssertion(identityAssertion);
            identityAssertions.push(identityAssertion);
        }

        // Make space in the asset for the manifest (now includes ICA assertion)
        await asset.ensureManifestSpace(manifest.parentStore.measureSize());

        // Update the hard binding with the asset
        await dataHashAssertion.updateWithAsset(asset);

        if (!manifest.claim) {
            throw new Error('Manifest claim is missing');
        }
        const hardBindingRef = manifest.claim.assertions.find(
            ref => ref.uri === `self#jumbf=c2pa.assertions/${dataHashAssertion.fullLabel}`,
        );

        if (!hardBindingRef) {
            throw new Error('Hard binding reference is missing');
        }

        // Compute the hard binding hash directly; the claim signature is not needed for it.
        await manifest.updateHashedReference(hardBindingRef);

        for (let i = 0; i < identityAssertions.length; i++) {
            const identityAssertion = identityAssertions[i];
            const identitySigner = signers[i];

            // Update the ICA (identity claims aggregation) assertion with the correct hash
            identityAssertion.setSignerPayload(
                [
                    {
                        url: hardBindingRef.uri,
                        hash: hardBindingRef.hash,
                    },
                ],
                identitySigner.signatureType,
                identitySigner.roles,
            );

            const ica = new IdentityClaimsAggregation(identitySigner);
            // Build a verifiable credential bound to the finalized signer_payload.
            const icaCredential = IdentityClaimsAggregation.createIcaCredential(
                await identitySigner.issuerDid,
                identitySigner.verifiedIdentity,
                identityAssertion.signerPayload,
                new Date(),
            );

            // Produce COSE_Sign1 bytes and update padding to maintain reserved size.
            const icaSignature = await ica.createIcaSignature(icaCredential);
            identityAssertion.setSignature(icaSignature, new Uint8Array(256).fill(0x00), undefined, manifest);
        }

        // Return single or multiple identity assertions according to overload usage.
        return {
            dataHashAssertion,
            identityAssertion: isSingleSigner ? identityAssertions[0] : identityAssertions,
        };
    }
}
