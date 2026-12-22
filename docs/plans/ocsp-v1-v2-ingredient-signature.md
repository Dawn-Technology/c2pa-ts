# Plan: validate v1/v2 ingredient claim signatures with online OCSP

Status: not implemented.

## Problem

`IngredientAssertion.validate(manifest, validationOptions)` forwards the options (trust anchors, online OCSP) only to the claim signature check that follows the v3 fields. That whole block sits under `if (this.activeManifest)` and uses `this.claimSignature`. v1/v2 ingredients reference their manifest through `c2pa_manifest`, so they skip the block. A revoked ingredient created by the normal factory workflow (`IngredientAssertionFactory` sets `c2pa_manifest`) never gets an online OCSP check.

## Current state

- `src/manifest/assertions/IngredientAssertion.ts`, `validate()`:
  - v3: `activeManifest` is a `self#jumbf=/c2pa/<label>` URI. `claimSignature` is a hashed URI. The label is extracted with a regex, the manifest is fetched with `parentStore.getManifestByLabel`, and `Signature.validate(claimBytes, validationOptions)` runs.
  - v1/v2: `c2pa_manifest` is only mapped in `setContentV1`/`setContentV2`. `validate()` never reads it.
- `IngredientAssertionFactory` writes `c2pa_manifest` as `/c2pa/<label>/c2pa.claim.v2`, a URI to the claim, not to the manifest. The label regex must accept this form as well as `self#jumbf=/c2pa/<label>`.
- `src/manifest/Manifest.ts`, `validateSingleIngredient`, adds `IngredientUnknownProvenance` when `activeManifest` is missing. That is wrong for v1/v2 ingredients that do have `c2pa_manifest`.
- `tests/ocsp-ingredient.test.ts` covers v3 only (`ingredient.activeManifest = ...`).

## Changes

1. **Reference resolution** in `IngredientAssertion`: add a private `getReferencedManifestUri()` that returns `activeManifest?.uri ?? c2pa_manifest?.uri`.
   - Add a private `resolveReferencedManifest(manifest)` that extracts the label with a tolerant regex (`/c2pa/<label>` optionally prefixed by `self#jumbf=`, optionally followed by `/c2pa.claim...`), then calls `getManifestByLabel`. It throws `Referenced manifest not found` when there is no match.
   - Reuse it for the v3 path, so there is one lookup.

2. **Validate on any reference** in `validate()`: change the outer condition to "has `activeManifest` or `c2pa_manifest`".
   - Hash check: v3 already checks `claimSignature`. For v1/v2, verify the `c2pa_manifest` hash if `validateIngredient` supports it. Otherwise record this as a known gap and do not add new hash semantics in this change.
   - Always validate the referenced manifest's claim signature with `validationOptions` when the manifest resolves. Do not require `claimSignature`, which only exists in v3.
   - Keep the status codes: `IngredientClaimSignatureValidated`, `IngredientClaimSignatureMismatch`, `IngredientClaimSignatureMissing`, `IngredientManifestMissing`.
   - Extract the signature block into a private `validateClaimSignature(ingredientManifest, validationOptions, result)` and remove the duplicate `if (ingredientManifest?.claim)` check.

3. **`Manifest.validateSingleIngredient`**: emit `IngredientUnknownProvenance` only when neither `activeManifest` nor `c2pa_manifest` is set.

4. **Open check before coding**: make sure `validateIngredient` and `Manifest` flows do not double validate the ingredient manifest (the ingredient's own manifest is also validated as part of the store). If it does, only the signature check with options is new here.

## Tests

Add to `tests/ocsp-ingredient.test.ts`, reusing its helpers but building the ingredient with `IngredientAssertionFactory` (v2, `c2pa_manifest`) in place of hand-set `activeManifest`:

- Online OCSP enabled: the responder is queried for the v2 ingredient claim signature.
- Revoked ingredient credential: the asset is rejected.
- Online checks disabled: no query, the revoked ingredient is accepted.
- A v1 ingredient with `c2pa_manifest` behaves the same (parameterize on version).
- `c2pa_manifest` pointing to a missing label gives `IngredientManifestMissing`.
- No reference at all still gives `IngredientUnknownProvenance`.

Run `bun test tests/ocsp-ingredient.test.ts tests/manifest tests/factory.test.ts`, then the full suite and lint.

## Risks

- Existing fixtures with v1/v2 ingredients (for example `trustnxt-icon-signed-v2-bmff.heic`) now get an extra signature validation. Their expected status lists may gain `ingredient.claimSignature.validated` entries or new failures if the fixture signature does not validate without trust anchors. Check the manifest and factory tests for changes.
- Wording of the status codes was written for v3. Confirm they are valid for v1/v2 in the C2PA 2.x spec before reusing them.
