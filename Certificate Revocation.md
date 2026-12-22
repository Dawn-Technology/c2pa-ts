14.5.2. Certificate Revocation
X.509 certificates support revocation status queries. A claim generator should use the Online Certificate Status Protocol (OCSP, see RFC 6960) and OCSP stapling (as originally conceptualized in RFC 6066, Section 8, but implemented as described in this clause) to implement revocation. The claim generator shall not use Certificate Revocation Lists (CRLs, see RFC 5280). ``

Using CRLs requires downloading the entire list of revoked certificates for each Certificate Authority encountered, which can be time-consuming. Although a CRL could be included in the same way an OCSP response is stapled, the potential size of a CRL relative to an OCSP response also makes this undesirable.

A conforming CA should include an AuthorityInfoAccess (AIA) extension (RFC 5280, section 4.2.2.1) to provide access information for the OCSP service operated by the CA.

If the certificate has an AIA extension, revocation information shall be stored in an unprotected header of the COSE_Sign1 structure with the string label rVals and the value’s schema shall follow the rVals rule in Example 3, “CDDL for rVals”:

Example 3. CDDL for rVals
; CBOR version of rVals and related structures based on JSON schema in https://www.etsi.org/deliver/etsi_ts/119100_119199/11918201/01.01.01_60/ts_11918201v010101p.pdf section 5.3.5.2
rVals = {
  "ocspVals": [1* bstr] 
}
The above definition is a CBOR adaptation of a subset of the schema from :jades:, section 5.3.5.2, which only stores OCSP responses, and stores them as binary strings.

Before signing a claim, if a signer’s certificate has the AIA extension, a signer should query the OCSP service indicated therein, capture the response, and store it in an element of the ocspVals array of the rVals header.

The process for validating the revocation status of certificates is described in more detail in Validate the Credential Revocation Information.

15.9. Validate the Credential Revocation Information
A validator will encounter one of the following three scenarios:

The signer’s credential does not support revocation status, or the credential’s issuer did not provide a method to query its revocation status. In this case, the validator shall treat the credential as not revoked.

The claim generator "stapled" an OCSP response for the signing credential in the rVals header of the COSE_Sign1 structure. In such a case, the validator shall decode and validate the stapled OCSP response as described below.

The claim generator did not "staple" an OCSP response for its signing credential or the C2PA Manifest does not have a time-stamp. In such a case, the validator should attempt to determine the revocation status of the signing credential by querying the OCSP responder as described below.

15.9.1. Determining revocation through OCSP response in rVals header
A validator shall decode the OCSP response per the requirements of RFC 6960, in particular RFC 6960, section 3. If it is accepted and if all of the following requirements are met, then this establishes that the signer’s certificate was not revoked at the time of signing.

The manifest has an attested time provided by a valid signed time-stamp.

There exists a SingleResponse in the responses array of the tbsResponseData field of the OCSP response such that:

The attested time from the time-stamp:

is earlier than thisUpdate, or

falls within the (thisUpdate,nextUpdate) interval, if nextUpdate is present, or

falls within the (thisUpdate,producedAt) interval where producedAt is the field in the containing ResponseData, if nextUpdate is not present,

The certStatus field of the SingleResponse is good, or revoked but with a revocationReason of removeFromCRL,

The removeFromCRL is unique amongst the values of revocationReason because it is equivalent to a good response. Despite being a type of revoked response, this response indicates the certificate had temporarily been put "on hold" (the certificateHold reason) previously due to some concern about its integrity, but that the concern has been resolved and the issuer is stating the certificate remains trustworthy.

The signer of the response is an "authorized responder" as defined by RFC 6960, section 4.2.2.2.

Validators shall check the revocationReason of any revoked response to disambiguate the removedFromCRL case from an actual revocation.

If the above conditions are met, the certificate shall be considered not revoked at the time of signing, the validator shall issue a signingCredential.ocsp.notRevoked success code. Otherwise the claim shall be rejected with a signingCredential.ocsp.revoked failure code.

15.9.2. Determining revocation for online OCSP response
If the rVals header is not present, or if the manifest does not have a time-stamp, the validator may choose to query the OCSP responder per the information in the AuthorityInfoAccess (AIA) extension (RFC 5280, section 4.2.2.1) of the Section 14.5, “X.509 Certificates”.

Querying the credential status method can reveal to an observer the identity of the asset being validated, and so this query is optional.

If the validator chooses not to perform an online OCSP check, it shall issue a signingCredential.ocsp.skipped informational code.

If the validator attempts to query the OCSP responder but is unable to receive a response, the validator shall issue a signingCredential.ocsp.inaccessible informational code.

If a response is received and accepted per the requirements of RFC 6960, it shall establish the signer’s certificate was not revoked at the time of signing if either of the following requirements is fulfilled:

The claim signature has a valid time-stamp, and the attested time falls within the (thisUpdate,nextUpdate) interval of the response, or

The claim signature does not have a sigTst or sigTst2 header but the current real-world time falls within the (thisUpdate,nextUpdate) interval of the response,

And both of the following requirements are fulfilled:

The certStatus field of the response is good, or revoked but with a revocationReason of removeFromCRL, and

The signer of the response is an "authorized responder" as defined by RFC 6960, section 4.2.2.2.

If the certStatus field of the response is revoked but with a revocationReason that is not removeFromCRL, it shall establish the signer’s certificate was not revoked at the time of signing if both of the following requirements are met:

The manifest has a valid time-stamp, and the attested time falls within the (thisUpdate,nextUpdate) interval of the response, and

The revocationTime in the response is after the attested time-stamp.

If the above conditions are met, the certificate shall be considered not revoked at the time of signing, the validator shall issue a signingCredential.ocsp.notRevoked success code.

Otherwise: . If the certStatus field of the response is unknown, the claim shall be rejected with a signingCredential.ocsp.unknown failure code. . Else, the certificate shall be considered revoked at the time of signing and the claim shall be rejected with a signingCredential.ocsp.revoked failure code.








### Certificate revocation (OCSP)

Revocation follows C2PA 2.1 (sections 14.5.2, 15.9). A stapled OCSP response in the `rVals` header is only used when the manifest has a valid time-stamp. Otherwise the signer's OCSP responder is queried, but only when you opt in, because a query reveals which asset is being validated. Without opt-in, validation reports `signingCredential.ocsp.skipped`.

```ts
// Validation: opt in to online OCSP checks (applies to the active manifest and its ingredients)
await manifests.validate(asset, {
    trustAnchors: [rootCertificate],
    ocsp: { checkOnline: true, timeoutMs: 5000 }, // responderUrl and transport are optional overrides
});

// Signing: staple an OCSP response; a timestamp provider is required
await manifest.sign(signer, timestampProvider, { timeoutMs: 5000 });
```

| Status code                           | Meaning                                                    |
| ------------------------------------- | ---------------------------------------------------------- |
| `signingCredential.ocsp.notRevoked`   | Not revoked at the time of signing                         |
| `signingCredential.ocsp.revoked`      | Revoked (also for unusable stapled responses), failure     |
| `signingCredential.ocsp.unknown`      | Responder does not know the certificate, failure           |
| `signingCredential.ocsp.skipped`      | Online check not enabled, informational                    |
| `signingCredential.ocsp.inaccessible` | No usable response from the responder, informational       |

An online response must be fresh at validation time (now), not at the signing time. The window `thisUpdate`..`nextUpdate` (or `producedAt` + `maxAgeMs` without `nextUpdate`) is widened by `clockSkewMs` (default 5 minutes) on both sides. The signing time is only compared with the `revocationTime` of a revoked status.

The freshness time is read after the responder has answered, so a `thisUpdate` produced while the request was in flight is not rejected as too new, also with `clockSkewMs: 0`.

Online requests are only made after the COSE claim signature has been verified, so an invalid signature never triggers a responder request. The default HTTP transport rejects responses larger than 1 MiB and stops reading the body as soon as the limit is exceeded; a response that is too large is reported as `signingCredential.ocsp.inaccessible`.

<p align="right">(<a href="#readme-top">back to top</a>)</p>











## Waar TS-gedrag (en dus de tests) afwijkt van c2pa-rs

1. **Onbruikbare stapled response**: TS geeft altijd `ocsp.revoked` (spec 15.9.1 letterlijk), bijvoorbeeld bij ondecodeerbare, gemanipuleerde, buiten-venster of onbetrouwbare responses. rs behandelt die als onbruikbaar en valt terug op certificate-status-assertion, online fetch of `ocsp.skipped`. In rs-tests heet dit `out_of_window_response_with_timestamp_is_inconclusive`.
2. **Stapled zonder geldige timestamp**: TS negeert de staple. rs evalueert hem wel, op basis van de huidige tijd.
3. **Good buiten venster, online**: TS geeft `revoked` (zie "rejects a good status outside the validity window"). rs geeft inconclusive, nooit `revoked`.
4. **Geen `nextUpdate`**: TS online is onbeperkt geldig (gepind in "divergence"-test). Stapled eindigt in TS op `producedAt`. rs gebruikt overal `producedAt + 24u`. Het gebied tussen `producedAt` en `producedAt+24u` is in TS niet getest.
5. **Intervalgrenzen**: TS gebruikt strikte vergelijkingen (`>` thisUpdate, `<` nextUpdate, volgens de spec). rs is inclusief (zie `good_time_boundaries…`). Geen TS-grenstest.
6. **`removeFromCRL`**: TS behandelt dit als good (spec). rs markeert het als revoked zodra `revocationTime <= signing time`, en logt nooit `notRevoked`. De TS-test "treats removeFromCRL as not revoked" bevestigt dus een gedrag dat rs niet heeft.
7. **Revoked ná signing**: TS geeft `notRevoked` ("revoked after signing"). rs geeft in dat geval geen status, dus geen `notRevoked`.
8. **`unknown`**: TS rapporteert een failure (`isInformationalRevocationCode` sluit `unknown` uit). rs logt het informational.
9. **CertID-hashes**: TS accepteert SHA-1/256/384/512 (testcases `certid-sha384/512`). rs alleen SHA-1 en SHA-256 (`hash_by_oid`).
10. **Response-signatures**: TS accepteert RSA-PSS (256/384/512). rs mapt PSS niet in `hash_alg_for_sig_alg` en negeert zulke responses.
11. **Meerdere stapled responses**: TS probeert ze allemaal. rs leest alleen het eerste element van `ocspVals`. rs verwerkt alle responses uit de certificate-status-assertion.
12. **Responder-autorisatie**: TS checkt delegated-certs tegen `producedAt`. rs checkt gestapled op signing time en opgehaald op "nu".
13. **Meerdere SingleResponses voor hetzelfde cert**: TS pakt de eerste match. rs doorloopt ze allemaal (tests `matching_good_response_suppresses…` en `later_good_response_keeps…`).
14. **Klokafwijking online**: TS tolereert standaard 5 minuten (`ocsp.clockSkewMs`) rond het online freshness-venster. rs vergelijkt strikt (`now >= thisUpdate`, `sdk/src/crypto/ocsp/mod.rs`) en documenteert geen tolerantie.

## Functionaliteit in c2pa-rs zonder TS-tegenhanger (en dus zonder test)

- **Certificate status assertion** (`c2pa.certificate-status`): lezen en verwerken, `builder.certificate_status_should_override`, en ophalen bij signing (`certificate_status_fetch`: All/Active). Er is geen `CertificateStatus` in `src`.
- **Beleidsmatrix**: `verify.ocsp_fetch_should_override` (live eerst, fallback op staple en assertion). rs test dit met 19 cases × sync/async (`check_status_policy_matrix`). TS kent alleen `checkOnline`.
- **Revocatie van issuing CA's**: rs bevraagt elke CA in de keten via zijn eigen AIA. Een revoked CA geeft `signingCredential.untrusted` en stopt vóór de leaf-fetch. TS controleert alleen de leaf.
- **Expliciet vertrouwde responder** (end-entity trust anchor/allowed list, zie `delegated_response_requires_issuing_ca_or_explicit_responder_trust`).
- **Issuer-controles**: rs verifieert dat de issuer echt het cert heeft uitgegeven, CA is en `keyCertSign` heeft (`certificate_issued_by`). Ook issuer-geldigheid en vertrouwen op responder-niveau. TS leunt op de eerdere ketenvalidatie.
- **Fetch-gedrag**: meerdere AIA-responders met fallback bij non-200 of oversize, een 1 MB-limiet, `Host`-header, progress-callback en cancellation, en SSRF-beperkingen (`allowed_network_hosts`, redirects). TS gebruikt alleen de eerste AIA-URL, heeft geen groottelimiet en `fetch` volgt redirects.
- **Request-encoding**: rs test byte-exact tegen openssl, inclusief NULL-parameters bij SHA-1. TS controleert alleen de structuur (zie "builds an OCSPRequest…"). rs hasht ook de issuernaam na her-encodering (canonical), TS gebruikt de ontvangen bytes.
- **Robuustheid**: `get_ocsp_der_requires_rvals_map_array_and_first_byte_string` (misvormde `rVals`), fractionele seconden in statustijden, ongeldige embedded certs (informational log), trailing bytes na response, `thisUpdate` in de toekomst ten opzichte van nu.
- **Alleen issuer in chain-lookup**: `revoked_lone_leaf_detected_after_issuer_resolved`. TS zoekt de issuer wel in trust anchors, maar test het niet. Ontbreekt de issuer, dan geeft TS stilzwijgend geen code terug.
- **ResponderID byName**: rs vergelijkt canoniek. TS vergelijkt ruwe DER van de subject, wat kan falen bij andere string-encodering.

## Wat TS test en rs niet heeft

- Signing-kant: TS haalt zelf een response op, valideert die als good en weigert zonder timestamp-provider. Dit staat in `ocsp-stapling.test.ts` en `fetchStapledResponse`. rs verwacht vooraf opgehaalde responses via `Signer::ocsp_vals()` en test alleen de reservegrootte.
- `GET`/`POST`-transportkeuze, `timeoutMs` en de transport-override.
- Afwijzing van responders buiten het C2PA-profiel (SHA-1-signature, RSA-1024, extra EKU, CA-flag) met expliciete tests. rs dekt dit deels via `ocsp_responder_requires_ocsp_signing_eku`.
- OCSP voor ingredient-manifesten via online check met `IngredientClaimSignatureMismatch`. rs gebruikt daarvoor de certificate-status-assertion.

## Aanbevolen volgende stappen

1. Beslis per divergentie (punt 1–8) of TS bewust spec-strikt blijft of rs volgt. Pin het gekozen gedrag met een test, zoals de bestaande "divergence from c2pa-rs"-describe al doet.
2. Voeg tests toe voor: `rVals`-structuur (geen array, geen bytes), issuer alleen via trust anchor, `thisUpdate` in de toekomst, grenswaarden `thisUpdate`/`nextUpdate`, meerdere SingleResponses voor één cert, en byte-exacte request-DER met NULL-parameters.
3. Overweeg: certificate-status-assertion, CA-revocatie, meerdere AIA-URLs, en een groottelimiet en redirectbeleid voor de online fetch.

Created 2 todos
