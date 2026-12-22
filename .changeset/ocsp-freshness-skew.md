---
'@dawn-technology/c2pa-ts': patch
---

Judge online OCSP freshness at validation time with a clock-skew tolerance (`ocsp.clockSkewMs`, default 5 minutes) and compare the signing time only with `revocationTime`.
