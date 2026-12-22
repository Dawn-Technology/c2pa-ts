#!/usr/bin/env sh
# Regenerates the OCSP test fixtures with OpenSSL (1.1.1 or newer).
# Keys and the CA database are written to ./work (not committed).
# Committed outputs: ca.pem, leaf-*.pem and the DER encoded responses (*.der).
set -eu
cd "$(dirname "$0")"

rm -rf work
mkdir -p work/newcerts
cd work
: > index.txt
echo 1000 > serial

cat > openssl.cnf <<'EOF'
[ ca ]
default_ca = ca_default

[ ca_default ]
dir = .
database = $dir/index.txt
new_certs_dir = $dir/newcerts
serial = $dir/serial
certificate = $dir/ca.pem
private_key = $dir/ca.key
default_md = sha256
default_days = 3650
policy = policy_any
unique_subject = no
copy_extensions = none

[ policy_any ]
commonName = supplied
EOF

cat > leaf.ext <<'EOF'
[ leaf ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = emailProtection
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
authorityInfoAccess = OCSP;URI:http://127.0.0.1:2560/ocsp
EOF

# Root CA (test only)
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -new -x509 -key ca.key -sha256 -days 3650 -subj "/CN=C2PA OCSP Test Root/O=c2pa-ts" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" -out ca.pem

# Rogue CA, used to create a response from an untrusted responder
openssl ecparam -name prime256v1 -genkey -noout -out rogue.key
openssl req -new -x509 -key rogue.key -sha256 -days 3650 -subj "/CN=Rogue OCSP Responder" -out rogue.pem

issue() {
    name=$1
    openssl ecparam -name prime256v1 -genkey -noout -out "$name.key"
    openssl req -new -key "$name.key" -subj "/CN=$name/O=c2pa-ts" -out "$name.csr"
    openssl ca -batch -config openssl.cnf -in "$name.csr" -extfile leaf.ext -extensions leaf \
        -notext -out "$name.pem"
}

issue leaf-good
issue leaf-revoked
issue leaf-removed
issue leaf-revoked-late

# Certificate that is not in the CA database, so OCSP answers unknown
openssl ecparam -name prime256v1 -genkey -noout -out leaf-unknown.key
openssl req -new -key leaf-unknown.key -subj "/CN=leaf-unknown/O=c2pa-ts" -out leaf-unknown.csr
openssl x509 -req -in leaf-unknown.csr -CA ca.pem -CAkey ca.key -CAcreateserial -sha256 -days 3650 \
    -extfile leaf.ext -extensions leaf -out leaf-unknown.pem

openssl ca -batch -config openssl.cnf -revoke leaf-revoked.pem -crl_reason keyCompromise
openssl ca -batch -config openssl.cnf -revoke leaf-removed.pem -crl_reason keyCompromise
openssl ca -batch -config openssl.cnf -revoke leaf-revoked-late.pem -crl_reason keyCompromise
# OpenSSL refuses a second revoke, so the reason is rewritten in the index (serial 1002 = leaf-removed)
awk -F'\t' 'BEGIN{OFS="\t"} $4=="1002"{sub(/,keyCompromise/, ",removeFromCRL", $3)} {print}' index.txt > index.tmp
mv index.tmp index.txt
# Revocation dated 2030 (serial 1003), so a timestamp from before it sees the certificate as not revoked
awk -F'\t' 'BEGIN{OFS="\t"} $4=="1003"{$3="300101000000Z,keyCompromise"} {print}' index.txt > index.tmp
mv index.tmp index.txt

# OCSP responses signed by the CA (authorized responder: the issuer itself)
respond() {
    openssl ocsp -index index.txt -CA ca.pem -rsigner ca.pem -rkey ca.key \
        -issuer ca.pem -cert "$1.pem" -no_nonce -ndays 3650 -respout "$1.der"
}
respond leaf-good
respond leaf-revoked
respond leaf-removed
respond leaf-unknown
respond leaf-revoked-late

# No -ndays, so the response carries no nextUpdate
openssl ocsp -index index.txt -CA ca.pem -rsigner ca.pem -rkey ca.key \
    -issuer ca.pem -cert leaf-good.pem -no_nonce -respout leaf-good-no-nextupdate.der

# Delegated responder: certificate issued by the CA with only the OCSP signing EKU
cat > ocsp-signer.ext <<'EOF'
[ ocsp ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = OCSPSigning
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF
openssl ecparam -name prime256v1 -genkey -noout -out ocsp-signer.key
openssl req -new -key ocsp-signer.key -subj "/CN=C2PA OCSP Delegated Responder/O=c2pa-ts" -out ocsp-signer.csr
openssl ca -batch -config openssl.cnf -in ocsp-signer.csr -extfile ocsp-signer.ext -extensions ocsp \
    -notext -out ocsp-signer.pem
# Delegated responder valid only in 2000-2010, so it is expired at the production time of the response
openssl ecparam -name prime256v1 -genkey -noout -out ocsp-expired.key
openssl req -new -key ocsp-expired.key -subj "/CN=C2PA OCSP Expired Responder/O=c2pa-ts" -out ocsp-expired.csr
openssl ca -batch -config openssl.cnf -in ocsp-expired.csr -extfile ocsp-signer.ext -extensions ocsp \
    -startdate 20000101000000Z -enddate 20100101000000Z -notext -out ocsp-expired.pem

openssl ocsp -index index.txt -CA ca.pem -rsigner ocsp-signer.pem -rkey ocsp-signer.key \
    -issuer ca.pem -cert leaf-good.pem -no_nonce -ndays 3650 -respout delegated-good.der
# Same responder, ResponderID byKey instead of byName
openssl ocsp -index index.txt -CA ca.pem -rsigner ocsp-signer.pem -rkey ocsp-signer.key \
    -issuer ca.pem -cert leaf-good.pem -no_nonce -ndays 3650 -resp_key_id -respout delegated-good-bykey.der
openssl ocsp -index index.txt -CA ca.pem -rsigner ocsp-expired.pem -rkey ocsp-expired.key \
    -issuer ca.pem -cert leaf-good.pem -no_nonce -ndays 3650 -respout delegated-expired.der

# Delegated responder with the CA flag set, which must be rejected
cat > ocsp-ca.ext <<'EOF'
[ ocspca ]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, digitalSignature
extendedKeyUsage = OCSPSigning
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF
openssl ecparam -name prime256v1 -genkey -noout -out ocsp-ca.key
openssl req -new -key ocsp-ca.key -subj "/CN=C2PA OCSP CA Responder/O=c2pa-ts" -out ocsp-ca.csr
openssl ca -batch -config openssl.cnf -in ocsp-ca.csr -extfile ocsp-ca.ext -extensions ocspca \
    -notext -out ocsp-ca.pem
openssl ocsp -index index.txt -CA ca.pem -rsigner ocsp-ca.pem -rkey ocsp-ca.key \
    -issuer ca.pem -cert leaf-good.pem -no_nonce -ndays 3650 -respout delegated-ca.der

# Delegated responder with an extra EKU next to OCSPSigning, which must be rejected
cat > ocsp-extra-eku.ext <<'EOF'
[ ocspeku ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = OCSPSigning, emailProtection
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF
openssl ecparam -name prime256v1 -genkey -noout -out ocsp-extra-eku.key
openssl req -new -key ocsp-extra-eku.key -subj "/CN=C2PA OCSP Extra EKU Responder/O=c2pa-ts" -out ocsp-extra-eku.csr
openssl ca -batch -config openssl.cnf -in ocsp-extra-eku.csr -extfile ocsp-extra-eku.ext -extensions ocspeku \
    -notext -out ocsp-extra-eku.pem
openssl ocsp -index index.txt -CA ca.pem -rsigner ocsp-extra-eku.pem -rkey ocsp-extra-eku.key \
    -issuer ca.pem -cert leaf-good.pem -no_nonce -ndays 3650 -respout delegated-extra-eku.der

# Delegated responder whose KeyUsage lacks digitalSignature (keyEncipherment only), which must be rejected
cat > ocsp-nodigsig.ext <<'EOF'
[ ocsp ]
basicConstraints = CA:FALSE
keyUsage = critical, keyEncipherment
extendedKeyUsage = OCSPSigning
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF
openssl ecparam -name prime256v1 -genkey -noout -out ocsp-nodigsig.key
openssl req -new -key ocsp-nodigsig.key -subj "/CN=C2PA OCSP No DigitalSignature Responder/O=c2pa-ts" -out ocsp-nodigsig.csr
openssl ca -batch -config openssl.cnf -in ocsp-nodigsig.csr -extfile ocsp-nodigsig.ext -extensions ocsp \
    -notext -out ocsp-nodigsig.pem
openssl ocsp -index index.txt -CA ca.pem -rsigner ocsp-nodigsig.pem -rkey ocsp-nodigsig.key \
    -issuer ca.pem -cert leaf-good.pem -no_nonce -ndays 3650 -respout delegated-no-digsig.der

# Delegated responder that only becomes valid in 2099, so it is not yet valid at the production time of the response
openssl ecparam -name prime256v1 -genkey -noout -out ocsp-future.key
openssl req -new -key ocsp-future.key -subj "/CN=C2PA OCSP Future Responder/O=c2pa-ts" -out ocsp-future.csr
openssl ca -batch -config openssl.cnf -in ocsp-future.csr -extfile ocsp-signer.ext -extensions ocsp \
    -startdate 20990101000000Z -enddate 21000101000000Z -notext -out ocsp-future.pem
openssl ocsp -index index.txt -CA ca.pem -rsigner ocsp-future.pem -rkey ocsp-future.key \
    -issuer ca.pem -cert leaf-good.pem -no_nonce -ndays 3650 -respout delegated-future.der

# Response for leaf-good signed by an untrusted responder
openssl ocsp -index index.txt -CA ca.pem -rsigner rogue.pem -rkey rogue.key \
    -issuer ca.pem -cert leaf-good.pem -no_nonce -ndays 3650 -respout rogue-signed.der

# One response that covers two certificates (revoked first), and one that echoes a request nonce
openssl ocsp -index index.txt -CA ca.pem -rsigner ca.pem -rkey ca.key -issuer ca.pem \
    -cert leaf-revoked.pem -cert leaf-good.pem -no_nonce -ndays 3650 -respout multi-revoked-good.der
# Without -no_nonce the request carries a nonce, which the responder echoes
openssl ocsp -index index.txt -CA ca.pem -rsigner ca.pem -rkey ca.key -issuer ca.pem \
    -cert leaf-good.pem -nonce -ndays 3650 -respout leaf-good-nonce.der

# Good response for leaf-revoked (serial 1001) from a temporary index, so one certificate has a good and a revoked response
awk -F'\t' 'BEGIN{OFS="\t"} $4=="1001"{$1="V"; $3=""} {print}' index.txt > index-good.txt
openssl ocsp -index index-good.txt -CA ca.pem -rsigner ca.pem -rkey ca.key -issuer ca.pem \
    -cert leaf-revoked.pem -no_nonce -ndays 3650 -respout leaf-revoked-good.der

# Intermediate CA under the root, with its own CA database (int/). c2pa-rs only fetches OCSP when the issuer is in the chain.
cat > int.cnf <<'EOF'
[ ca ]
default_ca = ca_default

[ ca_default ]
dir = int
database = $dir/index.txt
new_certs_dir = $dir/newcerts
serial = $dir/serial
certificate = int.pem
private_key = int.key
default_md = sha256
default_days = 3650
policy = policy_any
unique_subject = no
copy_extensions = none

[ policy_any ]
commonName = supplied
EOF

cat > int.ext <<'EOF'
[ ca ]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF

cat > leaf-int.ext <<'EOF'
[ leaf ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = emailProtection
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
authorityInfoAccess = OCSP;URI:http://127.0.0.1:2561/ocsp
EOF

mkdir -p int/newcerts
: > int/index.txt
echo 2000 > int/serial

openssl ecparam -name prime256v1 -genkey -noout -out int.key
openssl req -new -key int.key -subj "/CN=C2PA OCSP Test Intermediate/O=c2pa-ts" -out int.csr
openssl x509 -req -in int.csr -CA ca.pem -CAkey ca.key -CAcreateserial -sha256 -days 3650 \
    -extfile int.ext -extensions ca -out int.pem

# Delegated OCSP signer under the intermediate; c2pa-rs requires an OCSPSigning EKU on the responder
cat > int-ocsp.ext <<'EOF'
[ ocsp ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = OCSPSigning
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF
openssl ecparam -name prime256v1 -genkey -noout -out int-ocsp.key
openssl req -new -key int-ocsp.key -subj "/CN=C2PA OCSP Intermediate Responder/O=c2pa-ts" -out int-ocsp.csr
openssl x509 -req -in int-ocsp.csr -CA int.pem -CAkey int.key -CAcreateserial -sha256 -days 3650 \
    -extfile int-ocsp.ext -extensions ocsp -out int-ocsp.pem

issue_int() {
    name=$1
    openssl ecparam -name prime256v1 -genkey -noout -out "$name.key"
    openssl req -new -key "$name.key" -subj "/CN=$name/O=c2pa-ts" -out "$name.csr"
    openssl ca -batch -config int.cnf -in "$name.csr" -extfile leaf-int.ext -extensions leaf \
        -notext -out "$name.pem"
}

issue_int leaf-int-good
issue_int leaf-int-revoked
openssl ca -batch -config int.cnf -revoke leaf-int-revoked.pem -crl_reason keyCompromise

openssl ocsp -index int/index.txt -CA int.pem -rsigner int-ocsp.pem -rkey int-ocsp.key \
    -issuer int.pem -cert leaf-int-good.pem -no_nonce -ndays 3650 -respout leaf-int-good.der
openssl ocsp -index int/index.txt -CA int.pem -rsigner int-ocsp.pem -rkey int-ocsp.key \
    -issuer int.pem -cert leaf-int-revoked.pem -no_nonce -ndays 3650 -respout leaf-int-revoked.der

cd ..
cp work/ca.pem work/leaf-good.pem work/leaf-revoked.pem work/leaf-removed.pem work/leaf-unknown.pem work/leaf-revoked-late.pem .
cp work/int.pem work/leaf-int-good.pem work/leaf-int-revoked.pem work/leaf-int-good.der work/leaf-int-revoked.der .
cp work/leaf-good.der work/leaf-revoked.der work/leaf-removed.der work/leaf-unknown.der work/leaf-revoked-late.der work/rogue-signed.der .
cp work/leaf-good-no-nextupdate.der work/delegated-good.der work/delegated-good-bykey.der work/delegated-expired.der work/delegated-ca.der .
cp work/multi-revoked-good.der work/leaf-good-nonce.der work/delegated-extra-eku.der work/delegated-future.der work/delegated-no-digsig.der work/leaf-revoked-good.der .
# Test-only PKCS#8 keys, used by the stapling and ingredient tests
openssl pkcs8 -topk8 -nocrypt -in work/leaf-good.key -out leaf-good.key
openssl pkcs8 -topk8 -nocrypt -in work/leaf-revoked.key -out leaf-revoked.key
echo "OCSP fixtures generated in $(pwd)"
