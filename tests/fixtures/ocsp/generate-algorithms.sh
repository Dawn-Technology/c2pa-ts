#!/usr/bin/env sh
# Generates OCSP responses signed with different algorithms, and with different CertID hashes (OpenSSL 3.0 or newer).
# Per case, the CA is also the responder. Keys stay in ./work-algorithms (not committed).
# Committed outputs in ./algorithms: <case>-ca.pem, <case>-good.pem, <case>-revoked.pem, <case>-good.der, <case>-revoked.der.
set -eu
cd "$(dirname "$0")"

rm -rf work-algorithms algorithms
mkdir -p work-algorithms algorithms
cd work-algorithms

# case: name, key generation command, response digest option, extra responder options, certificate digest, CertID digest
make_case() {
    name=$1
    genkey=$2
    rmd=$3
    rsigopt=$4
    certmd=$5
    certid=$6

    mkdir -p "$name/newcerts"
    : > "$name/index.txt"
    echo 1000 > "$name/serial"

    cat > "$name/openssl.cnf" <<EOF
[ ca ]
default_ca = ca_default

[ ca_default ]
dir = $name
database = \$dir/index.txt
new_certs_dir = \$dir/newcerts
serial = \$dir/serial
certificate = \$dir/ca.pem
private_key = \$dir/ca.key
default_md = $certmd
default_days = 3650
policy = policy_any
unique_subject = no
copy_extensions = none

[ policy_any ]
commonName = supplied
EOF

    cat > "$name/leaf.ext" <<'EOF'
[ leaf ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = emailProtection
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
authorityInfoAccess = OCSP;URI:http://127.0.0.1:2560/ocsp
EOF

    sh -c "$genkey" > "$name/ca.key"
    openssl req -new -x509 -key "$name/ca.key" -days 3650 -subj "/CN=ca-$name" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -addext "subjectKeyIdentifier=hash" -out "$name/ca.pem"

    for status in good revoked; do
        openssl ecparam -name prime256v1 -genkey -noout -out "$name/$status.key"
        openssl req -new -key "$name/$status.key" -subj "/CN=$name-$status" -out "$name/$status.csr"
        openssl ca -batch -config "$name/openssl.cnf" -in "$name/$status.csr" -extfile "$name/leaf.ext" \
            -extensions leaf -notext -out "$name/$status.pem"
    done
    openssl ca -batch -config "$name/openssl.cnf" -revoke "$name/revoked.pem" -crl_reason keyCompromise

    for status in good revoked; do
        # The CertID digest option goes before -cert; -ndays only applies when the request is built in the same call
        # shellcheck disable=SC2086
        openssl ocsp -index "$name/index.txt" -CA "$name/ca.pem" -rsigner "$name/ca.pem" -rkey "$name/ca.key" \
            -issuer "$name/ca.pem" -"$certid" -cert "$name/$status.pem" -no_nonce -ndays 3650 $rmd $rsigopt \
            -respout "$name/$status.der"
        cp "$name/$status.pem" "../algorithms/$name-$status.pem"
        cp "$name/$status.der" "../algorithms/$name-$status.der"
    done
    cp "$name/ca.pem" "../algorithms/$name-ca.pem"
}

EC384='openssl ecparam -name secp384r1 -genkey -noout'
EC521='openssl ecparam -name secp521r1 -genkey -noout'
EC256='openssl ecparam -name prime256v1 -genkey -noout'
RSA='openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048'

make_case ec-p384-sha384 "$EC384" "-rmd sha384" "" sha384 sha1
make_case ec-p521-sha512 "$EC521" "-rmd sha512" "" sha512 sha1
make_case ec-p256-sha384 "$EC256" "-rmd sha384" "" sha256 sha1
make_case rsa-sha256 "$RSA" "-rmd sha256" "" sha256 sha1
make_case rsa-sha384 "$RSA" "-rmd sha384" "" sha384 sha1
make_case rsa-sha512 "$RSA" "-rmd sha512" "" sha512 sha1
make_case rsa-pss-sha256 "$RSA" "-rmd sha256" "-rsigopt rsa_padding_mode:pss -rsigopt rsa_pss_saltlen:32 -rsigopt rsa_mgf1_md:sha256" sha256 sha1
make_case rsa-pss-sha384 "$RSA" "-rmd sha384" "-rsigopt rsa_padding_mode:pss -rsigopt rsa_pss_saltlen:48 -rsigopt rsa_mgf1_md:sha384" sha256 sha1
make_case ed25519 'openssl genpkey -algorithm ED25519' "" "" default sha1

# Signature algorithms outside the C2PA certificate profile (SHA-1) must be rejected
make_case ec-p256-sha1 "$EC256" "-rmd sha1" "" sha256 sha1
make_case rsa-pss-sha1 "$RSA" "-rmd sha1" "-rsigopt rsa_padding_mode:pss -rsigopt rsa_pss_saltlen:20 -rsigopt rsa_mgf1_md:sha1" sha256 sha1

# RSA responder key below the 2048 bit minimum of the certificate profile
make_case rsa1024-sha256 'openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024' "-rmd sha256" "" sha256 sha1

# CertID digests other than SHA-1
make_case certid-sha256 "$EC256" "-rmd sha256" "" sha256 sha256
make_case certid-sha384 "$EC256" "-rmd sha256" "" sha256 sha384
make_case certid-sha512 "$EC256" "-rmd sha256" "" sha256 sha512

cd ..
echo "Algorithm fixtures generated in $(pwd)/algorithms"
