#!/bin/sh
# Adds the TEST-ONLY fixtures of pkinative-cli 1.1.0 under tests/fixtures/pki/
# with OpenSSL (>= 3.5 for ML-DSA, SLH-DSA and ML-KEM). ADDITIVE: it never
# touches what make-test-pki.sh wrote, and each block is skipped when its
# output exists, so a fixture is never regenerated in place. Foreign
# provenance, as there: OpenSSL produced every byte. The attribute certificate
# comes from scripts/fixtures/make-acert.ts (OpenSSL issues none).
#
# Run once per new block; the outputs are committed, pinned in
# tests/fixtures/SHA256SUMS and described in tests/fixtures/PROVENANCE.md.
#
# Every private key here is public test material. Never trust it.
set -eu
export MSYS_NO_PATHCONV=1

OUT=${1:-tests/fixtures/pki}
NB=20260101000000Z
NA=20460101000000Z
cd "$OUT"
W=.work-1.1
mkdir -p "$W"

cat > "$W/ext.cnf" <<'EOF'
[req]
distinguished_name = dn
[dn]
[root]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[kem]
basicConstraints = critical, CA:FALSE
keyUsage = critical, keyEncipherment
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF

# ML-DSA-44 root: its key stays (PKCS#8, unencrypted) for the signer refusal.
if [ ! -e mldsa44.crt.der ]; then
    openssl genpkey -algorithm ML-DSA-44 -out mldsa44.key.pem
    openssl req -x509 -new -key mldsa44.key.pem -subj "/C=FR/O=pkinative-cli test/CN=Test ML-DSA-44 Root" \
        -set_serial 0x21 -not_before "$NB" -not_after "$NA" -config "$W/ext.cnf" -extensions root \
        -out mldsa44.crt.pem
    openssl x509 -in mldsa44.crt.pem -outform DER -out mldsa44.crt.der
fi

# SLH-DSA-SHA2-128s self-signed certificate; the key is deleted.
if [ ! -e slhdsa.crt.der ]; then
    openssl genpkey -algorithm SLH-DSA-SHA2-128s -out "$W/slhdsa.key.pem"
    openssl req -x509 -new -key "$W/slhdsa.key.pem" -subj "/C=FR/O=pkinative-cli test/CN=Test SLH-DSA Root" \
        -set_serial 0x22 -not_before "$NB" -not_after "$NA" -config "$W/ext.cnf" -extensions root \
        -outform DER -out slhdsa.crt.der
fi

# ML-KEM-768 end-entity certificate, issued by the ML-DSA-44 root (a KEM key cannot sign its own request).
if [ ! -e mlkem768.crt.der ]; then
    openssl genpkey -algorithm ML-KEM-768 -out "$W/mlkem.key.pem"
    openssl pkey -in "$W/mlkem.key.pem" -pubout -out "$W/mlkem.pub.pem"
    openssl x509 -new -force_pubkey "$W/mlkem.pub.pem" -subj "/C=FR/O=pkinative-cli test/CN=kem.example.test" \
        -CA mldsa44.crt.pem -CAkey mldsa44.key.pem -set_serial 0x23 -not_before "$NB" -not_after "$NA" \
        -extfile "$W/ext.cnf" -extensions kem -outform DER -out mlkem768.crt.der
fi

# A signed OCSP request for the leaf: requestorName and optionalSignature set, no nonce.
if [ ! -e leaf.ocsp-req-signed.der ]; then
    openssl ocsp -issuer inter.crt.pem -sha256 -cert leaf.crt.pem -no_nonce \
        -signer leaf.crt.pem -signkey leaf.key.pem -reqout leaf.ocsp-req-signed.der
fi

# The ML-DSA-44 key again, PBES2-encrypted (1.1.0 audit): an encrypted key shows nothing of its
# algorithm, so the refusal to sign with it has to come from the certificate the command has.
if [ ! -e mldsa44.key.enc.pem ]; then
    openssl pkcs8 -topk8 -in mldsa44.key.pem -v2 aes-256-cbc -v2prf hmacWithSHA256 \n        -passout pass:test-only-password -out mldsa44.key.enc.pem
fi

# A Windows OpenSSL writes CRLF; the repository stores text as LF.
for f in mldsa44.key.pem mldsa44.crt.pem mldsa44.key.enc.pem; do sed -i 's/\r$//' "$f"; done
rm -rf "$W"
