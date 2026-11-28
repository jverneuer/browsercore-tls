#!/usr/bin/env bash
#
# Reproducible throwaway certificate fixtures for the certificate
# signature-algorithm tests (see tests/certificate-signature-algorithms.test.ts).
#
# Generates, for every algorithm family the certificate parser maps, a
# self-signed CA + a leaf signed BY that CA, with 100-year validity:
#
#   rsa-pkcs1-sha256|384|512   sha{256,384,512}WithRSAEncryption (NULL params)
#   rsa-pss-sha256|384|512     id-RSASSA-PSS, salt = digest length, MGF1 = same hash
#   ecdsa-p256|p384|p521       ecdsa-with-SHA{256,384,512} on the matching curve
#   ed25519                    id-Ed25519 (parameters absent)
#   sha1                       sha1WithRSAEncryption pair (rejection-policy fixture)
#
# WHY the PSS post-processing step: OpenSSL 3.6's certificate signing paths
# (`req -x509`, `x509 -req`) always encode the DEFAULT PSS parameters
# (saltLength 20) into the certificate's AlgorithmIdentifier, silently
# ignoring `rsa_pss_saltlen` for the encoded form. The parser under test —
# like RFC 4055-conformant verifiers — requires salt = digest length, so the
# generator rewrites the saltLength element in BOTH AlgorithmIdentifiers
# (TBSCertificate.signature and the outer signature) and re-signs the
# rewritten TBSCertificate with `openssl pkeyutl -rawin`, which HONORS the
# requested salt length. All key generation and signing is done by openssl;
# the embedded node snippet only concatenates DER bytes.
#
# The keys are throwaway test material generated on each run — never use them
# anywhere real. Re-running regenerates fresh keys with the same structure
# (subject names, extensions, validity, signature algorithms), so the parsed
# signature-algorithm outcomes are stable even though the bytes differ.
#
# Usage: tests/fixtures/certs/generate.sh   (run from anywhere; paths are
# resolved relative to the script's own directory)

set -euo pipefail

OPENSSL="${OPENSSL:-/opt/homebrew/opt/openssl@3/bin/openssl}"
if [ ! -x "$OPENSSL" ]; then
    echo "error: openssl not found at $OPENSSL (override with OPENSSL=...)" >&2
    exit 1
fi

DIR="$(cd "$(dirname "$0")" && pwd)"

CA_SUBJ="/CN=fixture-ca.example"
LEAF_SUBJ="/CN=example.com"
DAYS=36500 # 100 years — fixtures must never expire mid-test-run

# Leaf extensions: server-auth leaf with a SAN (hostname-match target).
LEAF_EXT="[ v3_leaf ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:example.com
"

# CA extensions: self-signed root capable of signing.
CA_EXT="[ v3_ca ]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
"

write_ext_files() {
    printf '%s' "$LEAF_EXT" > "$DIR/.leaf-ext.cnf"
    printf '%s' "$CA_EXT" > "$DIR/.ca-ext.cnf"
}

# gen_pair <name> <ca-key-args> <ca-sign-digest-args> <leaf-csr-key-args> <leaf-sign-digest-args>
gen_pair() {
    local name="$1" ca_key_args="$2" ca_sign_args="$3" leaf_key_args="$4" leaf_sign_args="$5"
    local out="$DIR/$name"
    mkdir -p "$out"
    # Self-signed CA.
    # shellcheck disable=SC2086
    "$OPENSSL" req -x509 -newkey $ca_key_args -nodes \
        -keyout "$out/ca-key.pem" -out "$out/ca.pem" \
        -subj "$CA_SUBJ" -days "$DAYS" -set_serial 100 \
        -config "$DIR/.ca-ext.cnf" -extensions v3_ca \
        $ca_sign_args >/dev/null 2>&1
    # Leaf CSR, then signing by the CA with the requested signature algorithm.
    # shellcheck disable=SC2086
    "$OPENSSL" req -new -newkey $leaf_key_args -nodes \
        -keyout "$out/leaf-key.pem" -out "$out/leaf.csr" \
        -subj "$LEAF_SUBJ" >/dev/null 2>&1
    # shellcheck disable=SC2086
    "$OPENSSL" x509 -req -in "$out/leaf.csr" \
        -CA "$out/ca.pem" -CAkey "$out/ca-key.pem" -set_serial 200 \
        -days "$DAYS" -extfile "$DIR/.leaf-ext.cnf" -extensions v3_leaf \
        -out "$out/leaf.pem" \
        $leaf_sign_args >/dev/null 2>&1
    rm -f "$out/leaf.csr"
    echo "generated $name"
}

# fix_pss <cert.pem> <key.pem> <sha256|sha384|sha512> <salt-length>
#   Rewrite both PSS AlgorithmIdentifiers (TBSCertificate.signature and the
#   outer signature) to carry saltLength = <salt-length>, re-sign the
#   rewritten TBSCertificate with pkeyutl (which honors the salt length), and
#   replace <cert.pem> in place. See the header comment for WHY this exists.
fix_pss() {
    local pem="$1" key="$2" hash="$3" salt="$4"
    local tmp_der="${pem}.pss-fix.der"
    local tmp_tbs="${pem}.pss-fix.tbs"
    local tmp_sig="${pem}.pss-fix.sig"
    "$OPENSSL" x509 -in "$pem" -outform DER -out "$tmp_der" >/dev/null 2>&1
    node - "$tmp_der" "$key" "$hash" "$salt" "$OPENSSL" "$pem" <<'NODE_EOF'
import { readFileSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";

const [derPath, keyPath, hash, salt, openssl, pemOut] = process.argv.slice(2);
const buf = readFileSync(derPath);

// Read one DER header at offset o: content start and element end. Long-form
// lengths up to two bytes suffice for certificates.
function header(b, o) {
    const lenByte = b[o + 1];
    if (lenByte < 0x80) {
        return { content: o + 2, end: o + 2 + lenByte };
    }
    const n = lenByte & 0x7f;
    let len = 0;
    for (let i = 0; i < n; i++) {
        len = (len << 8) | b[o + 2 + i];
    }
    return { content: o + 2 + n, end: o + 2 + n + len };
}
function oidBytes(dotted) {
    const arcs = dotted.split(".").map(Number);
    const out = [arcs[0] * 40 + arcs[1]];
    for (const arc of arcs.slice(2)) {
        const bytes = [];
        let v = arc;
        do {
            bytes.unshift((v & 0x7f) | (bytes.length > 0 ? 0x80 : 0));
            v >>= 7;
        } while (v > 0);
        out.push(...bytes);
    }
    return Buffer.from(out);
}
function tlv(tag, content) {
    const len = content.length;
    const lenBytes = len < 0x80 ? Buffer.from([len])
        : len < 0x100 ? Buffer.from([0x81, len])
        : Buffer.from([0x82, (len >> 8) & 0xff, len & 0xff]);
    return Buffer.concat([Buffer.from([tag]), lenBytes, content]);
}

const DIGEST_OID = {
    sha256: "2.16.840.1.101.3.4.2.1",
    sha384: "2.16.840.1.101.3.4.2.2",
    sha512: "2.16.840.1.101.3.4.2.3",
};
const digestOid = tlv(0x06, oidBytes(DIGEST_OID[hash]));
// RFC 4055 §3.1 RSASSA-PSS-params: explicit hashAlgorithm, MGF1 with the SAME
// hash, saltLength = digest length. Digest AlgorithmIdentifier parameters are
// absent (RFC 4055 §2.1 recommends absent).
const pssAlg = tlv(0x30, Buffer.concat([
    tlv(0x06, oidBytes("1.2.840.113549.1.1.10")),
    tlv(0x30, Buffer.concat([
        tlv(0xa0, tlv(0x30, digestOid)),
        tlv(0xa1, tlv(0x30, Buffer.concat([
            tlv(0x06, oidBytes("1.2.840.113549.1.1.8")),
            tlv(0x30, digestOid),
        ]))),
        tlv(0xa2, tlv(0x02, Buffer.from([salt]))),
    ])),
]));

// Locate: outer SEQ { TBS SEQ, sigAlg SEQ, sigValue BIT STRING }, then inside
// the TBS: [0] version?, serial INTEGER, signature AlgorithmIdentifier.
const tbsStart = header(buf, 0).content;
const tbs = header(buf, tbsStart);
let p = tbs.content;
if (buf[p] === 0xa0) {
    p = header(buf, p).end;
}
const serial = header(buf, p);
const innerStart = serial.end;
const innerEnd = header(buf, innerStart).end;

// Splice the corrected AlgorithmIdentifier into BOTH places.
const tbsContent = Buffer.concat([
    buf.subarray(tbs.content, innerStart),
    pssAlg,
    buf.subarray(innerEnd, tbs.end),
]);
const newTbs = tlv(0x30, tbsContent);

// Sign the rewritten TBS — pkeyutl honors rsa_pss_saltlen (the cert-signing
// commands do not; see the script header).
writeFileSync(`${derPath}.tbs`, newTbs);
execFileSync(openssl, [
    "pkeyutl", "-sign", "-inkey", keyPath, "-rawin", "-digest", hash,
    "-pkeyopt", "rsa_padding_mode:pss",
    "-pkeyopt", `rsa_pss_saltlen:${salt}`,
    "-pkeyopt", `rsa_mgf1_md:${hash}`,
    "-in", `${derPath}.tbs`, "-out", `${derPath}.sig`,
]);
const sig = readFileSync(`${derPath}.sig`);
const newCert = tlv(0x30, Buffer.concat([
    newTbs,
    pssAlg,
    tlv(0x03, Buffer.concat([Buffer.from([0x00]), sig])),
]));
const b64 = newCert.toString("base64").replace(/(.{64})/g, "$1\n");
writeFileSync(pemOut, `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`);
NODE_EOF
    rm -f "$tmp_der" "${tmp_der}.tbs" "${tmp_der}.sig"
    echo "pss-fixed $pem (salt=$salt)"
}

# verify_pair <name> — openssl itself must accept the generated chain; this
# catches any assembly mistake in the PSS rewrite (a TBS/signature mismatch
# would fail the chain verification here).
verify_pair() {
    local name="$1"
    "$OPENSSL" verify -CAfile "$DIR/$name/ca.pem" "$DIR/$name/leaf.pem" >/dev/null 2>&1
}

main() {
    write_ext_files
    trap 'rm -f "$DIR/.leaf-ext.cnf" "$DIR/.ca-ext.cnf"' EXIT

    gen_pair rsa-pkcs1-sha256 "rsa:2048" "-sha256" "rsa:2048" "-sha256"
    gen_pair rsa-pkcs1-sha384 "rsa:2048" "-sha384" "rsa:2048" "-sha384"
    gen_pair rsa-pkcs1-sha512 "rsa:2048" "-sha512" "rsa:2048" "-sha512"

    gen_pair rsa-pss-sha256 "rsa:2048" "-sha256" "rsa:2048" "-sha256"
    fix_pss "$DIR/rsa-pss-sha256/ca.pem" "$DIR/rsa-pss-sha256/ca-key.pem" sha256 32
    # The leaf is re-signed by its ISSUER (the CA key), not the leaf key.
    fix_pss "$DIR/rsa-pss-sha256/leaf.pem" "$DIR/rsa-pss-sha256/ca-key.pem" sha256 32
    gen_pair rsa-pss-sha384 "rsa:2048" "-sha384" "rsa:2048" "-sha384"
    fix_pss "$DIR/rsa-pss-sha384/ca.pem" "$DIR/rsa-pss-sha384/ca-key.pem" sha384 48
    fix_pss "$DIR/rsa-pss-sha384/leaf.pem" "$DIR/rsa-pss-sha384/ca-key.pem" sha384 48
    gen_pair rsa-pss-sha512 "rsa:2048" "-sha512" "rsa:2048" "-sha512"
    fix_pss "$DIR/rsa-pss-sha512/ca.pem" "$DIR/rsa-pss-sha512/ca-key.pem" sha512 64
    fix_pss "$DIR/rsa-pss-sha512/leaf.pem" "$DIR/rsa-pss-sha512/ca-key.pem" sha512 64

    gen_pair ecdsa-p256 "ec -pkeyopt ec_paramgen_curve:P-256" "-sha256" \
        "ec -pkeyopt ec_paramgen_curve:P-256" "-sha256"
    gen_pair ecdsa-p384 "ec -pkeyopt ec_paramgen_curve:P-384" "-sha384" \
        "ec -pkeyopt ec_paramgen_curve:P-384" "-sha384"
    gen_pair ecdsa-p521 "ec -pkeyopt ec_paramgen_curve:P-521" "-sha512" \
        "ec -pkeyopt ec_paramgen_curve:P-521" "-sha512"

    # Ed25519 signs internally; no digest argument is permitted.
    gen_pair ed25519 "ed25519" "" "ed25519" ""

    # SHA-1 pair: rejected by the signature-algorithm policy, but the CA is
    # self-signed and therefore exempt — exactly the old-root case.
    gen_pair sha1 "rsa:2048" "-sha1" "rsa:2048" "-sha1"

    # md5WithRSAEncryption pair: rejected with reason "md5" (policy), giving
    # the rejection a real-openssl fixture instead of only hand-built DER.
    gen_pair md5 "rsa:2048" "-md5" "rsa:2048" "-md5"

    # ecdsa-with-SHA1 pair: rejected with reason "sha1" (policy) — the ECDSA
    # SHA-1 OID (1.2.840.10045.4.1), distinct from sha1WithRSAEncryption.
    gen_pair ecdsa-sha1 "ec -pkeyopt ec_paramgen_curve:P-256" "-sha1" \
        "ec -pkeyopt ec_paramgen_curve:P-256" "-sha1"

    # OpenSSL itself must accept every generated chain.
    for pair in rsa-pkcs1-sha256 rsa-pkcs1-sha384 rsa-pkcs1-sha512 \
        rsa-pss-sha256 rsa-pss-sha384 rsa-pss-sha512 \
        ecdsa-p256 ecdsa-p384 ecdsa-p521 ed25519 sha1 md5 ecdsa-sha1; do
        verify_pair "$pair"
        echo "verified $pair"
    done
}

main "$@"
