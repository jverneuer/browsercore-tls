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
# Path-building fixtures (tests/certificate-path.test.ts,
# tests/certificate-chain-validation.test.ts) add, on top of the pairs:
#
#   <supported-family>/        the pair's CA → intermediate → chain-leaf (the
#                              chain-leaf has SAN DNS:example.com; the chain
#                              shares the pair's self-signed root), one such
#                              chain per supported signature family
#   cross-signed/              a sub-root with the SAME subject DN and key in
#                              two certificates (self-signed + cross-signed by
#                              the anchor root), an intermediate and a leaf —
#                              the path must pick the cross-signed variant
#   no-ca-intermediate/        intermediate WITHOUT basicConstraints → not-a-ca
#   no-keycertsign/            intermediate with cA=TRUE but keyUsage without
#                              the keyCertSign bit → missing-key-cert-sign
#   no-keyusage/               a CA whose extension set is ONLY basicConstraints
#                              cA=TRUE (NO keyUsage) + the leaf it signed —
#                              keyUsage presence:false parsing and the path
#                              checker's tolerated-absent branch against real
#                              certificates (RFC 5280 §4.2.1.3 makes keyUsage
#                              optional; openssl verifies the pair)
#   rsa-keyusage-*/            the three leaf keyUsage shapes of RFC 5246
#                              §7.4.2 for the TLS 1.2 static-RSA key exchange:
#                              digital-signature-only (reject), key-encipherment
#                              (accept), absent (accept) — tests/tls12/driver.test.ts
#   pathlen-violated/          root with pathlen:0 above a real intermediate
#                              → path-too-long (openssl must also reject it)
#   expired-intermediate/      root and leaf valid, intermediate expired
#   cycle/                     two CAs that signed EACH OTHER (real mutual
#                              signatures) plus a leaf — path building must
#                              terminate with no-issuer, never loop
#   pinned/                    self-signed server certificate (SAN
#                              DNS:example.com) usable both as chain and as
#                              its own trust anchor
#   long-chain/                root + 9 intermediates + leaf → exceeds the
#                              8-intermediate path limit
#   unrelated-ca/              a standalone CA whose subject DN matches
#                              nothing else — the "wrong anchor" fixture
#
# Extension-policy fixtures (tests/certificate-extension-policy.test.ts —
# unrecognized critical extensions are rejected, extendedKeyUsage is enforced
# exactly as Chromium 140 / BoringSSL pki enforce it):
#
#   unknown-critical/          root + an intermediate carrying a critical
#                              UNKNOWN OID (1.2.3.4.5.6.7.8) + leaves: the
#                              leaf variant rejects at index 0, the
#                              intermediate variant at index 1, and the same
#                              OID NON-critical is accepted. openssl verify
#                              rejects the critical variants too (error 34
#                              unhandled critical extension — agreement).
#   recognized-critical/<f>/   one pair per OID family BoringSSL handles when
#                              critical (basicConstraints, keyUsage,
#                              extendedKeyUsage, subjectAltName,
#                              certificatePolicies-with-CPS-qualifier,
#                              policyMappings, policyConstraints,
#                              inhibitAnyPolicy, MSApplicationPolicies+EKU) —
#                              every chain must VERIFY (Chrome accepts). The
#                              MSApplicationPolicies one is the exception:
#                              openssl does not know that OID (error 34) while
#                              Chrome ignores it when an EKU extension is
#                              present — the script does not openssl-verify it.
#   nameconstraints-critical/  leaf with critical nameConstraints (permitted
#                              DNS:example.com, matching its SAN): both
#                              openssl and this verifier PROCESS name
#                              constraints and accept (the verifier enforces
#                              them per BoringSSL pki/name_constraints.cc;
#                              gen_nameconstraints_critical asserts the
#                              openssl acceptance).
#   name-constraints/          the name-constraint chain fixtures
#                              (tests/name-constraints-chains.test.ts): ONE
#                              root CA (nc-root.example), one
#                              constraint-carrying certificate per shape
#                              (intermediates, two constrained ROOT anchors, a
#                              self-issued intermediate), and a leaf per
#                              pairing (subject /CN=example.com, one shared
#                              throwaway leaf key). Every committed file comes
#                              from gen_name_constraints below — fixed
#                              serials, fixed subjects/extensions, 100-year
#                              validity; fresh keys per run. The NC-VERDICT
#                              records in that function pin openssl's verdict
#                              (`openssl verify -attime 2524608000`) for
#                              every pairing the chains test asserts, alongside
#                              the Chrome verdict — the five divergences are
#                              the documented ones, and the generator fails
#                              loudly if openssl's verdict changes.
#   eku/                       root → intermediate (NO EKU) → leaf in six EKU
#                              variants (serverAuth [ok], anyExtendedKeyUsage
#                              [ok], serverAuth+clientAuth [ok], clientAuth
#                              only [Chrome rejects], EMPTY sequence [Chrome
#                              rejects], absent [ok]) + an intermediate with
#                              clientAuth-only EKU above a serverAuth leaf
#                              [Chrome rejects at index 1]. Plain `openssl
#                              verify` checks no purpose, so it accepts every
#                              variant — the script verifies the STRUCTURE
#                              (that openssl can build each chain) but the
#                              accept/reject decision is Chrome's EKU policy.
#   anchor-critical/           root carrying a critical UNKNOWN OID above a
#                              standard intermediate + leaf — the anchor-in-
#                              issuer-position exemption (Chrome checks no
#                              critical extensions on a trust anchor;
#                              openssl does and rejects — divergence, not
#                              openssl-verified)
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
# Chain intermediates use their own subject (distinct from the pair CA and the
# leaves) so a test that mixes directories never collides on issuer DN.
CHAIN_INT_SUBJ="/CN=fixture-chain-int.example"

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

# Chain intermediate extensions: a CA allowed to issue exactly one more level.
CHAIN_INT_EXT="[ v3_chain_int ]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
"

# Intermediate WITHOUT basicConstraints: the RFC 5280 §6.1.3 (k) failure —
# keyUsage (with keyCertSign) is present so the missing piece is cA alone.
NO_CA_INT_EXT="[ v3_no_ca_int ]
keyUsage = critical, digitalSignature, keyCertSign, cRLSign
subjectKeyIdentifier = hash
"

# Intermediate with cA=TRUE but keyUsage WITHOUT the keyCertSign bit: the
# RFC 5280 §4.2.1.3/§6.1 issuer-authorization failure.
NO_KCS_INT_EXT="[ v3_no_kcs_int ]
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, cRLSign
subjectKeyIdentifier = hash
"

# CA WITHOUT keyUsage: RFC 5280 §4.2.1.3 makes the extension optional, so a
# certificate may carry ONLY basicConstraints cA=TRUE — the fixture for
# keyUsage PRESENCE:false parsing and for an issuer whose absent keyUsage the
# path checker tolerates (the keyCertSign demand applies only when the
# extension is present).
NO_KEYUSAGE_CA_EXT="[ v3_ca_no_keyusage ]
basicConstraints = critical, CA:TRUE
subjectKeyIdentifier = hash
"

# TLS 1.2 static-RSA key-usage fixtures (tests/tls12/driver.test.ts): the RSA
# key exchange encrypts the pre-master secret under the certificate key, so
# RFC 5246 §7.4.2 requires the certificate to allow encryption — "the
# keyEncipherment bit MUST be set if the key usage extension is present".
#   digital-signature-only/  keyUsage present WITHOUT keyEncipherment → reject
#   key-encipherment/        keyUsage present WITH keyEncipherment → accept
#   absent/                  NO keyUsage extension (unrestricted) → accept
RSA_KU_DS_ONLY_EXT="[ v3_leaf_ku_ds_only ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:example.com
"
RSA_KU_ENC_ONLY_EXT="[ v3_leaf_ku_enc_only ]
basicConstraints = CA:FALSE
keyUsage = critical, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:example.com
"
RSA_KU_ABSENT_EXT="[ v3_leaf_ku_absent ]
basicConstraints = CA:FALSE
extendedKeyUsage = serverAuth
subjectAltName = DNS:example.com
"

# Root with pathlen:0 — no intermediate may follow it in any valid path.
PATHLEN0_CA_EXT="[ v3_ca_pathlen0 ]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
"

# Extension-policy ext-file (extension-policy fixtures; see the header block).
# Every leaf section is COMPLETE (the base leaf set plus the variant), because
# extfile sections cannot inherit and a repeated OID would trip the
# duplicate-extension rejection. UNKNOWN_CRIT_OID 1.2.3.4.5.6.7.8 sits in a
# private arc no verifier processes; `DER:0500` is a NULL extnValue, `DER:3000`
# an EMPTY SEQUENCE (the empty EKU), `DER:300A300806062A030405060708` a
# SEQUENCE OF one PolicyInformation { OID 1.2.3.4.5.6.7.8 } for the raw
# MSApplicationPolicies extension (openssl has no native section for it).
POLICY_EXT_CNF="[ v3_leaf_unknown_crit ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:example.com
1.2.3.4.5.6.7.8 = critical, DER:0500

[ v3_leaf_unknown_noncrit ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:example.com
1.2.3.4.5.6.7.8 = DER:0500

[ v3_recog_basic-constraints ]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:example.com

[ v3_recog_key-usage ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:example.com

[ v3_recog_ext-key-usage ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = critical, serverAuth
subjectAltName = DNS:example.com

[ v3_recog_subject-alt-name ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = critical, DNS:example.com

[ v3_recog_certificate-policies ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:example.com
certificatePolicies = critical, @recog_pol

[ recog_pol ]
policyIdentifier = 1.2.3.4.5.6.7.8
CPS.1 = https://cps.example/policy

[ v3_recog_policy-mappings ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:example.com
policyMappings = critical, @recog_polmap

[ recog_polmap ]
1.2.3.4.5.6.7.8 = 2.4.6.8.10.12.14.16

[ v3_recog_policy-constraints ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:example.com
policyConstraints = critical, requireExplicitPolicy:0

[ v3_recog_inhibit-any-policy ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:example.com
inhibitAnyPolicy = critical, 0

[ v3_recog_ms-application-policies ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:example.com
1.3.6.1.4.1.311.21.10 = critical, DER:300A300806062A030405060708

[ v3_leaf_nc_crit ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:example.com
nameConstraints = critical, permitted;DNS:example.com

[ v3_eku_leaf ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:example.com

[ v3_eku_leaf-anyeku ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = anyExtendedKeyUsage
subjectAltName = DNS:example.com

[ v3_eku_leaf-serverauth-clientauth ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth, clientAuth
subjectAltName = DNS:example.com

[ v3_eku_leaf-clientauth ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth
subjectAltName = DNS:example.com

[ v3_eku_leaf-empty ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = DER:3000
subjectAltName = DNS:example.com

[ v3_eku_leaf-noeku ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
subjectAltName = DNS:example.com

[ v3_int_clientauth ]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
extendedKeyUsage = clientAuth
"

# The unknown-critical intermediate: a normal constrained CA plus the critical
# unknown OID.
UNKNOWN_CRIT_INT_CNF="[ v3_int_unknown_crit ]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
1.2.3.4.5.6.7.8 = critical, DER:0500
"

# The anchor-critical root: a normal CA plus the critical unknown OID.
ANCHOR_CRIT_CA_CNF="[ v3_ca_unknown_crit ]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
1.2.3.4.5.6.7.8 = critical, DER:0500
"

write_ext_files() {
    printf '%s' "$LEAF_EXT" > "$DIR/.leaf-ext.cnf"
    printf '%s' "$CA_EXT" > "$DIR/.ca-ext.cnf"
    printf '%s' "$CHAIN_INT_EXT" > "$DIR/.chain-int-ext.cnf"
    printf '%s' "$NO_CA_INT_EXT" > "$DIR/.no-ca-int-ext.cnf"
    printf '%s' "$NO_KCS_INT_EXT" > "$DIR/.no-kcs-int-ext.cnf"
    printf '%s' "$PATHLEN0_CA_EXT" > "$DIR/.pathlen0-ca-ext.cnf"
    printf '%s' "$NO_KEYUSAGE_CA_EXT" > "$DIR/.no-keyusage-ca-ext.cnf"
    printf '%s\n%s\n%s\n' "$RSA_KU_DS_ONLY_EXT" "$RSA_KU_ENC_ONLY_EXT" "$RSA_KU_ABSENT_EXT" > "$DIR/.rsa-keyusage-ext.cnf"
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

# gen_chain <name> <key-args> <sign-args> <pss-hash|-> <pss-salt|->
#   intermediate → chain-leaf BELOW the pair directory's existing CA, so one
#   root per family dir anchors both the ca→leaf pair and the three-certificate
#   ca→intermediate→chain-leaf chain (a separate root here would overwrite the
#   pair's ca.pem). One key type / signature family throughout (the family the
#   pair fixtures use for `name`). The intermediate carries pathlen:0 — with
#   only the chain leaf below it the constraint is SATISFIED, so every "happy
#   path" chain test also proves pathLen checking does not reject legitimate
#   two-level chains. MUST run after gen_pair for the same name.
gen_chain() {
    local name="$1" key_args="$2" sign_args="$3" pss_hash="$4" pss_salt="$5"
    local out="$DIR/$name"
    mkdir -p "$out"
    # Intermediate issued by the family's existing CA (ca.pem from gen_pair).
    # shellcheck disable=SC2086
    "$OPENSSL" req -new -newkey $key_args -nodes \
        -keyout "$out/intermediate-key.pem" -out "$out/intermediate.csr" \
        -subj "$CHAIN_INT_SUBJ" >/dev/null 2>&1
    # shellcheck disable=SC2086
    "$OPENSSL" x509 -req -in "$out/intermediate.csr" \
        -CA "$out/ca.pem" -CAkey "$out/ca-key.pem" -set_serial 301 \
        -days "$DAYS" -extfile "$DIR/.chain-int-ext.cnf" -extensions v3_chain_int \
        -out "$out/intermediate.pem" \
        $sign_args >/dev/null 2>&1
    # Chain leaf issued by the intermediate (same SAN/leaf shape as the pairs).
    # shellcheck disable=SC2086
    "$OPENSSL" req -new -newkey $key_args -nodes \
        -keyout "$out/chain-leaf-key.pem" -out "$out/chain-leaf.csr" \
        -subj "$LEAF_SUBJ" >/dev/null 2>&1
    # shellcheck disable=SC2086
    "$OPENSSL" x509 -req -in "$out/chain-leaf.csr" \
        -CA "$out/intermediate.pem" -CAkey "$out/intermediate-key.pem" -set_serial 302 \
        -days "$DAYS" -extfile "$DIR/.leaf-ext.cnf" -extensions v3_leaf \
        -out "$out/chain-leaf.pem" \
        $sign_args >/dev/null 2>&1
    rm -f "$out/intermediate.csr" "$out/chain-leaf.csr"
    if [ "$pss_hash" != "-" ]; then
        # Each certificate is re-signed by its OWN issuer's key (see fix_pss).
        fix_pss "$out/intermediate.pem" "$out/ca-key.pem" "$pss_hash" "$pss_salt"
        fix_pss "$out/chain-leaf.pem" "$out/intermediate-key.pem" "$pss_hash" "$pss_salt"
    fi
    echo "generated chain $name"
}

verify_chain() {
    local name="$1"
    "$OPENSSL" verify -CAfile "$DIR/$name/ca.pem" -untrusted "$DIR/$name/intermediate.pem" \
        "$DIR/$name/chain-leaf.pem" >/dev/null 2>&1
}

# gen_cross_signed — the realistic cross-sign shape: one sub-root KEY and
# subject DN with TWO certificates (self-signed, and cross-signed by the
# anchor root), an intermediate issued by the sub-root key, and a leaf. Path
# building must consume BOTH sub-root certificates (the self-signed variant as
# the intermediate's issuer, the cross-signed variant as its own successor)
# and anchor at the cross-signing root.
gen_cross_signed() {
    local out="$DIR/cross-signed"
    mkdir -p "$out"
    local anchor_sub="/CN=cross-anchor.example"
    local sub_sub="/CN=cross-sub.example"
    local int_sub="/CN=cross-int.example"
    # Anchor root.
    "$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
        -keyout "$out/anchor-key.pem" -out "$out/anchor.pem" \
        -subj "$anchor_sub" -days "$DAYS" -set_serial 400 \
        -config "$DIR/.ca-ext.cnf" -extensions v3_ca -sha256 >/dev/null 2>&1
    # Sub-root key + CSR, then its TWO certificates (same subject, same key):
    # the self-signed variant and the anchor-cross-signed variant.
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/subroot-key.pem" -out "$out/subroot.csr" \
        -subj "$sub_sub" >/dev/null 2>&1
    "$OPENSSL" req -x509 -key "$out/subroot-key.pem" \
        -out "$out/subroot-self.pem" \
        -subj "$sub_sub" -days "$DAYS" -set_serial 401 \
        -config "$DIR/.ca-ext.cnf" -extensions v3_ca -sha256 >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/subroot.csr" \
        -CA "$out/anchor.pem" -CAkey "$out/anchor-key.pem" -set_serial 402 \
        -days "$DAYS" -extfile "$DIR/.ca-ext.cnf" -extensions v3_ca \
        -out "$out/subroot-cross.pem" -sha256 >/dev/null 2>&1
    # Intermediate issued by the SUB-ROOT key, leaf issued by the intermediate.
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/intermediate-key.pem" -out "$out/intermediate.csr" \
        -subj "$int_sub" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/intermediate.csr" \
        -CA "$out/subroot-self.pem" -CAkey "$out/subroot-key.pem" -set_serial 403 \
        -days "$DAYS" -extfile "$DIR/.chain-int-ext.cnf" -extensions v3_chain_int \
        -out "$out/intermediate.pem" -sha256 >/dev/null 2>&1
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/leaf-key.pem" -out "$out/leaf.csr" \
        -subj "$LEAF_SUBJ" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/leaf.csr" \
        -CA "$out/intermediate.pem" -CAkey "$out/intermediate-key.pem" -set_serial 404 \
        -days "$DAYS" -extfile "$DIR/.leaf-ext.cnf" -extensions v3_leaf \
        -out "$out/leaf.pem" -sha256 >/dev/null 2>&1
    rm -f "$out/subroot.csr" "$out/intermediate.csr" "$out/leaf.csr"
    echo "generated cross-signed"
}

# gen_mutual_cycle — two CAs that signed EACH OTHER with real signatures (A's
# certificate is issued by B's key and vice versa) plus a leaf under A. There
# is no anchor for their DNs, so path building must terminate with no-issuer
# instead of looping forever.
gen_mutual_cycle() {
    local out="$DIR/cycle"
    mkdir -p "$out"
    local a_sub="/CN=cycle-a.example"
    local b_sub="/CN=cycle-b.example"
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/a-key.pem" -out "$out/a.csr" -subj "$a_sub" >/dev/null 2>&1
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/b-key.pem" -out "$out/b.csr" -subj "$b_sub" >/dev/null 2>&1
    # Throwaway self-signed B (only used to give A's certificate an issuer).
    "$OPENSSL" req -x509 -key "$out/b-key.pem" -out "$out/.b-temp.pem" \
        -subj "$b_sub" -days "$DAYS" -set_serial 500 \
        -config "$DIR/.ca-ext.cnf" -extensions v3_ca -sha256 >/dev/null 2>&1
    # A issued by B's key; then B issued by A's key (the cycle); leaf under A.
    "$OPENSSL" x509 -req -in "$out/a.csr" \
        -CA "$out/.b-temp.pem" -CAkey "$out/b-key.pem" -set_serial 501 \
        -days "$DAYS" -extfile "$DIR/.ca-ext.cnf" -extensions v3_ca \
        -out "$out/a.pem" -sha256 >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/b.csr" \
        -CA "$out/a.pem" -CAkey "$out/a-key.pem" -set_serial 502 \
        -days "$DAYS" -extfile "$DIR/.ca-ext.cnf" -extensions v3_ca \
        -out "$out/b.pem" -sha256 >/dev/null 2>&1
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/leaf-key.pem" -out "$out/leaf.csr" \
        -subj "$LEAF_SUBJ" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/leaf.csr" \
        -CA "$out/a.pem" -CAkey "$out/a-key.pem" -set_serial 503 \
        -days "$DAYS" -extfile "$DIR/.leaf-ext.cnf" -extensions v3_leaf \
        -out "$out/leaf.pem" -sha256 >/dev/null 2>&1
    rm -f "$out/a.csr" "$out/b.csr" "$out/leaf.csr" "$out/.b-temp.pem"
    echo "generated cycle"
}

# gen_policy_violation <name> <int-ext-file> — root (normal CA) → intermediate
# built with a policy-violating extension set → leaf. openssl must still be
# able to assemble the chain (real signatures); the TLS-side rejection is what
# the tests assert.
gen_policy_violation() {
    local name="$1" ext_file="$2" ext_name="$3"
    local out="$DIR/$name"
    mkdir -p "$out"
    "$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
        -keyout "$out/ca-key.pem" -out "$out/ca.pem" \
        -subj "/CN=$name-root.example" -days "$DAYS" -set_serial 600 \
        -config "$DIR/.ca-ext.cnf" -extensions v3_ca -sha256 >/dev/null 2>&1
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/intermediate-key.pem" -out "$out/intermediate.csr" \
        -subj "/CN=$name-int.example" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/intermediate.csr" \
        -CA "$out/ca.pem" -CAkey "$out/ca-key.pem" -set_serial 601 \
        -days "$DAYS" -extfile "$ext_file" -extensions "$ext_name" \
        -out "$out/intermediate.pem" -sha256 >/dev/null 2>&1
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/leaf-key.pem" -out "$out/leaf.csr" \
        -subj "$LEAF_SUBJ" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/leaf.csr" \
        -CA "$out/intermediate.pem" -CAkey "$out/intermediate-key.pem" -set_serial 602 \
        -days "$DAYS" -extfile "$DIR/.leaf-ext.cnf" -extensions v3_leaf \
        -out "$out/leaf.pem" -sha256 >/dev/null 2>&1
    rm -f "$out/intermediate.csr" "$out/leaf.csr"
    echo "generated $name"
}

# gen_no_keyusage — a CA whose extension set is ONLY basicConstraints cA=TRUE
# (NO keyUsage) + the leaf it signed. RFC 5280 §4.2.1.3 makes keyUsage
# optional, so openssl must VERIFY the pair (an issuer without the extension
# may sign) and the CA text must contain NO keyUsage — both asserted so a
# generator mistake cannot silently flip the polarity the tests pin. The
# fixture keeps the keyUsage-present/absent parser and path-checker branches
# hermetic: the environment's trust store is not part of the fixture set.
gen_no_keyusage() {
    local out="$DIR/no-keyusage"
    mkdir -p "$out"
    "$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
        -keyout "$out/ca-key.pem" -out "$out/ca.pem" \
        -subj "/CN=no-keyusage-root.example" -days "$DAYS" -set_serial 1070 \
        -config "$DIR/.no-keyusage-ca-ext.cnf" -extensions v3_ca_no_keyusage -sha256 >/dev/null 2>&1
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/leaf-key.pem" -out "$out/leaf.csr" \
        -subj "$LEAF_SUBJ" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/leaf.csr" \
        -CA "$out/ca.pem" -CAkey "$out/ca-key.pem" -set_serial 1071 \
        -days "$DAYS" -extfile "$DIR/.leaf-ext.cnf" -extensions v3_leaf \
        -out "$out/leaf.pem" -sha256 >/dev/null 2>&1
    rm -f "$out/leaf.csr"
    if "$OPENSSL" x509 -in "$out/ca.pem" -noout -text | grep -q "Key Usage"; then
        echo "error: no-keyusage CA unexpectedly carries a keyUsage extension" >&2
        exit 1
    fi
    "$OPENSSL" verify -CAfile "$out/ca.pem" "$out/leaf.pem" >/dev/null 2>&1
    echo "generated no-keyusage"
}

# gen_rsa_keyusage — the three leaf keyUsage shapes the TLS 1.2 static-RSA key
# exchange distinguishes (RFC 5246 §7.4.2: keyEncipherment MUST be set when the
# keyUsage extension is present; a certificate without the extension is
# unrestricted). Each variant gets its own CA so the tests can anchor exactly
# one chain. openssl verifies all three pairs; the generator additionally pins
# the keyUsage POLARITY of each leaf so a config mistake cannot silently flip
# what the tests assert.
gen_rsa_keyusage() {
    local names=(digital-signature-only key-encipherment absent)
    local sections=(v3_leaf_ku_ds_only v3_leaf_ku_enc_only v3_leaf_ku_absent)
    local i name out
    for i in 0 1 2; do
        name="${names[$i]}"
        out="$DIR/rsa-keyusage-$name"
        mkdir -p "$out"
        "$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
            -keyout "$out/ca-key.pem" -out "$out/ca.pem" \
            -subj "/CN=rsa-keyusage-$name-root.example" -days "$DAYS" -set_serial $((1130 + i)) \
            -config "$DIR/.ca-ext.cnf" -extensions v3_ca -sha256 >/dev/null 2>&1
        "$OPENSSL" req -new -newkey rsa:2048 -nodes \
            -keyout "$out/leaf-key.pem" -out "$out/leaf.csr" \
            -subj "$LEAF_SUBJ" >/dev/null 2>&1
        "$OPENSSL" x509 -req -in "$out/leaf.csr" \
            -CA "$out/ca.pem" -CAkey "$out/ca-key.pem" -set_serial $((1140 + i)) \
            -days "$DAYS" -extfile "$DIR/.rsa-keyusage-ext.cnf" -extensions "${sections[$i]}" \
            -out "$out/leaf.pem" -sha256 >/dev/null 2>&1
        rm -f "$out/leaf.csr"
        "$OPENSSL" verify -CAfile "$out/ca.pem" "$out/leaf.pem" >/dev/null 2>&1
    done
    # Polarity pins (openssl text is stable for these extensions). Match the
    # "X509v3 Key Usage:" line exactly — a bare "Key Usage" also matches
    # "X509v3 Extended Key Usage:".
    if ! "$OPENSSL" x509 -in "$DIR/rsa-keyusage-digital-signature-only/leaf.pem" -noout -text \
        | grep -A1 "X509v3 Key Usage:" | grep -q "Digital Signature"; then
        echo "error: digital-signature-only leaf is missing the extension/bit" >&2
        exit 1
    fi
    if "$OPENSSL" x509 -in "$DIR/rsa-keyusage-digital-signature-only/leaf.pem" -noout -text \
        | grep -A1 "X509v3 Key Usage:" | grep -q "Key Encipherment"; then
        echo "error: digital-signature-only leaf unexpectedly has keyEncipherment" >&2
        exit 1
    fi
    if ! "$OPENSSL" x509 -in "$DIR/rsa-keyusage-key-encipherment/leaf.pem" -noout -text \
        | grep -A1 "X509v3 Key Usage:" | grep -q "Key Encipherment"; then
        echo "error: key-encipherment leaf is missing the bit" >&2
        exit 1
    fi
    if "$OPENSSL" x509 -in "$DIR/rsa-keyusage-absent/leaf.pem" -noout -text | grep -q "X509v3 Key Usage:"; then
        echo "error: absent leaf unexpectedly carries a keyUsage extension" >&2
        exit 1
    fi
    echo "generated rsa-keyusage-{digital-signature-only,key-encipherment,absent}"
}

# gen_pathlen_violated — root with pathlen:0 above a real intermediate: the
# fixture the path-too-long test anchors on. The constraint sits on the ROOT
# (unlike the gen_chain intermediates, where pathlen:0 is satisfied by a
# leaf-only sub-path). openssl itself must REJECT the chain here — that
# assertion proves the fixture really violates the constraint (a generator bug
# would otherwise produce a silently valid chain).
gen_pathlen_violated() {
    local out="$DIR/pathlen-violated"
    mkdir -p "$out"
    "$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
        -keyout "$out/ca-key.pem" -out "$out/ca.pem" \
        -subj "/CN=pathlen-root.example" -days "$DAYS" -set_serial 610 \
        -config "$DIR/.pathlen0-ca-ext.cnf" -extensions v3_ca_pathlen0 -sha256 >/dev/null 2>&1
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/intermediate-key.pem" -out "$out/intermediate.csr" \
        -subj "/CN=pathlen-int.example" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/intermediate.csr" \
        -CA "$out/ca.pem" -CAkey "$out/ca-key.pem" -set_serial 611 \
        -days "$DAYS" -extfile "$DIR/.chain-int-ext.cnf" -extensions v3_chain_int \
        -out "$out/intermediate.pem" -sha256 >/dev/null 2>&1
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/leaf-key.pem" -out "$out/leaf.csr" \
        -subj "$LEAF_SUBJ" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/leaf.csr" \
        -CA "$out/intermediate.pem" -CAkey "$out/intermediate-key.pem" -set_serial 612 \
        -days "$DAYS" -extfile "$DIR/.leaf-ext.cnf" -extensions v3_leaf \
        -out "$out/leaf.pem" -sha256 >/dev/null 2>&1
    rm -f "$out/intermediate.csr" "$out/leaf.csr"
    echo "generated pathlen-violated"
    if "$OPENSSL" verify -CAfile "$out/ca.pem" \
        -untrusted "$out/intermediate.pem" \
        "$out/leaf.pem" >/dev/null 2>&1; then
        echo "error: pathlen-violated fixture verifies but must NOT (pathlen:0 root above an intermediate)" >&2
        exit 1
    fi
    echo "confirmed pathlen-violated is rejected by openssl"
}

# gen_expired_intermediate — root and leaf on 100-year validity, intermediate
# hardcoded to 2020..2021. openssl verify is skipped: no single -attime value
# is inside all three validity windows, and the fixture exists to be rejected.
gen_expired_intermediate() {
    local out="$DIR/expired-intermediate"
    mkdir -p "$out"
    "$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
        -keyout "$out/ca-key.pem" -out "$out/ca.pem" \
        -subj "/CN=expired-int-root.example" -days "$DAYS" -set_serial 700 \
        -config "$DIR/.ca-ext.cnf" -extensions v3_ca -sha256 >/dev/null 2>&1
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/intermediate-key.pem" -out "$out/intermediate.csr" \
        -subj "/CN=expired-int.example" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/intermediate.csr" \
        -CA "$out/ca.pem" -CAkey "$out/ca-key.pem" -set_serial 701 \
        -not_before 20200101000000Z -not_after 20210101000000Z \
        -extfile "$DIR/.chain-int-ext.cnf" -extensions v3_chain_int \
        -out "$out/intermediate.pem" -sha256 >/dev/null 2>&1
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/leaf-key.pem" -out "$out/leaf.csr" \
        -subj "$LEAF_SUBJ" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/leaf.csr" \
        -CA "$out/intermediate.pem" -CAkey "$out/intermediate-key.pem" -set_serial 702 \
        -days "$DAYS" -extfile "$DIR/.leaf-ext.cnf" -extensions v3_leaf \
        -out "$out/leaf.pem" -sha256 >/dev/null 2>&1
    rm -f "$out/intermediate.csr" "$out/leaf.csr"
    echo "generated expired-intermediate"
}

# gen_pinned — a SELF-SIGNED server certificate (SAN DNS:example.com): the
# pinning fixture. Used as both the server-sent chain and its own trust anchor
# (must succeed) and under an unrelated anchor (must fail with no-issuer).
# Signed via `x509 -req -signkey` because the leaf-extension file is an
# -extfile-style section, which `req -config` does not take.
# Also generates:
#   pinned-sha1/cert.pem — the SAME shape, self-signed WITH SHA-1: the pinned
#     leaf whose own (rejected) signature algorithm must not matter, because a
#     certificate that IS the anchor is matched by identity, never verified.
#   pinned/decoy.pem — a second self-signed certificate with the SAME subject
#     DN but a DIFFERENT key: the name-collision negative (must NOT anchor).
gen_pinned() {
    local out="$DIR/pinned"
    mkdir -p "$out"
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/cert-key.pem" -out "$out/cert.csr" \
        -subj "/CN=pinned.example.com" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/cert.csr" \
        -signkey "$out/cert-key.pem" -set_serial 800 \
        -days "$DAYS" -extfile "$DIR/.leaf-ext.cnf" -extensions v3_leaf \
        -out "$out/cert.pem" -sha256 >/dev/null 2>&1
    rm -f "$out/cert.csr"
    # openssl must accept the self-signed certificate as its own trust store.
    "$OPENSSL" verify -CAfile "$out/cert.pem" "$out/cert.pem" >/dev/null 2>&1
    # The name-collision decoy: same subject DN, fresh key, SHA-256 self-sign.
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/decoy-key.pem" -out "$out/decoy.csr" \
        -subj "/CN=pinned.example.com" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/decoy.csr" \
        -signkey "$out/decoy-key.pem" -set_serial 801 \
        -days "$DAYS" -extfile "$DIR/.leaf-ext.cnf" -extensions v3_leaf \
        -out "$out/decoy.pem" -sha256 >/dev/null 2>&1
    rm -f "$out/decoy.csr"
    echo "generated pinned"
}

# gen_pinned_sha1 — the pinned leaf whose SELF-SIGNATURE is SHA-1 (a rejected
# algorithm). A certificate that IS the anchor is matched by identity (subject
# DN + SPKI bytes) and never signature-verified, so this must verify as both
# chain and anchor; the openssl check only proves the fixture is well-formed.
gen_pinned_sha1() {
    local out="$DIR/pinned-sha1"
    mkdir -p "$out"
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/cert-key.pem" -out "$out/cert.csr" \
        -subj "/CN=pinned-sha1.example.com" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/cert.csr" \
        -signkey "$out/cert-key.pem" -set_serial 810 \
        -days "$DAYS" -extfile "$DIR/.leaf-ext.cnf" -extensions v3_leaf \
        -out "$out/cert.pem" -sha1 >/dev/null 2>&1
    rm -f "$out/cert.csr"
    "$OPENSSL" verify -CAfile "$out/cert.pem" "$out/cert.pem" >/dev/null 2>&1
    echo "generated pinned-sha1"
}

# gen_expired_anchor — a trust anchor whose validity ended in 2021 above a
# fully valid intermediate + leaf: the anchor-expiry exemption fixture. Path
# checks never inspect the anchor (RFC 5280 §6.1: trusted a priori), so the
# chain must verify. openssl verify is skipped: no single -attime is inside
# all three validity windows, and the fixture exists to be accepted despite
# the anchor's expiry.
gen_expired_anchor() {
    local out="$DIR/expired-anchor"
    mkdir -p "$out"
    "$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
        -keyout "$out/ca-key.pem" -out "$out/ca.pem" \
        -subj "/CN=expired-anchor.example" \
        -not_before 20200101000000Z -not_after 20210101000000Z \
        -config "$DIR/.ca-ext.cnf" -extensions v3_ca -sha256 >/dev/null 2>&1
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/intermediate-key.pem" -out "$out/intermediate.csr" \
        -subj "/CN=expired-anchor-int.example" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/intermediate.csr" \
        -CA "$out/ca.pem" -CAkey "$out/ca-key.pem" -set_serial 820 \
        -days "$DAYS" -extfile "$DIR/.ca-ext.cnf" -extensions v3_ca \
        -out "$out/intermediate.pem" -sha256 >/dev/null 2>&1
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/leaf-key.pem" -out "$out/leaf.csr" \
        -subj "$LEAF_SUBJ" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/leaf.csr" \
        -CA "$out/intermediate.pem" -CAkey "$out/intermediate-key.pem" -set_serial 821 \
        -days "$DAYS" -extfile "$DIR/.leaf-ext.cnf" -extensions v3_leaf \
        -out "$out/leaf.pem" -sha256 >/dev/null 2>&1
    rm -f "$out/intermediate.csr" "$out/leaf.csr"
    echo "generated expired-anchor"
}

# gen_backtrack — the order-independence fixture: ONE sub-root key/subject
# with THREE certificates, an intermediate K issued by the sub-root key, and a
# leaf under K, anchored at `anchor`:
#   c-self-plen.pem  self-signed variant WITH pathlen:0 — completing the path
#                    through it violates the constraint (K sits below it)
#   c-x-signed.pem   variant signed by unknown CA X (X's certificate is never
#                    sent) — a genuine dead end: nothing issues X's DN
#   c-cross.pem      variant cross-signed by `anchor`, no pathlen — the route
#                    that yields the first FULLY VALID path
# Path building must backtrack over candidates (anchors first, then wire
# order) so the outcome does not depend on the order the server chose.
gen_backtrack() {
    local out="$DIR/backtrack"
    mkdir -p "$out"
    local a_sub="/CN=backtrack-anchor.example"
    local x_sub="/CN=backtrack-x.example"
    local c_sub="/CN=backtrack-c.example"
    local k_sub="/CN=backtrack-k.example"
    "$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
        -keyout "$out/anchor-key.pem" -out "$out/anchor.pem" \
        -subj "$a_sub" -days "$DAYS" -set_serial 830 \
        -config "$DIR/.ca-ext.cnf" -extensions v3_ca -sha256 >/dev/null 2>&1
    # Throwaway X used only to give c-x-signed its issuer DN.
    "$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
        -keyout "$out/.x-key.pem" -out "$out/.x-temp.pem" \
        -subj "$x_sub" -days "$DAYS" -set_serial 831 \
        -config "$DIR/.ca-ext.cnf" -extensions v3_ca -sha256 >/dev/null 2>&1
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/c-key.pem" -out "$out/c.csr" \
        -subj "$c_sub" >/dev/null 2>&1
    # Variant 1: self-signed with pathlen:0 (the constraint trap).
    "$OPENSSL" req -x509 -key "$out/c-key.pem" -out "$out/c-self-plen.pem" \
        -subj "$c_sub" -days "$DAYS" -set_serial 832 \
        -config "$DIR/.pathlen0-ca-ext.cnf" -extensions v3_ca_pathlen0 -sha256 >/dev/null 2>&1
    # Variant 2: signed by unknown X (the dead end).
    "$OPENSSL" x509 -req -in "$out/c.csr" \
        -CA "$out/.x-temp.pem" -CAkey "$out/.x-key.pem" -set_serial 833 \
        -days "$DAYS" -extfile "$DIR/.ca-ext.cnf" -extensions v3_ca \
        -out "$out/c-x-signed.pem" -sha256 >/dev/null 2>&1
    # Variant 3: cross-signed by the anchor (the valid route).
    "$OPENSSL" x509 -req -in "$out/c.csr" \
        -CA "$out/anchor.pem" -CAkey "$out/anchor-key.pem" -set_serial 834 \
        -days "$DAYS" -extfile "$DIR/.ca-ext.cnf" -extensions v3_ca \
        -out "$out/c-cross.pem" -sha256 >/dev/null 2>&1
    # K issued by the sub-root key, leaf issued by K.
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/k-key.pem" -out "$out/k.csr" \
        -subj "$k_sub" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/k.csr" \
        -CA "$out/c-self-plen.pem" -CAkey "$out/c-key.pem" -set_serial 835 \
        -days "$DAYS" -extfile "$DIR/.ca-ext.cnf" -extensions v3_ca \
        -out "$out/k.pem" -sha256 >/dev/null 2>&1
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/leaf-key.pem" -out "$out/leaf.csr" \
        -subj "$LEAF_SUBJ" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/leaf.csr" \
        -CA "$out/k.pem" -CAkey "$out/k-key.pem" -set_serial 836 \
        -days "$DAYS" -extfile "$DIR/.leaf-ext.cnf" -extensions v3_leaf \
        -out "$out/leaf.pem" -sha256 >/dev/null 2>&1
    rm -f "$out/c.csr" "$out/k.csr" "$out/leaf.csr" "$out/.x-key.pem" "$out/.x-temp.pem"
    # openssl must accept the valid route (K + cross-signed variant).
    "$OPENSSL" verify -CAfile "$out/anchor.pem" \
        -untrusted "$out/k.pem" -untrusted "$out/c-cross.pem" \
        "$out/leaf.pem" >/dev/null 2>&1
    echo "generated backtrack"
}

# gen_long_chain — root + 9 intermediates + leaf: one MORE level than the
# 8-intermediate path limit, so the chain is well-formed but too deep.
gen_long_chain() {
    local out="$DIR/long-chain"
    mkdir -p "$out"
    "$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
        -keyout "$out/ca-key.pem" -out "$out/ca.pem" \
        -subj "/CN=long-root.example" -days "$DAYS" -set_serial 900 \
        -config "$DIR/.ca-ext.cnf" -extensions v3_ca -sha256 >/dev/null 2>&1
    local prev_cert="$out/ca.pem" prev_key="$out/ca-key.pem" i
    local untrusted=""
    for i in 1 2 3 4 5 6 7 8 9; do
        "$OPENSSL" req -new -newkey rsa:2048 -nodes \
            -keyout "$out/i$i-key.pem" -out "$out/i$i.csr" \
            -subj "/CN=long-i$i.example" >/dev/null 2>&1
        # No pathlen on long-chain intermediates (the chain-int ext carries
        # pathlen:0, valid only above a leaf) — the plain CA ext keeps the
        # chain well-formed so ONLY the 8-intermediate limit is exceeded.
        "$OPENSSL" x509 -req -in "$out/i$i.csr" \
            -CA "$prev_cert" -CAkey "$prev_key" -set_serial $((900 + i)) \
            -days "$DAYS" -extfile "$DIR/.ca-ext.cnf" -extensions v3_ca \
            -out "$out/i$i.pem" -sha256 >/dev/null 2>&1
        untrusted="$untrusted -untrusted $out/i$i.pem"
        prev_cert="$out/i$i.pem"
        prev_key="$out/i$i-key.pem"
        rm -f "$out/i$i.csr"
    done
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/leaf-key.pem" -out "$out/leaf.csr" \
        -subj "$LEAF_SUBJ" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/leaf.csr" \
        -CA "$prev_cert" -CAkey "$prev_key" -set_serial 910 \
        -days "$DAYS" -extfile "$DIR/.leaf-ext.cnf" -extensions v3_leaf \
        -out "$out/leaf.pem" -sha256 >/dev/null 2>&1
    rm -f "$out/leaf.csr"
    # Each intermediate needs its own -untrusted flag: a single flag binds only
    # the first path and turns the rest into certificates-to-verify.
    # shellcheck disable=SC2086
    "$OPENSSL" verify -CAfile "$out/ca.pem" $untrusted "$out/leaf.pem" >/dev/null 2>&1
    echo "generated long-chain"
}

# The extension-policy ext-file (see the header block): every leaf variant is a
# FULL section (no section inheritance in extfiles — and a family must never
# duplicate an OID the base leaf already carries, which would trip the
# duplicate-OID rejection). UNKNOWN_CRIT_OID is a private-branch OID under
# 1.2.3 (example arcs from RFC 5280's §Appendix) that no verifier processes;
# DER:0500 is a NULL extnValue, DER:3000 an EMPTY SEQUENCE (the empty EKU).
write_policy_ext_files() {
    printf '%s' "$POLICY_EXT_CNF" > "$DIR/.policy-ext.cnf"
    printf '%s' "$UNKNOWN_CRIT_INT_CNF" > "$DIR/.unknown-crit-int.cnf"
    printf '%s' "$ANCHOR_CRIT_CA_CNF" > "$DIR/.anchor-crit-ca.cnf"
}

# gen_unknown_critical — the unrecognized-critical-extension fixtures: a clean
# root; a leaf whose extension set adds critical 1.2.3.4.5.6.7.8 (reject at
# index 0); the same leaf extension set with the OID NON-critical (accept); an
# intermediate carrying the critical unknown OID with a clean leaf under it
# (reject at index 1). openssl verify must REJECT both critical variants
# (error 34, unhandled critical extension) and ACCEPT the non-critical one —
# asserted here so a generator mistake cannot silently flip the polarity.
gen_unknown_critical() {
    local out="$DIR/unknown-critical"
    mkdir -p "$out"
    "$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
        -keyout "$out/ca-key.pem" -out "$out/ca.pem" \
        -subj "/CN=unknown-crit-root.example" -days "$DAYS" -set_serial 1000 \
        -config "$DIR/.ca-ext.cnf" -extensions v3_ca -sha256 >/dev/null 2>&1
    # Leaf variant: critical unknown OID.
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/leaf-key.pem" -out "$out/leaf.csr" \
        -subj "$LEAF_SUBJ" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/leaf.csr" \
        -CA "$out/ca.pem" -CAkey "$out/ca-key.pem" -set_serial 1001 \
        -days "$DAYS" -extfile "$DIR/.policy-ext.cnf" -extensions v3_leaf_unknown_crit \
        -out "$out/leaf.pem" -sha256 >/dev/null 2>&1
    # Non-critical variant of the SAME OID (fresh key, own serial).
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/leaf-noncritical-key.pem" -out "$out/leaf-noncritical.csr" \
        -subj "$LEAF_SUBJ" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/leaf-noncritical.csr" \
        -CA "$out/ca.pem" -CAkey "$out/ca-key.pem" -set_serial 1002 \
        -days "$DAYS" -extfile "$DIR/.policy-ext.cnf" -extensions v3_leaf_unknown_noncrit \
        -out "$out/leaf-noncritical.pem" -sha256 >/dev/null 2>&1
    # Intermediate variant: critical unknown OID on the issuer, clean leaf below.
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/intermediate-key.pem" -out "$out/intermediate.csr" \
        -subj "/CN=unknown-crit-int.example" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/intermediate.csr" \
        -CA "$out/ca.pem" -CAkey "$out/ca-key.pem" -set_serial 1003 \
        -days "$DAYS" -extfile "$DIR/.unknown-crit-int.cnf" -extensions v3_int_unknown_crit \
        -out "$out/intermediate.pem" -sha256 >/dev/null 2>&1
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/leaf-under-int-key.pem" -out "$out/leaf-under-int.csr" \
        -subj "$LEAF_SUBJ" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/leaf-under-int.csr" \
        -CA "$out/intermediate.pem" -CAkey "$out/intermediate-key.pem" -set_serial 1004 \
        -days "$DAYS" -extfile "$DIR/.leaf-ext.cnf" -extensions v3_leaf \
        -out "$out/leaf-under-int.pem" -sha256 >/dev/null 2>&1
    rm -f "$out/leaf.csr" "$out/leaf-noncritical.csr" "$out/intermediate.csr" "$out/leaf-under-int.csr"
    # openssl AGREES with the rejection of both critical variants and the
    # acceptance of the non-critical one — assert all three polarities.
    if "$OPENSSL" verify -CAfile "$out/ca.pem" "$out/leaf.pem" >/dev/null 2>&1; then
        echo "error: unknown-critical/leaf.pem verifies but must NOT (critical unknown OID)" >&2
        exit 1
    fi
    if ! "$OPENSSL" verify -CAfile "$out/ca.pem" "$out/leaf-noncritical.pem" >/dev/null 2>&1; then
        echo "error: unknown-critical/leaf-noncritical.pem does not verify (same OID non-critical must pass)" >&2
        exit 1
    fi
    if "$OPENSSL" verify -CAfile "$out/ca.pem" \
        -untrusted "$out/intermediate.pem" \
        "$out/leaf-under-int.pem" >/dev/null 2>&1; then
        echo "error: unknown-critical intermediate chain verifies but must NOT" >&2
        exit 1
    fi
    echo "generated unknown-critical"
}

# gen_recognized_critical <name> <section> <openssl-verdict> — one pair per OID
# family BoringSSL handles when critical (see RECOGNIZED_CRITICAL_EXTENSION_OIDS
# and the conditional certificatePolicies / MSApplicationPolicies cases). The
# leaf carries the FULL standard leaf set with the family's extension marked
# critical. The third argument pins openssl's verdict: "pass" for the eight
# families openssl knows (Chrome accepts every one of these critical), "fail"
# for ms-application-policies — the documented exception where openssl does not
# know the OID (error 34, unhandled critical extension) while Chrome ignores it
# when an EKU extension is present. Asserting BOTH verdicts turns a generator
# mistake (or an openssl behavior change) into a loud failure instead of a
# silently flipped polarity.
gen_recognized_critical() {
    local name="$1" section="$2" expect_verify="$3"
    local out="$DIR/recognized-critical/$name"
    mkdir -p "$out"
    "$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
        -keyout "$out/ca-key.pem" -out "$out/ca.pem" \
        -subj "/CN=$name-root.example" -days "$DAYS" -set_serial 1010 \
        -config "$DIR/.ca-ext.cnf" -extensions v3_ca -sha256 >/dev/null 2>&1
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/leaf-key.pem" -out "$out/leaf.csr" \
        -subj "$LEAF_SUBJ" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/leaf.csr" \
        -CA "$out/ca.pem" -CAkey "$out/ca-key.pem" -set_serial 1011 \
        -days "$DAYS" -extfile "$DIR/.policy-ext.cnf" -extensions "$section" \
        -out "$out/leaf.pem" -sha256 >/dev/null 2>&1
    rm -f "$out/leaf.csr"
    if [ "$expect_verify" = "pass" ]; then
        "$OPENSSL" verify -CAfile "$out/ca.pem" "$out/leaf.pem" >/dev/null 2>&1
    else
        if "$OPENSSL" verify -CAfile "$out/ca.pem" "$out/leaf.pem" >/dev/null 2>&1; then
            echo "error: recognized-critical/$name verifies but must NOT with openssl (expected unhandled-critical divergence)" >&2
            exit 1
        fi
    fi
    echo "generated recognized-critical/$name"
}

# gen_nameconstraints_critical — a leaf with CRITICAL nameConstraints whose
# permitted subtree covers its own SAN (permitted;DNS:example.com). Both
# verifiers accept: openssl PROCESSES name constraints (asserted below), and
# this verifier enforces them per BoringSSL pki/name_constraints.cc — the
# critical extension is recognized (extension-policy.ts) and its constraint
# covers the leaf's own SAN, so the chain verifies.
gen_nameconstraints_critical() {
    local out="$DIR/nameconstraints-critical"
    mkdir -p "$out"
    "$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
        -keyout "$out/ca-key.pem" -out "$out/ca.pem" \
        -subj "/CN=nc-crit-root.example" -days "$DAYS" -set_serial 1020 \
        -config "$DIR/.ca-ext.cnf" -extensions v3_ca -sha256 >/dev/null 2>&1
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/leaf-key.pem" -out "$out/leaf.csr" \
        -subj "$LEAF_SUBJ" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/leaf.csr" \
        -CA "$out/ca.pem" -CAkey "$out/ca-key.pem" -set_serial 1021 \
        -days "$DAYS" -extfile "$DIR/.policy-ext.cnf" -extensions v3_leaf_nc_crit \
        -out "$out/leaf.pem" -sha256 >/dev/null 2>&1
    rm -f "$out/leaf.csr"
    if ! "$OPENSSL" verify -CAfile "$out/ca.pem" "$out/leaf.pem" >/dev/null 2>&1; then
        echo "error: nameconstraints-critical/leaf.pem must verify with openssl (openssl processes name constraints; the fixture's constraint covers its own SAN)" >&2
        exit 1
    fi
    echo "generated nameconstraints-critical"
}

# gen_eku — the extendedKeyUsage fixtures. ONE root → intermediate (NO EKU on
# the intermediate — itself the "intermediate without EKU → ok" fixture) with
# SIX leaf variants signed from the same CSR key, plus a second intermediate
# with clientAuth-only EKU above a serverAuth leaf. Plain `openssl verify`
# checks no purpose, so it accepts every variant (asserted per chain to prove
# the fixtures are structurally sound); the accept/reject POLARITY the tests
# assert is Chrome's SERVER_AUTH EKU policy, not openssl's.
gen_eku() {
    local out="$DIR/eku"
    mkdir -p "$out"
    "$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
        -keyout "$out/ca-key.pem" -out "$out/ca.pem" \
        -subj "/CN=eku-root.example" -days "$DAYS" -set_serial 1030 \
        -config "$DIR/.ca-ext.cnf" -extensions v3_ca -sha256 >/dev/null 2>&1
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/intermediate-key.pem" -out "$out/intermediate.csr" \
        -subj "/CN=eku-int.example" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/intermediate.csr" \
        -CA "$out/ca.pem" -CAkey "$out/ca-key.pem" -set_serial 1031 \
        -days "$DAYS" -extfile "$DIR/.chain-int-ext.cnf" -extensions v3_chain_int \
        -out "$out/intermediate.pem" -sha256 >/dev/null 2>&1
    rm -f "$out/intermediate.csr"
    # One leaf key, six extension variants (each variant is a fresh certificate
    # with its own serial; the parsed EKU OID list is what differs).
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/leaf-key.pem" -out "$out/leaf.csr" \
        -subj "$LEAF_SUBJ" >/dev/null 2>&1
    local serial=1040 variant
    for variant in leaf leaf-anyeku leaf-serverauth-clientauth leaf-clientauth leaf-empty leaf-noeku; do
        "$OPENSSL" x509 -req -in "$out/leaf.csr" \
            -CA "$out/intermediate.pem" -CAkey "$out/intermediate-key.pem" -set_serial "$serial" \
            -days "$DAYS" -extfile "$DIR/.policy-ext.cnf" -extensions "v3_eku_$variant" \
            -out "$out/$variant.pem" -sha256 >/dev/null 2>&1
        serial=$((serial + 1))
        "$OPENSSL" verify -CAfile "$out/ca.pem" \
            -untrusted "$out/intermediate.pem" "$out/$variant.pem" >/dev/null 2>&1
    done
    rm -f "$out/leaf.csr"
    # The clientAuth-only INTERMEDIATE above a serverAuth leaf: Chrome's
    # VerifyExtendedKeyUsage adds kEkuLacksServerAuth for every path
    # certificate carrying an EKU without serverAuth/anyEKU — intermediates
    # included — so the chain rejects at index 1.
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/int-clientauth-key.pem" -out "$out/int-clientauth.csr" \
        -subj "/CN=eku-int-clientauth.example" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/int-clientauth.csr" \
        -CA "$out/ca.pem" -CAkey "$out/ca-key.pem" -set_serial 1050 \
        -days "$DAYS" -extfile "$DIR/.policy-ext.cnf" -extensions v3_int_clientauth \
        -out "$out/int-clientauth.pem" -sha256 >/dev/null 2>&1
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/int-clientauth-leaf-key.pem" -out "$out/int-clientauth-leaf.csr" \
        -subj "$LEAF_SUBJ" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/int-clientauth-leaf.csr" \
        -CA "$out/int-clientauth.pem" -CAkey "$out/int-clientauth-key.pem" -set_serial 1051 \
        -days "$DAYS" -extfile "$DIR/.leaf-ext.cnf" -extensions v3_leaf \
        -out "$out/int-clientauth-leaf.pem" -sha256 >/dev/null 2>&1
    rm -f "$out/int-clientauth.csr" "$out/int-clientauth-leaf.csr"
    "$OPENSSL" verify -CAfile "$out/ca.pem" \
        -untrusted "$out/int-clientauth.pem" "$out/int-clientauth-leaf.pem" >/dev/null 2>&1
    echo "generated eku"
}

# gen_anchor_critical — a trust anchor carrying a critical UNKNOWN OID above a
# standard intermediate + leaf. Chrome checks NO critical extensions on a
# trust anchor in issuer position ("Don't do any other checks for root
# certificates" in BoringSSL's verification loop), so this chain verifies;
# openssl DOES police the root (error 34 at depth 1) and rejects — the
# deliberate divergence is documented here by NOT openssl-verifying the chain.
# The same root doubles as the pinned-position exemption material: parsed as
# BOTH chain and anchor it matches by identity (subject DN + SPKI bytes), and
# the critical extension must still be exempt.
gen_anchor_critical() {
    local out="$DIR/anchor-critical"
    mkdir -p "$out"
    "$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
        -keyout "$out/ca-key.pem" -out "$out/ca.pem" \
        -subj "/CN=anchor-critical-root.example" -days "$DAYS" -set_serial 1060 \
        -config "$DIR/.anchor-crit-ca.cnf" -extensions v3_ca_unknown_crit -sha256 >/dev/null 2>&1
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/intermediate-key.pem" -out "$out/intermediate.csr" \
        -subj "/CN=anchor-critical-int.example" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/intermediate.csr" \
        -CA "$out/ca.pem" -CAkey "$out/ca-key.pem" -set_serial 1061 \
        -days "$DAYS" -extfile "$DIR/.chain-int-ext.cnf" -extensions v3_chain_int \
        -out "$out/intermediate.pem" -sha256 >/dev/null 2>&1
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/leaf-key.pem" -out "$out/leaf.csr" \
        -subj "$LEAF_SUBJ" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/leaf.csr" \
        -CA "$out/intermediate.pem" -CAkey "$out/intermediate-key.pem" -set_serial 1062 \
        -days "$DAYS" -extfile "$DIR/.leaf-ext.cnf" -extensions v3_leaf \
        -out "$out/leaf.pem" -sha256 >/dev/null 2>&1
    rm -f "$out/intermediate.csr" "$out/leaf.csr"
    echo "generated anchor-critical"
}

# gen_unrelated_ca — a standalone CA whose subject DN matches nothing else in
# the fixture tree: the "wrong anchor" and "cycle/no-issuer" anchor material.
gen_unrelated_ca() {
    local out="$DIR/unrelated-ca"
    mkdir -p "$out"
    "$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
        -keyout "$out/ca-key.pem" -out "$out/ca.pem" \
        -subj "/CN=unrelated-ca.example" -days "$DAYS" -set_serial 950 \
        -config "$DIR/.ca-ext.cnf" -extensions v3_ca -sha256 >/dev/null 2>&1
    echo "generated unrelated-ca"
}

# The NC-VERDICT records below pin the pairing verdicts the chains test
# cites. openssl= is `openssl verify -attime 2524608000` (2050-01-01, inside
# every fixture's validity window) and is RE-CHECKED by gen_name_constraints
# below; chrome= is the verdict BoringSSL pki/name_constraints.cc rules
# produce and the verifier under test must reproduce. Where the two differ,
# the reason is the documented divergence.
# ---------------------------------------------------------------------------
# NC-VERDICT leaf-a-dot.pem <- int-permitted-dot.pem anchor=ca.pem openssl=pass chrome=accept
# NC-VERDICT leaf-ab-dot.pem <- int-permitted-dot.pem anchor=ca.pem openssl=pass chrome=accept
# NC-VERDICT leaf-upper-dot.pem <- int-permitted-dot.pem anchor=ca.pem openssl=fail chrome=reject
# NC-VERDICT leaf-trailing-dot.pem <- int-permitted-dot.pem anchor=ca.pem openssl=fail chrome=reject
# NC-VERDICT leaf-wild-dot.pem <- int-permitted-dot.pem anchor=ca.pem openssl=pass chrome=accept
# NC-VERDICT leaf-example-dot.pem <- int-permitted-dot.pem anchor=ca.pem openssl=fail chrome=reject
# NC-VERDICT leaf-bexample-dot.pem <- int-permitted-dot.pem anchor=ca.pem openssl=fail chrome=reject
# NC-VERDICT leaf-ip-only-dot.pem <- int-permitted-dot.pem anchor=ca.pem openssl=fail chrome=accept ; divergence: BoringSSL checks only the name forms actually present (no CN/IP fallback)
# NC-VERDICT leaf-no-san-dot.pem <- int-permitted-dot.pem anchor=ca.pem openssl=fail chrome=accept ; divergence: BoringSSL has no commonName fallback under name constraints
# NC-VERDICT leaf-example-bare.pem <- int-permitted-bare.pem anchor=ca.pem openssl=pass chrome=accept
# NC-VERDICT leaf-bexample-bare.pem <- int-permitted-bare.pem anchor=ca.pem openssl=fail chrome=reject
# NC-VERDICT leaf-wild-bare.pem <- int-permitted-bare.pem anchor=ca.pem openssl=pass chrome=accept
# NC-VERDICT leaf-upper-bare.pem <- int-permitted-bare.pem anchor=ca.pem openssl=pass chrome=accept
# NC-VERDICT leaf-trailing-bare.pem <- int-permitted-bare.pem anchor=ca.pem openssl=fail chrome=accept ; divergence: BoringSSL strips ONE trailing dot from the SAN before matching
# NC-VERDICT leaf-example-excluded-bare.pem <- int-excluded-bare.pem anchor=ca.pem openssl=fail chrome=reject
# NC-VERDICT leaf-bexample-excluded-bare.pem <- int-excluded-bare.pem anchor=ca.pem openssl=pass chrome=accept
# NC-VERDICT leaf-a-excluded-dot.pem <- int-excluded-dot.pem anchor=ca.pem openssl=fail chrome=reject
# NC-VERDICT leaf-example-excluded-dot.pem <- int-excluded-dot.pem anchor=ca.pem openssl=pass chrome=accept
# NC-VERDICT leaf-wild-excluded-foo.pem <- int-excluded-foo.pem anchor=ca.pem openssl=pass chrome=reject ; divergence: BoringSSL WILDCARD_PARTIAL_MATCH excludes *.example.com by foo.example.com
# NC-VERDICT leaf-a-excluded-foo.pem <- int-excluded-foo.pem anchor=ca.pem openssl=pass chrome=accept
# NC-VERDICT leaf-a-multi.pem <- int-permitted-multi.pem anchor=ca.pem openssl=pass chrome=accept
# NC-VERDICT leaf-c-multi.pem <- int-permitted-multi.pem anchor=ca.pem openssl=fail chrome=reject
# NC-VERDICT leaf-ip192-permitted-ip.pem <- int-permitted-ip.pem anchor=ca.pem openssl=pass chrome=accept
# NC-VERDICT leaf-ip198-permitted-ip.pem <- int-permitted-ip.pem anchor=ca.pem openssl=fail chrome=reject
# NC-VERDICT leaf-ip6-permitted-ip.pem <- int-permitted-ip.pem anchor=ca.pem openssl=fail chrome=reject
# NC-VERDICT leaf-ip192-excluded-ip.pem <- int-excluded-ip.pem anchor=ca.pem openssl=fail chrome=reject
# NC-VERDICT leaf-ip6-excluded-ip.pem <- int-excluded-ip.pem anchor=ca.pem openssl=pass chrome=accept
# NC-VERDICT leaf-a-noncrit.pem <- int-permitted-noncrit.pem anchor=ca.pem openssl=pass chrome=accept
# NC-VERDICT leaf-example-noncrit.pem <- int-permitted-noncrit.pem anchor=ca.pem openssl=fail chrome=reject
# NC-VERDICT leaf-uri-under-uri-crit.pem <- int-permitted-uri.pem anchor=ca.pem openssl=fail chrome=reject
# NC-VERDICT leaf-dns-under-uri-crit.pem <- int-permitted-uri.pem anchor=ca.pem openssl=pass chrome=accept
# NC-VERDICT leaf-rfc822-san.pem <- int-excluded-rfc822-bad.pem anchor=ca.pem openssl=pass chrome=reject ; divergence: an EXCLUDED rfc822 constraint that is structurally invalid (a@b@c) MATCHES (fail closed, Rfc822NameMatches error_value)
# NC-VERDICT leaf-wild-foo-permitted.pem <- int-permitted-foo.pem anchor=ca.pem openssl=fail chrome=reject
# NC-VERDICT leaf-a-under-self-issued.pem <- int-self-issued.pem anchor=ca.pem openssl=pass chrome=accept
# NC-VERDICT leaf-a-under-root.pem <- - anchor=root-permitted-dot.pem openssl=pass chrome=accept
# NC-VERDICT leaf-example-under-root.pem <- - anchor=root-permitted-dot.pem openssl=fail chrome=reject
# NC-VERDICT leaf-example-under-root-excluded.pem <- - anchor=root-excluded-bare.pem openssl=fail chrome=reject

gen_name_constraints() {
    local out="$DIR/name-constraints"
    # Regenerate the WHOLE directory so the committed set is exactly this
    # function's output (no stale fixtures survive a rerun).
    rm -rf "$out"
    mkdir -p "$out"
    local nc_int_cnf="$DIR/.nc-int.cnf" nc_leaf_cnf="$DIR/.nc-leaf.cnf"

    # Intermediate sections: the CA set + the nameConstraints line (+ the two
    # SANs two carriers carry).
    {
        printf '[ v3_nc_permitted_dot ]\nbasicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\nsubjectKeyIdentifier = hash\nnameConstraints = critical, permitted;DNS:.example.com\nsubjectAltName = DNS:forbidden.example\n\n'
        printf '[ v3_nc_permitted_bare ]\nbasicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\nsubjectKeyIdentifier = hash\nnameConstraints = critical, permitted;DNS:example.com\n\n'
        printf '[ v3_nc_excluded_dot ]\nbasicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\nsubjectKeyIdentifier = hash\nnameConstraints = critical, excluded;DNS:.example.com\n\n'
        printf '[ v3_nc_excluded_bare ]\nbasicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\nsubjectKeyIdentifier = hash\nnameConstraints = critical, excluded;DNS:example.com\n\n'
        printf '[ v3_nc_excluded_foo ]\nbasicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\nsubjectKeyIdentifier = hash\nnameConstraints = critical, excluded;DNS:foo.example.com\n\n'
        printf '[ v3_nc_permitted_multi ]\nbasicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\nsubjectKeyIdentifier = hash\nnameConstraints = critical, permitted;DNS:a.example.com, permitted;DNS:b.example.com\n\n'
        printf '[ v3_nc_permitted_ip ]\nbasicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\nsubjectKeyIdentifier = hash\nnameConstraints = critical, permitted;IP:192.0.2.0/255.255.255.0\n\n'
        printf '[ v3_nc_excluded_ip ]\nbasicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\nsubjectKeyIdentifier = hash\nnameConstraints = critical, excluded;IP:192.0.2.0/255.255.255.0\n\n'
        printf '[ v3_nc_permitted_noncrit ]\nbasicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\nsubjectKeyIdentifier = hash\nnameConstraints = permitted;DNS:.example.com\n\n'
        printf '[ v3_nc_permitted_uri ]\nbasicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\nsubjectKeyIdentifier = hash\nnameConstraints = critical, permitted;URI:https://example.com\n\n'
        printf '[ v3_nc_excluded_rfc822_bad ]\nbasicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\nsubjectKeyIdentifier = hash\nnameConstraints = critical, excluded;email:a@b@c\n\n'
        printf '[ v3_nc_permitted_foo ]\nbasicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\nsubjectKeyIdentifier = hash\nnameConstraints = critical, permitted;DNS:foo.example.com\n\n'
        printf '[ v3_nc_self_issued ]\nbasicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\nsubjectKeyIdentifier = hash\nsubjectAltName = DNS:bad.example\n\n'
        printf '[ v3_nc_root_permitted_dot ]\nbasicConstraints = critical, CA:TRUE\nkeyUsage = critical, keyCertSign, cRLSign\nsubjectKeyIdentifier = hash\nnameConstraints = critical, permitted;DNS:.example.com\nsubjectAltName = DNS:sub.forbidden.example\n\n'
        printf '[ v3_nc_root_excluded_bare ]\nbasicConstraints = critical, CA:TRUE\nkeyUsage = critical, keyCertSign, cRLSign\nsubjectKeyIdentifier = hash\nnameConstraints = critical, excluded;DNS:example.com\n\n'
    } > "$nc_int_cnf"

    # One FULL leaf section per variant (extfile sections cannot inherit):
    # the base leaf set plus the variant's SAN line (empty = no SAN — the
    # no-CN-fallback fixture).
    : > "$nc_leaf_cnf"
    local spec san
    while IFS='|' read -r spec san; do
        { printf '[ v3_nc_%s ]\n' "$spec"
          printf 'basicConstraints = CA:FALSE\nkeyUsage = critical, digitalSignature, keyEncipherment\nextendedKeyUsage = serverAuth\n'
          if [ -n "$san" ]; then printf 'subjectAltName = %s\n' "$san"; fi
          printf '\n'; } >> "$nc_leaf_cnf"
    done <<'NC_LEAVES'
a_dot|DNS:a.example.com
example_dot|DNS:example.com
ab_dot|DNS:a.b.example.com
upper_dot|DNS:EXAMPLE.COM
wild_dot|DNS:*.example.com
trailing_dot|DNS:example.com.
bexample_dot|DNS:bexample.com
ip_only_dot|IP:192.0.2.5
no_san_dot|
example_bare|DNS:example.com
bexample_bare|DNS:bexample.com
wild_bare|DNS:*.example.com
upper_bare|DNS:EXAMPLE.COM
trailing_bare|DNS:example.com.
example_excluded_bare|DNS:example.com
bexample_excluded_bare|DNS:bexample.com
a_excluded_dot|DNS:a.example.com
example_excluded_dot|DNS:example.com
wild_excluded_foo|DNS:*.example.com
a_excluded_foo|DNS:a.example.com
a_multi|DNS:a.example.com
c_multi|DNS:c.example.com
ip192_permitted_ip|IP:192.0.2.5, DNS:a.example.com
ip198_permitted_ip|IP:198.51.100.5, DNS:a.example.com
ip6_permitted_ip|IP:2001:DB8::1, DNS:a.example.com
ip192_excluded_ip|IP:192.0.2.5, DNS:a.example.com
ip6_excluded_ip|IP:2001:DB8::1, DNS:a.example.com
a_noncrit|DNS:a.example.com
example_noncrit|DNS:example.com
uri_under_uri_crit|DNS:a.example.com, URI:https://a.example.com/x
dns_under_uri_crit|DNS:a.example.com
a_under_root|DNS:a.example.com
example_under_root|DNS:example.com
example_under_root_excluded|DNS:example.com
a_under_self_issued|DNS:a.example.com
rfc822_san|DNS:a.example.com, email:user@example.com
wild_foo_permitted|DNS:*.example.com
NC_LEAVES

    # nc_int <name> <serial> <section> — a constraint carrier issued by the
    # root CA (own throwaway key, file int-<name>.pem, subject
    # CN=nc-<name>.example).
    nc_int() {
        local name="$1" serial="$2" section="$3"
        "$OPENSSL" req -new -newkey rsa:2048 -nodes \
            -keyout "$out/$name-key.pem" -out "$out/$name.csr" \
            -subj "/CN=nc-${name#int-}.example" >/dev/null 2>&1
        "$OPENSSL" x509 -req -in "$out/$name.csr" \
            -CA "$out/ca.pem" -CAkey "$out/ca-key.pem" -set_serial "$serial" \
            -days "$DAYS" -extfile "$nc_int_cnf" -extensions "$section" \
            -out "$out/$name.pem" -sha256 >/dev/null 2>&1
        rm -f "$out/$name.csr"
    }
    # nc_root <file-base> <subject-cn> <serial> <section> — a SELF-SIGNED
    # constrained anchor (its own DN, so the leaves under it chain to it as
    # the issuer AND the tests can use it directly as the trust anchor).
    nc_root() {
        local base="$1" cn="$2" serial="$3" section="$4"
        "$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
            -keyout "$out/$base-key.pem" -out "$out/$base.pem" \
            -subj "/CN=$cn" -days "$DAYS" -set_serial "$serial" \
            -config "$nc_int_cnf" -extensions "$section" -sha256 >/dev/null 2>&1
    }
    # nc_leaf <issuer-cert> <issuer-key> <serial> <section> — a leaf off the
    # SHARED throwaway leaf key (subject /CN=example.com, file
    # leaf-<section-suffix-with-dashes>.pem: the spec/section names use
    # underscores, the committed file names use dashes).
    nc_leaf() {
        local issuer_cert="$1" issuer_key="$2" serial="$3" section="$4"
        "$OPENSSL" req -new -key "$out/leaf-key.pem" -out "$out/leaf.csr" \
            -subj "/CN=example.com" >/dev/null 2>&1
        "$OPENSSL" x509 -req -in "$out/leaf.csr" \
            -CA "$issuer_cert" -CAkey "$issuer_key" -set_serial "$serial" \
            -days "$DAYS" -extfile "$nc_leaf_cnf" -extensions "$section" \
            -out "$out/leaf-$(printf '%s' "${section#v3_nc_}" | tr '_' '-').pem" -sha256 >/dev/null 2>&1
        rm -f "$out/leaf.csr"
    }

    # The root CA.
    "$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
        -keyout "$out/ca-key.pem" -out "$out/ca.pem" \
        -subj "/CN=nc-root.example" -days "$DAYS" -set_serial $((0x44C)) \
        -config "$DIR/.ca-ext.cnf" -extensions v3_ca -sha256 >/dev/null 2>&1
    # The shared leaf key.
    if [ ! -f "$out/leaf-key.pem" ]; then
        "$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
            -out "$out/leaf-key.pem" >/dev/null 2>&1
    fi

    # Constraint carriers (intermediates + the two constrained root anchors +
    # the self-issued intermediate, subject = the root CA's subject DN).
    nc_int int-permitted-dot $((0x456)) v3_nc_permitted_dot
    nc_int int-permitted-bare $((0x457)) v3_nc_permitted_bare
    nc_int int-excluded-dot $((0x458)) v3_nc_excluded_dot
    nc_int int-excluded-bare $((0x459)) v3_nc_excluded_bare
    nc_int int-excluded-foo $((0x45A)) v3_nc_excluded_foo
    nc_int int-permitted-multi $((0x45B)) v3_nc_permitted_multi
    nc_int int-permitted-ip $((0x45C)) v3_nc_permitted_ip
    nc_int int-excluded-ip $((0x45D)) v3_nc_excluded_ip
    nc_int int-permitted-noncrit $((0x45E)) v3_nc_permitted_noncrit
    nc_int int-permitted-uri $((0x45F)) v3_nc_permitted_uri
    nc_int int-excluded-rfc822-bad $((0x4E0)) v3_nc_excluded_rfc822_bad
    nc_int int-permitted-foo $((0x4E1)) v3_nc_permitted_foo
    nc_root root-permitted-dot nc-constrained-root.example $((0x461)) v3_nc_root_permitted_dot
    nc_root root-excluded-bare nc-excluding-root.example $((0x462)) v3_nc_root_excluded_bare
    # The self-issued intermediate: the ROOT's subject DN, issued by the root
    # key (subject == issuer DN = IsSelfIssued).
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/int-self-issued-key.pem" -out "$out/int-self-issued.csr" \
        -subj "/CN=nc-root.example" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/int-self-issued.csr" \
        -CA "$out/ca.pem" -CAkey "$out/ca-key.pem" -set_serial $((0x460)) \
        -days "$DAYS" -extfile "$nc_int_cnf" -extensions v3_nc_self_issued \
        -out "$out/int-self-issued.pem" -sha256 >/dev/null 2>&1
    rm -f "$out/int-self-issued.csr"

    # Leaves, grouped by their constraint carrier.
    nc_leaf "$out/int-permitted-dot.pem" "$out/int-permitted-dot-key.pem" $((0x46A)) v3_nc_a_dot
    nc_leaf "$out/int-permitted-dot.pem" "$out/int-permitted-dot-key.pem" $((0x46B)) v3_nc_example_dot
    nc_leaf "$out/int-permitted-dot.pem" "$out/int-permitted-dot-key.pem" $((0x46C)) v3_nc_ab_dot
    nc_leaf "$out/int-permitted-dot.pem" "$out/int-permitted-dot-key.pem" $((0x46D)) v3_nc_upper_dot
    nc_leaf "$out/int-permitted-dot.pem" "$out/int-permitted-dot-key.pem" $((0x46E)) v3_nc_wild_dot
    nc_leaf "$out/int-permitted-dot.pem" "$out/int-permitted-dot-key.pem" $((0x46F)) v3_nc_trailing_dot
    nc_leaf "$out/int-permitted-dot.pem" "$out/int-permitted-dot-key.pem" $((0x470)) v3_nc_bexample_dot
    nc_leaf "$out/int-permitted-dot.pem" "$out/int-permitted-dot-key.pem" $((0x471)) v3_nc_ip_only_dot
    nc_leaf "$out/int-permitted-dot.pem" "$out/int-permitted-dot-key.pem" $((0x472)) v3_nc_no_san_dot
    nc_leaf "$out/int-permitted-bare.pem" "$out/int-permitted-bare-key.pem" $((0x474)) v3_nc_example_bare
    nc_leaf "$out/int-permitted-bare.pem" "$out/int-permitted-bare-key.pem" $((0x475)) v3_nc_bexample_bare
    nc_leaf "$out/int-permitted-bare.pem" "$out/int-permitted-bare-key.pem" $((0x476)) v3_nc_wild_bare
    nc_leaf "$out/int-permitted-bare.pem" "$out/int-permitted-bare-key.pem" $((0x477)) v3_nc_upper_bare
    nc_leaf "$out/int-permitted-bare.pem" "$out/int-permitted-bare-key.pem" $((0x478)) v3_nc_trailing_bare
    nc_leaf "$out/int-excluded-bare.pem" "$out/int-excluded-bare-key.pem" $((0x488)) v3_nc_example_excluded_bare
    nc_leaf "$out/int-excluded-bare.pem" "$out/int-excluded-bare-key.pem" $((0x489)) v3_nc_bexample_excluded_bare
    nc_leaf "$out/int-excluded-dot.pem" "$out/int-excluded-dot-key.pem" $((0x47E)) v3_nc_a_excluded_dot
    nc_leaf "$out/int-excluded-dot.pem" "$out/int-excluded-dot-key.pem" $((0x47F)) v3_nc_example_excluded_dot
    nc_leaf "$out/int-excluded-foo.pem" "$out/int-excluded-foo-key.pem" $((0x492)) v3_nc_wild_excluded_foo
    nc_leaf "$out/int-excluded-foo.pem" "$out/int-excluded-foo-key.pem" $((0x493)) v3_nc_a_excluded_foo
    nc_leaf "$out/int-permitted-multi.pem" "$out/int-permitted-multi-key.pem" $((0x49C)) v3_nc_a_multi
    nc_leaf "$out/int-permitted-multi.pem" "$out/int-permitted-multi-key.pem" $((0x49D)) v3_nc_c_multi
    nc_leaf "$out/int-permitted-ip.pem" "$out/int-permitted-ip-key.pem" $((0x4A6)) v3_nc_ip192_permitted_ip
    nc_leaf "$out/int-permitted-ip.pem" "$out/int-permitted-ip-key.pem" $((0x4A7)) v3_nc_ip198_permitted_ip
    nc_leaf "$out/int-permitted-ip.pem" "$out/int-permitted-ip-key.pem" $((0x4A8)) v3_nc_ip6_permitted_ip
    nc_leaf "$out/int-excluded-ip.pem" "$out/int-excluded-ip-key.pem" $((0x4B0)) v3_nc_ip192_excluded_ip
    nc_leaf "$out/int-excluded-ip.pem" "$out/int-excluded-ip-key.pem" $((0x4B1)) v3_nc_ip6_excluded_ip
    nc_leaf "$out/int-permitted-noncrit.pem" "$out/int-permitted-noncrit-key.pem" $((0x4BA)) v3_nc_a_noncrit
    nc_leaf "$out/int-permitted-noncrit.pem" "$out/int-permitted-noncrit-key.pem" $((0x4BB)) v3_nc_example_noncrit
    nc_leaf "$out/int-permitted-uri.pem" "$out/int-permitted-uri-key.pem" $((0x4C4)) v3_nc_uri_under_uri_crit
    nc_leaf "$out/int-permitted-uri.pem" "$out/int-permitted-uri-key.pem" $((0x4C5)) v3_nc_dns_under_uri_crit
    nc_leaf "$out/root-permitted-dot.pem" "$out/root-permitted-dot-key.pem" $((0x4CE)) v3_nc_a_under_root
    nc_leaf "$out/root-permitted-dot.pem" "$out/root-permitted-dot-key.pem" $((0x4CF)) v3_nc_example_under_root
    nc_leaf "$out/root-excluded-bare.pem" "$out/root-excluded-bare-key.pem" $((0x4D0)) v3_nc_example_under_root_excluded
    nc_leaf "$out/int-self-issued.pem" "$out/int-self-issued-key.pem" $((0x4D8)) v3_nc_a_under_self_issued
    nc_leaf "$out/int-excluded-rfc822-bad.pem" "$out/int-excluded-rfc822-bad-key.pem" $((0x4E2)) v3_nc_rfc822_san
    nc_leaf "$out/int-permitted-foo.pem" "$out/int-permitted-foo-key.pem" $((0x4E3)) v3_nc_wild_foo_permitted

    # Re-check every NC-VERDICT record: openssl's verdict must still match.
    # A flipped verdict means openssl (or the fixture shape) changed — fix the
    # record and the chains-test divergence notes together.
    local leaf int anchor_part verdict anchor expected actual
    while read -r _ _ leaf _ int anchor_part verdict; do
        anchor="${anchor_part#anchor=}"
        if [ "$int" = "-" ]; then
            (cd "$out" && "$OPENSSL" verify -attime 2524608000 -CAfile "$anchor" "$leaf" >/dev/null 2>&1) && actual=pass || actual=fail
        else
            (cd "$out" && "$OPENSSL" verify -attime 2524608000 -CAfile "$anchor" -untrusted "$int" "$leaf" >/dev/null 2>&1) && actual=pass || actual=fail
        fi
        expected="${verdict%% *}"
        expected="${expected#openssl=}"
        if [ "$actual" != "$expected" ]; then
            echo "error: NC-VERDICT mismatch for $leaf (int $int): records say openssl=$expected, openssl now says $actual" >&2
            exit 1
        fi
    done < <(grep '^# NC-VERDICT ' "$0")

    echo "generated name-constraints (NC-VERDICT records re-checked)"
}


# gen_weak_rsa <name> <leaf-rsa-bits> — the key-size-minimum fixtures: a
# standard RSA-2048 root + SHA-256 chain and a leaf whose KEY is the weak
# part (the signature-algorithm sweep does not see key sizes). 512 is below
# Chrome's kMinRsaModulusLengthBits floor under every policy; 1024 sits ON
# the floor (accepted at the default, rejected by a raised minimum).
gen_weak_rsa() {
    local name="$1" bits="$2"
    local out="$DIR/$name"
    mkdir -p "$out"
    "$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
        -keyout "$out/ca-key.pem" -out "$out/ca.pem" \
        -subj "/CN=$name-root.example" -days "$DAYS" -set_serial 1100 \
        -config "$DIR/.ca-ext.cnf" -extensions v3_ca -sha256 >/dev/null 2>&1
    "$OPENSSL" req -new -newkey "rsa:$bits" -nodes \
        -keyout "$out/leaf-key.pem" -out "$out/leaf.csr" \
        -subj "$LEAF_SUBJ" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/leaf.csr" \
        -CA "$out/ca.pem" -CAkey "$out/ca-key.pem" -set_serial 1101 \
        -days "$DAYS" -extfile "$DIR/.leaf-ext.cnf" -extensions v3_leaf \
        -out "$out/leaf.pem" -sha256 >/dev/null 2>&1
    rm -f "$out/leaf.csr"
    "$OPENSSL" verify -CAfile "$out/ca.pem" "$out/leaf.pem" >/dev/null 2>&1
    echo "generated $name"
}

# gen_leaf_variant <name> <ext-section> — one root + one leaf whose SAN set
# (or keyUsage shape) exercises one hostname/policy rule of the
# certificate-verification modes. The sections live in the certmode ext-file;
# every leaf keeps the standard CN=example.com subject so the CommonName
# leniency has a matching name to fall back to.
#   no-digitalsignature/       keyUsage = critical, keyEncipherment only —
#                              BoringSSL's leaf keyUsage check (tls13_both.cc
#                              "TLS 1.3 always uses certificate keys for
#                              signing") must reject the leaf
#   cn-only/                   NO subjectAltName at all — Chromium rejects
#                              (an empty SAN set fails outright); the
#                              CommonName leniency accepts
#   wildcard/                  DNS:*.wild.example.com — the legitimate
#                              whole-leftmost-label wildcard
#   wildcard-public-suffix/    DNS:*.com — the wildcard Chrome refuses (the
#                              reference domain is registry-controlled)
#   wildcard-partial/          DNS:w*.wild.example.com — a partial-label
#                              wildcard, never matched by Chrome
#   ip-san/                    IP:192.0.2.5 — iPAddress SAN matched for the
#                              IP-literal host
#   ip-san-v6/                 IP:0:0:0:0:0:0:0:1 + IP:2001:db8::1 — the IPv6
#                              forms of the iPAddress SAN
#   ip-san-mapped/             IP:::ffff:192.0.2.9 — the 16-octet IPv4-mapped
#                              form (never folds to a 4-octet comparison)
#   san-email-only/            email:admin@example.com — a SAN extension
#                              with no dNSName/iPAddress: fails with no
#                              CommonName fallback (Chromium's rule)
gen_leaf_variant() {
    local name="$1" section="$2"
    local out="$DIR/$name"
    mkdir -p "$out"
    "$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
        -keyout "$out/ca-key.pem" -out "$out/ca.pem" \
        -subj "/CN=$name-root.example" -days "$DAYS" -set_serial 1110 \
        -config "$DIR/.ca-ext.cnf" -extensions v3_ca -sha256 >/dev/null 2>&1
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/leaf-key.pem" -out "$out/leaf.csr" \
        -subj "$LEAF_SUBJ" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/leaf.csr" \
        -CA "$out/ca.pem" -CAkey "$out/ca-key.pem" -set_serial 1111 \
        -days "$DAYS" -extfile "$DIR/.certmode-ext.cnf" -extensions "$section" \
        -out "$out/leaf.pem" -sha256 >/dev/null 2>&1
    rm -f "$out/leaf.csr"
    "$OPENSSL" verify -CAfile "$out/ca.pem" "$out/leaf.pem" >/dev/null 2>&1
    echo "generated $name"
}

# gen_sha1_intermediate — the SHA-1 sweep fixture WITH an anchored path: a
# SHA-1 self-signed root (the sweep exempts it — an old root's own signature
# covers nothing the client relies on), an intermediate signed WITH SHA-1 by
# that root (the sweep trips here, at index 1, when the chain is sent) and a
# SHA-256 leaf below it (index 0 stays clean so the reported failure is the
# intermediate's). allowSha1Signatures flips exactly the intermediate's
# verdict; the leaf stays SHA-256 so no other rule fires.
gen_sha1_intermediate() {
    local out="$DIR/sha1-intermediate"
    mkdir -p "$out"
    "$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
        -keyout "$out/ca-key.pem" -out "$out/ca.pem" \
        -subj "/CN=sha1-int-root.example" -days "$DAYS" -set_serial 1120 \
        -config "$DIR/.ca-ext.cnf" -extensions v3_ca -sha1 >/dev/null 2>&1
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/intermediate-key.pem" -out "$out/intermediate.csr" \
        -subj "/CN=sha1-int.example" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/intermediate.csr" \
        -CA "$out/ca.pem" -CAkey "$out/ca-key.pem" -set_serial 1121 \
        -days "$DAYS" -extfile "$DIR/.chain-int-ext.cnf" -extensions v3_chain_int \
        -out "$out/intermediate.pem" -sha1 >/dev/null 2>&1
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/chain-leaf-key.pem" -out "$out/chain-leaf.csr" \
        -subj "$LEAF_SUBJ" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/chain-leaf.csr" \
        -CA "$out/intermediate.pem" -CAkey "$out/intermediate-key.pem" -set_serial 1122 \
        -days "$DAYS" -extfile "$DIR/.leaf-ext.cnf" -extensions v3_leaf \
        -out "$out/chain-leaf.pem" -sha256 >/dev/null 2>&1
    rm -f "$out/intermediate.csr" "$out/chain-leaf.csr"
    "$OPENSSL" verify -CAfile "$out/ca.pem" \
        -untrusted "$out/intermediate.pem" "$out/chain-leaf.pem" >/dev/null 2>&1
    echo "generated sha1-intermediate"
}

# gen_short_validity — the validity-tolerance fixtures: one root (100-year
# window) and two leaves under it with fixed windows around the TEST EPOCH
# (2050-01-01, the `now` the certificate tests pin) — expired.pem ended
# 2049-01-01 and not-yet-valid.pem begins 2051-01-01. The default policy
# rejects both (expired / not-yet-valid); validityToleranceSeconds wide
# enough to cover the ~1-year skew accepts both.
gen_short_validity() {
    local out="$DIR/short-validity"
    mkdir -p "$out"
    "$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
        -keyout "$out/ca-key.pem" -out "$out/ca.pem" \
        -subj "/CN=short-validity-root.example" -days "$DAYS" -set_serial 1130 \
        -config "$DIR/.ca-ext.cnf" -extensions v3_ca -sha256 >/dev/null 2>&1
    for spec in "expired 20480101000000Z 20490101000000Z 1131" \
        "not-yet-valid 20510101000000Z 20610101000000Z 1132"; do
        set -- $spec
        local name="$1" nb="$2" na="$3" serial="$4"
        "$OPENSSL" req -new -newkey rsa:2048 -nodes \
            -keyout "$out/$name-key.pem" -out "$out/$name.csr" \
            -subj "$LEAF_SUBJ" >/dev/null 2>&1
        "$OPENSSL" x509 -req -in "$out/$name.csr" \
            -CA "$out/ca.pem" -CAkey "$out/ca-key.pem" -set_serial "$serial" \
            -not_before "$nb" -not_after "$na" \
            -extfile "$DIR/.leaf-ext.cnf" -extensions v3_leaf \
            -out "$out/$name.pem" -sha256 >/dev/null 2>&1
        rm -f "$out/$name.csr"
        # openssl must accept each leaf INSIDE its own window (mid-2048 for
        # expired.pem, mid-2052 for not-yet-valid.pem) — the rejection the
        # tests pin happens at the TEST epoch (2050), outside both windows,
        # exactly like the expired-intermediate family above.
        if [ "$name" = "expired" ]; then
            "$OPENSSL" verify -attime 2466000000 -CAfile "$out/ca.pem" "$out/$name.pem" >/dev/null 2>&1
        else
            "$OPENSSL" verify -attime 2600000000 -CAfile "$out/ca.pem" "$out/$name.pem" >/dev/null 2>&1
        fi
    done
    echo "generated short-validity"
}

# gen_live_expired — the LIVE-check expired fixture: a standard leaf whose
# validity ended 2021-01-01, permanently expired for any real clock past
# that date (unlike short-validity, whose windows sit around the fixed 2050
# TEST epoch the hermetic suite pins). A node:tls server serves it in
# RUN_LIVE_TESTS=1 checks and the client must report reason "expired".
gen_live_expired() {
    local out="$DIR/live-expired"
    mkdir -p "$out"
    "$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
        -keyout "$out/ca-key.pem" -out "$out/ca.pem" \
        -subj "/CN=live-expired-root.example" -days "$DAYS" -set_serial 1140 \
        -config "$DIR/.ca-ext.cnf" -extensions v3_ca -sha256 >/dev/null 2>&1
    "$OPENSSL" req -new -newkey rsa:2048 -nodes \
        -keyout "$out/leaf-key.pem" -out "$out/leaf.csr" \
        -subj "$LEAF_SUBJ" >/dev/null 2>&1
    "$OPENSSL" x509 -req -in "$out/leaf.csr" \
        -CA "$out/ca.pem" -CAkey "$out/ca-key.pem" -set_serial 1141 \
        -not_before 20200101000000Z -not_after 20210101000000Z \
        -extfile "$DIR/.leaf-ext.cnf" -extensions v3_leaf \
        -out "$out/leaf.pem" -sha256 >/dev/null 2>&1
    rm -f "$out/leaf.csr"
    "$OPENSSL" verify -attime 1600000000 -CAfile "$out/ca.pem" "$out/leaf.pem" >/dev/null 2>&1
    echo "generated live-expired"
}

# The certificate-mode leaf-variant ext-file (see gen_leaf_variant). Every
# section is COMPLETE (extfile sections cannot inherit; a duplicate OID would
# trip the duplicate-extension rejection).
write_certmode_ext_files() {
    cat > "$DIR/.certmode-ext.cnf" <<'CERTMODE_EOF'
[ v3_leaf_no_ds ]
basicConstraints = CA:FALSE
keyUsage = critical, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:example.com

[ v3_leaf_cn_only ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth

[ v3_leaf_wild ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:*.wild.example.com

[ v3_leaf_wild_ps ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:*.com

[ v3_leaf_wild_partial ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:w*.wild.example.com

[ v3_leaf_ip_san ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = IP:192.0.2.5

[ v3_leaf_ip_san_v6 ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = IP:0:0:0:0:0:0:0:1,IP:2001:0db8:0000:0000:0000:0000:0000:0001

[ v3_leaf_ip_san_mapped ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = IP:::ffff:192.0.2.9

[ v3_leaf_email_san ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = email:admin@example.com
CERTMODE_EOF
}

main() {
    write_ext_files
    write_policy_ext_files
    write_certmode_ext_files
    trap 'rm -f "$DIR/.leaf-ext.cnf" "$DIR/.ca-ext.cnf" "$DIR/.chain-int-ext.cnf" "$DIR/.no-ca-int-ext.cnf" "$DIR/.no-kcs-int-ext.cnf" "$DIR/.pathlen0-ca-ext.cnf" "$DIR/.no-keyusage-ca-ext.cnf" "$DIR/.rsa-keyusage-ext.cnf" "$DIR/.policy-ext.cnf" "$DIR/.unknown-crit-int.cnf" "$DIR/.anchor-crit-ca.cnf" "$DIR/.nc-int.cnf" "$DIR/.nc-leaf.cnf" "$DIR/.certmode-ext.cnf"' EXIT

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
    # rsa-1024 — sha256WithRSAEncryption on a 1024-bit RSA key: the real-key
    # fixture for the PSS minimum-key-size rule (128 < 130 bytes →
    # rsa_pss_rsae_sha512 rejected). OUR-side recipe restored at the merge.
    gen_pair rsa-1024 "rsa:1024" "-sha256" "rsa:1024" "-sha256"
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

    # Root → intermediate → chain-leaf for every SUPPORTED family: the path
    # building tests run real three-certificate chains end to end. (The
    # rejection families sha1/md5/ecdsa-sha1 have no chain variant: their leaf
    # fails the signature-algorithm policy sweep before any path exists.)
    gen_chain rsa-pkcs1-sha256 "rsa:2048" "-sha256" "-" "-"
    gen_chain rsa-pkcs1-sha384 "rsa:2048" "-sha384" "-" "-"
    gen_chain rsa-pkcs1-sha512 "rsa:2048" "-sha512" "-" "-"
    gen_chain rsa-pss-sha256 "rsa:2048" "-sha256" sha256 32
    gen_chain rsa-pss-sha384 "rsa:2048" "-sha384" sha384 48
    gen_chain rsa-pss-sha512 "rsa:2048" "-sha512" sha512 64
    gen_chain ecdsa-p256 "ec -pkeyopt ec_paramgen_curve:P-256" "-sha256" "-" "-"
    gen_chain ecdsa-p384 "ec -pkeyopt ec_paramgen_curve:P-384" "-sha384" "-" "-"
    gen_chain ecdsa-p521 "ec -pkeyopt ec_paramgen_curve:P-521" "-sha512" "-" "-"
    gen_chain ed25519 "ed25519" "" "-" "-"

    # Path-building special cases (see the header comment for the shape of each).
    gen_cross_signed
    gen_mutual_cycle
    gen_policy_violation no-ca-intermediate "$DIR/.no-ca-int-ext.cnf" v3_no_ca_int
    gen_policy_violation no-keycertsign "$DIR/.no-kcs-int-ext.cnf" v3_no_kcs_int
    gen_no_keyusage
    gen_rsa_keyusage
    gen_pathlen_violated
    gen_expired_intermediate
    gen_pinned
    gen_pinned_sha1
    gen_expired_anchor
    gen_backtrack
    gen_long_chain
    gen_unrelated_ca

    # Extension-policy fixtures (see the header block for the shapes).
    gen_unknown_critical
    # Every recognized-critical family passes openssl verify EXCEPT
    # ms-application-policies (the documented openssl divergence — see
    # gen_recognized_critical); the verdict is pinned per family.
    gen_recognized_critical basic-constraints v3_recog_basic-constraints pass
    gen_recognized_critical key-usage v3_recog_key-usage pass
    gen_recognized_critical ext-key-usage v3_recog_ext-key-usage pass
    gen_recognized_critical subject-alt-name v3_recog_subject-alt-name pass
    gen_recognized_critical certificate-policies v3_recog_certificate-policies pass
    gen_recognized_critical policy-mappings v3_recog_policy-mappings pass
    gen_recognized_critical policy-constraints v3_recog_policy-constraints pass
    gen_recognized_critical inhibit-any-policy v3_recog_inhibit-any-policy pass
    gen_recognized_critical ms-application-policies v3_recog_ms-application-policies fail
    gen_nameconstraints_critical
    gen_eku
    gen_anchor_critical
    gen_name_constraints

    # Certificate-verification-mode fixtures (tests/certificate-policy.test.ts,
    # tests/hostname-verification.test.ts — the mode/policy table of #97/#98).
    # Every family openssl-verifies: the fixtures are STRUCTURALLY sound
    # chains whose rejection comes from the mode's policy, never from a
    # broken certificate.
    gen_weak_rsa weak-rsa-512 512
    gen_weak_rsa weak-rsa-1024 1024
    gen_leaf_variant no-digitalsignature v3_leaf_no_ds
    gen_leaf_variant cn-only v3_leaf_cn_only
    gen_leaf_variant wildcard v3_leaf_wild
    gen_leaf_variant wildcard-public-suffix v3_leaf_wild_ps
    gen_leaf_variant wildcard-partial v3_leaf_wild_partial
    gen_leaf_variant ip-san v3_leaf_ip_san
    gen_leaf_variant ip-san-v6 v3_leaf_ip_san_v6
    gen_leaf_variant ip-san-mapped v3_leaf_ip_san_mapped
    gen_leaf_variant san-email-only v3_leaf_email_san
    gen_sha1_intermediate
    gen_short_validity
    gen_live_expired

    # OpenSSL itself must accept every generated chain.
    for pair in rsa-pkcs1-sha256 rsa-pkcs1-sha384 rsa-pkcs1-sha512 \
        rsa-pss-sha256 rsa-pss-sha384 rsa-pss-sha512 \
        ecdsa-p256 ecdsa-p384 ecdsa-p521 ed25519 sha1 md5 ecdsa-sha1; do
        verify_pair "$pair"
        echo "verified $pair"
    done
    # long-chain is not in this loop: it has no intermediate.pem/chain-leaf.pem
    # pair and verifies inside gen_long_chain against its own i1..i9 chain.
    for chain in rsa-pkcs1-sha256 rsa-pkcs1-sha384 rsa-pkcs1-sha512 \
        rsa-pss-sha256 rsa-pss-sha384 rsa-pss-sha512 \
        ecdsa-p256 ecdsa-p384 ecdsa-p521 ed25519; do
        verify_chain "$chain"
        echo "verified chain $chain"
    done
    # The cross-signed fixture must verify through the CROSS variant; the
    # policy-violating intermediates (no-ca-intermediate, no-keycertsign) are
    # intentionally not openssl-verified: openssl's verifier does not police
    # these two conditions the way the TLS path checker must.
    "$OPENSSL" verify -CAfile "$DIR/cross-signed/anchor.pem" \
        -untrusted "$DIR/cross-signed/intermediate.pem" \
        -untrusted "$DIR/cross-signed/subroot-cross.pem" \
        "$DIR/cross-signed/leaf.pem" >/dev/null 2>&1
    echo "verified chain cross-signed"
}

main "$@"
