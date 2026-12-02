/**
 * Peer certificate key-algorithm parsing and signature-scheme compatibility.
 *
 * WHY this module exists: the TLS 1.2 handshake must verify the server's
 * ServerKeyExchange signature with the server certificate's key, and TLS 1.3
 * must verify CertificateVerify — in both, the signature scheme MUST be
 * consistent with the certificate's key type (RFC 8446 §4.2.3: "The keys found
 * in certificates MUST also be of appropriate type for the signature
 * algorithms they are used with"). The Node crypto provider verifies ECDSA
 * generically (the curve is a property of the key, not the scheme it is asked
 * to check), so without this gate a mismatched scheme would be accepted where
 * Chrome/BoringSSL rejects it (ssl/ssl_privkey.cc
 * `ssl_pkey_supports_algorithm`; the `SSL_R_WRONG_SIGNATURE_TYPE` error is
 * raised by its CALLERS — ssl/extensions.cc:343 in `tls12_check_peer_sigalg`).
 *
 * Two pure functions, no I/O:
 * - {@link parseSubjectPublicKeyInfo} classifies a DER SubjectPublicKeyInfo
 *   (RFC 5280 §4.1.2.7) into a {@link PeerKey}; malformed DER throws the
 *   package's certificate-phase {@link TlsHandshakeError}.
 * - {@link signatureSchemeAllowedForKey} decides whether a TLS signature
 *   scheme may be used with that key in a given context, driven by the
 *   {@link SIGNATURE_SCHEME_COMPATIBILITY} table below. Every row cites its
 *   primary source (RFC 8446 §4.2.3, RFC 5246 §7.4.3/§7.4.8, BoringSSL
 *   ssl/ssl_privkey.cc, ssl/extensions.cc, ssl/handshake_client.cc,
 *   ssl/tls13_both.cc).
 *
 * This module is intentionally NOT re-exported from the package barrel: its
 * consumers (the TLS 1.2 ServerKeyExchange verification and the TLS 1.3
 * CertificateVerify verification) are internal handshake-layer code that
 * imports it directly, and a peer-key vocabulary on the public API would be
 * a new surface the integrating commits have not asked for.
 */

// The package's OWN SignatureScheme union (src/types.ts) is the vocabulary of
// the compatibility table below; it is a superset of @browsercore/contracts'
// duplicate (which lacks the mldsa* schemes until that package is updated; see
// the report's follow-ups).
import type { SignatureScheme } from "../types.js";
import { parseOid, readTlv, type Tlv } from "./der.js";
import { TlsHandshakeError } from "../errors.js";
import { assertNever } from "../utils.js";

// ---------------------------------------------------------------------------
// SubjectPublicKeyInfo OIDs (RFC 5280 §4.1.2.7 names the encoding sources:
// RFC 3279 for RSA/ECDSA, RFC 4055 for RSA-PSS, RFC 5480 for EC keys,
// RFC 8410 for Ed25519).
// ---------------------------------------------------------------------------

/** rsaEncryption (RFC 3279 §2.3.1). */
const OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1";
/** id-RSASSA-PSS (RFC 4055 §3.1) — a PSS-restricted RSA key. */
const OID_RSASSA_PSS = "1.2.840.113549.1.1.10";
/** id-ecPublicKey (RFC 5480 §2.1.1) — an "unrestricted" EC public key. */
const OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1";
/** id-Ed25519 (RFC 8410 §3). */
const OID_ED25519 = "1.3.101.112";

/**
 * The named curves this client supports, by OID (RFC 5480 §2.1.1.1 publishes
 * secp256r1 "prime256v1"; the same RFC lists secp384r1/secp521r1). Any other
 * curve OID yields `{ kind: "unsupported" }` — the parse succeeds, the key is
 * merely not one this client can sign or verify scheme-matched.
 */
const EC_CURVE_OIDS: Readonly<Record<string, PeerEcCurve>> = {
    "1.2.840.10045.3.1.7": "secp256r1",
    "1.3.132.0.34": "secp384r1",
    "1.3.132.0.35": "secp521r1",
};

// DER tags used by the SPKI grammar (X.690): SEQUENCE, OID, BIT STRING, NULL,
// INTEGER.
const TAG_SEQUENCE = 0x30;
const TAG_INTEGER = 0x02;
const TAG_OID = 0x06;
const TAG_BIT_STRING = 0x03;
const TAG_NULL = 0x05;

// ---------------------------------------------------------------------------
// Types.
// ---------------------------------------------------------------------------

/** The named EC curves a peer key may lie on (the curves TLS signs with). */
export type PeerEcCurve = "secp256r1" | "secp384r1" | "secp521r1";

/**
 * A parsed peer public key, as a discriminated union on `kind`.
 *
 * The `rsa` / `rsa-pss` variants carry `modulusBytes` — the RSA modulus length
 * in octets, decoded from the RSAPublicKey SEQUENCE (see
 * {@link rsaModulusBytes}) — because BoringSSL's handshake-scheme gate has one
 * key-size rule (the RSASSA-PSS emLen bound, enforced in
 * {@link signatureSchemeAllowedForKey}) that needs it.
 *
 * `unsupported` is a PARSED outcome, not an error: the SPKI was structurally
 * valid DER, its algorithm (or curve) is simply one this client has no scheme
 * for — `oid` carries the algorithm OID (or, for an EC key on an unknown named
 * curve, that curve's OID) so callers can report what was rejected. Malformed
 * DER never produces this union — it throws (see {@link parseSubjectPublicKeyInfo}).
 */
export type PeerKey =
    | { readonly kind: "rsa"; readonly modulusBytes: number }
    | { readonly kind: "rsa-pss"; readonly modulusBytes: number }
    | { readonly kind: "ec"; readonly curve: PeerEcCurve }
    | { readonly kind: "ed25519" }
    | /**
     * An ML-DSA (FIPS 204) public key — a PARSED, recognised key algorithm
     * (id-ML-DSA-44/65/87) that this package cannot verify because it has no
     * ML-DSA backend. Kept distinct from `unsupported` so the rejection
     * message can name ML-DSA explicitly instead of "unknown algorithm".
     */
    { readonly kind: "ml-dsa"; readonly oid: string }
    | { readonly kind: "unsupported"; readonly oid: string };

/**
 * Which handshake signature this decision is for. The RFCs draw DIFFERENT
 * scheme sets per context — e.g. rsa_pkcs1_* are certificate-only schemes
 * (RFC 8446 §4.2.3) but are the standard TLS 1.2 ServerKeyExchange schemes
 * (RFC 5246 §7.4.3) — so the compatibility table is keyed by context.
 */
export type SignatureSchemeContext = "certificate-verify" | "server-key-exchange" | "certificate";

/**
 * The two HANDSHAKE signature contexts — the ones where the peer's scheme
 * must additionally be one this client OFFERED (see
 * {@link peerHandshakeSignatureSchemeAcceptable}). Certificate signatures
 * ({@link SignatureSchemeContext} "certificate") are deliberately excluded:
 * there is no offered-list rule for them.
 */
export type HandshakeSignatureContext = Exclude<SignatureSchemeContext, "certificate">;

/**
 * Row key of the compatibility table: the PeerKey families whose scheme
 * compatibility differs. EC rows are per-curve because the curve is part of
 * the scheme name (RFC 8446 §4.2.3: ECDSA schemes fix "the corresponding
 * curve"), so a P-256 key and a P-384 key accept different ecdsa_* schemes.
 */
export type PeerKeyDescriptor =
    | "rsa"
    | "rsa-pss"
    | "ec-secp256r1"
    | "ec-secp384r1"
    | "ec-secp521r1"
    | "ed25519"
    | "ml-dsa"
    | "unsupported";

/**
 * Map a parsed {@link PeerKey} to its {@link PeerKeyDescriptor} table row.
 * Exhaustive over the PeerKey union — adding a key kind fails compilation here.
 */
function peerKeyDescriptorOf(peerKey: PeerKey): PeerKeyDescriptor {
    switch (peerKey.kind) {
        case "rsa":
            return "rsa";
        case "rsa-pss":
            return "rsa-pss";
        case "ec":
            return `ec-${peerKey.curve}`;
        case "ed25519":
            return "ed25519";
        case "ml-dsa":
            return "ml-dsa";
        case "unsupported":
            // Whatever the OID is, the answer is the same: no scheme applies.
            return "unsupported";
        default:
            return assertNever(peerKey);
    }
}

// ---------------------------------------------------------------------------
// SubjectPublicKeyInfo parsing (RFC 5280 §4.1.2.7).
// ---------------------------------------------------------------------------

/** Build the certificate-phase typed error this parser fails with. */
function spkiError(message: string): TlsHandshakeError {
    return new TlsHandshakeError("certificate", { cause: new Error(message) });
}

/**
 * Parse a DER SubjectPublicKeyInfo (RFC 5280 §4.1.2.7) into a
 * {@link PeerKey}.
 *
 * Grammar (X.690 TLVs, decoded with the package's own DER readers):
 *
 *     SubjectPublicKeyInfo ::= SEQUENCE {
 *         algorithm       AlgorithmIdentifier,   -- SEQUENCE { OID, params }
 *         subjectPublicKey BIT STRING }          -- first content byte: unused bits
 *
 * Parameter rules, per algorithm — each row cites the clause that FIXES it,
 * and the parser accepts exactly those forms (fail closed otherwise):
 * - rsaEncryption: "The parameters field MUST have ASN.1 type NULL for this
 *   algorithm identifier" (RFC 3279 §2.3.1, the encoding RFC 5280 §4.1.2.7
 *   adopts). Absent or non-NULL parameters → error. Unlike the legacy-tolerant
 *   SIGNATURE AlgorithmIdentifier parser (signature-algorithm.ts), this gate
 *   reads attacker-supplied handshake bytes, not a CA's chain — the
 *   RFC-conforming NULL form is the only one accepted.
 * - id-RSASSA-PSS: "The parameters may be either absent or present when used
 *   as subject public key information" (RFC 4055 §3.1) — absent is accepted;
   *   when present they must be the RSASSA-PSS-params SEQUENCE (RFC 4055 §3.1:
   *   the parameters "MUST employ the RSASSA-PSS-params syntax"); their CONTENT
   *   (hash/MGF/salt) is deliberately not policed here — scheme selection for a
   *   PSS key is settled by the compatibility table (rsa_pss_pss_* are not in
   *   this package's scheme union, so nothing is ever allowed; see the table).
 * - id-ecPublicKey: ECParameters "MUST always be present" (RFC 5480 §2.1.1),
 *   as a namedCurve OID; "If the elliptic curve domain parameters are not
 *   present, then clients MUST reject the certificate" (RFC 5480 §2.1.1) and
 *   "implicitCurve and specifiedCurve MUST NOT be used in PKIX" — absent
 *   parameters and NULL (implicitCurve) therefore error, while explicit
 *   parameters (a SpecifiedECDomain SEQUENCE) parse as `unsupported`. A named
 *   curve outside the supported three parses as `unsupported` carrying that
 *   curve's OID.
 * - id-Ed25519: "For all of the OIDs, the parameters MUST be absent"
 *   (RFC 8410); any parameters element → error.
 *
 * The BIT STRING's unused-bits byte must be 0 (a key is a whole number of
 * octets); the KEY BODY itself (RSAPublicKey/ECPoint/Ed25519 point) is
 * deliberately not validated here — this module identifies the key TYPE, and
 * body validation belongs to the signature/key-exchange step that consumes it.
 *
 * Structural malformations (truncation, wrong tags, trailing bytes) throw the
 * certificate-phase {@link TlsHandshakeError}, matching every other DER
 * failure in this package.
 */
export function parseSubjectPublicKeyInfo(spki: Uint8Array): PeerKey {
    const outer = readTlv(spki, 0);
    if (outer.tag !== TAG_SEQUENCE) {
        throw spkiError(`expected subjectPublicKeyInfo SEQUENCE, got tag 0x${outer.tag.toString(16)}`);
    }
    if (outer.end !== spki.length) {
        // The input is ONE SPKI: trailing bytes would silently change what a
        // re-encode (or a strict peer parser) sees, so fail closed.
        throw spkiError(`trailing bytes after subjectPublicKeyInfo: ${spki.length - outer.end}`);
    }
    if (outer.valueStart >= outer.end) {
        throw spkiError("empty subjectPublicKeyInfo");
    }

    // AlgorithmIdentifier SEQUENCE { algorithm OID, parameters ANY OPTIONAL }.
    const algorithm = readTlv(spki, outer.valueStart);
    if (algorithm.tag !== TAG_SEQUENCE) {
        throw spkiError(`expected AlgorithmIdentifier SEQUENCE, got tag 0x${algorithm.tag.toString(16)}`);
    }
    if (algorithm.valueStart >= algorithm.end) {
        throw spkiError("empty AlgorithmIdentifier");
    }
    const oidTlv = readTlv(spki, algorithm.valueStart);
    if (oidTlv.tag !== TAG_OID) {
        throw spkiError(`expected algorithm OID in AlgorithmIdentifier, got tag 0x${oidTlv.tag.toString(16)}`);
    }
    const algorithmOid = parseOid(spki, oidTlv.valueStart, oidTlv.end);
    // DELIBERATELY LENIENT, same ruling as signature-algorithm.ts: only the
    // FIRST element after the OID is captured as the parameters and any
    // trailing elements inside the AlgorithmIdentifier are ignored —
    // BoringSSL/OpenSSL are equally lenient and no real encoder emits trailing
    // junk; each algorithm's rules below still police the parameters itself.
    let parameters: Tlv | undefined;
    if (oidTlv.end < algorithm.end) {
        parameters = readTlv(spki, oidTlv.end);
    }

    // subjectPublicKey BIT STRING — must be the one and only element left.
    const key = readTlv(spki, algorithm.end);
    if (key.tag !== TAG_BIT_STRING) {
        throw spkiError(`expected subjectPublicKey BIT STRING, got tag 0x${key.tag.toString(16)}`);
    }
    if (key.end !== outer.end) {
        throw spkiError("unexpected trailing element inside subjectPublicKeyInfo");
    }
    const unusedBits = spki[key.valueStart];
    if (unusedBits === undefined) {
        throw spkiError("truncated subjectPublicKey BIT STRING");
    }
    // A public key is a whole number of octets, so the BIT STRING must carry
    // zero unused bits (X.690 §11.2 forbids non-zero padding in DER anyway
    // when the content octets end the string).
    if (unusedBits !== 0) {
        throw spkiError(`subjectPublicKey BIT STRING declares ${unusedBits} unused bits`);
    }
    if (key.end - key.valueStart < 2) {
        // < 2 = nothing beyond the unused-bits byte.
        throw spkiError("empty subjectPublicKey BIT STRING");
    }

    switch (algorithmOid) {
        case OID_RSA_ENCRYPTION: {
            // RFC 3279 §2.3.1 (via RFC 5280 §4.1.2.7): parameters MUST be NULL.
            if (parameters === undefined || parameters.tag !== TAG_NULL || parameters.end !== parameters.valueStart) {
                throw spkiError(`rsaEncryption SPKI parameters must be NULL (RFC 3279 §2.3.1), got ${describeParameters(parameters)}`);
            }
            return { kind: "rsa", modulusBytes: rsaModulusBytes(spki, key) };
        }
        case OID_RSASSA_PSS: {
            // RFC 4055 §3.1: absent OR present (then it must be the
            // RSASSA-PSS-params SEQUENCE). Content is not policed: see the
            // rsa-pss row of the compatibility table for why it cannot help.
            if (parameters !== undefined && parameters.tag !== TAG_SEQUENCE) {
                throw spkiError(`id-RSASSA-PSS SPKI parameters must be RSASSA-PSS-params or absent (RFC 4055 §3.1), got ${describeParameters(parameters)}`);
            }
            return { kind: "rsa-pss", modulusBytes: rsaModulusBytes(spki, key) };
        }
        case OID_EC_PUBLIC_KEY: {
            // RFC 5480 §2.1.1: ECParameters MUST always be present.
            if (parameters === undefined) {
                throw spkiError("id-ecPublicKey SPKI without ECParameters (RFC 5480 §2.1.1: parameters must always be present)");
            }
            if (parameters.tag === TAG_OID) {
                const curveOid = parseOid(spki, parameters.valueStart, parameters.end);
                const curve = EC_CURVE_OIDS[curveOid];
                // A named curve outside the three supported ones: parsed, but
                // unsupported — the OID is carried so callers can report it.
                return curve === undefined ? { kind: "unsupported", oid: curveOid } : { kind: "ec", curve };
            }
            if (parameters.tag === TAG_SEQUENCE) {
                // specifiedCurve (explicit parameters): RFC 5480 §2.1.1 says
                // it MUST NOT be used in PKIX; the spec of this module groups
                // it with "unsupported" (there is no single curve OID to
                // carry, so the algorithm OID is reported instead).
                return { kind: "unsupported", oid: OID_EC_PUBLIC_KEY };
            }
            // NULL is implicitCurve ("MUST NOT be used in PKIX") — and in any
            // case not a NAMED curve, so like absent parameters it is a hard
            // parse failure, not an `unsupported` key.
            throw spkiError(`id-ecPublicKey SPKI without a named curve (RFC 5480 §2.1.1), got ${describeParameters(parameters)}`);
        }
        case OID_ED25519: {
            // RFC 8410: parameters MUST be absent for all its OIDs.
            if (parameters !== undefined) {
                throw spkiError(`id-Ed25519 SPKI parameters MUST be absent (RFC 8410), got ${describeParameters(parameters)}`);
            }
            return { kind: "ed25519" };
        }
        default:
            // ML-DSA public keys are RECOGNISED (so the rejection can name the
            // algorithm) but unverifiable — no ML-DSA backend. Their OIDs are
            // the id-ML-DSA-44/65/87 arcs of draft-ietf-tls-mldsa-06 Table 1.
            if (isMlDsaPublicKeyOid(algorithmOid)) {
                return { kind: "ml-dsa", oid: algorithmOid };
            }
            // Any other algorithm OID: valid DER, no schemes apply.
            return { kind: "unsupported", oid: algorithmOid };
    }
}

/** Human-readable parameter-element description for error messages. */
function describeParameters(parameters: Tlv | undefined): string {
    if (parameters === undefined) {
        return "absent parameters";
    }
    if (parameters.tag === TAG_NULL) {
        return "NULL parameters";
    }
    return `tag 0x${parameters.tag.toString(16)} parameters`;
}

/**
 * Read the RSA modulus length in bytes from the subjectPublicKey BIT STRING,
 * whose content is the DER `RSAPublicKey ::= SEQUENCE { modulus INTEGER,
 * publicExponent INTEGER }` (RFC 3279 §2.3.1 — the encoding RFC 4055 §3.1
 * adopts for PSS keys too).
 *
 * The modulus size is what BoringSSL's PSS minimum-key-size rule consumes
 * (`EVP_PKEY_size(pkey)`, ssl/ssl_privkey.cc — see the size gate in
 * {@link signatureSchemeAllowedForKey}), so it is captured AT PARSE TIME: a
 * malformed BIT STRING is a malformed SPKI and throws the certificate-phase
 * typed error (a peer whose key cannot be DER-decoded fails the handshake
 * exactly as BoringSSL's key import would).
 *
 * The count is the modulus's OCTET length with the DER INTEGER's leading
 * 0x00 (present when the top bit of a positive value is set) stripped —
 * matching `EVP_PKEY_size`, which reports the key size in bytes without the
 * ASN.1 padding byte.
 */
function rsaModulusBytes(spki: Uint8Array, key: Tlv): number {
    const content = spki.subarray(key.valueStart + 1, key.end);
    const sequence = readTlv(content, 0);
    if (sequence.tag !== TAG_SEQUENCE) {
        throw spkiError(`expected RSAPublicKey SEQUENCE in subjectPublicKey, got tag 0x${sequence.tag.toString(16)}`);
    }
    if (sequence.end !== content.length) {
        throw spkiError("trailing bytes after RSAPublicKey in subjectPublicKey");
    }
    const modulus = readTlv(content, sequence.valueStart);
    if (modulus.tag !== TAG_INTEGER) {
        throw spkiError(`expected modulus INTEGER in RSAPublicKey, got tag 0x${modulus.tag.toString(16)}`);
    }
    const contentBytes = modulus.end - modulus.valueStart;
    if (contentBytes === 0) {
        throw spkiError("empty modulus INTEGER in RSAPublicKey");
    }
    const firstByte = content[modulus.valueStart];
    /* v8 ignore next 3 -- unreachable: contentBytes >= 1 above guarantees the first content byte exists; noUncheckedIndexedAccess cannot prove it */
    if (firstByte === undefined) {
        throw spkiError("empty modulus INTEGER in RSAPublicKey");
    }
    // One leading 0x00 encodes a positive INTEGER whose top bit is set
    // (X.690 §8.3.3); it is padding, not key material.
    return firstByte === 0 && contentBytes > 1 ? contentBytes - 1 : contentBytes;
}

// ---------------------------------------------------------------------------
// Signature-scheme compatibility table.
// ---------------------------------------------------------------------------

/**
 * THE signature-scheme compatibility table: for every peer-key family, the
 * schemes each context allows. Closed-world — any scheme NOT listed for a
 * (key, context) cell is not allowed. The test
 * (tests/certificate-key-algorithms.test.ts) writes out every cell's expected
 * boolean explicitly and independently of this table.
 *
 * Context semantics:
 * - "certificate-verify": TLS 1.3 CertificateVerify signatures (RFC 8446
 *   §4.4.3, scheme set from RFC 8446 §4.2.3; BoringSSL checks it in
 *   tls13_both.cc via tls12_check_peer_sigalg → ssl_pkey_supports_algorithm).
 *   The TLS 1.2 CertificateVerify analogue (RFC 5246 §7.4.8) re-uses the same
 *   SignatureAndHashAlgorithm grammar as the ServerKeyExchange — what differs
 *   per version is the SCHEME SET, which is exactly what this table encodes.
 * - "server-key-exchange": TLS 1.2 ServerKeyExchange signatures over the
 *   negotiated ECDHE parameters (RFC 5246 §7.4.3; BoringSSL
 *   handshake_client.cc parses the scheme and calls tls12_check_peer_sigalg
 *   against the peer certificate key).
 * - "certificate": signatures that appear ON certificates (RFC 8446 §4.2.3
 *   scopes the rsa_pkcs1_* schemes to exactly this; in this package the
 *   certificate's signature OID is mapped by signature-algorithm.ts).
 *
 * SHA-1 POLICY: exactly one SHA-1 scheme is allowed in ONE context —
 * rsa_pkcs1_sha1 for the TLS 1.2 server-key-exchange (BoringSSL's default
 * verify list kVerifySignatureAlgorithms ends with it under "For now, SHA-1
 * is still accepted but least preferable", ssl/extensions.cc:291-294, and the
 * table marks it tls12_ok=true, ssl/ssl_privkey.cc:56-60). It stays ABSENT
 * from the certificate cell (the certificate-signature sweep rejects SHA-1
 * chains outright, matching the package's certificate parser and Chrome's
 * verify_signed_data) and from the certificate-verify cell (RFC 8446 §4.2.3
 * has no TLS 1.3 SHA-1 schemes). ecdsa_sha1 is refused EVERYWHERE: it is
 * absent from kVerifySignatureAlgorithms (only in the SIGNING list,
 * ssl/extensions.cc:299-318), so a default BoringSSL client rejects an
 * ECDSA-SHA1 ServerKeyExchange. Key-type matching applies everywhere: an
 * ecdsa_* scheme never pairs with an RSA key and vice versa.
 */
export const SIGNATURE_SCHEME_COMPATIBILITY: Readonly<
    Record<PeerKeyDescriptor, Readonly<Record<SignatureSchemeContext, readonly SignatureScheme[]>>>
> = {
    rsa: {
        // TLS 1.3 CertificateVerify — PSS-RSAE only. RFC 8446 §4.2.3 scopes
        // the RSASSA-PKCS1-v1_5 schemes: "These values refer solely to
        // signatures which appear in certificates (see Section 4.4.2.2) and
        // are not defined for use in signed TLS handshake messages". BoringSSL
        // agrees in code — its kSignatureAlgorithms table (ssl/ssl_privkey.cc)
        // marks every rsa_pkcs1_* entry `/*tls13_ok=*/false` under the comment
        // "PKCS#1 v1.5 code points are only allowed in TLS 1.2", and
        // ssl_pkey_supports_algorithm enforces `if (!alg->tls13_ok) return
        // false;` in the TLS 1.3 branch. rsa_pss_rsae_* are the TLS 1.3 RSA
        // schemes for rsaEncryption keys: RFC 8446 §4.2.3 — "If the public key
        // is carried in an X.509 certificate, it MUST use the rsaEncryption
        // OID [RFC5280]".
        "certificate-verify": ["rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512"],
        // TLS 1.2 ServerKeyExchange — both RSASSA-PSS and RSASSA-PKCS1-v1_5.
        // RFC 5246 §7.4.3 has the SKE carry a SignatureAndHashAlgorithm "which
        // MUST be one of those present in the signature_algorithms extension"
        // — the (sha256/384/512, rsa) pairs, i.e. the rsa_pkcs1_* names.
        // RSASSA-PSS is equally valid there: RFC 8446 §4.2.3 —
        // "Implementations that advertise support for RSASSA-PSS (which is
        // mandatory in TLS 1.3) MUST be prepared to accept a signature using
        // that scheme even when TLS 1.2 is negotiated." BoringSSL: the same
        // table entries are `/*tls12_ok=*/true` for rsa_pkcs1_sha256/384/512
        // and rsa_pss_rsae_*, and handshake_client.cc's ServerKeyExchange path
        // calls tls12_check_peer_sigalg → ssl_pkey_supports_algorithm, which
        // in the TLS 1.2 branch checks only `alg->tls12_ok` and the key type.
        // rsa_pkcs1_sha1 is absent by POLICY (SHA-1 signatures are refused in
        // every context of this table; RFC 8446 §4.2.3 deprecates the legacy
        // SHA-1 schemes — "Endpoints SHOULD NOT negotiate these algorithms").
        "server-key-exchange": [
            "rsa_pss_rsae_sha256",
            "rsa_pss_rsae_sha384",
            "rsa_pss_rsae_sha512",
            "rsa_pkcs1_sha256",
            "rsa_pkcs1_sha384",
            "rsa_pkcs1_sha512",
            // SHA-1 RSA SKE signatures: BoringSSL's DEFAULT TLS 1.2 verify
            // list (kVerifySignatureAlgorithms, ssl/extensions.cc:277-294 —
            // the list tls12_check_peer_sigalg consults, :336-350) ends with
            // exactly one SHA-1 entry, SSL_SIGN_RSA_PKCS1_SHA1 ("For now,
            // SHA-1 is still accepted but least preferable", :291-292), and
            // the kSignatureAlgorithms row is tls12_ok=true
            // (ssl/ssl_privkey.cc:56-60). The certificate and
            // certificate-verify cells stay SHA-1-free (Chrome's
            // verify_signed_data rejects SHA-1 certificate signatures;
            // RFC 8446 §4.2.3 has no SHA-1 schemes).
            "rsa_pkcs1_sha1",
        ],
        // Certificate signatures — exactly the scope RFC 8446 §4.2.3 restricts
        // rsa_pkcs1_* to ("solely to signatures which appear in certificates");
        // rsa_pss_rsae_* cert signatures are the rsaEncryption-key PSS
        // certificates of RFC 4055 §3. Both hash families are accepted here.
        certificate: [
            "rsa_pss_rsae_sha256",
            "rsa_pss_rsae_sha384",
            "rsa_pss_rsae_sha512",
            "rsa_pkcs1_sha256",
            "rsa_pkcs1_sha384",
            "rsa_pkcs1_sha512",
        ],
    },
    "rsa-pss": {
        // A key whose SPKI OID is id-RSASSA-PSS is a PSS-RESTRICTED RSA key.
        // RFC 8446 §4.2.3 defines the two PSS families by KEY OID: the
        // "RSASSA-PSS PSS algorithms" sentence says "If the public key is
        // carried in an X.509 certificate, it MUST use the RSASSA-PSS OID
        // [RFC5756]", while the "RSASSA-PSS RSAE algorithms" sentence says the
        // key "MUST use the rsaEncryption OID [RFC5280]". The rsa_pss_pss_*
        // schemes are OUT OF SCOPE for this package (no capture uses them and
        // the coordinator's correction removed them), so NO scheme in this
        // union is ever allowed for a rsa-pss key — this row is empty BY
        // CONSTRUCTION, exactly as BoringSSL main's kSignatureAlgorithms table
        // defines no rsa_pss_pss_* entries either (ssl/ssl_privkey.cc:60-120),
        // so its libssl also accepts no scheme for a PSS-only key.
        "certificate-verify": [],
        "server-key-exchange": [],
        certificate: [],
    },
    "ml-dsa": {
        // An ML-DSA (FIPS 204) key, identified by the id-ML-DSA-44/65/87
        // SubjectPublicKeyInfo OIDs (2.16.840.1.101.3.4.3.17/.18/.19 —
        // draft-ietf-tls-mldsa-06 Table 1). This package ADVERTISES the three
        // mldsa44/65/87 SignatureSchemes for fingerprint parity with Chrome
        // 158, but has NO ML-DSA backend, so no signature scheme can be
        // verified with such a key: every cell is empty and the peer-facing
        // verification paths throw the typed TlsMlDsaUnsupportedError. The
        // schemes are likewise absent from every OTHER row (an mldsa* scheme
        // requires an ML-DSA key — BoringSSL ssl_pkey_supports_algorithm,
        // ssl/ssl_privkey.cc:145-149, `EVP_PKEY_id(pkey) != alg->pkey_type`,
        // with the ML_DSA rows naming EVP_PKEY_ML_DSA_44/65/87).
        "certificate-verify": [],
        "server-key-exchange": [],
        certificate: [],
    },
    "ec-secp256r1": {
        // TLS 1.3 CertificateVerify — the ONLY context where the scheme's
        // curve must match the key: ssl/ssl_privkey.cc
        // ssl_pkey_supports_algorithm applies the curve test inside the TLS
        // 1.3 branch only,
        //     // EC keys have a curve requirement.
        //     if (alg->pkey_type == EVP_PKEY_EC &&
        //         (alg->curve == NID_undef ||
        //          EVP_PKEY_get_ec_curve_nid(pkey) != alg->curve)) {
        //       return false;
        //     }
        // and RFC 8446 §4.2.3 defines each ECDSA scheme as ECDSA with "the
        // corresponding curve ... and the corresponding hash" — so a P-256 key
        // is compatible with exactly ecdsa_secp256r1_sha256 here.
        "certificate-verify": ["ecdsa_secp256r1_sha256"],
        // TLS 1.2 ServerKeyExchange — curve-generic. The same BoringSSL
        // function's TLS 1.2 branch is ONLY
        //     } else if (!alg->tls12_ok) {
        //       return false;
        //     }
        // (ssl_privkey.cc:193) — no curve test — so Chrome accepts any of the
        // three tls12_ok ECDSA schemes with ANY EC key: RFC 5246 §7.4.3
        // carries a plain (hash, ecdsa) pair, and RFC 8446 §4.2.3 notes "the
        // old semantics did not constrain the signing curve". The curve part
        // of the scheme name carries no information about the key here.
        "server-key-exchange": [
            "ecdsa_secp256r1_sha256",
            "ecdsa_secp384r1_sha384",
            "ecdsa_secp521r1_sha512",
            // NOTE: no SHA-1 and no ed25519 here. kVerifySignatureAlgorithms
            // (ssl/extensions.cc:277-294 — the list tls12_check_peer_sigalg
            // consults) contains exactly one SHA-1 entry, RSA_PKCS1_SHA1
            // ("For now, SHA-1 is still accepted but least preferable"), and
            // NO ECDSA_SHA1 (that appears only in the SIGNING list
            // kSignSignatureAlgorithms, :299-318) and NO ED25519. An
            // ECDSA-SHA1 or Ed25519 ServerKeyExchange therefore fails
            // tls12_check_peer_sigalg for a default BoringSSL client.
        ],
        // Certificate signatures — curve-generic too. BoringSSL's
        // pki/verify_signed_data.cc (what Chrome uses for chain signatures)
        // checks only the key TYPE,
        //     if (expected_pkey_id != EVP_PKEY_id(public_key)) {
        //       return false;
        //     }
        // (verify_signed_data.cc:258) — its ECDSA entries
        // (SignatureAlgorithm::kEcdsaSha256/384/512) select EVP_PKEY_EC plus a
        // digest, with no curve pairing — so a P-384 issuer key signing
        // ecdsa-with-SHA256 verifies in Chrome. This package names certificate
        // signatures by HASH CONVENTION only (signature-algorithm.ts maps
        // ecdsa-with-SHA256 → ecdsa_secp256r1_sha256 regardless of the actual
        // key curve), so the curve component is not a fact about the
        // certificate and all three names are accepted for any EC key.
        // ecdsa_sha1 stays excluded by the SHA-1 policy (the shared row note).
        certificate: ["ecdsa_secp256r1_sha256", "ecdsa_secp384r1_sha384", "ecdsa_secp521r1_sha512"],
    },
    "ec-secp384r1": {
        // See the ec-secp256r1 row: curve-matched only in TLS 1.3
        // CertificateVerify (ssl_privkey.cc TLS 1.3 branch, P-384 ↔
        // NID_secp384r1); curve-generic in TLS 1.2 ServerKeyExchange
        // (TLS 1.2 branch checks only tls12_ok) and in certificate signatures
        // (verify_signed_data.cc:258 checks only the key type).
        "certificate-verify": ["ecdsa_secp384r1_sha384"],
        "server-key-exchange": [
            "ecdsa_secp256r1_sha256",
            "ecdsa_secp384r1_sha384",
            "ecdsa_secp521r1_sha512",
            // NOTE: no SHA-1 and no ed25519 here. kVerifySignatureAlgorithms
            // (ssl/extensions.cc:277-294 — the list tls12_check_peer_sigalg
            // consults) contains exactly one SHA-1 entry, RSA_PKCS1_SHA1
            // ("For now, SHA-1 is still accepted but least preferable"), and
            // NO ECDSA_SHA1 (that appears only in the SIGNING list
            // kSignSignatureAlgorithms, :299-318) and NO ED25519. An
            // ECDSA-SHA1 or Ed25519 ServerKeyExchange therefore fails
            // tls12_check_peer_sigalg for a default BoringSSL client.
        ],
        certificate: ["ecdsa_secp256r1_sha256", "ecdsa_secp384r1_sha384", "ecdsa_secp521r1_sha512"],
    },
    "ec-secp521r1": {
        // See the ec-secp256r1 row: curve-matched only in TLS 1.3
        // CertificateVerify (ssl_privkey.cc TLS 1.3 branch, P-521 ↔
        // NID_secp521r1); curve-generic in TLS 1.2 ServerKeyExchange
        // (TLS 1.2 branch checks only tls12_ok) and in certificate signatures
        // (verify_signed_data.cc:258 checks only the key type).
        "certificate-verify": ["ecdsa_secp521r1_sha512"],
        "server-key-exchange": [
            "ecdsa_secp256r1_sha256",
            "ecdsa_secp384r1_sha384",
            "ecdsa_secp521r1_sha512",
            // NOTE: no SHA-1 and no ed25519 here. kVerifySignatureAlgorithms
            // (ssl/extensions.cc:277-294 — the list tls12_check_peer_sigalg
            // consults) contains exactly one SHA-1 entry, RSA_PKCS1_SHA1
            // ("For now, SHA-1 is still accepted but least preferable"), and
            // NO ECDSA_SHA1 (that appears only in the SIGNING list
            // kSignSignatureAlgorithms, :299-318) and NO ED25519. An
            // ECDSA-SHA1 or Ed25519 ServerKeyExchange therefore fails
            // tls12_check_peer_sigalg for a default BoringSSL client.
        ],
        certificate: ["ecdsa_secp256r1_sha256", "ecdsa_secp384r1_sha384", "ecdsa_secp521r1_sha512"],
    },
    ed25519: {
        // RFC 8446 §4.2.3: ed25519 is the PureEdDSA scheme over the
        // Curve25519 key — there is no hash/curve axis, so the scheme matches
        // iff the key is an Ed25519 key. BoringSSL's table:
        //     {SSL_SIGN_ED25519, EVP_PKEY_ED25519, NID_undef, nullptr,
        //      /*is_rsa_pss=*/false, /*tls12_ok=*/true, /*tls13_ok=*/true,
        //      /*client_only=*/false},
        // — valid in every version and context (no curve requirement:
        // NID_undef).
        "certificate-verify": ["ed25519"],
        // TLS 1.2 ServerKeyExchange: ED25519 is ABSENT from
        // kVerifySignatureAlgorithms (ssl/extensions.cc:277-294), so a
        // default BoringSSL client rejects an Ed25519-signed SKE — match it.
        "server-key-exchange": [],
        certificate: ["ed25519"],
    },
    unsupported: {
        // No signature scheme can be "consistent with" a key whose algorithm
        // (or curve) this client does not even identify (RFC 8446 §4.2.3: keys
        // "MUST also be of appropriate type for the signature algorithms").
        // Fail closed in every context.
        "certificate-verify": [],
        "server-key-exchange": [],
        certificate: [],
    },
};

/** The RSASSA-PSS schemes in the package's union (the rsa_pss_rsae_* family).
 * BoringSSL's size gate below applies to every `is_rsa_pss` algorithm. */
type RsaPssScheme = "rsa_pss_rsae_sha256" | "rsa_pss_rsae_sha384" | "rsa_pss_rsae_sha512";

function isRsaPssScheme(scheme: SignatureScheme): scheme is RsaPssScheme {
    return scheme === "rsa_pss_rsae_sha256" || scheme === "rsa_pss_rsae_sha384" || scheme === "rsa_pss_rsae_sha512";
}

/**
 * PSS digest length per scheme (TLS PSS salt length = digest length, so the
 * RFC 8017 emLen bound `hLen + sLen + 2` becomes 2 * digest + 2).
 */
function rsaPssDigestLength(scheme: RsaPssScheme): number {
    switch (scheme) {
        case "rsa_pss_rsae_sha256": return 32;
        case "rsa_pss_rsae_sha384": return 48;
        case "rsa_pss_rsae_sha512": return 64;
        /* v8 ignore next 2 -- unreachable: exhaustive over the 3-member RsaPssScheme union */
        default: return assertNever(scheme);
    }
}

/**
 * The three ML-DSA SignatureSchemes this package can ADVERTISE but not
 * VERIFY (no ML-DSA backend). draft-ietf-tls-mldsa-06 §3 Table 1 maps them to
 * id-ML-DSA-44/65/87; BoringSSL main include/openssl/ssl.h defines
 * SSL_SIGN_ML_DSA_44/65/87 = 0x0904/0x0905/0x0906.
 */
const ML_DSA_SCHEMES: ReadonlySet<SignatureScheme> = new Set(["mldsa44", "mldsa65", "mldsa87"]);

/** Is `scheme` one of the advertised-but-unverifiable ML-DSA schemes? */
export function isMlDsaScheme(scheme: SignatureScheme): boolean {
    return ML_DSA_SCHEMES.has(scheme);
}

/** The id-ML-DSA-44/65/87 SubjectPublicKeyInfo OIDs (draft-ietf-tls-mldsa-06 Table 1). */
const ML_DSA_PUBLIC_KEY_OIDS: ReadonlySet<string> = new Set([
    "2.16.840.1.101.3.4.3.17", // id-ML-DSA-44
    "2.16.840.1.101.3.4.3.18", // id-ML-DSA-65
    "2.16.840.1.101.3.4.3.19", // id-ML-DSA-87
]);

/** Is `oid` one of the ML-DSA public-key OIDs? */
export function isMlDsaPublicKeyOid(oid: string): boolean {
    return ML_DSA_PUBLIC_KEY_OIDS.has(oid);
}

/**
 * Is `scheme` allowed for a signature made with `peerKey`'s key in `context`?
 *
 * Two gates, in BoringSSL's order:
 * 1. the context/key-type table ({@link SIGNATURE_SCHEME_COMPATIBILITY}) —
 *    every static rule and its justification lives there;
 * 2. the RSA-PSS minimum-key-size rule: "Ensure the RSA key is large enough
 *    for the hash. RSASSA-PSS requires that emLen be at least hLen + sLen +
 *    2. Both hLen and sLen are the size of the hash in TLS." —
 *
 * ```
 *    if (alg->is_rsa_pss &&
 *        (size_t)EVP_PKEY_size(pkey) < 2 * EVP_MD_size(alg->digest_func()) + 2) {
 *      return false;
 *    }
 * ```
 * (ssl/ssl_privkey.cc `ssl_pkey_supports_algorithm`, which runs BEFORE the
 * version branches, so the rule holds in every context and version; the
 * comment adds: "Reasonable RSA key sizes are large enough for the largest
 * defined RSASSA-PSS algorithm, but 1024-bit RSA is slightly too small for
 * SHA-512. 1024-bit RSA is sometimes used for test credentials, so check the
 * size so that we can fall back to another algorithm in that case."). With
 * salt = digest length, the bound is 66/98/130 bytes for SHA-256/384/512.
 * This is BoringSSL's ONLY key-size rule for handshake signatures: the same
 * function contains no minimum for the PKCS#1 schemes (`is_rsa_pss` is false
 * for them) and no EC-key-vs-hash rule (the only EC constraint is the TLS
 * 1.3 curve match, already encoded in the table's TLS 1.3-only context).
 *
 * Callers translate a "false" into the context-appropriate abort (an
 * illegal_parameter / bad_certificate alert or a handshake failure), mirroring
 * BoringSSL's SSL_R_WRONG_SIGNATURE_TYPE path.
 */
export function signatureSchemeAllowedForKey(peerKey: PeerKey, scheme: SignatureScheme, context: SignatureSchemeContext): boolean {
    const row = SIGNATURE_SCHEME_COMPATIBILITY[peerKeyDescriptorOf(peerKey)];
    if (!row[context].includes(scheme)) {
        return false;
    }
    if (isRsaPssScheme(scheme) && (peerKey.kind === "rsa" || peerKey.kind === "rsa-pss")) {
        return peerKey.modulusBytes >= 2 * rsaPssDigestLength(scheme) + 2;
    }
    return true;
}

/** Inputs for {@link peerHandshakeSignatureSchemeAcceptable}. */
export interface PeerHandshakeSignatureSchemeCheck {
    /** The peer certificate's parsed public key (parseSubjectPublicKeyInfo). */
    readonly peerKey: PeerKey;
    /** The scheme the peer selected for this handshake signature. */
    readonly scheme: SignatureScheme;
    /** Which handshake signature this is — NEVER "certificate" (typed out). */
    readonly context: HandshakeSignatureContext;
    /**
     * The schemes THIS CLIENT offered in its ClientHello
     * "signature_algorithms" extension (the browser profile's list).
     */
    readonly offeredSchemes: readonly SignatureScheme[];
}

/**
 * Full acceptance rule for a peer's HANDSHAKE signature scheme (TLS 1.3
 * CertificateVerify and TLS 1.2 ServerKeyExchange): the scheme must be BOTH
 * one this client offered AND compatible with the peer's key for the context.
 *
 * BoringSSL makes the same peer check two conjuncts — ssl/extensions.cc:352
 * `tls12_check_peer_sigalg`, the function both the TLS 1.2 ServerKeyExchange
 * path (handshake_client.cc:1068) and the TLS 1.3 CertificateVerify path
 * (tls13_both.cc:384) call:
 *
 *     // The peer must have selected an algorithm that is consistent with its public
 *     // key, the TLS version, and what we advertised.
 *     Span<const uint16_t> sigalgs = tls12_get_verify_sigalgs(hs);
 *     if (std::find(sigalgs.begin(), sigalgs.end(), sigalg) == sigalgs.end() ||
 *         !ssl_pkey_supports_algorithm(hs->ssl, pkey, sigalg, is_verify=true)) {
 *       OPENSSL_PUT_ERROR(SSL, SSL_R_WRONG_SIGNATURE_TYPE);   // extensions.cc:343
 *       *out_alert = SSL_AD_ILLEGAL_PARAMETER;
 *
 * The first conjunct is the offered list (`std::find` over what we
 * advertised); the second is {@link signatureSchemeAllowedForKey}. Both must
 * hold — an empty or wrong offered list rejects the handshake signature even
 * for a perfectly compatible key.
 *
 * There is deliberately NO offered-list rule for CERTIFICATE signatures (the
 * "certificate" context of {@link signatureSchemeAllowedForKey}): a
 * certificate's signature algorithm is chosen by its issuer, not negotiated —
 * RFC 8446 §4.2.3: "A certificate that begins a certification path MAY use a
 * signature algorithm that is not advertised as being supported in the
 * 'signature_algorithms' extension." That is why this function's `context`
 * excludes "certificate" at the type level.
 */
export function peerHandshakeSignatureSchemeAcceptable(check: PeerHandshakeSignatureSchemeCheck): boolean {
    return check.offeredSchemes.includes(check.scheme) && signatureSchemeAllowedForKey(check.peerKey, check.scheme, check.context);
}
