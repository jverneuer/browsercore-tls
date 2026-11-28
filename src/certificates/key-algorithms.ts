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
 * Chrome/BoringSSL rejects it (ssl_privkey.cc
 * `ssl_pkey_supports_algorithm` → `SSL_R_WRONG_SIGNATURE_TYPE`).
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

import type { SignatureScheme } from "@browsercore/contracts";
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

// DER tags used by the SPKI grammar (X.690): SEQUENCE, OID, BIT STRING, NULL.
const TAG_SEQUENCE = 0x30;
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
 * `unsupported` is a PARSED outcome, not an error: the SPKI was structurally
 * valid DER, its algorithm (or curve) is simply one this client has no scheme
 * for — `oid` carries the algorithm OID (or, for an EC key on an unknown named
 * curve, that curve's OID) so callers can report what was rejected. Malformed
 * DER never produces this union — it throws (see {@link parseSubjectPublicKeyInfo}).
 */
export type PeerKey =
    | { readonly kind: "rsa" }
    | { readonly kind: "rsa-pss" }
    | { readonly kind: "ec"; readonly curve: PeerEcCurve }
    | { readonly kind: "ed25519" }
    | { readonly kind: "unsupported"; readonly oid: string };

/**
 * Which handshake signature this decision is for. The RFCs draw DIFFERENT
 * scheme sets per context — e.g. rsa_pkcs1_* are certificate-only schemes
 * (RFC 8446 §4.2.3) but are the standard TLS 1.2 ServerKeyExchange schemes
 * (RFC 5246 §7.4.3) — so the compatibility table is keyed by context.
 */
export type SignatureSchemeContext = "certificate-verify" | "server-key-exchange" | "certificate";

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
            return { kind: "rsa" };
        }
        case OID_RSASSA_PSS: {
            // RFC 4055 §3.1: absent OR present (then it must be the
            // RSASSA-PSS-params SEQUENCE). Content is not policed: see the
            // rsa-pss row of the compatibility table for why it cannot help.
            if (parameters !== undefined && parameters.tag !== TAG_SEQUENCE) {
                throw spkiError(`id-RSASSA-PSS SPKI parameters must be RSASSA-PSS-params or absent (RFC 4055 §3.1), got ${describeParameters(parameters)}`);
            }
            return { kind: "rsa-pss" };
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
        // RFC 8446 §4.2.3: "RSASSA-PSS algorithms with public key OID
        // RSASSA-PSS ... If the public key is carried in an X.509 certificate,
        // it MUST use the RSASSA-PSS OID [RFC5756]" — i.e. such a key signs
        // ONLY the rsa_pss_pss_* schemes (using rsa_pss_rsae_* on it would
        // violate the same clause in the other direction). rsa_pss_pss_* are
        // NOT members of this package's SignatureScheme union, so NO scheme in
        // this union is ever allowed for a rsa-pss key — this row is empty BY
        // CONSTRUCTION, and that stated gap is the honest representation of
        // the rule. (BoringSSL's main-branch kSignatureAlgorithms table likewise
        // defines no rsa_pss_pss_* entries, so its libssl also accepts no
        // scheme for a PSS-only key.)
        "certificate-verify": [],
        "server-key-exchange": [],
        certificate: [],
    },
    "ec-secp256r1": {
        // RFC 8446 §4.2.3 defines each ECDSA scheme as ECDSA with "the
        // corresponding curve ... and the corresponding hash", so a P-256 key
        // is compatible with exactly ecdsa_secp256r1_sha256 — any other curve
        // label in the scheme name is a mismatch. BoringSSL enforces this in
        // the TLS 1.3 branch of ssl_pkey_supports_algorithm:
        //     if (alg->pkey_type == EVP_PKEY_EC &&
        //         (alg->curve == NID_undef ||
        //          EVP_PKEY_get_ec_curve_nid(pkey) != alg->curve)) {
        //       return false;
        //     }
        // — a mismatch surfaces as SSL_R_WRONG_SIGNATURE_TYPE.
        "certificate-verify": ["ecdsa_secp256r1_sha256"],
        // TLS 1.2 ServerKeyExchange: RFC 5246 §7.4.3 carries a
        // (hash, ecdsa) pair, and RFC 8446 §4.2.3 notes "the old semantics did
        // not constrain the signing curve" for TLS 1.2 — BoringSSL's curve
        // check sits inside its TLS 1.3 branch only. This module STILL pins
        // the same-curve triplet in this context (programme policy, fail
        // closed): the package's SignatureScheme names are the TLS 1.3 names,
        // and a scheme whose curve label does not describe the signing key is
        // a mislabelled negotiation this gate refuses; matched-hash ECDSA SKE
        // signatures — the only shape real browser-negotiated servers emit —
        // are unaffected.
        "server-key-exchange": ["ecdsa_secp256r1_sha256"],
        // Certificate signatures: ecdsa-with-SHA256 on a P-256 key is the
        // conventional mapping this package's certificate parser
        // (signature-algorithm.ts) produces for the ecdsa-with-SHA256 OID
        // (RFC 5758 §3.2 fixes only the hash; the curve in the TLS name is the
        // conventional pairing). The same-curve rule keeps that pairing
        // mandatory — a deviant key/hash pairing is refused.
        certificate: ["ecdsa_secp256r1_sha256"],
    },
    "ec-secp384r1": {
        // See the ec-secp256r1 row: identical reasoning with the
        // RFC 8446 §4.2.3 / BoringSSL curve rule applied to P-384 keys
        // (BoringSSL: SSL_SIGN_ECDSA_SECP384R1_SHA384 ↔ NID_secp384r1).
        "certificate-verify": ["ecdsa_secp384r1_sha384"],
        "server-key-exchange": ["ecdsa_secp384r1_sha384"],
        certificate: ["ecdsa_secp384r1_sha384"],
    },
    "ec-secp521r1": {
        // See the ec-secp256r1 row: identical reasoning with the
        // RFC 8446 §4.2.3 / BoringSSL curve rule applied to P-521 keys
        // (BoringSSL: SSL_SIGN_ECDSA_SECP521R1_SHA512 ↔ NID_secp521r1).
        "certificate-verify": ["ecdsa_secp521r1_sha512"],
        "server-key-exchange": ["ecdsa_secp521r1_sha512"],
        certificate: ["ecdsa_secp521r1_sha512"],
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
        "server-key-exchange": ["ed25519"],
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

/**
 * Is `scheme` allowed for a signature made with `peerKey`'s key in `context`?
 *
 * Pure lookup into {@link SIGNATURE_SCHEME_COMPATIBILITY} — every rule and its
 * justification lives in that table, so this function adds no policy of its
 * own. Callers translate a "false" into the context-appropriate abort (an
 * illegal_parameter / bad_certificate alert or a handshake failure), mirroring
 * BoringSSL's SSL_R_WRONG_SIGNATURE_TYPE path.
 */
export function signatureSchemeAllowedForKey(peerKey: PeerKey, scheme: SignatureScheme, context: SignatureSchemeContext): boolean {
    const row = SIGNATURE_SCHEME_COMPATIBILITY[peerKeyDescriptorOf(peerKey)];
    return row[context].includes(scheme);
}
