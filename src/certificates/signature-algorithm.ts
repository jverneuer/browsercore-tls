/**
 * Certificate signature-algorithm parsing (RFC 5280 §4.1.1.2, RFC 4055 §3.1,
 * RFC 5758 §3.2, RFC 8410 §3).
 *
 * The handshake used to map the certificate's signature-algorithm OID to a TLS
 * scheme and THROW at parse time for every OID outside four hardcoded entries —
 * so any server whose chain carried sha384WithRSAEncryption, sha512WithRSA
 * Encryption, ecdsa-with-SHA512, Ed25519 or RSA-PSS failed even though chain
 * verification is skipped by default. This module replaces that map with a
 * complete parser of the SignatureAlgorithmIdentifier (OID AND parameters) whose
 * outcome is a {@link CertificateSignatureAlgorithm} union: `supported` carries
 * the TLS scheme, `rejected` carries a policy reason. Parsing NEVER throws for
 * an algorithm we merely do not accept — rejection policy lives in
 * `validateCertificateChain` (Chrome enforces signature-algorithm policy in
 * every mode, not only against a trust store).
 */

import { TlsHandshakeError } from "../errors.js";
import { parseOid, readTlv, type Tlv } from "./der.js";

// ONE definition rule (code-standards §22): the canonical union lives in
// @browsercore/contracts (0.2.8); this module only parses into it and
// re-exports the type so the barrel's public path is unchanged.
import type { CertificateSignatureAlgorithm, SignatureScheme } from "@browsercore/contracts";
export type { CertificateSignatureAlgorithm };

// PKCS#1 v1.5 signature OIDs (RFC 3279 §2.2.1 / RFC 4055 §3).
const OID_SHA256_WITH_RSA_ENCRYPTION = "1.2.840.113549.1.1.11";
const OID_SHA384_WITH_RSA_ENCRYPTION = "1.2.840.113549.1.1.12";
const OID_SHA512_WITH_RSA_ENCRYPTION = "1.2.840.113549.1.1.13";
const OID_SHA1_WITH_RSA_ENCRYPTION = "1.2.840.113549.1.1.5";
const OID_MD5_WITH_RSA_ENCRYPTION = "1.2.840.113549.1.1.4";
const OID_RSASSA_PSS = "1.2.840.113549.1.1.10";
/** MGF1, the only mask-generation function this parser accepts (RFC 4055 §3.1). */
const OID_MGF1 = "1.2.840.113549.1.1.8";

// ECDSA signature OIDs (RFC 3279 §2.2.3, RFC 5758 §3.2).
const OID_ECDSA_WITH_SHA1 = "1.2.840.10045.4.1";
const OID_ECDSA_WITH_SHA256 = "1.2.840.10045.4.3.2";
const OID_ECDSA_WITH_SHA384 = "1.2.840.10045.4.3.3";
const OID_ECDSA_WITH_SHA512 = "1.2.840.10045.4.3.4";

// PureEdDSA Ed25519 (RFC 8410 §3).
const OID_ED25519 = "1.3.101.112";

// Digest-algorithm OIDs used INSIDE RSA-PSS parameters (RFC 4055 §2.1, §3.1).
const OID_SHA1_DIGEST = "1.3.14.3.2.26";
const OID_SHA256_DIGEST = "2.16.840.1.101.3.4.2.1";
const OID_SHA384_DIGEST = "2.16.840.1.101.3.4.2.2";
const OID_SHA512_DIGEST = "2.16.840.1.101.3.4.2.3";

/** Digest OID per PSS hash family (to cross-check MGF1's parameters). */
const PSS_DIGEST_OID: Record<"sha256" | "sha384" | "sha512", string> = {
    sha256: OID_SHA256_DIGEST,
    sha384: OID_SHA384_DIGEST,
    sha512: OID_SHA512_DIGEST,
};

/** Hash output length in bytes per PSS hash family (the required salt length). */
const PSS_HASH_LENGTH: Record<"sha256" | "sha384" | "sha512", number> = {
    sha256: 32,
    sha384: 48,
    sha512: 64,
};

/** A DER AlgorithmIdentifier: OID plus its optional parameters element. */
interface AlgorithmIdentifier {
    readonly oid: string;
    /** The parameters element, absent for algorithms without parameters. */
    readonly parameters?: Tlv;
}

/**
 * Read the AlgorithmIdentifier SEQUENCE at `start`: its OID and the raw
 * parameters element (so each algorithm family can police its own parameter
 * encoding). All TLV spans are offsets into `buf`. Structural malformations
 * (wrong tag, missing OID) still THROW — they make the certificate
 * unparseable, unlike an algorithm we merely refuse.
 */
function readAlgorithmIdentifier(buf: Uint8Array, start: number): AlgorithmIdentifier {
    const seq = readTlv(buf, start);
    if (seq.tag !== 0x30) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error(`expected AlgorithmIdentifier SEQUENCE, got tag 0x${seq.tag.toString(16)}`),
        });
    }
    if (seq.valueStart >= seq.end) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error("empty AlgorithmIdentifier"),
        });
    }
    const oidTlv = readTlv(buf, seq.valueStart);
    if (oidTlv.tag !== 0x06) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error(`expected OID in AlgorithmIdentifier, got tag 0x${oidTlv.tag.toString(16)}`),
        });
    }
    const oid = parseOid(buf, oidTlv.valueStart, oidTlv.end);
    if (oidTlv.end >= seq.end) {
        return { oid };
    }
    // DELIBERATELY LENIENT: only the FIRST element after the OID is captured
    // and any further trailing elements inside the AlgorithmIdentifier are
    // ignored (strict DER/X.690 would reject them). BoringSSL and OpenSSL are
    // equally lenient, real encoders never emit trailing junk, and refusing
    // here would break chains those verifiers accept — the parser must accept
    // what Chrome accepts.
    return { oid, parameters: readTlv(buf, oidTlv.end) };
}

/** True when the element is a NULL parameters (tag 0x05, zero-length value). */
function isNullParameters(tlv: Tlv | undefined): boolean {
    return tlv !== undefined && tlv.tag === 0x05 && tlv.end === tlv.valueStart;
}

/**
 * Read a DER INTEGER used inside RSA-PSS parameters (saltLength, trailerField).
 * Returns null on anything non-conforming (wrong tag, empty content, negative,
 * longer than 4 bytes, or a NON-MINIMAL encoding): a bad PSS parameter is an
 * algorithm rejection ("pss-parameters"), never a certificate that fails to
 * parse.
 *
 * Non-minimal means the content carries a padding octet DER does not require:
 * a leading 0x00 is legal only when the next byte's high bit is set (keeping
 * the value positive), and a leading 0xFF only in the mirrored negative case.
 * BoringSSL rejects non-minimal encodings the same way — a saltLength of
 * `02 02 00 20` is not a valid encoding of 32.
 */
function readPssInteger(buf: Uint8Array, tlv: Tlv): number | null {
    if (tlv.tag !== 0x02) {
        return null;
    }
    const length = tlv.end - tlv.valueStart;
    if (length === 0 || length > 4) {
        return null;
    }
    const first = buf[tlv.valueStart];
    if (first === undefined) {
        return null;
    }
    if (length > 1) {
        const second = buf[tlv.valueStart + 1] ?? 0;
        if (
            (first === 0x00 && (second & 0x80) === 0) ||
            (first === 0xff && (second & 0x80) !== 0)
        ) {
            // Redundant padding octet — non-minimal DER (BoringSSL rejects it).
            return null;
        }
    }
    if (first >= 0x80) {
        // Negative INTEGER (high bit set, no padding byte) — non-conforming here.
        return null;
    }
    let value = 0;
    for (let i = tlv.valueStart; i < tlv.end; i++) {
        const byte = buf[i];
        if (byte === undefined) {
            return null;
        }
        value = (value << 8) | byte;
    }
    return value;
}

/**
 * Map a digest OID inside PSS parameters to its hash family: one of the
 * accepted SHA-2 digests, "sha1" (the RFC 4055 default — a policy rejection),
 * or null (unrecognized digest — non-conforming parameters).
 */
function pssHashFamily(oid: string): "sha256" | "sha384" | "sha512" | "sha1" | null {
    switch (oid) {
        case OID_SHA256_DIGEST:
            return "sha256";
        case OID_SHA384_DIGEST:
            return "sha384";
        case OID_SHA512_DIGEST:
            return "sha512";
        case OID_SHA1_DIGEST:
            return "sha1";
        default:
            return null;
    }
}

/**
 * Read the digest OID inside an MGF1 AlgorithmIdentifier's parameters
 * (SEQUENCE { OID id-mgf1, SEQ { OID digest, ... } }). Returns undefined when
 * the inner element is not a well-formed AlgorithmIdentifier (the caller
 * rejects "pss-parameters").
 */
function mgf1DigestOidOf(buf: Uint8Array, maskGen: AlgorithmIdentifier): string | undefined {
    const params = maskGen.parameters;
    if (params === undefined || params.tag !== 0x30) {
        return undefined;
    }
    // DELIBERATELY LENIENT: only the leading digest OID is read; anything
    // trailing inside the MGF1 parameters is ignored (strict DER would reject
    // it). BoringSSL/OpenSSL are lenient here too and no real encoder emits
    // trailing elements — matching their behaviour keeps valid chains working.
    const oidTlv = readTlv(buf, params.valueStart);
    if (oidTlv.tag !== 0x06) {
        return undefined;
    }
    return parseOid(buf, oidTlv.valueStart, oidTlv.end);
}

/**
 * Parse an RSA-PSS AlgorithmIdentifier's parameters (RFC 4055 §3.1) and map the
 * algorithm to its TLS scheme, or reject.
 *
 * Accepts ONLY: hash in {SHA-256, SHA-384, SHA-512} (explicit [0] element; the
 * RFC 4055 DEFAULT when [0] is absent is SHA-1, which is a "sha1" rejection),
 * maskGenAlgorithm = MGF1 with the SAME hash, saltLength equal to the hash
 * output length, trailerField absent or 1 (the 0xBC default).
 *
 * pSourceAlgorithm has no place in PSS parameters (it belongs to RSAES-OAEP,
 * RFC 4055 §4.1) — "absent" is the only conforming state, and an
 * AlgorithmIdentifier appearing where saltLength/trailerField belong (e.g. a
 * pSpecified encoding) is therefore a "pss-parameters" rejection.
 */
function parsePssParameters(buf: Uint8Array, identifier: AlgorithmIdentifier): CertificateSignatureAlgorithm {
    const oid = identifier.oid;
    const params = identifier.parameters;
    if (params === undefined) {
        // RFC 4055 §3.1: RSASSA-PSS parameters are REQUIRED in certificates —
        // per-field defaults are encoded by omitting individual elements, never
        // by omitting the whole SEQUENCE.
        return { kind: "rejected", reason: "pss-parameters", oid };
    }
    if (params.tag !== 0x30) {
        return { kind: "rejected", reason: "pss-parameters", oid };
    }

    // null = element absent (the RFC 4055 default applies at resolution time);
    // a present-but-invalid element returns a "pss-parameters" rejection
    // directly from the loop below.
    let hashFamily: "sha256" | "sha384" | "sha512" | "sha1" | null = null;
    let mgf1DigestOid: string | undefined;
    let saltLength: number | null = null;
    let trailerField: number | null = null;
    // Elements must appear at most once each, in strictly ascending tag order
    // ([0]..[3]) — but omitted earlier fields are legal (RFC 4055 encodes only
    // the non-default fields), so [1] may legitimately be the first element.
    // lastTag therefore tracks a FLOOR, not an expected exact tag; a repeated
    // or out-of-order tag (≤ lastTag) and anything above [3] is non-conforming.
    let lastTag = 0xa0 - 1;
    let o = params.valueStart;
    while (o < params.end) {
        const element = readTlv(buf, o);
        if (element.tag <= lastTag || element.tag > 0xa3) {
            return { kind: "rejected", reason: "pss-parameters", oid };
        }
        if (element.tag === 0xa0) {
            // The [0] element's VALUE is the hash AlgorithmIdentifier
            // (context tags wrap, not replace, the SEQUENCE).
            const hash = readAlgorithmIdentifier(buf, element.valueStart);
            hashFamily = pssHashFamily(hash.oid);
            if (hashFamily === null) {
                return { kind: "rejected", reason: "pss-parameters", oid };
            }
        } else if (element.tag === 0xa1) {
            const maskGen = readAlgorithmIdentifier(buf, element.valueStart);
            if (maskGen.oid !== OID_MGF1) {
                return { kind: "rejected", reason: "pss-parameters", oid };
            }
            // MGF1's parameter names the mask digest; it must be the SAME hash
            // as hashAlgorithm (RFC 4055 §3.1, note 2).
            mgf1DigestOid = mgf1DigestOidOf(buf, maskGen);
            if (mgf1DigestOid === undefined) {
                return { kind: "rejected", reason: "pss-parameters", oid };
            }
        } else if (element.tag === 0xa2) {
            // [2] wraps the INTEGER: its VALUE is the saltLength element itself.
            saltLength = readPssInteger(buf, readTlv(buf, element.valueStart));
            if (saltLength === null) {
                return { kind: "rejected", reason: "pss-parameters", oid };
            }
        } else {
            trailerField = readPssInteger(buf, readTlv(buf, element.valueStart));
            if (trailerField === null || trailerField !== 1) {
                return { kind: "rejected", reason: "pss-parameters", oid };
            }
        }
        o = element.end;
        lastTag = element.tag;
    }

    // BoringSSL treats hashAlgorithm, maskGenAlgorithm and saltLength as
    // REQUIRED — "The default values … correspond to SHA-1, which we do not
    // support with RSA-PSS, so treat them as required fields"
    // (pki/signature_algorithm.cc:232-236, enforced at :239-256) — and even an
    // explicitly SHA-1 parameter set maps to NO supported SignatureAlgorithm
    // (only the RFC 8446 SHA-256/384/512 combinations parse, :263-281). A
    // SHA-1 RSASSA-PSS encoding is therefore a PARAMETER failure, never a
    // weak-SHA-1 verdict: allowSha1Signatures must not relax it.
    if (hashFamily === null || hashFamily === "sha1" || mgf1DigestOid === undefined || saltLength === null) {
        return { kind: "rejected", reason: "pss-parameters", oid };
    }
    const effective = hashFamily;
    if (mgf1DigestOid !== PSS_DIGEST_OID[effective]) {
        return { kind: "rejected", reason: "pss-parameters", oid };
    }
    // An absent saltLength defaults to 20 (RFC 4055), never a hash length.
    if (saltLength !== PSS_HASH_LENGTH[effective]) {
        return { kind: "rejected", reason: "pss-parameters", oid };
    }
    return { kind: "supported", scheme: `rsa_pss_rsae_${effective}` };
}

/** PKCS#1 v1.5: parameters absent or NULL are accepted, anything else is not. */
function pkcs1OrUnknown(
    oid: string,
    parameters: Tlv | undefined,
    scheme: SignatureScheme,
): CertificateSignatureAlgorithm {
    if (parameters !== undefined && !isNullParameters(parameters)) {
        return { kind: "rejected", reason: "unknown", oid };
    }
    return { kind: "supported", scheme };
}

/** ECDSA: parameters absent or NULL are accepted, anything else is not. */
function ecdsaOrUnknown(
    oid: string,
    parameters: Tlv | undefined,
    scheme: SignatureScheme,
): CertificateSignatureAlgorithm {
    if (parameters !== undefined && !isNullParameters(parameters)) {
        return { kind: "rejected", reason: "unknown", oid };
    }
    return { kind: "supported", scheme };
}

/**
 * Parse the certificate's SignatureAlgorithmIdentifier into a
 * {@link CertificateSignatureAlgorithm}.
 *
 * `buf[start]` must be the AlgorithmIdentifier SEQUENCE inside the
 * TBSCertificate (RFC 5280 §4.1.2.3 `signature`).
 *
 * Supported mappings (the curve/rsae component of a scheme name is the
 * CONVENTIONAL pairing — see the per-family notes):
 * - RSA PKCS#1 v1.5 (RFC 3279): sha256WithRSAEncryption → rsa_pkcs1_sha256,
 *   sha384WithRSAEncryption → rsa_pkcs1_sha384, sha512WithRSAEncryption →
 *   rsa_pkcs1_sha512; sha1/md5WithRSAEncryption are rejected ("sha1"/"md5").
 *   Parameters, when present, MUST be NULL (absent is tolerated — legacy
 *   encoders omitted them; RFC 4055 §3 requires NULL for new certs).
 * - RSA-PSS (RFC 4055 §3.1): see {@link parsePssParameters}. The mapped names
 *   are the `rsa_pss_rsae_*` variants because the rsae/pss split only exists
 *   for TLS CertificateVerify (where it selects the SIGNATURE KEY's format);
 *   certificate signatures are verified with the ISSUER's key from its SPKI,
 *   so only the hash matters here.
 * - ECDSA (RFC 3279/RFC 5758): ecdsa-with-SHA256/384/512 →
 *   ecdsa_secp256r1_sha256 / ecdsa_secp384r1_sha384 / ecdsa_secp521r1_sha512.
 *   The curve in the name is the conventional pairing, not a parsed fact —
 *   verification uses the issuer's ACTUAL key with the OID's hash, so an
 *   issuer key on any curve verifies. ecdsa-with-SHA1 is rejected ("sha1").
 *   NULL parameters are tolerated (RFC 5758 requires absent, but historical
 *   encoders add NULL and OpenSSL/Chrome accept it).
 * - Ed25519 (RFC 8410): id-Ed25519 → ed25519; parameters MUST be absent —
 *   any parameters element is a rejection ("unknown").
 * - Anything else: rejected ("unknown") carrying the OID. A recognized OID
 *   whose parameters do not conform (PKCS#1/ECDSA with non-NULL parameters,
 *   Ed25519 with parameters) also lands here: the reason vocabulary models
 *   hash policy (sha1/md5) and PSS conformance, and such an encoding maps to
 *   no scheme at all.
 */
export function parseSignatureAlgorithm(buf: Uint8Array, start: number): CertificateSignatureAlgorithm {
    const identifier = readAlgorithmIdentifier(buf, start);
    const { oid, parameters } = identifier;
    switch (oid) {
        case OID_SHA256_WITH_RSA_ENCRYPTION:
            return pkcs1OrUnknown(oid, parameters, "rsa_pkcs1_sha256");
        case OID_SHA384_WITH_RSA_ENCRYPTION:
            return pkcs1OrUnknown(oid, parameters, "rsa_pkcs1_sha384");
        case OID_SHA512_WITH_RSA_ENCRYPTION:
            return pkcs1OrUnknown(oid, parameters, "rsa_pkcs1_sha512");
        case OID_SHA1_WITH_RSA_ENCRYPTION:
            return { kind: "rejected", reason: "sha1", oid };
        case OID_MD5_WITH_RSA_ENCRYPTION:
            return { kind: "rejected", reason: "md5", oid };
        case OID_RSASSA_PSS:
            return parsePssParameters(buf, identifier);
        case OID_ECDSA_WITH_SHA256:
            return ecdsaOrUnknown(oid, parameters, "ecdsa_secp256r1_sha256");
        case OID_ECDSA_WITH_SHA384:
            return ecdsaOrUnknown(oid, parameters, "ecdsa_secp384r1_sha384");
        case OID_ECDSA_WITH_SHA512:
            return ecdsaOrUnknown(oid, parameters, "ecdsa_secp521r1_sha512");
        case OID_ECDSA_WITH_SHA1:
            return { kind: "rejected", reason: "sha1", oid };
        case OID_ED25519:
            if (parameters !== undefined) {
                return { kind: "rejected", reason: "unknown", oid };
            }
            return { kind: "supported", scheme: "ed25519" };
        default:
            return { kind: "rejected", reason: "unknown", oid };
    }
}
