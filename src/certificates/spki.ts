/**
 * SubjectPublicKeyInfo key-strength analysis (RFC 5280 §4.1.2.7, X.660 OIDs).
 *
 * Pure DER decoding over the raw SPKI span a parsed certificate already
 * carries. Answers the one question the key-size policy asks of every
 * certificate on a built path (BoringSSL
 * `SimplePathBuilderDelegate::IsPublicKeyAcceptable`, enforced with
 * kRsaModulusTooSmall at Chromium 140's net/cert/cert_verify_proc_builtin.cc
 * kMinRsaModulusLengthBits = 1024):
 *
 *   - RSA (rsaEncryption 1.2.840.113549.1.1.1 and id-RSASSA-PSS
 *     1.2.840.113549.1.1.10 — the PSS SPKI carries the same RSAPublicKey):
 *     the modulus' bit length;
 *   - ECDSA (id-ecPublicKey 1.2.840.10045.2.1): the named curve, accepted
 *     exactly when it is P-256/P-384/P-521 (IsAcceptableCurveForEcdsa);
 *   - anything else (Ed25519, X25519, …): no strength verdict — Chrome
 *     accepts these without a size floor.
 *
 * A structurally malformed SPKI for a RECOGNIZED algorithm (`kFailedParsing*`
 * in BoringSSL terms — the key blob does not decode) is reported as
 * unacceptable rather than thrown: path validation turns it into the typed
 * weak-key failure, mirroring Chrome's reject-the-certificate behaviour.
 */

import { readTlv } from "./der.js";

/** OID of rsaEncryption (RFC 3279 §2.3.1). */
const RSA_ENCRYPTION_OID = "1.2.840.113549.1.1.1";
/** OID of id-RSASSA-PSS (RFC 4055) — its SPKI wraps the same RSAPublicKey. */
const RSA_PSS_OID = "1.2.840.113549.1.1.10";
/** OID of id-ecPublicKey (RFC 5480). */
const EC_PUBLIC_KEY_OID = "1.2.840.10045.2.1";
/** Named curves acceptable for ECDSA in Chrome 140 (IsAcceptableCurveForEcdsa). */
const ACCEPTED_EC_CURVE_OIDS: ReadonlySet<string> = new Set([
    "1.2.840.10045.3.1.7", // secp256r1 / prime256v1
    "1.3.132.0.34", // secp384r1
    "1.3.132.0.35", // secp521r1
]);

/** The strength verdict for one SPKI (see the module comment). */
export type SpkiKeyStrength =
    | { readonly kind: "rsa"; readonly modulusBits: number }
    | { readonly kind: "ec"; readonly curveAcceptable: boolean }
    | { readonly kind: "unrestricted" }
    | { readonly kind: "malformed" };

/** True when `oid` (dotted) is one of the two RSA key OIDs. */
function isRsaKeyOid(oid: string): boolean {
    return oid === RSA_ENCRYPTION_OID || oid === RSA_PSS_OID;
}

/** Read one dotted OID from a DER OBJECT IDENTIFIER TLV value span. */
function readDottedOid(buf: Uint8Array, valueStart: number, end: number): string {
    const arcs: string[] = [];
    let value = 0;
    for (let o = valueStart; o < end; o++) {
        const byte = buf[o] ?? 0;
        value = (value << 7) | (byte & 0x7f);
        if ((byte & 0x80) === 0) {
            if (arcs.length === 0) {
                // First byte encodes two arcs: X*40 + Y.
                arcs.push(String(Math.floor(value / 40)), String(value % 40));
            } else {
                arcs.push(String(value));
            }
            value = 0;
        }
    }
    return arcs.join(".");
}

/** Count the significant bits of a DER INTEGER's value (two's-complement, first byte is the sign). */
function integerBitLength(buf: Uint8Array, valueStart: number, end: number): number {
    // leading 0x00 added for a positive number whose top bit is set — skip it.
    let start = valueStart;
    if (end > start && (buf[start] ?? 0) === 0 && end - start > 1) {
        start++;
    }
    const bytes = end - start;
    if (bytes <= 0) {
        return 0;
    }
    const first = buf[start] ?? 0;
    let bits = 0;
    let high = first;
    while (high !== 0) {
        bits++;
        high >>= 1;
    }
    return (bytes - 1) * 8 + bits;
}

/**
 * Analyze the algorithm + key strength of a raw SubjectPublicKeyInfo DER span.
 * See the module comment for the per-algorithm verdicts.
 */
export function analyzeSpkiKeyStrength(spki: Uint8Array): SpkiKeyStrength {
    try {
        const outer = readTlv(spki, 0);
        if (outer.tag !== 0x30) {
            return { kind: "malformed" };
        }
        const algorithm = readTlv(spki, outer.valueStart);
        if (algorithm.tag !== 0x30) {
            return { kind: "malformed" };
        }
        const oidTlv = readTlv(spki, algorithm.valueStart);
        if (oidTlv.tag !== 0x06) {
            return { kind: "malformed" };
        }
        const oid = readDottedOid(spki, oidTlv.valueStart, oidTlv.end);
        let o = oidTlv.end;

        if (isRsaKeyOid(oid)) {
            // parameters NULL or absent; BIT STRING wraps RSAPublicKey.
            while (o < algorithm.end) {
                o = readTlv(spki, o).end;
            }
            const keyBlob = readTlv(spki, o);
            if (keyBlob.tag !== 0x03) {
                return { kind: "malformed" };
            }
            // BIT STRING content: 1 unused-bits byte, then the RSAPublicKey SEQUENCE.
            const rsa = readTlv(spki, keyBlob.valueStart + 1);
            if (rsa.tag !== 0x30) {
                return { kind: "malformed" };
            }
            const modulus = readTlv(spki, rsa.valueStart);
            if (modulus.tag !== 0x02) {
                return { kind: "malformed" };
            }
            return { kind: "rsa", modulusBits: integerBitLength(spki, modulus.valueStart, modulus.end) };
        }

        if (oid === EC_PUBLIC_KEY_OID) {
            // parameters = namedCurve OBJECT IDENTIFIER (the only form Chrome
            // accepts for TLS server ECDSA keys; implicit/explicit curves do
            // not decode to a named curve and are unacceptable).
            const parameters = readTlv(spki, o);
            if (parameters.tag !== 0x06) {
                return { kind: "ec", curveAcceptable: false };
            }
            const curveOid = readDottedOid(spki, parameters.valueStart, parameters.end);
            return { kind: "ec", curveAcceptable: ACCEPTED_EC_CURVE_OIDS.has(curveOid) };
        }

        return { kind: "unrestricted" };
    } catch {
        return { kind: "malformed" };
    }
}

/**
 * True when `spki` meets the RSA modulus floor. Non-RSA keys are decided by
 * their own rules (EC curve floor; other forms unrestricted) — this predicate
 * is only about RSA.
 */
export function rsaKeyMeetsFloor(spki: Uint8Array, minimumRsaKeyBits: number): boolean {
    const strength = analyzeSpkiKeyStrength(spki);
    if (strength.kind === "rsa") {
        return strength.modulusBits >= minimumRsaKeyBits;
    }
    if (strength.kind === "malformed") {
        return false;
    }
    return true;
}

/**
 * True when `spki` is acceptable at Chrome's key-strength values: an RSA key
 * at or above `minimumRsaKeyBits`, an ECDSA key on P-256/P-384/P-521, and any
 * unrestricted form (Ed25519, …). A malformed SPKI for a recognized algorithm
 * is unacceptable (Chrome rejects the certificate).
 */
export function spkiKeyAcceptable(spki: Uint8Array, minimumRsaKeyBits: number): boolean {
    const strength = analyzeSpkiKeyStrength(spki);
    switch (strength.kind) {
        case "rsa":
            return strength.modulusBits >= minimumRsaKeyBits;
        case "ec":
            return strength.curveAcceptable;
        case "malformed":
            return false;
        case "unrestricted":
            return true;
        default:
            return false;
    }
}
