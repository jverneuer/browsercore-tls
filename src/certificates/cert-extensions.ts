/**
 * X.509 name and extension parsing.
 *
 * These decode the higher-level X.509 structures a TLS server cert actually
 * carries: the subject/issuer DistinguishedNames (RFC 2253), the SAN
 * extension (the source of truth for hostname validation), KeyUsage,
 * BasicConstraints (the cA flag that separates leaf from CA certs), and the
 * extendedKeyUsage OID list (RFC 5280 §4.2.1.12). They sit on top of the raw
 * DER primitives in `der.ts`; structural decisions (which critical extension
 * may be consumed, whether an EKU list authorizes server auth) live in
 * extension-policy.ts — this layer only turns bytes into structured fields.
 */

import { readTlv, peekTag, parseOid } from "./der.js";
import { TlsHandshakeError } from "../errors.js";
import type { CertificateExtension } from "./certificate-path.js";
import { parseGeneralNames, type GeneralNames } from "./general-names.js";
import { parseNameConstraints, type NameConstraints } from "./name-constraints.js";
import { parsePathLenConstraint } from "./ca-constraints.js";
import { BASIC_CONSTRAINTS_OID, EXTENDED_KEY_USAGE_OID, KEY_USAGE_OID, SUBJECT_ALT_NAME_OID } from "./extension-policy.js";

// ONE-definition plumbing (code-standards §22): certificates.ts keeps its
// import budget by reaching the name-constraint engine through this module
// (the extension-parsing module it already depends on) instead of adding a
// direct dependency.
export { parseGeneralNames, parseNameConstraints };
export type { GeneralNames, NameConstraints };
export { BASIC_CONSTRAINTS_OID, EXTENDED_KEY_USAGE_OID, KEY_USAGE_OID, SUBJECT_ALT_NAME_OID };

/**
 * Parse the subject Name and return a readable DN string (RFC 2253-ish).
 * Used only for the `issuer` field and debug-friendliness.
 */
export function parseName(buf: Uint8Array, start: number, _end: number): string {
    void _end;
    const seq = readTlv(buf, start);
    if (seq.tag !== 0x30) {
        return "";
    }
    const rdnParts: string[] = [];
    let o = seq.valueStart;
    const textDecoder = new TextDecoder();
    while (o < seq.end) {
        // Each RelativeDistinguishedName is a SET of AttributeTypeAndValue.
        const setTlv = readTlv(buf, o);
        if (setTlv.tag !== 0x31) {
            break;
        }
        const p = setTlv.valueStart;
        if (p >= setTlv.end) {
            o = setTlv.end;
            continue;
        }
        const atv = readTlv(buf, p);
        if (atv.tag !== 0x30) {
            o = setTlv.end;
            continue;
        }
        const oidTlv = readTlv(buf, atv.valueStart);
        const oid = parseOid(buf, oidTlv.valueStart, oidTlv.end);
        const valueTlv = readTlv(buf, oidTlv.end);
        const value = textDecoder.decode(buf.subarray(valueTlv.valueStart, valueTlv.end));
        rdnParts.push(`${oid}=${value}`);
        o = setTlv.end;
    }
    return rdnParts.join(", ");
}

/** Extract the CN (OID 2.5.4.3) from a subject Name, if present. */
export function parseCommonName(buf: Uint8Array, start: number, _end: number): string | undefined {
    void _end;
    const seq = readTlv(buf, start);
    if (seq.tag !== 0x30) {
        return undefined;
    }
    let o = seq.valueStart;
    const textDecoder = new TextDecoder();
    while (o < seq.end) {
        const setTlv = readTlv(buf, o);
        if (setTlv.tag !== 0x31) {
            break;
        }
        let p = setTlv.valueStart;
        while (p < setTlv.end) {
            const atv = readTlv(buf, p);
            if (atv.tag !== 0x30) {
                break;
            }
            const oidTlv = readTlv(buf, atv.valueStart);
            const oid = parseOid(buf, oidTlv.valueStart, oidTlv.end);
            if (oid === "2.5.4.3") {
                const valueTlv = readTlv(buf, oidTlv.end);
                return textDecoder.decode(buf.subarray(valueTlv.valueStart, valueTlv.end));
            }
            p = atv.end;
        }
        o = setTlv.end;
    }
    return undefined;
}

/**
 * Parse the extensions block (SEQUENCE OF Extension, RFC 5280 §4.1.2.9) between
 * `start` and `end` into the ordered extension inventory:
 * `{ oid, critical, value }` per extension, where `critical` defaults to FALSE
 * (RFC 5280 §4.2: "critical BOOLEAN DEFAULT FALSE") and `value` is the CONTENTS
 * of the extnValue OCTET STRING.
 *
 * Structural faults throw the typed certificate-phase error, mirroring
 * BoringSSL's ParseExtensions/ParseExtension (pki/parse_certificate.cc), whose
 * failure rejects the whole certificate:
 *
 *   - the block must be a SEQUENCE containing at least one extension ("The
 *     Extensions SEQUENCE must contains at least 1 element (otherwise it
 *     should have been omitted)" — RFC 5280 §4.1.2.9 makes the whole block
 *     OPTIONAL, so an empty one is an encoding fault);
 *   - each entry must be a SEQUENCE whose extnID is an OBJECT IDENTIFIER;
 *   - the critical BOOLEAN, when present, must be a single 0xFF byte:
 *     BoringSSL `der::ParseBool` (X.690 §11.1) accepts only 0x00/0xFF, and
 *     `ParseExtension` then rejects FALSE — "DER-encoding requires DEFAULT
 *     values be omitted" (X.690 §11.5 via RFC 5280's DER mandate);
 *   - extnValue must be an OCTET STRING with no trailing data inside the
 *     Extension element ("The Extension type does not have an extension
 *     point (everything goes in extnValue)" — HasMore check);
 *   - an OID must not appear twice ("RFC 5280 says that an extension should
 *     not appear more than once" — the duplicate insert fails in
 *     ParseExtensions).
 */
export function parseExtensionsBlock(buf: Uint8Array, start: number, _end: number): readonly CertificateExtension[] {
    void _end;
    const seq = readTlv(buf, start);
    if (seq.tag !== 0x30) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error(`expected extensions SEQUENCE, got tag 0x${seq.tag.toString(16)}`),
        });
    }
    if (seq.valueStart >= seq.end) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error("empty extensions SEQUENCE — RFC 5280 §4.1.2.9 requires at least one extension when the block is present"),
        });
    }
    const extensions: CertificateExtension[] = [];
    const seenOids = new Set<string>();
    let o = seq.valueStart;
    while (o < seq.end) {
        const ext = readTlv(buf, o);
        if (ext.tag !== 0x30) {
            throw new TlsHandshakeError("certificate", {
                cause: new Error(`expected Extension SEQUENCE inside extensions block, got tag 0x${ext.tag.toString(16)}`),
            });
        }
        let p = ext.valueStart;
        const oidTlv = readTlv(buf, p);
        if (oidTlv.tag !== 0x06) {
            throw new TlsHandshakeError("certificate", {
                cause: new Error(`expected extnID OBJECT IDENTIFIER, got tag 0x${oidTlv.tag.toString(16)}`),
            });
        }
        const oid = parseOid(buf, oidTlv.valueStart, oidTlv.end);
        p = oidTlv.end;
        // Optional critical BOOLEAN — DER TRUE is exactly one 0xFF byte
        // (X.690 §11.1); FALSE (or any non-canonical byte) is rejected because
        // DEFAULT values must be omitted in DER (X.690 §11.5), which is
        // BoringSSL ParseExtension's `if (!out->critical) { return false; }`.
        let critical = false;
        if (peekTag(buf, p) === 0x01) {
            const criticalTlv = readTlv(buf, p);
            const contentLength = criticalTlv.end - criticalTlv.valueStart;
            const contentByte = contentLength === 1 ? buf[criticalTlv.valueStart] : undefined;
            if (contentByte !== 0xff) {
                throw new TlsHandshakeError("certificate", {
                    cause: new Error(
                        `critical BOOLEAN must be a single 0xFF byte in DER (got ${contentLength} byte(s), ` +
                            `value ${contentByte === undefined ? "absent" : `0x${contentByte.toString(16)}`}) — ` +
                            "DEFAULT FALSE must be omitted, never encoded",
                    ),
                });
            }
            critical = true;
            p = criticalTlv.end;
        }
        const valueTlv = readTlv(buf, p);
        if (valueTlv.tag !== 0x04) {
            throw new TlsHandshakeError("certificate", {
                cause: new Error(`expected extnValue OCTET STRING, got tag 0x${valueTlv.tag.toString(16)}`),
            });
        }
        if (valueTlv.end !== ext.end) {
            // The Extension type has no extension point — trailing data after
            // extnValue is a structural fault (BoringSSL's HasMore check).
            throw new TlsHandshakeError("certificate", {
                cause: new Error(
                    `unexpected trailing data after extnValue of extension ${oid} ` +
                        `(${ext.end - valueTlv.end} byte(s))`,
                ),
            });
        }
        if (seenOids.has(oid)) {
            throw new TlsHandshakeError("certificate", {
                cause: new Error(`duplicate extension OID ${oid} — RFC 5280 §4.2 forbids more than one instance of an extension`),
            });
        }
        seenOids.add(oid);
        // The extnValue OCTET STRING *contains* the DER-encoded extension value.
        extensions.push({ oid, critical, value: buf.subarray(valueTlv.valueStart, valueTlv.end) });
        o = ext.end;
    }
    return extensions;
}

/**
 * Parse the extendedKeyUsage extension value (already unwrapped from its OCTET
 * STRING): SEQUENCE OF KeyPurposeId, i.e. a SEQUENCE whose every element is an
 * OBJECT IDENTIFIER (RFC 5280 §4.2.1.12). Returns the OIDs in dotted form,
 * in order; an empty SEQUENCE is valid DER and yields an empty list (the
 * SERVER_AUTH policy then rejects the certificate — "present but permitting
 * nothing").
 *
 * A malformed value throws the typed certificate-phase error: BoringSSL parses
 * the EKU at certificate-parse time and a failed `ParseEKUExtension` rejects
 * the whole certificate (parsed_certificate.cc: `if (!ParseEKUExtension(...))
 * { errors->AddError(kFailedParsingEku); return nullptr; }`).
 */
export function parseExtendedKeyUsage(value: Uint8Array): readonly string[] {
    const seq = readTlv(value, 0);
    if (seq.tag !== 0x30) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error(`expected extendedKeyUsage SEQUENCE, got tag 0x${seq.tag.toString(16)}`),
        });
    }
    const oids: string[] = [];
    let o = seq.valueStart;
    while (o < seq.end) {
        const oidTlv = readTlv(value, o);
        if (oidTlv.tag !== 0x06) {
            throw new TlsHandshakeError("certificate", {
                cause: new Error(`expected KeyPurposeId OBJECT IDENTIFIER in extendedKeyUsage, got tag 0x${oidTlv.tag.toString(16)}`),
            });
        }
        oids.push(parseOid(value, oidTlv.valueStart, oidTlv.end));
        o = oidTlv.end;
    }
    return Object.freeze(oids);
}

/**
 * Parse the SAN extension value (already unwrapped from its OCTET STRING) —
 * the STRICT GeneralNames::Create twin (see general-names.ts for the exact
 * fault list): BoringSSL parses the SAN value for EVERY certificate carrying
 * the extension, critical or not, and a fault rejects the whole certificate
 * (kFailedParsingSubjectAltName). Returns the full parsed name set (the DNS
 * names the hostname check uses, plus the rfc822 / iPAddress / directoryName
 * forms the name-constraint engine consumes).
 */
export function parseSubjectAltNames(value: Uint8Array): GeneralNames {
    return parseGeneralNames(value, SUBJECT_ALT_NAME_OID);
}

/**
 * Parse the KeyUsage extension value (unwrapped OCTET STRING holding a BIT
 * STRING) — the STRICT ParseKeyUsage twin (pki/parse_certificate.cc:794):
 * BoringSSL runs this for every keyUsage extension, critical or not, and a
 * fault rejects the certificate (kFailedParsingKeyUsage):
 *
 *   - the value must be exactly one BIT STRING (nothing before or after —
 *     "By definition the input was a single BIT STRING");
 *   - the unused-bits byte must be < 8 and a BIT STRING with no data bytes
 *     must declare 0 unused bits (CBS_asn1_bitstring rules);
 *   - "When the keyUsage extension appears in a certificate, at least one of
 *     the bits MUST be set to 1" (RFC 5280 §4.2.1.3) — an all-zero BIT STRING
 *     is the parse failure (`if (BitStringIsAllZeros(...)) { return false; }`).
 *
 * Returns the digitalSignature (bit 0) and keyEncipherment (bit 2) flags.
 */
export function parseKeyUsage(value: Uint8Array): {
    readonly digitalSignature: boolean;
    readonly keyEncipherment: boolean;
} {
    const bitString = readTlv(value, 0);
    if (bitString.tag !== 0x03) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error("keyUsage: expected a single BIT STRING"),
        });
    }
    if (bitString.end !== value.length) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error("keyUsage: trailing data after the BIT STRING"),
        });
    }
    const content = value.subarray(bitString.valueStart, bitString.end);
    const unusedBits = content[0];
    if (unusedBits === undefined) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error("keyUsage: BIT STRING without an unused-bits byte"),
        });
    }
    if (unusedBits > 7 || (content.length === 1 && unusedBits !== 0)) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error("keyUsage: BIT STRING unused-bits byte must be 0..7 (and 0 when there is no data byte)"),
        });
    }
    const usedBytes = content.subarray(1);
    let allZero = true;
    for (const byte of usedBytes) {
        if (byte !== 0) {
            allZero = false;
            break;
        }
    }
    if (allZero) {
        // RFC 5280 §4.2.1.3 — "at least one of the bits MUST be set to 1".
        throw new TlsHandshakeError("certificate", {
            cause: new Error("keyUsage: BIT STRING is all zero — RFC 5280 §4.2.1.3 requires at least one asserted bit (BoringSSL ParseKeyUsage fails the certificate)"),
        });
    }
    // The bits are left-aligned; the real bit 0 is the most significant bit of
    // the first used byte. digitalSignature = bit 0, keyEncipherment = bit 2.
    const getBit = (index: number): boolean => {
        const byteIndex = Math.floor(index / 8);
        const bitInByte = index % 8;
        const byte = usedBytes[byteIndex];
        if (byte === undefined) {
            return false;
        }
        return (byte & (1 << (7 - bitInByte))) !== 0;
    };
    return {
        digitalSignature: getBit(0),
        keyEncipherment: getBit(2),
    };
}

/**
 * The strict BasicConstraints parse result (see {@link parseBasicConstraints}).
 */
export interface BasicConstraints {
    readonly isCa: boolean;
    /**
     * pathLenConstraint (RFC 5280 §4.2.1.9), or null when absent. A value
     * outside 0..255 or with a non-minimal / negative DER encoding is a
     * malformed certificate (BoringSSL der::ParseUint8 fails →
     * kFailedParsingBasicConstraints) and THROWS.
     */
    readonly pathLenConstraint: number | null;
}

/**
 * Parse the BasicConstraints extension value (unwrapped OCTET STRING holding
 * SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER? }) — the
 * STRICT ParseBasicConstraints twin (pki/parse_certificate.cc:735): BoringSSL
 * runs this for every basicConstraints extension, critical or not, and a
 * fault rejects the certificate (kFailedParsingBasicConstraints):
 *
 *   - the value must be exactly one SEQUENCE (nothing trailing);
 *   - the cA BOOLEAN, when present, is der::ParseBool — one byte, 0x00 or
 *     0xFF (X.690 §11.1); an explicitly-encoded FALSE is TOLERATED
 *     (BoringSSL's own TODO: "Should reject if CA was set to false… In
 *     practice however there are a lot of certificates that use the broken
 *     encoding");
 *   - the pathLenConstraint INTEGER, when present, must decode as uint8 —
 *     non-negative, minimally encoded, value ≤ 255 (der::ParseUint8; a larger
 *     constraint cannot appear in a certificate Chrome accepts);
 *   - nothing may follow inside the SEQUENCE.
 *
 * An empty SEQUENCE parses fine with cA = FALSE (the DEFAULT applies).
 */
export function parseBasicConstraints(value: Uint8Array): BasicConstraints {
    const seq = readTlv(value, 0);
    if (seq.tag !== 0x30) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error("basicConstraints: expected a single SEQUENCE"),
        });
    }
    if (seq.end !== value.length) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error("basicConstraints: trailing data after the SEQUENCE"),
        });
    }
    let o = seq.valueStart;
    let isCa = false;
    if (o < seq.end) {
        const boolTlv = readTlv(value, o);
        if (boolTlv.tag === 0x01) {
            const content = value.subarray(boolTlv.valueStart, boolTlv.end);
            // der::ParseBool: exactly one byte; FALSE is 0x00, DER TRUE is 0xFF.
            const byte = content[0];
            if (content.length !== 1 || (byte !== 0x00 && byte !== 0xff)) {
                throw new TlsHandshakeError("certificate", {
                    cause: new Error("basicConstraints: cA BOOLEAN must be exactly one byte, 0x00 or 0xFF (der::ParseBool)"),
                });
            }
            isCa = byte === 0xff;
            o = boolTlv.end;
        }
    }
    let pathLenConstraint: number | null = null;
    if (o < seq.end) {
        const intTlv = readTlv(value, o);
        if (intTlv.tag === 0x02) {
            pathLenConstraint = parsePathLenConstraint(value, intTlv, BASIC_CONSTRAINTS_OID);
            o = intTlv.end;
        }
    }
    if (o !== seq.end) {
        // "There shouldn't be any unconsumed data in the extension."
        throw new TlsHandshakeError("certificate", {
            cause: new Error("basicConstraints: unexpected element after cA/pathLenConstraint"),
        });
    }
    return { isCa, pathLenConstraint };
}
