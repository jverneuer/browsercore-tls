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
 * Parse the SAN extension value (already unwrapped from its OCTET STRING).
 * The value is a SEQUENCE OF GeneralName; we only extract dNSName entries
 * (context tag [2]).
 */
export function parseSubjectAltNames(value: Uint8Array): readonly string[] {
    const seq = readTlv(value, 0);
    if (seq.tag !== 0x30) {
        return Object.freeze([]);
    }
    const names: string[] = [];
    const textDecoder = new TextDecoder();
    let o = seq.valueStart;
    while (o < seq.end) {
        const tlv = readTlv(value, o);
        // GeneralName: context-specific tag. dNSName is [2] (0x82), iPAddress [7].
        const tag = tlv.tag;
        const tagClass = tag & 0xc0;
        const tagNumber = tag & 0x1f;
        if (tagClass === 0x80 && tagNumber === 2) {
            names.push(textDecoder.decode(value.subarray(tlv.valueStart, tlv.end)));
        }
        o = tlv.end;
    }
    return Object.freeze(names);
}

/**
 * Parse the KeyUsage extension value (unwrapped OCTET STRING holding a BIT
 * STRING). Returns the digitalSignature (bit 0) and keyEncipherment (bit 2)
 * flags.
 */
export function parseKeyUsage(value: Uint8Array): {
    readonly digitalSignature: boolean;
    readonly keyEncipherment: boolean;
} {
    const bitString = readTlv(value, 0);
    if (bitString.tag !== 0x03) {
        return { digitalSignature: false, keyEncipherment: false };
    }
    // BIT STRING content: first byte = number of unused bits; then the bits.
    const content = value.subarray(bitString.valueStart, bitString.end);
    if (content.length < 2) {
        return { digitalSignature: false, keyEncipherment: false };
    }
    // Pack the used bits into an integer (big-endian bit order).
    const usedBytes = content.subarray(1); // skip the unused-bits count.
    let bits = 0;
    for (const byte of usedBytes) {
        bits = (bits << 8) | byte;
    }
    // The bits are left-aligned; the real bit 0 is the most significant bit of
    // the first used byte. digitalSignature = bit 0, keyEncipherment = bit 2.
    // bitIndex therefore maps directly to a big-endian bit position (0 = MSB of
    // the first byte), so no reversal is applied.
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
 * Parse the BasicConstraints extension value (unwrapped OCTET STRING holding a
 * SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER? }).
 */
export function parseBasicConstraints(value: Uint8Array): boolean {
    const seq = readTlv(value, 0);
    if (seq.tag !== 0x30 || seq.valueStart >= seq.end) {
        return false;
    }
    if (peekTag(value, seq.valueStart) !== 0x01) {
        return false;
    }
    const boolTlv = readTlv(value, seq.valueStart);
    const boolByte = value[boolTlv.valueStart];
    return boolByte !== undefined && boolByte !== 0;
}
