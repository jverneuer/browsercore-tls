/**
 * Certificate-authority constraint bits for path validation (RFC 5280
 * §4.2.1.3 KeyUsage, §4.2.1.9 BasicConstraints pathLenConstraint).
 *
 * This module holds ONLY the delta the path builder needs beyond what
 * `cert-extensions.ts` already parses (digitalSignature/keyEncipherment bits
 * and the cA flag): the keyCertSign bit and the pathLenConstraint integer.
 * Keeping the additions beside the path checks means the RFC 5280 §6.1
 * issuer-authorization inputs have one owner; `certificates.ts` feeds the same
 * unwrapped extension values to both parsers.
 */

import { readTlv } from "./der.js";
import { TlsMalformedExtensionError } from "../errors.js";

/**
 * keyUsage BIT STRING bit position of keyCertSign (RFC 5280 §4.2.1.3):
 * digitalSignature(0), nonRepudiation(1), keyEncipherment(2),
 * dataEncipherment(3), keyAgreement(4), keyCertSign(5), cRLSign(6).
 */
export const KEY_USAGE_KEY_CERT_SIGN_BIT = 5;

/**
 * True when the keyUsage BIT STRING (unwrapped from its extnValue OCTET
 * STRING) asserts the bit at `bitIndex`. Bits are numbered from the most
 * significant bit of the first content byte (after the unused-bits count),
 * exactly the layout parseKeyUsage decodes.
 */
export function hasKeyUsageBit(value: Uint8Array, bitIndex: number): boolean {
    const bitString = readTlv(value, 0);
    if (bitString.tag !== 0x03) {
        return false;
    }
    // BIT STRING content: first byte = number of unused bits, then the bits.
    const usedBytes = value.subarray(bitString.valueStart + 1, bitString.end);
    const byteIndex = Math.floor(bitIndex / 8);
    const byte = usedBytes[byteIndex];
    if (byte === undefined) {
        // The extension simply does not extend to this bit — not asserted.
        return false;
    }
    const bitInByte = bitIndex % 8;
    return (byte & (1 << (7 - bitInByte))) !== 0;
}

/**
 * Parse the pathLenConstraint INTEGER element (RFC 5280 §4.2.1.9,
 * `intTlv` already read inside the BasicConstraints SEQUENCE) under
 * BoringSSL der::ParseUint8's rule — the same test ParseBasicConstraints
 * applies at certificate-parse time, whose failure rejects the whole
 * certificate (kFailedParsingBasicConstraints): the INTEGER must be
 * non-negative (no high-bit-set leading byte), minimally encoded (a leading
 * 0x00 is allowed only before a byte with the high bit set), and its value
 * must fit one unsigned byte (≤ 255).
 *
 * Returns the constraint value, or null when the element is absent. Throws
 * the typed malformed-extension error otherwise.
 */
export function parsePathLenConstraint(
    value: Uint8Array,
    intTlv: { tag: number; valueStart: number; end: number },
    extensionOid: string,
): number | null {
    const content = value.subarray(intTlv.valueStart, intTlv.end);
    const first = content[0];
    if (first === undefined) {
        throw new TlsMalformedExtensionError(
            extensionOid,
            "pathLenConstraint INTEGER has no content bytes (der::ParseUint8)",
        );
    }
    if ((first & 0x80) !== 0) {
        // High bit of the first byte set: a negative two's-complement
        // INTEGER — never a valid pathLenConstraint.
        throw new TlsMalformedExtensionError(
            extensionOid,
            "pathLenConstraint must be a non-negative INTEGER; the leading byte makes it negative (der::ParseUint8)",
        );
    }
    if (content.length === 1) {
        return first;
    }
    const second = content[1] ?? 0;
    if (first === 0x00) {
        // Padded form: DER minimality permits the 0x00 only when the next
        // byte's high bit is set (otherwise the padding octet is redundant —
        // CBS_is_valid_asn1_integer rejects it, so der::ParseUint8 does too).
        if ((second & 0x80) === 0) {
            throw new TlsMalformedExtensionError(
                extensionOid,
                "pathLenConstraint INTEGER is not minimally encoded (a leading 0x00 is only valid before a byte with the high bit set)",
            );
        }
        if (content.length > 2) {
            // [0x00, 0x80, ...] — the value is ≥ 2^15, far above one byte.
            throw new TlsMalformedExtensionError(
                extensionOid,
                "pathLenConstraint must fit one unsigned byte — der::ParseUint8 (ParseUint64) rejects values above 255",
            );
        }
        // [0x00, 0x80..0xFF] — the two's-complement leading zero makes the
        // value the unsigned second byte (128..255).
        return second;
    }
    // first in 0x01..0x7F with ≥ 2 content bytes: a minimal encoding whose
    // value is ≥ 256 — above the uint8 range ParseUint8 accepts.
    throw new TlsMalformedExtensionError(
        extensionOid,
        "pathLenConstraint must fit one unsigned byte — der::ParseUint8 (ParseUint64) rejects values above 255",
    );
}
