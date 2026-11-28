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
 * Parse BasicConstraints (unwrapped extnValue: SEQUENCE { cA BOOLEAN DEFAULT
 * FALSE, pathLenConstraint INTEGER? }) and return the pathLenConstraint, or
 * null when it is absent. Malformed encodings (non-SEQUENCE value, negative,
 * or over-long INTEGER) yield null: the parser is lenient about extension
 * VALUES throughout, and "no parseable constraint" means "no constraint" for
 * path length checking — the cA flag itself is parsed by parseBasicConstraints.
 */
export function parsePathLenConstraint(value: Uint8Array): number | null {
    const seq = readTlv(value, 0);
    if (seq.tag !== 0x30) {
        return null;
    }
    let o = seq.valueStart;
    while (o < seq.end) {
        const element = readTlv(value, o);
        if (element.tag === 0x02) {
            // INTEGER: unsigned big-endian content; a pathLenConstraint is
            // always non-negative (0..MAX) and fits in a few bytes.
            const content = value.subarray(element.valueStart, element.end);
            if (content.length === 0 || content.length > 4) {
                return null;
            }
            let decoded = 0;
            // Iteration over the slice yields plain numbers — no
            // noUncheckedIndexedAccess branch, and the bounds are validated by
            // readTlv above.
            for (const byte of content) {
                decoded = (decoded << 8) | byte;
            }
            return decoded;
        }
        // The cA BOOLEAN (or anything unexpected) precedes the INTEGER — walk on.
        o = element.end;
    }
    return null;
}
