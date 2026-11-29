/**
 * Hand-built TLS 1.2 wire-vector builders for the message tests.
 *
 * Test-side scaffolding ONLY: these builders construct VALID vectors whose
 * expected bytes are also asserted literally in the tests, so a wrong builder
 * cannot hide a wrong parser (the parser's output is compared against both the
 * input field values and, for at least one vector per message, a fully
 * hand-written byte array). Kept in one helper file so the parse tests and the
 * ServerKeyExchange verification tests drive the SAME vectors.
 */

import { TLS12_ECDHE_GROUP_CODES, type Tls12EcdheGroup } from "../../src/tls12/key-agreement.js";

/** Concatenate byte chunks (test scaffolding — no src import needed for this). */
export function concat(...chunks: readonly Uint8Array[]): Uint8Array {
    const total = chunks.reduce((sum, c) => sum + c.length, 0);
    const out = new Uint8Array(total);
    let o = 0;
    for (const chunk of chunks) {
        out.set(chunk, o);
        o += chunk.length;
    }
    return out;
}

/** A deterministic pseudo-random byte pattern (i in 0..length-1 mod 251 + i). */
export function pattern(length: number, start: number): Uint8Array {
    const out = new Uint8Array(length);
    for (let i = 0; i < length; i++) {
        out[i] = (start + i) % 251;
    }
    return out;
}

/** The two 32-byte hello randoms used by every signature vector (fixed, so the expected signed data is fixed). */
export const CLIENT_RANDOM = pattern(32, 0x10);
export const SERVER_RANDOM = pattern(32, 0x50);

/** u16 big-endian (test scaffolding). */
export function u16(value: number): Uint8Array {
    return new Uint8Array([(value >> 8) & 0xff, value & 0xff]);
}

/** u24 big-endian (test scaffolding). */
export function u24(value: number): Uint8Array {
    return new Uint8Array([(value >> 16) & 0xff, (value >> 8) & 0xff, value & 0xff]);
}

/**
 * A deterministic fake public key for `group` with the correct ENCODING shape
 * (32 raw bytes for x25519; 0x04-prefixed uncompressed point of 65/97 bytes
 * for P-256/P-384). Parse-shape-valid but NOT a real curve point — the parser
 * deliberately does no on-curve math (see messages.ts), and the signature
 * verification only hashes the bytes.
 */
export function fakePoint(group: Tls12EcdheGroup): Uint8Array {
    switch (group) {
        case "x25519":
            return pattern(32, 0xa5);
        case "secp256r1":
            return concat(new Uint8Array([0x04]), pattern(64, 0xc0));
        case "secp384r1":
            return concat(new Uint8Array([0x04]), pattern(96, 0xe0));
        default:
            throw new Error(`no fake point shape for group ${String(group)}`);
    }
}

/** The group wire code for a supported TLS 1.2 ECDHE group (re-exported for the tests). */
export function groupWire(group: Tls12EcdheGroup): number {
    return TLS12_ECDHE_GROUP_CODES[group];
}

/**
 * Build a full ServerKeyExchange handshake message (header + body):
 * curve_type(1)=3 || named_curve(2) || point_len(1) || point ||
 * scheme(2) || sig_len(2) || signature.
 */
export function buildServerKeyExchangeMessage(group: Tls12EcdheGroup, point: Uint8Array, schemeWire: number, signature: Uint8Array): Uint8Array {
    const body = concat(
        new Uint8Array([3, (TLS12_ECDHE_GROUP_CODES[group] >> 8) & 0xff, TLS12_ECDHE_GROUP_CODES[group] & 0xff]),
        u8(point.length),
        point,
        u16(schemeWire),
        u16(signature.length),
        signature,
    );
    // Handshake header: type 12 (server_key_exchange) + uint24 body length.
    return concat(new Uint8Array([12]), u24(body.length), body);
}

/** One byte (test scaffolding). */
export function u8(value: number): Uint8Array {
    return new Uint8Array([value]);
}

/**
 * Build a CertificateRequest body: certificate_types<1..2^8-1> ||
 * supported_signature_algorithms<2..2^16-2> || certificate_authorities<0..2^16-1>.
 */
export function buildCertificateRequestBody(certificateTypes: readonly number[], schemeWires: readonly number[], authorities: readonly Uint8Array[]): Uint8Array {
    const types = concat(u8(certificateTypes.length), Uint8Array.from(certificateTypes));
    // The supported_signature_algorithms vector length counts BYTES (2 per
    // scheme), per RFC 5246 §7.4.4.
    const schemes = concat(u16(schemeWires.length * 2), ...schemeWires.map((w) => u16(w)));
    const authorityBlobs = authorities.map((dn) => concat(u16(dn.length), dn));
    const authoritiesBytes = concat(...authorityBlobs);
    return concat(types, schemes, u16(authoritiesBytes.length), authoritiesBytes);
}
