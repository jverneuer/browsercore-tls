/**
 * Tests for the TLS 1.2 message serializers (src/tls12/messages.ts) against
 * hand-written expected byte arrays, plus a round-trip of the ClientKeyExchange
 * through a TEST-SIDE parser (independent of src code) so the framing is
 * verified in both directions.
 */

import { describe, expect, it } from "vitest";
import { buildClientKeyExchangeMessage, buildEmptyCertificateMessage, buildRsaClientKeyExchangeMessage, buildTls12FinishedMessage, parseServerHelloDone } from "../../src/tls12/messages.js";
import { TlsHandshakeError } from "../../src/errors.js";
import { TLS12_VERIFY_DATA_LENGTH } from "../../src/tls12/key-derivation.js";
import { pattern } from "./tls12-vectors.js";

describe("buildEmptyCertificateMessage", () => {
    it("emits the exact 7-byte message: type 11, length 3, body 00 00 00", () => {
        // Hand-written oracle: BoringSSL ssl_send_tls12_certificate with no
        // credential writes the u24 list length 0 and no entries.
        const expected = new Uint8Array([11, 0, 0, 3, 0, 0, 0]);
        expect(Array.from(buildEmptyCertificateMessage())).toEqual(Array.from(expected));
    });
});

describe("buildTls12FinishedMessage", () => {
    it("emits the exact bytes: type 20, uint24 length 12, then verify_data", () => {
        const verifyData = pattern(TLS12_VERIFY_DATA_LENGTH, 0xd0);
        const expected = new Uint8Array([20, 0, 0, TLS12_VERIFY_DATA_LENGTH, ...Array.from(verifyData)]);
        expect(Array.from(buildTls12FinishedMessage(verifyData))).toEqual(Array.from(expected));
    });

    it("rejects an 11-byte verify_data", () => {
        const error = buildFinishedOrThrow(pattern(11, 0xd0));
        expect(error).toBeInstanceOf(TlsHandshakeError);
        expect((error as TlsHandshakeError).phase).toBe("finished");
    });

    it("rejects a 13-byte verify_data", () => {
        expect(buildFinishedOrThrow(pattern(13, 0xd0))).toBeInstanceOf(TlsHandshakeError);
    });
});

/** Run the builder and return the thrown value (or undefined). */
function buildFinishedOrThrow(verifyData: Uint8Array): unknown {
    try {
        buildTls12FinishedMessage(verifyData);
        return undefined;
    } catch (error) {
        return error;
    }
}

describe("buildClientKeyExchangeMessage", () => {
    it("emits the exact bytes: type 16, uint24 body length 1+N, u8 N, then the key", () => {
        const point = pattern(65, 0xc0);
        const expected = new Uint8Array([16, 0, 0, 66, 65, ...Array.from(point)]);
        expect(Array.from(buildClientKeyExchangeMessage(point))).toEqual(Array.from(expected));
    });

    it("round-trips a P-256 point through a TEST-SIDE parser", () => {
        const point = pattern(65, 0xc0);
        const message = buildClientKeyExchangeMessage(point);
        // Test-side parser (independent of src): RFC 4492 §5.7 — handshake
        // header type(1) + uint24 length, then public_key<1..2^8-1>.
        const headerType = message[0];
        const len1 = message[1];
        const len2 = message[2];
        const len3 = message[3];
        const keyLength = message[4];
        expect(headerType).toBe(16);
        expect(len1).toBe(0);
        expect(len2).toBe(0);
        expect(len3).toBe(1 + point.length);
        expect(keyLength).toBe(point.length);
        expect(message.subarray(5)).toEqual(point);
        expect(message.length).toBe(4 + 1 + point.length);
    });

    it("round-trips a 32-byte x25519 key through a TEST-SIDE parser", () => {
        const point = pattern(32, 0xa5);
        const message = buildClientKeyExchangeMessage(point);
        const keyLength = message[4];
        expect(keyLength).toBe(32);
        expect(message.subarray(5)).toEqual(point);
        expect(message.length).toBe(4 + 1 + 32);
    });

    it("rejects an empty public key (RFC 4492 public_key<1..2^8-1>)", () => {
        const error = buildClientKeyExchangeOrThrow(new Uint8Array(0));
        expect(error).toBeInstanceOf(TlsHandshakeError);
        expect((error as TlsHandshakeError).phase).toBe("client_key_exchange");
    });

    it("rejects a 256-byte public key (the u8 length cannot express it)", () => {
        expect(buildClientKeyExchangeOrThrow(pattern(256, 0x33))).toBeInstanceOf(TlsHandshakeError);
    });
});

/** Run the builder and return the thrown value (or undefined). */
function buildClientKeyExchangeOrThrow(point: Uint8Array): unknown {
    try {
        buildClientKeyExchangeMessage(point);
        return undefined;
    } catch (error) {
        return error;
    }
}

describe("buildRsaClientKeyExchangeMessage", () => {
    it("emits the exact bytes: type 16, uint24 body length 2+N, uint16 N, ciphertext", () => {
        const ciphertext = pattern(256, 0x5a); // a 2048-bit RSA ciphertext
        const expected = new Uint8Array([16, 0, 1, 2, 1, 0, ...Array.from(ciphertext)]);
        expect(Array.from(buildRsaClientKeyExchangeMessage(ciphertext))).toEqual(Array.from(expected));
    });

    it("round-trips through a TEST-SIDE parser: u16 length prefixes the ciphertext", () => {
        const ciphertext = pattern(256, 0x3c);
        const message = buildRsaClientKeyExchangeMessage(ciphertext);
        expect(message[0]).toBe(16);
        const bodyLength = ((message[1] ?? 0) << 16) | ((message[2] ?? 0) << 8) | (message[3] ?? 0);
        const length = ((message[4] ?? 0) << 8) | (message[5] ?? 0);
        expect(bodyLength).toBe(2 + ciphertext.length);
        expect(length).toBe(ciphertext.length);
        expect(message.subarray(6)).toEqual(ciphertext);
        expect(message.length).toBe(4 + 2 + ciphertext.length);
    });

    it("rejects an empty ciphertext (RFC 5246 §7.4.7.1 EncryptedPreMasterSecret)", () => {
        const error = buildRsaClientKeyExchangeOrThrow(new Uint8Array(0));
        expect(error).toBeInstanceOf(TlsHandshakeError);
        expect((error as TlsHandshakeError).phase).toBe("client_key_exchange");
        expect((error as TlsHandshakeError).message).toContain("1..65535");
    });

    it("rejects a 65536-byte ciphertext (the uint16 length cannot express it)", () => {
        const error = buildRsaClientKeyExchangeOrThrow(pattern(65_536, 0x77));
        expect(error).toBeInstanceOf(TlsHandshakeError);
        expect((error as TlsHandshakeError).phase).toBe("client_key_exchange");
    });

    it("accepts exactly 65535 bytes (the uint16 boundary)", () => {
        const message = buildRsaClientKeyExchangeMessage(pattern(65_535, 0x11));
        expect(message.length).toBe(4 + 2 + 65_535);
    });
});

/** Run the RSA builder and return the thrown value (or undefined). */
function buildRsaClientKeyExchangeOrThrow(ciphertext: Uint8Array): unknown {
    try {
        buildRsaClientKeyExchangeMessage(ciphertext);
        return undefined;
    } catch (error) {
        return error;
    }
}

// The ServerHelloDone parser counterpart for completeness of the flight
// round-trip: an empty body parses after the serializers built the framing
// shapes above (no serializer exists for a received-only message).
describe("parseServerHelloDone framing companion", () => {
    it("accepts the empty body a conformant server sends", () => {
        expect(() => parseServerHelloDone(new Uint8Array(0))).not.toThrow();
    });
});
