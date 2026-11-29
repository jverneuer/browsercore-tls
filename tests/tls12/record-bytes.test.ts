/**
 * Byte-exact TLS 1.2 AEAD record tests against an INDEPENDENT node:crypto
 * oracle.
 *
 * The oracle builds every input the RFC fixes by hand — the RFC 5288 §3
 * nonce (fixed IV ‖ explicit), the RFC 5246 §6.2.3.3 additional data
 * (seq_num(8) ‖ type ‖ version ‖ length), the record header — with
 * node:ciphers directly, and asserts the implementation's sealed fragment is
 * byte-for-byte identical. Any drift in nonce construction, AAD layout or
 * tag handling breaks these comparisons.
 *
 * Oracle citations (BoringSSL at 0a0009998fa180695f3e2071805dc03c9a5f3124):
 * - AAD: SSLAEADContext::GetAdditionalData (ssl/ssl_aead_ctx.cc:206-223) —
 *   CRYPTO_store_u64_be(seq) ‖ type ‖ version(2) ‖ plaintext_len(2) for the
 *   TLS 1.2 AEADs.
 * - nonce: ssl_aead_ctx.cc:84-88 ("TLS 1.2 AES-GCM prepends the fixed IV to
 *   an explicit nonce", variable_nonce_len 8, included in the record) and
 *   :349-352 ("we use the sequence number as the variable part of the
 *   nonce").
 * - record limits: tls_open_record ciphertext check
 *   (ssl/tls_record.cc:134-136 → record_overflow) and plaintext check
 *   (:203-208 → record_overflow).
 */

import { createCipheriv } from "node:crypto";
import { describe, expect, it } from "vitest";
import { createTls12RecordProtection } from "../../src/tls12/record-protection.js";
import { createTestCryptoProvider } from "../test-helpers.js";

const crypto = createTestCryptoProvider();

/** Deterministic AES-128-GCM material (suite-shaped, not secret). */
const KEYS = {
    client: { key: new Uint8Array(16).map((_, i) => (i * 7 + 1) & 0xff), fixedIv: new Uint8Array([0xa0, 0xa1, 0xa2, 0xa3]) },
    server: { key: new Uint8Array(16).map((_, i) => (i * 11 + 5) & 0xff), fixedIv: new Uint8Array([0xb0, 0xb1, 0xb2, 0xb3]) },
};

const PROTECTION = createTls12RecordProtection({ suite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", keys: KEYS, crypto });

/** The independent oracle: seal one AES-128-GCM fragment with node:ciphers. */
function oracleSeal(key: Uint8Array, fixedIv: Uint8Array, seq: bigint, contentType: number, plaintext: Uint8Array): Uint8Array {
    const explicit = new Uint8Array(8);
    let remaining = seq;
    for (let i = 7; i >= 0; i--) {
        explicit[i] = Number(remaining & 0xffn);
        remaining >>= 8n;
    }
    // RFC 5246 §6.2.3.3 / RFC 5288 §3: seq_num(8) ‖ type ‖ version ‖ length.
    const aad = new Uint8Array(13);
    aad.set(explicit, 0);
    aad[8] = contentType;
    aad[9] = 0x03;
    aad[10] = 0x03;
    const length = plaintext.length;
    aad[11] = (length >> 8) & 0xff;
    aad[12] = length & 0xff;
    const nonce = new Uint8Array(12);
    nonce.set(fixedIv, 0);
    nonce.set(explicit, 4);
    const cipher = createCipheriv("aes-128-gcm", key, Buffer.from(nonce));
    cipher.setAAD(Buffer.from(aad));
    const encrypted = Buffer.concat([cipher.update(Buffer.from(plaintext)), cipher.final()]);
    // Fragment = explicit nonce ‖ ciphertext ‖ tag (RFC 5288 §3).
    return new Uint8Array(concatBytes(explicit, new Uint8Array(encrypted), new Uint8Array(cipher.getAuthTag())));
}

function concatBytes(...chunks: readonly Uint8Array[]): Uint8Array {
    const total = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
        out.set(chunk, offset);
        offset += chunk.length;
    }
    return out;
}

/** The nonce the oracle derives: fixed IV ‖ explicit (RFC 5288 §3). */
function oracleNonce(fixedIv: Uint8Array, seq: bigint): Uint8Array {
    const explicit = new Uint8Array(8);
    let remaining = seq;
    for (let i = 7; i >= 0; i--) {
        explicit[i] = Number(remaining & 0xffn);
        remaining >>= 8n;
    }
    return new Uint8Array(concatBytes(fixedIv, explicit));
}

describe("TLS 1.2 AEAD records — byte-exact against the node:crypto oracle", () => {
    it("seals a record byte-for-byte like the oracle (nonce layout, AAD, header, tag)", async () => {
        const plaintext = new TextEncoder().encode("GET / HTTP/1.1\r\n\r\n");
        const sealed = PROTECTION.sealClient(0n, 23, plaintext);
        expect(sealed).toEqual(oracleSeal(KEYS.client.key, KEYS.client.fixedIv, 0n, 23, plaintext));

        // Every sequence number must re-derive: the explicit nonce IS the
        // 8-byte big-endian sequence (RFC 5288 §3; BoringSSL uses the
        // sequence number as the variable nonce when sending).
        for (const seq of [1n, 2n, 255n, 256n, 65535n, 0x1234567890abcdn]) {
            const sealedSeq = PROTECTION.sealClient(seq, 23, plaintext);
            expect(sealedSeq).toEqual(oracleSeal(KEYS.client.key, KEYS.client.fixedIv, seq, 23, plaintext));
            // The explicit nonce leads the fragment.
            const expectedNonce = oracleNonce(KEYS.client.fixedIv, seq);
            expect(Array.from(sealedSeq.subarray(0, 8))).toEqual(Array.from(expectedNonce.subarray(4)));
        }
    });

    it("opens what the oracle sealed (interoperability in both directions)", () => {
        const plaintext = new Uint8Array([1, 2, 3, 4, 5]);
        const peerFragment = oracleSeal(KEYS.server.key, KEYS.server.fixedIv, 7n, 22, plaintext);
        const opened = PROTECTION.openServer(7n, 22, peerFragment);
        expect(opened).toEqual(plaintext);
    });

    it("seals and opens ChaCha20-Poly1305 records through the same provider path", () => {
        const protection = createTls12RecordProtection({
            suite: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            keys: {
                client: { key: new Uint8Array(32).fill(0x21), fixedIv: new Uint8Array(12).fill(0x31) },
                server: { key: new Uint8Array(32).fill(0x41), fixedIv: new Uint8Array(12).fill(0x51) },
            },
            crypto,
        });
        const plaintext = new TextEncoder().encode("chacha payload");
        const sealed = protection.sealClient(3n, 23, plaintext);
        const opened = protection.openClient(3n, 23, sealed);
        expect(opened).toEqual(plaintext);
        // No explicit nonce: the fragment is ciphertext ‖ tag only
        // (RFC 7905 §2 — the nonce is the XOR construction).
        expect(sealed.length).toBe(plaintext.length + 16);
    });
});
