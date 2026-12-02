/**
 * The ECH GREASE payload-length rule (encodeEchGrease).
 *
 * BoringSSL `setup_ech_grease` (ssl/encrypted_client_hello.cc:770-771):
 *
 *     const size_t payload_len =
 *         32 * random_size(128 / 32, 224 / 32) + aead_overhead(aead);
 *
 * `random_size(4, 7)` is uniform over {4,5,6,7} (":729-735") and
 * `aead_overhead` is 16 for AES-128-GCM and ChaCha20-Poly1305 (":719-727"), so
 * the payload length is one of {144,176,208,240}. The real Chrome 158 capture
 * shows exactly those four (9/11/6/13 of 39 connections). The rule applies to
 * EVERY profile that sends ECH GREASE — there is no per-profile switch.
 */

import { describe, expect, it } from "vitest";
import { buildClientHello } from "../src/handshake/client-hello.js";
import { ExtensionType } from "../src/extensions/extensions.js";
import { TLS_1_3 } from "../src/types.js";
import type { ClientHelloConfig } from "../src/types.js";
import { createTestCryptoProvider } from "./test-helpers.js";

const provider = createTestCryptoProvider();

const LENGTHS = [144, 176, 208, 240] as const;

const KEY_PAIR = { algorithm: "x25519" as const, privateKey: new Uint8Array(32), publicKey: new Uint8Array(32) };

function configWith(overrides: Partial<ClientHelloConfig> = {}): ClientHelloConfig {
    return {
        cipherSuites: ["TLS_AES_128_GCM_SHA256"],
        extensionOrder: [ExtensionType.ENCRYPTED_CLIENT_HELLO, ExtensionType.KEY_SHARE],
        keyShareGroups: ["x25519"],
        signatureAlgorithms: ["ecdsa_secp256r1_sha256"],
        supportedVersions: [TLS_1_3],
        serverName: "example.com",
        grease: false,
        ...overrides,
    };
}

/** Parse the ECH GREASE body from a built ClientHello. */
function parseEchBody(hello: Uint8Array): Uint8Array {
    let o = 4 + 2 + 32;
    o += 1 + hello[o]!;
    o += 2 + ((hello[o]! << 8) | hello[o + 1]!);
    o += 1 + hello[o]!;
    const extLen = (hello[o]! << 8) | hello[o + 1]!;
    o += 2;
    const end = o + extLen;
    while (o < end) {
        const type = (hello[o]! << 8) | hello[o + 1]!;
        const len = (hello[o + 2]! << 8) | hello[o + 3]!;
        if (type === ExtensionType.ENCRYPTED_CLIENT_HELLO) {
            return hello.subarray(o + 4, o + 4 + len);
        }
        o += 4 + len;
    }
    throw new Error("ECH extension not found");
}

/** The declared payload length (bytes 40-41) and the actual payload length. */
function payloadLengths(body: Uint8Array): { declared: number; actual: number } {
    return { declared: (body[40]! << 8) | body[41]!, actual: body.length - 42 };
}

/** Seeded random: draw i returns i/total (so the ECH index is deterministic). */
function seededRandom(total: number): () => number {
    let i = 0;
    return () => {
        const value = i < total ? i / total : 0;
        i++;
        return value;
    };
}

describe("ECH GREASE payload length is drawn from {144,176,208,240}", () => {
    it("with a seeded random source the length is one of the four, and each occurs over 400 draws", () => {
        const counts = new Map<number, number>();
        // ONE shared source across all 400 builds: draw i returns i/400, so the
        // ECH index (the first random() consumer with grease off) is
        // floor(i/100) and each of the four lengths occurs 100 times.
        const random = seededRandom(400);
        for (let draw = 0; draw < 400; draw++) {
            const hello = buildClientHello(configWith(), [KEY_PAIR], random, provider);
            const body = parseEchBody(hello);
            const { declared, actual } = payloadLengths(body);
            expect(LENGTHS).toContain(declared);
            expect(actual).toBe(declared);
            counts.set(declared, (counts.get(declared) ?? 0) + 1);
        }
        expect([...counts.keys()].sort((a, b) => a - b)).toEqual([...LENGTHS]);
        for (const length of LENGTHS) {
            expect(counts.get(length)).toBe(100);
        }
    });

    it("keeps the body shape: 00 00 01 00 01 | 00 20 | 32B enc | len | payload", () => {
        const hello = buildClientHello(configWith(), [KEY_PAIR], () => 0.0, provider);
        const body = parseEchBody(hello);
        expect(Array.from(body.subarray(0, 5))).toEqual([0x00, 0x00, 0x01, 0x00, 0x01]);
        expect(body.length).toBeGreaterThan(42);
        const encLength = (body[6]! << 8) | body[7]!;
        expect(encLength).toBe(32);
        // enc is 32 bytes at offset 8; the length prefix follows at offset 40.
        const { declared, actual } = payloadLengths(body);
        expect(declared).toBe(actual);
        expect(body.length).toBe(42 + declared);
    });

    it("draws a fresh length per connection (the four indices map to the four lengths)", () => {
        let draw = 0;
        const random = () => (draw++ * 0.25) % 1;
        const lengths = [0, 1, 2, 3].map(() =>
            payloadLengths(parseEchBody(buildClientHello(configWith(), [KEY_PAIR], random, provider))).declared,
        );
        expect(lengths).toEqual([144, 176, 208, 240]);
    });

    it("still draws from the four values when grease is on (extra GREASE draws precede it)", () => {
        // grease on: five GREASE draws happen first, then the ECH draw. A
        // sequenced source still lands the ECH index in 0..3.
        const hello = buildClientHello(configWith({ grease: true }), [KEY_PAIR], seededRandom(400), provider);
        expect(LENGTHS).toContain(payloadLengths(parseEchBody(hello)).declared);
    });
});
