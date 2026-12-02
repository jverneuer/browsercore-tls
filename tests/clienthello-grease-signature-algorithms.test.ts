/**
 * The OPT-IN GREASE value at the head of `signature_algorithms`
 * (ClientHelloConfig.greaseSignatureAlgorithms, cross-repo contract name —
 * `@browsercore/profiles` carries `tls.greaseSignatureAlgorithms`).
 *
 * RFC 8701 §2: "A client MAY select one or more GREASE signature algorithm
 * values and advertise them in the 'signature_algorithms' or
 * 'signature_algorithms_cert' extensions, if sent." BoringSSL does it whenever
 * its single `grease_enabled` is set (ssl/extensions.cc
 * `ext_sigalgs_add_clienthello`, "Add a fake signature algorithm. See RFC
 * 8701."); this package exposes it per profile so existing profiles keep their
 * exact ClientHello.
 *
 * The real Chrome 158 capture draws the signature-algorithms GREASE
 * INDEPENDENTLY of the other slots: across 39 connections it equals the cipher
 * slot 5 times, the leading-extension slot 3 times, the shared group slot once,
 * and no other slot 30 times — the random rate (6 slots × 1/16 ≈ 0.375 per
 * connection, 9 observed of 39). The tests pin that the value comes from its own
 * draw.
 */

import { describe, expect, it } from "vitest";
import { buildClientHello, GREASE_VALUES, isGreaseValue } from "../src/handshake/client-hello.js";
import { ExtensionType } from "../src/extensions/extensions.js";
import { TLS_1_3 } from "../src/types.js";
import type { ClientHelloConfig, SignatureScheme } from "../src/types.js";
import { createTestCryptoProvider } from "./test-helpers.js";

const provider = createTestCryptoProvider();

/** The chrome-140 profile's exact signature_algorithms list. */
const CHROME140_SIGNATURE_ALGORITHMS: readonly SignatureScheme[] = [
    "ecdsa_secp256r1_sha256",
    "rsa_pss_rsae_sha256",
    "rsa_pkcs1_sha256",
    "ecdsa_secp384r1_sha384",
    "rsa_pss_rsae_sha384",
    "rsa_pkcs1_sha384",
    "rsa_pss_rsae_sha512",
    "rsa_pkcs1_sha512",
];

/** The exact on-wire body for that list (2-byte list length 0x0010 + 8 codes). */
const CHROME140_SIGNATURE_ALGORITHMS_BODY = [
    0x00, 0x10,
    0x04, 0x03, 0x08, 0x04, 0x04, 0x01,
    0x05, 0x03, 0x08, 0x05, 0x05, 0x01,
    0x08, 0x06, 0x06, 0x01,
];

const KEY_PAIR = { algorithm: "x25519" as const, privateKey: new Uint8Array(32), publicKey: new Uint8Array(32) };

function configWith(overrides: Partial<ClientHelloConfig> = {}): ClientHelloConfig {
    return {
        cipherSuites: ["TLS_AES_128_GCM_SHA256"],
        extensionOrder: [ExtensionType.SIGNATURE_ALGORITHMS, ExtensionType.KEY_SHARE],
        keyShareGroups: ["x25519"],
        signatureAlgorithms: [...CHROME140_SIGNATURE_ALGORITHMS],
        supportedVersions: [TLS_1_3],
        serverName: "example.com",
        grease: false,
        ...overrides,
    };
}

/** Parse the signature_algorithms body (the 2-byte list length + codes). */
function parseSignatureAlgorithms(hello: Uint8Array): number[] {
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
        if (type === ExtensionType.SIGNATURE_ALGORITHMS) {
            const body = hello.subarray(o + 4, o + 4 + len);
            const listLen = (body[0]! << 8) | body[1]!;
            const codes: number[] = [];
            for (let i = 0; i < listLen; i += 2) {
                codes.push((body[2 + i]! << 8) | body[2 + i + 1]!);
            }
            return codes;
        }
        o += 4 + len;
    }
    throw new Error("signature_algorithms extension not found");
}

/** Deterministic sequenced random: draw i returns i/16 (GREASE index i). */
function sequencedRandom(draws: number): () => number {
    let i = 0;
    return () => {
        const value = i < draws ? i / 16 : 0;
        i++;
        return value;
    };
}

describe("greaseSignatureAlgorithms: off (default) keeps today's exact bytes", () => {
    it("emits the chrome-140 list with NO GREASE value and the exact body", () => {
        const hello = buildClientHello(configWith(), [KEY_PAIR], () => 0, provider);
        expect(Array.from(parseSignatureAlgorithms(hello))).toEqual([
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ]);
        // Byte-for-byte pin of the extension body.
        const body = signatureAlgorithmsBody(hello);
        expect(Array.from(body)).toEqual(CHROME140_SIGNATURE_ALGORITHMS_BODY);
        expect(body.length).toBe(18);
    });

    it("does not draw a sixth GREASE value even when grease is on", () => {
        // With grease on but the switch off, the five standard slots draw
        // 0x0a0a..0x4a6a? — the point is the sigalg list stays GREASE-free.
        const hello = buildClientHello(configWith({ grease: true }), [KEY_PAIR], () => 0.5, provider);
        expect(Array.from(parseSignatureAlgorithms(hello))).toEqual([
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ]);
    });
});

describe("greaseSignatureAlgorithms: on", () => {
    it("prepends a GREASE value and leaves the remaining entries unchanged", () => {
        const hello = buildClientHello(configWith({ greaseSignatureAlgorithms: true }), [KEY_PAIR], () => 0.0, provider);
        const codes = parseSignatureAlgorithms(hello);
        expect(codes).toHaveLength(9);
        expect(isGreaseValue(codes[0]!)).toBe(true);
        expect(GREASE_VALUES).toContain(codes[0]!);
        expect(codes.slice(1)).toEqual([0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]);
        // list length grew by exactly 2 bytes (one scheme).
        expect(signatureAlgorithmsBody(hello).length).toBe(20);
    });

    it("draws the value from its OWN slot (independent of the other GREASE slots)", () => {
        // Draw order: cipher, leading ext, key_share group, supported_versions,
        // trailing ext, THEN signature_algorithms. Feeding i/16 puts sentinel i
        // in draw i, so the sigalg slot is 0x5a5a while the cipher slot is
        // 0x0a0a — a coincidence would require the same index.
        const hello = buildClientHello(
            configWith({ grease: true, greaseSignatureAlgorithms: true }),
            [KEY_PAIR],
            sequencedRandom(6),
            provider,
        );
        expect(parseSignatureAlgorithms(hello)[0]).toBe(0x5a5a);
        // The cipher GREASE (first offered suite) is the FIRST draw = 0x0a0a.
        const cipherGrease = cipherSuiteAt(hello, 0);
        expect(cipherGrease).toBe(0x0a0a);
        expect(cipherGrease).not.toBe(parseSignatureAlgorithms(hello)[0]);
    });

    it("works even when grease is false (the flag is its own switch)", () => {
        const hello = buildClientHello(configWith({ grease: false, greaseSignatureAlgorithms: true }), [KEY_PAIR], () => 0.0, provider);
        const codes = parseSignatureAlgorithms(hello);
        expect(codes).toHaveLength(9);
        expect(isGreaseValue(codes[0]!)).toBe(true);
        expect(codes.slice(1)).toEqual([0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]);
    });
});

/** Read the raw signature_algorithms extension body (length prefix included). */
function signatureAlgorithmsBody(hello: Uint8Array): Uint8Array {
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
        if (type === ExtensionType.SIGNATURE_ALGORITHMS) {
            return hello.subarray(o + 4, o + 4 + len);
        }
        o += 4 + len;
    }
    throw new Error("signature_algorithms extension not found");
}

/** Read the i-th offered cipher suite wire value. */
function cipherSuiteAt(hello: Uint8Array, index: number): number {
    let o = 4 + 2 + 32;
    o += 1 + hello[o]!;
    o += 2 + index * 2;
    return (hello[o]! << 8) | hello[o + 1]!;
}
