/**
 * Tests for the TLS 1.2 cipher-suite table (src/tls12/suites.ts).
 *
 * The expected parameters below are hard-coded from the RFCs (RFC 5289 §5 for
 * the AES-GCM suite codes, RFC 5288 §3 for the 4-octet AES-GCM fixed IV,
 * RFC 7905 §3 for the ChaCha20-Poly1305 suite codes and its 12-byte fixed IV
 * / 256-bit key, RFC 4492 §6 for the CBC suite codes, RFC 5246 §5 for
 * the PRF hashes, Appendix C for the HMAC-SHA1 key and MAC lengths and
 * §6.2.3.2 for the 16-byte CBC record IV) — independently of the implementation's table — so any wrong
 * entry fails. The suite codes are additionally cross-checked against the
 * package's IANA registry (src/iana/cipher-suites.ts) so the two tables cannot
 * drift.
 */

import { describe, expect, it } from "vitest";
import { lookupTls12CipherSuite, TLS12_SUPPORTED_CIPHER_SUITES } from "../../src/tls12/suites.js";
import { Tls12UnsupportedSuiteError } from "../../src/errors.js";
import { CIPHER_SUITE_CODES } from "../../src/iana/cipher-suites.js";

describe("supported TLS 1.2 suite table", () => {
    it("contains exactly the twelve supported suites (eight AEAD + four CBC)", () => {
        expect(TLS12_SUPPORTED_CIPHER_SUITES.map((s) => s.name).sort()).toEqual(
            [
                "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
                "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
                "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
                "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
                "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
                "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
                "TLS_RSA_WITH_AES_128_GCM_SHA256",
                "TLS_RSA_WITH_AES_256_GCM_SHA384",
                "TLS_RSA_WITH_AES_128_CBC_SHA",
                "TLS_RSA_WITH_AES_256_CBC_SHA",
            ].sort(),
        );
        expect(TLS12_SUPPORTED_CIPHER_SUITES.filter((s) => s.kind === "AEAD")).toHaveLength(8);
        expect(TLS12_SUPPORTED_CIPHER_SUITES.filter((s) => s.kind === "CBC")).toHaveLength(4);
    });

    it.each([
        [0xc02b, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "SHA-256", 16, 4, "AES-128-GCM", "EC", "ECDHE"],
        [0xc02f, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "SHA-256", 16, 4, "AES-128-GCM", "RSA", "ECDHE"],
        [0xc02c, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "SHA-384", 32, 4, "AES-256-GCM", "EC", "ECDHE"],
        [0xc030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "SHA-384", 32, 4, "AES-256-GCM", "RSA", "ECDHE"],
        [0xcca9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "SHA-256", 32, 12, "CHACHA20-POLY1305", "EC", "ECDHE"],
        [0xcca8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "SHA-256", 32, 12, "CHACHA20-POLY1305", "RSA", "ECDHE"],
        [0x009c, "TLS_RSA_WITH_AES_128_GCM_SHA256", "SHA-256", 16, 4, "AES-128-GCM", "RSA", "RSA"],
        [0x009d, "TLS_RSA_WITH_AES_256_GCM_SHA384", "SHA-384", 32, 4, "AES-256-GCM", "RSA", "RSA"],
    ] as const)("AEAD entry 0x%s has the RFC-mandated parameters", (code, name, prfHash, keyLength, fixedIvLength, aead, certType, keyExchange) => {
        const suite = lookupTls12CipherSuite(code);
        if (suite.kind !== "AEAD") {
            throw new Error(`0x${code} is not an AEAD table row`);
        }
        expect(suite.name).toBe(name);
        expect(suite.prfHash).toBe(prfHash);
        expect(suite.keyLength).toBe(keyLength);
        expect(suite.fixedIvLength).toBe(fixedIvLength);
        expect(suite.aeadAlgorithm).toBe(aead);
        expect(suite.certificateKeyType).toBe(certType);
        expect(suite.keyExchange).toBe(keyExchange);
    });

    it.each([
        [0xc013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "AES-128-CBC", 16, "ECDHE"],
        [0xc014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "AES-256-CBC", 32, "ECDHE"],
        [0x002f, "TLS_RSA_WITH_AES_128_CBC_SHA", "AES-128-CBC", 16, "RSA"],
        [0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA", "AES-256-CBC", 32, "RSA"],
    ] as const)("CBC entry 0x%s has the RFC-mandated parameters", (code, name, cipher, keyLength, keyExchange) => {
        const suite = lookupTls12CipherSuite(code);
        if (suite.kind !== "CBC") {
            throw new Error(`0x${code} is not a CBC table row`);
        }
        expect(suite.name).toBe(name);
        expect(suite.prfHash).toBe("SHA-256");
        expect(suite.cipher).toBe(cipher);
        expect(suite.macAlgorithm).toBe("HMAC-SHA1");
        expect(suite.macKeyLength).toBe(20);
        expect(suite.keyLength).toBe(keyLength);
        expect(suite.ivLength).toBe(16);
        expect(suite.certificateKeyType).toBe("RSA");
        expect(suite.keyExchange).toBe(keyExchange);
    });

    it("every table code agrees with the package IANA registry (no drift)", () => {
        for (const suite of TLS12_SUPPORTED_CIPHER_SUITES) {
            expect(CIPHER_SUITE_CODES[suite.name]).toBe(suite.code);
        }
    });
});

describe("unsupported TLS 1.2 suite lookup", () => {
    it.each([
        [0xc027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 (out of scope CBC suite)"],
        [0xc028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384 (out of scope CBC suite)"],
        [0x003c, "TLS_RSA_WITH_AES_128_CBC_SHA256 (out of scope static-RSA CBC suite)"],
        [0x1301, "TLS_AES_128_GCM_SHA256 (a TLS 1.3 code, not a TLS 1.2 suite)"],
        // Neighbours of the supported codes: adjacent unassigned codes must
        // not be accepted by accident, and the two adjacent RFC 7905 §3
        // suites (DHE_RSA and PSK ChaCha20-Poly1305) are real IANA
        // assignments that are nevertheless out of scope for this programme.
        [0xc02a, "unassigned, adjacent to 0xc02b"],
        [0xc02d, "unassigned, adjacent to 0xc02c/0xc02e"],
        [0xc02e, "unassigned, adjacent to 0xc02f"],
        [0xccaa, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256 (real suite, out of scope)"],
        [0xccab, "TLS_PSK_WITH_CHACHA20_POLY1305_SHA256 (real suite, out of scope)"],
    ])("rejects 0x%s (%s) with Tls12UnsupportedSuiteError", (code) => {
        expect(() => lookupTls12CipherSuite(code)).toThrow(Tls12UnsupportedSuiteError);
    });

    it("the typed error carries the code and a zero-padded message", () => {
        try {
            lookupTls12CipherSuite(0xc027);
            expect.unreachable("must throw");
        } catch (e) {
            expect(e).toBeInstanceOf(Tls12UnsupportedSuiteError);
            const err = e as Tls12UnsupportedSuiteError;
            expect(err.kind).toBe("Tls12UnsupportedSuiteError");
            expect(err.code).toBe(0xc027);
            expect(err.message).toContain("0xc027");
        }
    });
});
