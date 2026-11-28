/**
 * Agreement test between the two TLS 1.2 cipher-suite consumers.
 *
 * WHY this file exists: the key-derivation building block (src/tls12/suites.ts
 * + key-derivation.ts) and the record-protection building block
 * (record-protection.ts) were developed independently and each used to carry
 * its own copy of the six-suite list. suites.ts is now THE single table and
 * record-protection derives its vocabulary from it — but record-protection
 * still keeps its own length constants (its private SUITE_PARAMS), so this
 * test pins the consumers together: for EVERY suite in the table, the key and
 * fixed-IV lengths must be exactly what (a) the test-side RFC expectation
 * says, (b) the record-protection factory enforces when validating key
 * material, and (c) the key-block derivation slices out of the PRF output. A
 * one-byte disagreement anywhere fails here instead of corrupting records.
 *
 * The RFC expectation below is stated ONCE (EXPECTED_LENGTHS) from RFC 5288
 * §3 (4-octet AES-GCM fixed IV, 16/32-byte keys per the suite names) and
 * RFC 7905 §2/§3 (12-byte write_iv, 256-bit key) — it is NOT derived from the
 * implementation table, so a wrong table entry cannot pass vacuously.
 */

import { describe, expect, it } from "vitest";
import { TLS12_SUPPORTED_CIPHER_SUITES, type Tls12AeadCipherSuite } from "../../src/tls12/suites.js";
import { isTls12AeadCipherSuite, type Tls12RecordProtection } from "../../src/tls12/record-types.js";
import { createTls12RecordProtection } from "../../src/tls12/record-protection.js";
import { deriveTls12KeyBlock } from "../../src/tls12/key-derivation.js";
import { TlsError } from "../../src/errors.js";
import { createTestCryptoProvider } from "../test-helpers.js";

const provider = createTestCryptoProvider();

/**
 * The single test-side expectation: per-suite AEAD key length and fixed-IV
 * length, hard-coded from the RFCs (see header). The record-protection kind
 * and algorithm are included so the factory's dispatch is also pinned.
 */
const EXPECTED_LENGTHS: Readonly<
    Record<Tls12AeadCipherSuite, { readonly keyLength: number; readonly fixedIvLength: number; readonly kind: "gcm" | "chacha20-poly1305" }>
> = {
    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: { keyLength: 16, fixedIvLength: 4, kind: "gcm" },
    TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: { keyLength: 16, fixedIvLength: 4, kind: "gcm" },
    TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: { keyLength: 32, fixedIvLength: 4, kind: "gcm" },
    TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384: { keyLength: 32, fixedIvLength: 4, kind: "gcm" },
    TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: { keyLength: 32, fixedIvLength: 12, kind: "chacha20-poly1305" },
    TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256: { keyLength: 32, fixedIvLength: 12, kind: "chacha20-poly1305" },
};

/** Deterministic key/IV bytes so failures reproduce (no randomness). */
function patternBytes(length: number, startByte: number): Uint8Array {
    const out = new Uint8Array(length);
    for (let i = 0; i < length; i++) {
        out[i] = (startByte + i) & 0xff;
    }
    return out;
}

/** Build both directions' key material at exactly the given lengths. */
function keyMaterialAt(keyLength: number, fixedIvLength: number): {
    client: { key: Uint8Array; fixedIv: Uint8Array };
    server: { key: Uint8Array; fixedIv: Uint8Array };
} {
    return {
        client: { key: patternBytes(keyLength, 0x10), fixedIv: patternBytes(fixedIvLength, 0x40) },
        server: { key: patternBytes(keyLength, 0x20), fixedIv: patternBytes(fixedIvLength, 0x50) },
    };
}

describe("the suite table is the single source of truth", () => {
    it("the table has exactly the six suites the consumers must agree on", () => {
        expect(TLS12_SUPPORTED_CIPHER_SUITES.length).toBe(6);
        for (const name of Object.keys(EXPECTED_LENGTHS)) {
            expect(TLS12_SUPPORTED_CIPHER_SUITES.some((row) => row.name === name)).toBe(true);
        }
    });

    it.each(TLS12_SUPPORTED_CIPHER_SUITES.map((row) => row.name))(
        "the guard accepts %s because it is a table row",
        (name) => {
            // The union is DERIVED from the table, so this assertion only holds
            // while the guard and the table stay in sync (guard reads the
            // table; the union IS the table's name literals).
            expect(isTls12AeadCipherSuite(name)).toBe(true);
        },
    );

    it("the guard rejects suites outside the table", () => {
        expect(isTls12AeadCipherSuite("TLS_AES_128_GCM_SHA256")).toBe(false);
        expect(isTls12AeadCipherSuite("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA")).toBe(false);
        expect(isTls12AeadCipherSuite("TLS_GREASE_RESERVED_0")).toBe(false);
    });
});

describe("record protection accepts exactly the table's lengths", () => {
    it.each(TLS12_SUPPORTED_CIPHER_SUITES)("$name: factory agrees with the table and the RFC expectation", (suite) => {
        const expected = EXPECTED_LENGTHS[suite.name];
        // The table's own fields must equal the single RFC expectation...
        expect(suite.keyLength).toBe(expected.keyLength);
        expect(suite.fixedIvLength).toBe(expected.fixedIvLength);

        // ...and the record-protection factory must ACCEPT key material built
        // at exactly those lengths (so its internal per-suite lengths match),
        // dispatching to the expected AEAD family.
        const keys = keyMaterialAt(suite.keyLength, suite.fixedIvLength);
        let protection: Tls12RecordProtection;
        try {
            protection = createTls12RecordProtection({ suite: suite.name, keys, crypto: provider });
        } catch (e) {
            throw new Error(`record-protection factory rejected table lengths for ${suite.name}`, { cause: e as Error });
        }
        expect(protection.suite).toBe(suite.name);
        expect(protection.kind).toBe(expected.kind);
        expect(protection.algorithm).toBe(suite.aeadAlgorithm);

        // One byte off in EITHER consumer dimension must fail closed: a key of
        // the wrong length or a fixed IV of the wrong length proves the
        // factory enforces precisely the table's lengths, not merely "long
        // enough" values.
        const shortKey = keyMaterialAt(suite.keyLength - 1, suite.fixedIvLength);
        expect(() => createTls12RecordProtection({ suite: suite.name, keys: shortKey, crypto: provider })).toThrow(TlsError);
        const longKey = keyMaterialAt(suite.keyLength + 1, suite.fixedIvLength);
        expect(() => createTls12RecordProtection({ suite: suite.name, keys: longKey, crypto: provider })).toThrow(TlsError);
        const shortIv = keyMaterialAt(suite.keyLength, suite.fixedIvLength - 1);
        expect(() => createTls12RecordProtection({ suite: suite.name, keys: shortIv, crypto: provider })).toThrow(TlsError);
        const longIv = keyMaterialAt(suite.keyLength, suite.fixedIvLength + 1);
        expect(() => createTls12RecordProtection({ suite: suite.name, keys: longIv, crypto: provider })).toThrow(TlsError);
    });

    it("the smallest suites stay buildable: 16/4 for AES-128 GCM", () => {
        // Guard against an off-by-one in EXPECTED_LENGTHS itself (a length
        // expectation below the real minimum would have made the rows above
        // pass against a shrunk table too).
        expect(EXPECTED_LENGTHS.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256.keyLength).toBe(16);
        expect(EXPECTED_LENGTHS.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256.fixedIvLength).toBe(4);
    });

    it("ChaCha20 suites reject the AES-GCM-sized material (16-byte key, 4-byte IV)", () => {
        // Pins that the factory enforces PER-ROW lengths from the table, not
        // one shared constant: the ChaCha20 rows (32-byte key, 12-byte write
        // IV — RFC 7905 §3) must fail with exactly the AES-128 numbers.
        for (const suite of TLS12_SUPPORTED_CIPHER_SUITES) {
            if (EXPECTED_LENGTHS[suite.name].kind !== "chacha20-poly1305") {
                continue;
            }
            const gcmSized = keyMaterialAt(16, 4);
            expect(() => createTls12RecordProtection({ suite: suite.name, keys: gcmSized, crypto: provider })).toThrow(TlsError);
        }
    });
});

describe("key-block derivation slices exactly the table's lengths", () => {
    it.each(TLS12_SUPPORTED_CIPHER_SUITES)("$name: key-block fields match the table's key and fixed-IV lengths", (suite) => {
        // Deterministic inputs; the derivation itself is RFC-vector-tested in
        // key-derivation.test.ts — here only the SLICE lengths (the consumer
        // agreement) are under test.
        const masterSecret = patternBytes(48, 0x60);
        const serverRandom = patternBytes(32, 0x01);
        const clientRandom = patternBytes(32, 0x02);

        const keyBlock = deriveTls12KeyBlock(masterSecret, serverRandom, clientRandom, suite, provider);

        expect(keyBlock.clientWriteKey.length).toBe(suite.keyLength);
        expect(keyBlock.serverWriteKey.length).toBe(suite.keyLength);
        expect(keyBlock.clientWriteIv.length).toBe(suite.fixedIvLength);
        expect(keyBlock.serverWriteIv.length).toBe(suite.fixedIvLength);
        // AEAD suites use no MAC keys ("Unused values are empty", RFC 5246
        // §6.3) — the two MAC slots must stay empty for every table row.
        expect(keyBlock.clientWriteMacKey.length).toBe(0);
        expect(keyBlock.serverWriteMacKey.length).toBe(0);

        // And the sliced material is exactly what the factory accepts: feed
        // the DERIVED key block (not synthetic lengths) into record
        // protection — the full pipeline must fit together byte-count-wise.
        const protection = createTls12RecordProtection({
            suite: suite.name,
            keys: {
                client: { key: keyBlock.clientWriteKey, fixedIv: keyBlock.clientWriteIv },
                server: { key: keyBlock.serverWriteKey, fixedIv: keyBlock.serverWriteIv },
            },
            crypto: provider,
        });
        expect(protection.kind).toBe(EXPECTED_LENGTHS[suite.name].kind);
    });
});
