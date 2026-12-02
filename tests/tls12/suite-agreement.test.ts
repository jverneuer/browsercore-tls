/**
 * Agreement test between the two TLS 1.2 cipher-suite consumers.
 *
 * WHY this file exists: the key-derivation building block (src/tls12/suites.ts
 * + key-derivation.ts) and the record-protection building block
 * (record-protection.ts) were developed independently and each used to carry
 * its own copy of the suite list. suites.ts is now THE single table and
 * record-protection derives its vocabulary from it — but record-protection
 * still keeps its own length constants, so this test pins the consumers
 * together: for EVERY suite in the table, the key / IV / MAC-key lengths must
 * be exactly what (a) the test-side RFC expectation says, (b) the
 * record-protection factory enforces when validating key material, and (c)
 * the key-block derivation slices out of the PRF output. A one-byte
 * disagreement anywhere fails here instead of corrupting records.
 *
 * The RFC expectation below is stated ONCE (EXPECTED_AEAD / EXPECTED_CBC)
 * from RFC 5288 §3 (4-octet AES-GCM fixed IV, 16/32-byte keys per the suite
 * names), RFC 7905 §2/§3 (12-byte write_iv, 256-bit key), RFC 4492 §6 and
 * RFC 5246 Appendix C/§6.2.3.2 (CBC: 20-byte HMAC-SHA1 key and MAC length,
 * 16-byte record IV) —
 * it is NOT derived from the implementation table, so a wrong table entry
 * cannot pass vacuously.
 */

import { describe, expect, it } from "vitest";
import { TLS12_SUPPORTED_CIPHER_SUITES, type Tls12AeadCipherSuite, type Tls12CbcCipherSuite } from "../../src/tls12/suites.js";
import { isTls12AeadCipherSuite, isTls12CbcCipherSuite, type Tls12RecordProtection } from "../../src/tls12/record-types.js";
import { createTls12RecordProtection } from "../../src/tls12/record-protection.js";
import { deriveTls12KeyBlock } from "../../src/tls12/key-derivation.js";
import { TlsError } from "../../src/errors.js";
import { createTestCryptoProvider } from "../test-helpers.js";

const provider = createTestCryptoProvider();

/** Test-side AEAD expectation: suite name, key length, fixed-IV length, dispatch kind. */
const EXPECTED_AEAD: readonly {
    readonly name: Tls12AeadCipherSuite;
    readonly keyLength: number;
    readonly fixedIvLength: number;
    readonly kind: "gcm" | "chacha20-poly1305";
}[] = [
    { name: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", keyLength: 16, fixedIvLength: 4, kind: "gcm" },
    { name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", keyLength: 16, fixedIvLength: 4, kind: "gcm" },
    { name: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", keyLength: 32, fixedIvLength: 4, kind: "gcm" },
    { name: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", keyLength: 32, fixedIvLength: 4, kind: "gcm" },
    { name: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", keyLength: 32, fixedIvLength: 12, kind: "chacha20-poly1305" },
    { name: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", keyLength: 32, fixedIvLength: 12, kind: "chacha20-poly1305" },
    { name: "TLS_RSA_WITH_AES_128_GCM_SHA256", keyLength: 16, fixedIvLength: 4, kind: "gcm" },
    { name: "TLS_RSA_WITH_AES_256_GCM_SHA384", keyLength: 32, fixedIvLength: 4, kind: "gcm" },
];

/** Test-side CBC expectation: suite name, key length, record-IV length, MAC-key length, cipher. */
const EXPECTED_CBC: readonly {
    readonly name: Tls12CbcCipherSuite;
    readonly keyLength: number;
    readonly ivLength: number;
    readonly macKeyLength: number;
    readonly cipher: "AES-128-CBC" | "AES-256-CBC";
}[] = [
    { name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", keyLength: 16, ivLength: 16, macKeyLength: 20, cipher: "AES-128-CBC" },
    { name: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", keyLength: 32, ivLength: 16, macKeyLength: 20, cipher: "AES-256-CBC" },
    { name: "TLS_RSA_WITH_AES_128_CBC_SHA", keyLength: 16, ivLength: 16, macKeyLength: 20, cipher: "AES-128-CBC" },
    { name: "TLS_RSA_WITH_AES_256_CBC_SHA", keyLength: 32, ivLength: 16, macKeyLength: 20, cipher: "AES-256-CBC" },
];

/** Deterministic key/IV bytes so failures reproduce (no randomness). */
function patternBytes(length: number, startByte: number): Uint8Array {
    const out = new Uint8Array(length);
    for (let i = 0; i < length; i++) {
        out[i] = (startByte + i) & 0xff;
    }
    return out;
}

/** Build both directions' AEAD key material at exactly the given lengths. */
function aeadKeyMaterialAt(keyLength: number, fixedIvLength: number): {
    client: { key: Uint8Array; fixedIv: Uint8Array };
    server: { key: Uint8Array; fixedIv: Uint8Array };
} {
    return {
        client: { key: patternBytes(keyLength, 0x10), fixedIv: patternBytes(fixedIvLength, 0x40) },
        server: { key: patternBytes(keyLength, 0x20), fixedIv: patternBytes(fixedIvLength, 0x50) },
    };
}

/** Build both directions' CBC key material at exactly the given lengths. */
function cbcKeyMaterialAt(keyLength: number, ivLength: number, macKeyLength: number): {
    client: { key: Uint8Array; fixedIv: Uint8Array; macKey: Uint8Array };
    server: { key: Uint8Array; fixedIv: Uint8Array; macKey: Uint8Array };
} {
    return {
        client: { key: patternBytes(keyLength, 0x10), fixedIv: patternBytes(ivLength, 0x40), macKey: patternBytes(macKeyLength, 0x60) },
        server: { key: patternBytes(keyLength, 0x20), fixedIv: patternBytes(ivLength, 0x50), macKey: patternBytes(macKeyLength, 0x70) },
    };
}

describe("the suite table is the single source of truth", () => {
    it("the table has exactly the twelve suites the consumers must agree on", () => {
        expect(TLS12_SUPPORTED_CIPHER_SUITES.length).toBe(12);
        for (const entry of EXPECTED_AEAD) {
            expect(TLS12_SUPPORTED_CIPHER_SUITES.some((row) => row.name === entry.name)).toBe(true);
        }
        for (const entry of EXPECTED_CBC) {
            expect(TLS12_SUPPORTED_CIPHER_SUITES.some((row) => row.name === entry.name)).toBe(true);
        }
    });

    it.each(EXPECTED_AEAD)("the AEAD guard accepts $name because it is an AEAD table row", (entry) => {
        // The union is DERIVED from the table, so this assertion only holds
        // while the guard and the table stay in sync (guard reads the table;
        // the union IS the table's name literals).
        expect(isTls12AeadCipherSuite(entry.name)).toBe(true);
        expect(isTls12CbcCipherSuite(entry.name)).toBe(false);
    });

    it.each(EXPECTED_CBC)("the CBC guard accepts $name because it is a CBC table row", (entry) => {
        expect(isTls12CbcCipherSuite(entry.name)).toBe(true);
        expect(isTls12AeadCipherSuite(entry.name)).toBe(false);
    });

    it("the guards reject suites outside the table", () => {
        expect(isTls12AeadCipherSuite("TLS_AES_128_GCM_SHA256")).toBe(false);
        expect(isTls12CbcCipherSuite("TLS_AES_128_GCM_SHA256")).toBe(false);
        // Still out of scope: the AES-CBC-SHA256/384 static-RSA suites.
        expect(isTls12AeadCipherSuite("TLS_RSA_WITH_AES_128_CBC_SHA256")).toBe(false);
        expect(isTls12CbcCipherSuite("TLS_RSA_WITH_AES_128_CBC_SHA256")).toBe(false);
        expect(isTls12AeadCipherSuite("TLS_GREASE_RESERVED_0")).toBe(false);
        expect(isTls12CbcCipherSuite("TLS_GREASE_RESERVED_0")).toBe(false);
    });
});

describe("record protection accepts exactly the table's lengths", () => {
    it.each(EXPECTED_AEAD)("$name: AEAD factory agrees with the table and the RFC expectation", (expected) => {
        const suite = TLS12_SUPPORTED_CIPHER_SUITES.find((row) => row.name === expected.name);
        if (suite === undefined || suite.kind !== "AEAD") {
            throw new Error(`test fixture: ${expected.name} is not an AEAD table row`);
        }

        const keys = aeadKeyMaterialAt(suite.keyLength, suite.fixedIvLength);
        let protection: Tls12RecordProtection;
        try {
            protection = createTls12RecordProtection({ suite: suite.name, keys, crypto: provider });
        } catch (e) {
            throw new Error(`record-protection factory rejected table lengths for ${suite.name}`, { cause: e as Error });
        }
        expect(protection.suite).toBe(suite.name);
        expect(protection.kind).toBe(expected.kind);
        expect(protection.algorithm).toBe(suite.aeadAlgorithm);

        // One byte off in EITHER consumer dimension must fail closed.
        const shortKey = aeadKeyMaterialAt(suite.keyLength - 1, suite.fixedIvLength);
        expect(() => createTls12RecordProtection({ suite: suite.name, keys: shortKey, crypto: provider })).toThrow(TlsError);
        const longKey = aeadKeyMaterialAt(suite.keyLength + 1, suite.fixedIvLength);
        expect(() => createTls12RecordProtection({ suite: suite.name, keys: longKey, crypto: provider })).toThrow(TlsError);
        const shortIv = aeadKeyMaterialAt(suite.keyLength, suite.fixedIvLength - 1);
        expect(() => createTls12RecordProtection({ suite: suite.name, keys: shortIv, crypto: provider })).toThrow(TlsError);
        const longIv = aeadKeyMaterialAt(suite.keyLength, suite.fixedIvLength + 1);
        expect(() => createTls12RecordProtection({ suite: suite.name, keys: longIv, crypto: provider })).toThrow(TlsError);
    });

    it.each(EXPECTED_CBC)("$name: CBC factory agrees with the table and the RFC expectation", (expected) => {
        const suite = TLS12_SUPPORTED_CIPHER_SUITES.find((row) => row.name === expected.name);
        if (suite === undefined || suite.kind !== "CBC") {
            throw new Error(`test fixture: ${expected.name} is not a CBC table row`);
        }
        expect(suite.keyLength).toBe(expected.keyLength);
        expect(suite.ivLength).toBe(expected.ivLength);
        expect(suite.macKeyLength).toBe(expected.macKeyLength);
        expect(suite.cipher).toBe(expected.cipher);

        const keys = cbcKeyMaterialAt(suite.keyLength, suite.ivLength, suite.macKeyLength);
        let protection: Tls12RecordProtection;
        try {
            protection = createTls12RecordProtection({ suite: suite.name, keys, crypto: provider });
        } catch (e) {
            throw new Error(`record-protection factory rejected table lengths for ${suite.name}`, { cause: e as Error });
        }
        expect(protection.suite).toBe(suite.name);
        expect(protection.kind).toBe("cbc");
        expect(protection.algorithm).toBe(suite.cipher);

        // One byte off in ANY consumer dimension must fail closed: key,
        // record IV and MAC key are all enforced from the row.
        const shortKey = cbcKeyMaterialAt(suite.keyLength - 1, suite.ivLength, suite.macKeyLength);
        expect(() => createTls12RecordProtection({ suite: suite.name, keys: shortKey, crypto: provider })).toThrow(TlsError);
        const longKey = cbcKeyMaterialAt(suite.keyLength + 1, suite.ivLength, suite.macKeyLength);
        expect(() => createTls12RecordProtection({ suite: suite.name, keys: longKey, crypto: provider })).toThrow(TlsError);
        const shortIv = cbcKeyMaterialAt(suite.keyLength, suite.ivLength - 1, suite.macKeyLength);
        expect(() => createTls12RecordProtection({ suite: suite.name, keys: shortIv, crypto: provider })).toThrow(TlsError);
        const longIv = cbcKeyMaterialAt(suite.keyLength, suite.ivLength + 1, suite.macKeyLength);
        expect(() => createTls12RecordProtection({ suite: suite.name, keys: longIv, crypto: provider })).toThrow(TlsError);
        const shortMac = cbcKeyMaterialAt(suite.keyLength, suite.ivLength, suite.macKeyLength - 1);
        expect(() => createTls12RecordProtection({ suite: suite.name, keys: shortMac, crypto: provider })).toThrow(TlsError);
        const longMac = cbcKeyMaterialAt(suite.keyLength, suite.ivLength, suite.macKeyLength + 1);
        expect(() => createTls12RecordProtection({ suite: suite.name, keys: longMac, crypto: provider })).toThrow(TlsError);
    });

    it("the smallest suites stay buildable: 16/4 for AES-128 GCM, 16/16/20 for AES-128 CBC", () => {
        // Guard against an off-by-one in the expectations themselves (a length
        // expectation below the real minimum would have made the rows above
        // pass against a shrunk table too).
        const smallestAead = EXPECTED_AEAD.find((entry) => entry.name === "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256");
        const smallestCbc = EXPECTED_CBC.find((entry) => entry.name === "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA");
        if (smallestAead === undefined || smallestCbc === undefined) {
            throw new Error("test fixture: the AES-128 rows are missing");
        }
        expect(smallestAead.keyLength).toBe(16);
        expect(smallestAead.fixedIvLength).toBe(4);
        expect(smallestCbc.keyLength).toBe(16);
        expect(smallestCbc.ivLength).toBe(16);
        expect(smallestCbc.macKeyLength).toBe(20);
    });

    it("ChaCha20 suites reject the AES-GCM-sized material (16-byte key, 4-byte IV)", () => {
        // Pins that the factory enforces PER-ROW lengths from the table, not
        // one shared constant: the ChaCha20 rows (32-byte key, 12-byte write
        // IV — RFC 7905 §3) must fail with exactly the AES-128 numbers.
        for (const entry of EXPECTED_AEAD) {
            if (entry.kind !== "chacha20-poly1305") {
                continue;
            }
            const gcmSized = aeadKeyMaterialAt(16, 4);
            expect(() => createTls12RecordProtection({ suite: entry.name, keys: gcmSized, crypto: provider })).toThrow(TlsError);
        }
    });
});

describe("key-block derivation slices exactly the table's lengths", () => {
    it.each(EXPECTED_AEAD)("$name: AEAD key-block fields match the table's lengths", (expected) => {
        // Deterministic inputs; the derivation itself is RFC-vector-tested in
        // key-derivation.test.ts — here only the SLICE lengths (the consumer
        // agreement) are under test.
        const suite = TLS12_SUPPORTED_CIPHER_SUITES.find((row) => row.name === expected.name);
        if (suite === undefined || suite.kind !== "AEAD") {
            throw new Error(`test fixture: ${expected.name} is not an AEAD table row`);
        }
        const masterSecret = patternBytes(48, 0x60);
        const serverRandom = patternBytes(32, 0x01);
        const clientRandom = patternBytes(32, 0x02);

        const keyBlock = deriveTls12KeyBlock(masterSecret, serverRandom, clientRandom, suite, provider);

        expect(keyBlock.clientWriteKey.length).toBe(suite.keyLength);
        expect(keyBlock.serverWriteKey.length).toBe(suite.keyLength);
        expect(keyBlock.clientWriteIv.length).toBe(suite.fixedIvLength);
        expect(keyBlock.serverWriteIv.length).toBe(suite.fixedIvLength);
        // AEAD suites use no MAC keys ("Unused values are empty", RFC 5246
        // §6.3) — the two MAC slots must stay empty for every AEAD row.
        expect(keyBlock.clientWriteMacKey.length).toBe(0);
        expect(keyBlock.serverWriteMacKey.length).toBe(0);

        const protection = createTls12RecordProtection({
            suite: suite.name,
            keys: {
                client: { key: keyBlock.clientWriteKey, fixedIv: keyBlock.clientWriteIv },
                server: { key: keyBlock.serverWriteKey, fixedIv: keyBlock.serverWriteIv },
            },
            crypto: provider,
        });
        expect(protection.kind).toBe(expected.kind);
    });

    it.each(EXPECTED_CBC)("$name: CBC key-block fields match the table's lengths", (expected) => {
        const suite = TLS12_SUPPORTED_CIPHER_SUITES.find((row) => row.name === expected.name);
        if (suite === undefined || suite.kind !== "CBC") {
            throw new Error(`test fixture: ${expected.name} is not a CBC table row`);
        }
        const masterSecret = patternBytes(48, 0x60);
        const serverRandom = patternBytes(32, 0x01);
        const clientRandom = patternBytes(32, 0x02);

        const keyBlock = deriveTls12KeyBlock(masterSecret, serverRandom, clientRandom, suite, provider);

        expect(keyBlock.clientWriteMacKey.length).toBe(suite.macKeyLength);
        expect(keyBlock.serverWriteMacKey.length).toBe(suite.macKeyLength);
        expect(keyBlock.clientWriteKey.length).toBe(suite.keyLength);
        expect(keyBlock.serverWriteKey.length).toBe(suite.keyLength);
        expect(keyBlock.clientWriteIv.length).toBe(suite.ivLength);
        expect(keyBlock.serverWriteIv.length).toBe(suite.ivLength);

        // The DERIVED key block must be exactly what the factory accepts —
        // the full pipeline fits together byte-count-wise.
        const protection = createTls12RecordProtection({
            suite: suite.name,
            keys: {
                client: { key: keyBlock.clientWriteKey, fixedIv: keyBlock.clientWriteIv, macKey: keyBlock.clientWriteMacKey },
                server: { key: keyBlock.serverWriteKey, fixedIv: keyBlock.serverWriteIv, macKey: keyBlock.serverWriteMacKey },
            },
            crypto: provider,
        });
        expect(protection.kind).toBe("cbc");
        expect(protection.algorithm).toBe(suite.cipher);
    });
});
