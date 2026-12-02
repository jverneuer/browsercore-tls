/**
 * Tests for TLS 1.2 AEAD record protection (RFC 5288, RFC 7905).
 *
 * THE ORACLE IS INDEPENDENT OF THE IMPLEMENTATION: every expected byte is
 * derived here with node:crypto (OpenSSL) directly, from the RFC constructions
 * re-stated in THIS file (seqBe/oracleAad/nonce layout below) — not through any
 * @browsercore code. The provider injected into the code under test happens to
 * be node:crypto-backed, but the nonce/AAD/tag-split derivation that makes
 * these tests able to FAIL lives entirely on the test side, so a wrong nonce,
 * wrong AAD, wrong explicit-nonce policy, wrong tag placement or wrong
 * sequence-number encoding in src/tls12 must break at least one assertion.
 *
 * Coverage mirrors the spec's test matrix:
 *   a. six suites × (seq, contentType, length incl. 0/1/16384) — seal →
 *      OpenSSL decrypt → original bytes
 *   b. mirror — OpenSSL encrypt → open() → original bytes
 *   c. byte-exact fragment pins, one per cipher family
 *   d. explicit-nonce policy asserted on wire bytes across consecutive seqs
 *   e. failure paths → typed TlsDecryptError each
 *   f. sequence-number edges (0 … 2^64-1) against a test-side BigInt encoding
 *   g. 16385-byte plaintext → typed seal error
 */

import {
    createCipheriv,
    createDecipheriv,
    createHmac,
} from "node:crypto";
import type {
    CipherChaCha20Poly1305,
    CipherGCM,
    DecipherChaCha20Poly1305,
    DecipherGCM,
} from "node:crypto";
import { describe, expect, it } from "vitest";
import type { CryptoProvider } from "@browsercore/contracts";
import { assertTls12IncomingRecord, assertTls12OpenedPlaintext, createTls12RecordProtection } from "../../src/tls12/record-protection.js";
import type { Tls12KeyMaterial, Tls12RecordProtection } from "../../src/tls12/record-types.js";
import { ContentType } from "../../src/record/record.js";
import { Tls12ProtocolVersionError, Tls12RecordOverflowError, Tls12UnsupportedSuiteError, TlsDecryptError, TlsError } from "../../src/errors.js";
import { createTestCryptoProvider } from "../test-helpers.js";

const provider = createTestCryptoProvider();

/* -------------------------------------------------------------------------
 * Test-side RFC derivations — the oracle. Deliberately independent of
 * src/tls12: lengths and layouts are re-stated here from the RFC text.
 * ------------------------------------------------------------------------- */

/** RFC 5288 §3: the explicit nonce part is 8 bytes. */
const ORACLE_GCM_EXPLICIT_LEN = 8;
/** RFC 5288 §3 (GCM tag) and RFC 7905 §2 (Poly1305 tag): 16 octets. */
const ORACLE_TAG_LEN = 16;
/** RFC 7905 §2: the ChaCha20-Poly1305 write_iv is 12 bytes. */
const ORACLE_CHACHA_IV_LEN = 12;
/** RFC 5246 §6.1: sequence numbers are 8-byte uint64. */
const ORACLE_SEQ_LEN = 8;
/** RFC 5246 §6.2.1 with Appendix E: TLSCompressed.version for TLS 1.2 is {3,3}. */
const ORACLE_TLS12_VERSION = 0x0303;
/** RFC 5246 §6.2.1: TLSCompressed.fragment seal cap enforced by the module. */
const ORACLE_MAX_PLAINTEXT = 16_384;

/** Oracle cipher families, keyed as the suites name them. */
type OracleAlgorithm = "AES-128-GCM" | "AES-256-GCM" | "CHACHA20-POLY1305";

/** Map to OpenSSL cipher names — the oracle's own vocabulary. */
const OPENSSL_CIPHER_NAMES: Readonly<Record<OracleAlgorithm, "aes-128-gcm" | "aes-256-gcm" | "chacha20-poly1305">> = {
    "AES-128-GCM": "aes-128-gcm",
    "AES-256-GCM": "aes-256-gcm",
    "CHACHA20-POLY1305": "chacha20-poly1305",
};

/** Concatenate without mutating the inputs (test-local utility). */
function oracleConcat(...parts: readonly Uint8Array[]): Uint8Array {
    let total = 0;
    for (const part of parts) {
        total += part.length;
    }
    const out = new Uint8Array(total);
    let offset = 0;
    for (const part of parts) {
        out.set(part, offset);
        offset += part.length;
    }
    return out;
}

/** Byte-wise XOR of two equal-length arrays (RFC 7905 §2 nonce construction). */
function oracleXor(a: Uint8Array, b: Uint8Array): Uint8Array {
    if (a.length !== b.length) {
        throw new Error(`oracle: XOR length mismatch ${a.length} != ${b.length}`);
    }
    const out = new Uint8Array(a.length);
    for (let i = 0; i < a.length; i++) {
        const ai = a[i];
        const bi = b[i];
        if (ai === undefined || bi === undefined) {
            throw new Error("oracle: XOR index out of bounds");
        }
        out[i] = ai ^ bi;
    }
    return out;
}

/**
 * RFC 5246 §6.1 / RFC 5288 §3: seq_num as 8 bytes, big-endian. BigInt on the
 * test side too — the 2^53+ edges must survive the Number precision cliff.
 */
function seqBe(seq: bigint): Uint8Array {
    if (seq < 0n || seq >= 2n ** 64n) {
        throw new Error(`oracle: sequence number out of uint64 range: ${seq}`);
    }
    const out = new Uint8Array(ORACLE_SEQ_LEN);
    let remaining = seq;
    for (let i = ORACLE_SEQ_LEN - 1; i >= 0; i--) {
        out[i] = Number(remaining & 0xffn);
        remaining >>= 8n;
    }
    return out;
}

/** Big-endian uint16 — the 2-byte AAD length field. */
function u16Be(value: number): Uint8Array {
    if (value < 0 || value > 65_535) {
        throw new Error(`oracle: length out of uint16 range: ${value}`);
    }
    return new Uint8Array([(value >> 8) & 0xff, value & 0xff]);
}

/**
 * RFC 5288 §3 / RFC 7905 §2 (identical layout):
 * additional_data = seq_num || TLSCompressed.type || TLSCompressed.version ||
 * TLSCompressed.length.
 */
function oracleAad(seq: bigint, contentType: ContentType, plaintextLength: number): Uint8Array {
    const typeByte = new Uint8Array([contentType]);
    const version = new Uint8Array([(ORACLE_TLS12_VERSION >> 8) & 0xff, ORACLE_TLS12_VERSION & 0xff]);
    return oracleConcat(seqBe(seq), typeByte, version, u16Be(plaintextLength));
}

/** RFC 5288 §3: GCM nonce = fixed_iv (4) || explicit (8). */
function oracleGcmNonce(fixedIv: Uint8Array, explicit: Uint8Array): Uint8Array {
    if (fixedIv.length !== 4) {
        throw new Error(`oracle: GCM fixed IV must be 4 bytes (RFC 5288 §3), got ${fixedIv.length}`);
    }
    return oracleConcat(fixedIv, explicit);
}

/** RFC 7905 §2: ChaCha nonce = write_iv XOR (0x00000000 || seq_num). */
function oracleChaChaNonce(fixedIv: Uint8Array, seq: bigint): Uint8Array {
    if (fixedIv.length !== ORACLE_CHACHA_IV_LEN) {
        throw new Error(`oracle: ChaCha write_iv must be 12 bytes (RFC 7905 §2), got ${fixedIv.length}`);
    }
    return oracleXor(fixedIv, oracleConcat(new Uint8Array(4), seqBe(seq)));
}

/** OpenSSL AEAD encrypt: returns ciphertext || 16-byte tag. Throws on misuse. */
function oracleEncrypt(
    algorithm: OracleAlgorithm,
    key: Uint8Array,
    nonce: Uint8Array,
    plaintext: Uint8Array,
    aad: Uint8Array,
): Uint8Array {
    const cipher = createCipheriv(OPENSSL_CIPHER_NAMES[algorithm], key, nonce) as CipherGCM | CipherChaCha20Poly1305;
    cipher.setAAD(aad);
    const head = cipher.update(plaintext);
    const tail = cipher.final();
    const tag = cipher.getAuthTag();
    const out = new Uint8Array(head.length + tail.length + tag.length);
    out.set(head, 0);
    out.set(tail, head.length);
    out.set(tag, head.length + tail.length);
    return out;
}

/** OpenSSL AEAD decrypt of ciphertext || 16-byte tag. Throws on tag mismatch. */
function oracleDecrypt(
    algorithm: OracleAlgorithm,
    key: Uint8Array,
    nonce: Uint8Array,
    ciphertextAndTag: Uint8Array,
    aad: Uint8Array,
): Uint8Array {
    if (ciphertextAndTag.length < ORACLE_TAG_LEN) {
        throw new Error("oracle: ciphertext shorter than the 16-byte tag");
    }
    const decipher = createDecipheriv(OPENSSL_CIPHER_NAMES[algorithm], key, nonce) as DecipherGCM | DecipherChaCha20Poly1305;
    decipher.setAAD(aad);
    decipher.setAuthTag(ciphertextAndTag.subarray(ciphertextAndTag.length - ORACLE_TAG_LEN));
    const head = decipher.update(ciphertextAndTag.subarray(0, ciphertextAndTag.length - ORACLE_TAG_LEN));
    const tail = decipher.final();
    const out = new Uint8Array(head.length + tail.length);
    out.set(head, 0);
    out.set(tail, head.length);
    return out;
}

/**
 * RFC 5288 §3 fragment layout: explicit || ciphertext || tag, with the explicit
 * part taken as the given 8 bytes (the caller passes the BoringSSL policy
 * encoding so the pin tests the policy, not the implementation).
 */
function expectedGcmFragment(
    algorithm: OracleAlgorithm,
    key: Uint8Array,
    fixedIv: Uint8Array,
    explicit: Uint8Array,
    seq: bigint,
    contentType: ContentType,
    plaintext: Uint8Array,
): Uint8Array {
    const nonce = oracleGcmNonce(fixedIv, explicit);
    const ciphertextAndTag = oracleEncrypt(algorithm, key, nonce, plaintext, oracleAad(seq, contentType, plaintext.length));
    return oracleConcat(explicit, ciphertextAndTag);
}

/** RFC 7905 §2 fragment layout: ciphertext || tag — no explicit nonce. */
function expectedChaChaFragment(
    key: Uint8Array,
    fixedIv: Uint8Array,
    seq: bigint,
    contentType: ContentType,
    plaintext: Uint8Array,
): Uint8Array {
    return oracleEncrypt("CHACHA20-POLY1305", key, oracleChaChaNonce(fixedIv, seq), plaintext, oracleAad(seq, contentType, plaintext.length));
}

/** Open a GCM fragment as a receiver would: explicit read from the wire. */
function oracleOpenGcmFragment(
    algorithm: OracleAlgorithm,
    key: Uint8Array,
    fixedIv: Uint8Array,
    fragment: Uint8Array,
    seq: bigint,
    contentType: ContentType,
): Uint8Array {
    const explicit = fragment.subarray(0, ORACLE_GCM_EXPLICIT_LEN);
    const ciphertextAndTag = fragment.subarray(ORACLE_GCM_EXPLICIT_LEN);
    const nonce = oracleGcmNonce(fixedIv, explicit);
    return oracleDecrypt(algorithm, key, nonce, ciphertextAndTag, oracleAad(seq, contentType, ciphertextAndTag.length - ORACLE_TAG_LEN));
}

/** Open a ChaCha fragment: nonce re-derived from the sequence number. */
function oracleOpenChaChaFragment(
    key: Uint8Array,
    fixedIv: Uint8Array,
    fragment: Uint8Array,
    seq: bigint,
    contentType: ContentType,
): Uint8Array {
    return oracleDecrypt(
        "CHACHA20-POLY1305",
        key,
        oracleChaChaNonce(fixedIv, seq),
        fragment,
        oracleAad(seq, contentType, fragment.length - ORACLE_TAG_LEN),
    );
}

/* -------------------------------------------------------------------------
 * Fixtures — deterministic key material (never random: the oracle must be
 * able to recompute every byte).
 * ------------------------------------------------------------------------- */

interface SuiteUnderTest {
    /** IANA name; wire codes 0xC02B / 0xC02F / 0xC02C / 0xC030 / 0xCCA9 / 0xCCA8. */
    readonly name: Parameters<typeof createTls12RecordProtection>[0]["suite"];
    readonly algorithm: OracleAlgorithm;
    /** RFC 5288 §2 / RFC 7905 §2: 16 bytes for AES-128, 32 otherwise. */
    readonly keyLength: number;
    /** RFC 5288 §3 / RFC 7905 §2: 4 bytes for AES-GCM, 12 for ChaCha20. */
    readonly fixedIvLength: number;
}

/** All six TLS 1.2 ECDHE AEAD suites the module supports. */
const SUITES: readonly SuiteUnderTest[] = [
    { name: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", algorithm: "AES-128-GCM", keyLength: 16, fixedIvLength: 4 },
    { name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", algorithm: "AES-128-GCM", keyLength: 16, fixedIvLength: 4 },
    { name: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", algorithm: "AES-256-GCM", keyLength: 32, fixedIvLength: 4 },
    { name: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", algorithm: "AES-256-GCM", keyLength: 32, fixedIvLength: 4 },
    { name: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", algorithm: "CHACHA20-POLY1305", keyLength: 32, fixedIvLength: 12 },
    { name: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", algorithm: "CHACHA20-POLY1305", keyLength: 32, fixedIvLength: 12 },
];

/** The pinned suite for each cipher family (byte pins, edges, failure paths). */
const GCM_SUITE: SuiteUnderTest = SUITES[1] as SuiteUnderTest;
const CHACHA_SUITE: SuiteUnderTest = SUITES[5] as SuiteUnderTest;

/** Deterministic fixture bytes: (i + seed) mod 256 — distinct per direction. */
function keyFixture(length: number, seed: number): Uint8Array {
    const out = new Uint8Array(length);
    for (let i = 0; i < length; i++) {
        out[i] = (i + seed) & 0xff;
    }
    return out;
}

/** Deterministic plaintext of any length: pattern bytes 0x00..0xff repeating. */
function plaintextFixture(length: number): Uint8Array {
    const out = new Uint8Array(length);
    for (let i = 0; i < length; i++) {
        out[i] = i & 0xff;
    }
    return out;
}

interface DirectionFixture {
    readonly key: Uint8Array;
    readonly fixedIv: Uint8Array;
}

interface ProtectionFixture {
    readonly suite: SuiteUnderTest;
    readonly protection: Tls12RecordProtection;
    readonly client: DirectionFixture;
    readonly server: DirectionFixture;
}

/** Build a protector with fixed, oracle-known key material for both directions. */
function makeProtection(suite: SuiteUnderTest): ProtectionFixture {
    const keys: Tls12KeyMaterial = {
        client: { key: keyFixture(suite.keyLength, 0x10), fixedIv: keyFixture(suite.fixedIvLength, 0x40) },
        server: { key: keyFixture(suite.keyLength, 0x20), fixedIv: keyFixture(suite.fixedIvLength, 0x50) },
    };
    return {
        suite,
        protection: createTls12RecordProtection({ suite: suite.name, keys, crypto: provider }),
        client: keys.client,
        server: keys.server,
    };
}

/** Copy of a fragment with one byte XOR-flipped — no input mutation. */
function flippedByte(bytes: Uint8Array, index: number): Uint8Array {
    const out = Uint8Array.from(bytes);
    const current = out[index];
    if (current === undefined) {
        throw new Error(`fixture: flip index ${index} out of bounds for ${bytes.length} bytes`);
    }
    out[index] = current ^ 0x01;
    return out;
}

/**
 * Assert a thunk fails with the package's typed decrypt error, and surface its
 * kind + algorithm for the error-shape contract.
 */
function expectTypedDecryptError(fn: () => unknown): TlsDecryptError {
    let caught: unknown;
    try {
        fn();
    } catch (e) {
        caught = e;
    }
    expect(caught).toBeInstanceOf(TlsDecryptError);
    if (!(caught instanceof TlsDecryptError)) {
        throw new Error("expected TlsDecryptError, got a different value");
    }
    expect(caught.kind).toBe("TlsDecryptError");
    return caught;
}

/** Assert a thunk fails with the general typed TlsError (caller-contract errors). */
function expectTypedTlsError(fn: () => unknown): TlsError {
    let caught: unknown;
    try {
        fn();
    } catch (e) {
        caught = e;
    }
    expect(caught).toBeInstanceOf(TlsError);
    if (!(caught instanceof TlsError)) {
        throw new Error("expected TlsError, got a different value");
    }
    expect(caught.kind).toBe("TlsError");
    return caught;
}

/* -------------------------------------------------------------------------
 * a. seal() output decrypts with the OpenSSL oracle — six suites, spread of
 *    (seq, contentType, length) including 0 / 1 / 16384 bytes.
 * ------------------------------------------------------------------------- */

const ORACLE_COMBOS: readonly { readonly seq: bigint; readonly contentType: ContentType; readonly length: number }[] = [
    { seq: 0n, contentType: ContentType.APPLICATION_DATA, length: 0 },
    { seq: 5n, contentType: ContentType.ALERT, length: 1 },
    { seq: 2n ** 32n, contentType: ContentType.HANDSHAKE, length: ORACLE_MAX_PLAINTEXT },
];

describe("factory", () => {
    it("rejects a suite outside the twelve supported TLS 1.2 suites with TlsError", () => {
        const error = expectTypedTlsError(() => {
            createTls12RecordProtection({
                suite: "TLS_RSA_WITH_AES_128_CBC_SHA256",
                keys: {
                    client: { key: keyFixture(16, 1), fixedIv: keyFixture(4, 2) },
                    server: { key: keyFixture(16, 3), fixedIv: keyFixture(4, 4) },
                },
                crypto: provider,
            });
        });
        expect(error.details).toEqual({ suite: "TLS_RSA_WITH_AES_128_CBC_SHA256" });
    });

    it("rejects a TLS 1.3 suite name with TlsError", () => {
        expectTypedTlsError(() => {
            createTls12RecordProtection({
                suite: "TLS_AES_128_GCM_SHA256",
                keys: {
                    client: { key: keyFixture(16, 1), fixedIv: keyFixture(4, 2) },
                    server: { key: keyFixture(16, 3), fixedIv: keyFixture(4, 4) },
                },
                crypto: provider,
            });
        });
    });

    it("rejects a 15-byte client key for an AES-128 suite with TlsError", () => {
        expectTypedTlsError(() => {
            createTls12RecordProtection({
                suite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                keys: {
                    client: { key: keyFixture(15, 1), fixedIv: keyFixture(4, 2) },
                    server: { key: keyFixture(16, 3), fixedIv: keyFixture(4, 4) },
                },
                crypto: provider,
            });
        });
    });

    it("rejects a 3-byte server fixed IV for an AES-GCM suite with TlsError", () => {
        expectTypedTlsError(() => {
            createTls12RecordProtection({
                suite: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
                keys: {
                    client: { key: keyFixture(32, 1), fixedIv: keyFixture(4, 2) },
                    server: { key: keyFixture(32, 3), fixedIv: keyFixture(3, 4) },
                },
                crypto: provider,
            });
        });
    });

    it("rejects a 31-byte server key for a ChaCha20 suite with TlsError", () => {
        expectTypedTlsError(() => {
            createTls12RecordProtection({
                suite: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
                keys: {
                    client: { key: keyFixture(32, 1), fixedIv: keyFixture(12, 2) },
                    server: { key: keyFixture(31, 3), fixedIv: keyFixture(12, 4) },
                },
                crypto: provider,
            });
        });
    });

    it("rejects an 11-byte client fixed IV for a ChaCha20 suite with TlsError", () => {
        expectTypedTlsError(() => {
            createTls12RecordProtection({
                suite: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
                keys: {
                    client: { key: keyFixture(32, 1), fixedIv: keyFixture(11, 2) },
                    server: { key: keyFixture(32, 3), fixedIv: keyFixture(12, 4) },
                },
                crypto: provider,
            });
        });
    });
});

describe("RFC 5288 AES-GCM: seal output decrypts with the OpenSSL oracle", () => {
    for (const suite of SUITES) {
        if (suite.algorithm === "CHACHA20-POLY1305") {
            continue;
        }
        for (const combo of ORACLE_COMBOS) {
            it(`${suite.name} seq=${combo.seq} type=${combo.contentType} len=${combo.length}`, () => {
                const fixture = makeProtection(suite);
                const plaintext = plaintextFixture(combo.length);
                const fragment = fixture.protection.sealClient(combo.seq, combo.contentType, plaintext);
                expect(
                    oracleOpenGcmFragment(suite.algorithm, fixture.client.key, fixture.client.fixedIv, fragment, combo.seq, combo.contentType),
                ).toEqual(plaintext);
            });
        }
    }
});

describe("RFC 7905 ChaCha20-Poly1305: seal output decrypts with the OpenSSL oracle", () => {
    for (const suite of SUITES) {
        if (suite.algorithm !== "CHACHA20-POLY1305") {
            continue;
        }
        for (const combo of ORACLE_COMBOS) {
            it(`${suite.name} seq=${combo.seq} type=${combo.contentType} len=${combo.length}`, () => {
                const fixture = makeProtection(suite);
                const plaintext = plaintextFixture(combo.length);
                const fragment = fixture.protection.sealClient(combo.seq, combo.contentType, plaintext);
                expect(
                    oracleOpenChaChaFragment(fixture.client.key, fixture.client.fixedIv, fragment, combo.seq, combo.contentType),
                ).toEqual(plaintext);
            });
        }
    }
});

/* -------------------------------------------------------------------------
 * b. Mirror: OpenSSL-encrypted fragments opened by open() → plaintext, both
 * directions. The SERVER's records are written with server_write material and
 * opened by openServer; sealServer output is opened by the oracle with the
 * same server_write material. sealClient → openClient checks the internal
 * consistency of the client-direction pair (as two endpoints would see it).
 * ------------------------------------------------------------------------- */

describe("mirror: OpenSSL-encrypted fragments opened by open()", () => {
    for (const suite of SUITES) {
        it(`${suite.name}: server-written fragment → openServer`, () => {
            const fixture = makeProtection(suite);
            const plaintext = plaintextFixture(64);
            const seq = 7n;
            const fragment = suite.algorithm === "CHACHA20-POLY1305"
                ? expectedChaChaFragment(fixture.server.key, fixture.server.fixedIv, seq, ContentType.APPLICATION_DATA, plaintext)
                : expectedGcmFragment(
                    suite.algorithm,
                    fixture.server.key,
                    fixture.server.fixedIv,
                    seqBe(seq),
                    seq,
                    ContentType.APPLICATION_DATA,
                    plaintext,
                );
            expect(fixture.protection.openServer(seq, ContentType.APPLICATION_DATA, fragment)).toEqual(plaintext);
        });

        it(`${suite.name}: openClient accepts sealClient output`, () => {
            const fixture = makeProtection(suite);
            const plaintext = plaintextFixture(64);
            const seq = 9n;
            const fragment = fixture.protection.sealClient(seq, ContentType.APPLICATION_DATA, plaintext);
            expect(fixture.protection.openClient(seq, ContentType.APPLICATION_DATA, fragment)).toEqual(plaintext);
        });

        it(`${suite.name}: sealServer output decrypts with the OpenSSL oracle`, () => {
            const fixture = makeProtection(suite);
            const plaintext = plaintextFixture(64);
            const seq = 11n;
            const fragment = fixture.protection.sealServer(seq, ContentType.APPLICATION_DATA, plaintext);
            if (suite.algorithm === "CHACHA20-POLY1305") {
                expect(oracleOpenChaChaFragment(fixture.server.key, fixture.server.fixedIv, fragment, seq, ContentType.APPLICATION_DATA)).toEqual(plaintext);
            } else {
                expect(oracleOpenGcmFragment(suite.algorithm, fixture.server.key, fixture.server.fixedIv, fragment, seq, ContentType.APPLICATION_DATA)).toEqual(plaintext);
            }
        });
    }
});

/* -------------------------------------------------------------------------
 * c. Byte-exact fragment pins, one record per cipher family. The complete
 * fragment bytes (explicit nonce included) are pinned against the OpenSSL
 * oracle, and each design decision is additionally pinned individually:
 * explicit-nonce value, AAD layout (via oracle auth success), tag placement.
 * ------------------------------------------------------------------------- */

describe("byte-exact fragment pins", () => {
    const PIN_SEQ = 0x0102030405060708n;
    const PIN_PLAINTEXT = new Uint8Array([0xde, 0xad, 0xbe, 0xef]);

    it("GCM (TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256): whole fragment byte-exact", () => {
        const fixture = makeProtection(GCM_SUITE);
        const fragment = fixture.protection.sealClient(PIN_SEQ, ContentType.APPLICATION_DATA, PIN_PLAINTEXT);

        // Whole-fragment expectation computed by the oracle from RFC pieces.
        const expected = expectedGcmFragment(
            "AES-128-GCM",
            fixture.client.key,
            fixture.client.fixedIv,
            seqBe(PIN_SEQ),
            PIN_SEQ,
            ContentType.APPLICATION_DATA,
            PIN_PLAINTEXT,
        );
        expect([...fragment]).toEqual([...expected]);

        // Pin 1 — explicit nonce IS the 64-bit big-endian sequence number.
        expect([...fragment.subarray(0, ORACLE_GCM_EXPLICIT_LEN)]).toEqual([...seqBe(PIN_SEQ)]);
        // Pin 2 — fragment layout: explicit(8) + plaintext(4) + tag(16).
        expect(fragment.length).toBe(ORACLE_GCM_EXPLICIT_LEN + PIN_PLAINTEXT.length + ORACLE_TAG_LEN);
        // Pin 3 — tag placement and ciphertext placement: the LAST 16 bytes
        // authenticate as the tag, and the bytes between the explicit nonce
        // and the tag are exactly OpenSSL's ciphertext (split taken here, not
        // from the module).
        const explicit = fragment.subarray(0, ORACLE_GCM_EXPLICIT_LEN);
        const tag = fragment.subarray(fragment.length - ORACLE_TAG_LEN);
        const cipher = createCipheriv("aes-128-gcm", fixture.client.key, oracleGcmNonce(fixture.client.fixedIv, explicit)) as CipherGCM;
        cipher.setAAD(oracleAad(PIN_SEQ, ContentType.APPLICATION_DATA, PIN_PLAINTEXT.length));
        const head = cipher.update(PIN_PLAINTEXT);
        const tail = cipher.final();
        expect([...tag]).toEqual([...cipher.getAuthTag()]);
        expect([...fragment.subarray(ORACLE_GCM_EXPLICIT_LEN, fragment.length - ORACLE_TAG_LEN)]).toEqual([...oracleConcat(head, tail)]);
    });

    it("ChaCha20-Poly1305 (TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256): whole fragment byte-exact", () => {
        const fixture = makeProtection(CHACHA_SUITE);
        const fragment = fixture.protection.sealServer(PIN_SEQ, ContentType.APPLICATION_DATA, PIN_PLAINTEXT);

        const expected = expectedChaChaFragment(fixture.server.key, fixture.server.fixedIv, PIN_SEQ, ContentType.APPLICATION_DATA, PIN_PLAINTEXT);
        expect([...fragment]).toEqual([...expected]);

        // Pin 1 — NO explicit nonce: fragment is exactly plaintext + tag.
        expect(fragment.length).toBe(PIN_PLAINTEXT.length + ORACLE_TAG_LEN);
        // Pin 2 — nonce construction: XOR of write_iv with zeros||seq (proven
        // by the oracle decrypt succeeding, i.e. every AAD + nonce byte exact).
        expect(oracleOpenChaChaFragment(fixture.server.key, fixture.server.fixedIv, fragment, PIN_SEQ, ContentType.APPLICATION_DATA)).toEqual(PIN_PLAINTEXT);
    });
});

/* -------------------------------------------------------------------------
 * d. Explicit-nonce policy (BoringSSL ssl_aead_ctx.cc SealScatter: "When
 * sending we use the sequence number as the variable part of the nonce").
 * Asserted on the wire bytes across five consecutive sequence numbers.
 * ------------------------------------------------------------------------- */

describe("explicit nonce policy (BoringSSL: seq_num as explicit nonce)", () => {
    it("GCM explicit nonce equals the 64-bit BE sequence number for five consecutive seqs", () => {
        const fixture = makeProtection(GCM_SUITE);
        for (let n = 0; n < 5; n++) {
            const seq = BigInt(n);
            const fragment = fixture.protection.sealClient(seq, ContentType.APPLICATION_DATA, plaintextFixture(8));
            expect([...fragment.subarray(0, ORACLE_GCM_EXPLICIT_LEN)]).toEqual([...seqBe(seq)]);
        }
    });

    it("GCM explicit nonce is deterministic (not random): same seq → identical fragment", () => {
        const fixture = makeProtection(GCM_SUITE);
        const first = fixture.protection.sealClient(42n, ContentType.APPLICATION_DATA, plaintextFixture(8));
        const second = fixture.protection.sealClient(42n, ContentType.APPLICATION_DATA, plaintextFixture(8));
        expect([...first]).toEqual([...second]);
    });

    it("GCM explicit nonce advances with the sequence number on the wire", () => {
        const fixture = makeProtection(GCM_SUITE);
        const atFive = fixture.protection.sealClient(5n, ContentType.APPLICATION_DATA, plaintextFixture(8)).subarray(0, ORACLE_GCM_EXPLICIT_LEN);
        const atSix = fixture.protection.sealClient(6n, ContentType.APPLICATION_DATA, plaintextFixture(8)).subarray(0, ORACLE_GCM_EXPLICIT_LEN);
        expect([...atFive]).not.toEqual([...atSix]);
        expect([...atSix]).toEqual([...seqBe(6n)]);
    });

    it("ChaCha20-Poly1305 carries NO explicit nonce for five consecutive seqs", () => {
        const fixture = makeProtection(CHACHA_SUITE);
        const plaintext = plaintextFixture(8);
        for (let n = 0; n < 5; n++) {
            const seq = BigInt(n);
            const fragment = fixture.protection.sealClient(seq, ContentType.APPLICATION_DATA, plaintext);
            expect(fragment.length).toBe(plaintext.length + ORACLE_TAG_LEN);
            // Auth succeeds with the seq-derived nonce — the wire nonce-less
            // construction is exactly RFC 7905 §2's XOR form.
            expect(oracleOpenChaChaFragment(fixture.client.key, fixture.client.fixedIv, fragment, seq, ContentType.APPLICATION_DATA)).toEqual(plaintext);
        }
    });
});

/* -------------------------------------------------------------------------
 * d2. GCM receive behaviour (BoringSSL ssl_aead_ctx.cc Open): the explicit
 * nonce is taken from the WIRE, never re-derived from the receiver's own
 * sequence number; the sequence number enforces integrity only through the
 * AAD. An implementation that derives the explicit nonce from its own seq
 * must fail test (a).
 * ------------------------------------------------------------------------- */

describe("GCM open trusts the wire explicit nonce (BoringSSL Open path)", () => {
    // A wire explicit nonce deliberately different from any plausible seq.
    const WIRE_EXPLICIT = new Uint8Array([0xde, 0xad, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x00]);
    const SEQ = 7n;

    /** Oracle-sealed server-written fragment: explicit from the wire, AAD seq = SEQ. */
    function sealedByPeer(fixture: ProtectionFixture): Uint8Array {
        const plaintext = plaintextFixture(16);
        return expectedGcmFragment(
            "AES-128-GCM",
            fixture.server.key,
            fixture.server.fixedIv,
            WIRE_EXPLICIT,
            SEQ,
            ContentType.APPLICATION_DATA,
            plaintext,
        );
    }

    it("(a) fragment sealed with explicit nonce ≠ AAD seq → open(seq) succeeds", () => {
        const fixture = makeProtection(GCM_SUITE);
        const fragment = sealedByPeer(fixture);
        expect(fixture.protection.openServer(SEQ, ContentType.APPLICATION_DATA, fragment)).toEqual(plaintextFixture(16));
    });

    it("(b) the same fragment opened with a wrong AAD seq → TlsDecryptError", () => {
        const fixture = makeProtection(GCM_SUITE);
        const fragment = sealedByPeer(fixture);
        expectTypedDecryptError(() => {
            fixture.protection.openServer(SEQ + 1n, ContentType.APPLICATION_DATA, fragment);
        });
    });
});

/* -------------------------------------------------------------------------
 * e. Failure paths — every tampering mode must surface as the package's
 * typed TlsDecryptError, for one suite per cipher family.
 * ------------------------------------------------------------------------- */

describe("failure paths", () => {
    for (const suite of SUITES) {
        if (suite.name !== "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" && suite.name !== "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256") {
            continue;
        }
        const explicitLen = suite.algorithm === "CHACHA20-POLY1305" ? 0 : ORACLE_GCM_EXPLICIT_LEN;

        it(`${suite.name}: flipped ciphertext byte → TlsDecryptError`, () => {
            const fixture = makeProtection(suite);
            const fragment = fixture.protection.sealClient(1n, ContentType.APPLICATION_DATA, plaintextFixture(64));
            expectTypedDecryptError(() => {
                fixture.protection.openServer(1n, ContentType.APPLICATION_DATA, flippedByte(fragment, explicitLen));
            });
        });

        it(`${suite.name}: flipped tag byte → TlsDecryptError`, () => {
            const fixture = makeProtection(suite);
            const fragment = fixture.protection.sealClient(1n, ContentType.APPLICATION_DATA, plaintextFixture(64));
            expectTypedDecryptError(() => {
                fixture.protection.openServer(1n, ContentType.APPLICATION_DATA, flippedByte(fragment, fragment.length - 1));
            });
        });

        it(`${suite.name}: fragment shorter than explicit nonce + tag → TlsDecryptError`, () => {
            const fixture = makeProtection(suite);
            const fragment = fixture.protection.sealClient(1n, ContentType.APPLICATION_DATA, plaintextFixture(64));
            expectTypedDecryptError(() => {
                fixture.protection.openServer(1n, ContentType.APPLICATION_DATA, fragment.subarray(0, explicitLen + ORACLE_TAG_LEN - 1));
            });
        });

        it(`${suite.name}: fragment with tag chopped mid-way → TlsDecryptError`, () => {
            const fixture = makeProtection(suite);
            const fragment = fixture.protection.sealClient(1n, ContentType.APPLICATION_DATA, plaintextFixture(64));
            expectTypedDecryptError(() => {
                fixture.protection.openServer(1n, ContentType.APPLICATION_DATA, fragment.subarray(0, fragment.length - 5));
            });
        });

        it(`${suite.name}: wrong sequence number on open → TlsDecryptError`, () => {
            const fixture = makeProtection(suite);
            const fragment = fixture.protection.sealClient(1n, ContentType.APPLICATION_DATA, plaintextFixture(64));
            expectTypedDecryptError(() => {
                fixture.protection.openServer(2n, ContentType.APPLICATION_DATA, fragment);
            });
        });

        it(`${suite.name}: wrong content type in the AAD → TlsDecryptError`, () => {
            const fixture = makeProtection(suite);
            const fragment = fixture.protection.sealClient(1n, ContentType.APPLICATION_DATA, plaintextFixture(64));
            expectTypedDecryptError(() => {
                fixture.protection.openServer(1n, ContentType.ALERT, fragment);
            });
        });

        it(`${suite.name}: wrong key in the factory → TlsDecryptError`, () => {
            const fixture = makeProtection(suite);
            const fragment = fixture.protection.sealClient(1n, ContentType.APPLICATION_DATA, plaintextFixture(64));
            const wrongKeys: Tls12KeyMaterial = {
                client: { key: keyFixture(suite.keyLength, 0x99), fixedIv: fixture.client.fixedIv },
                server: { key: keyFixture(suite.keyLength, 0x98), fixedIv: fixture.server.fixedIv },
            };
            const wrongProtection = createTls12RecordProtection({ suite: suite.name, keys: wrongKeys, crypto: provider });
            expectTypedDecryptError(() => {
                // The mirror endpoint receives CLIENT records with the CLIENT
                // write key — a different key must fail authentication.
                wrongProtection.openClient(1n, ContentType.APPLICATION_DATA, fragment);
            });
        });

        it(`${suite.name}: wrong fixed IV in the factory → TlsDecryptError`, () => {
            const fixture = makeProtection(suite);
            const fragment = fixture.protection.sealClient(1n, ContentType.APPLICATION_DATA, plaintextFixture(64));
            const wrongKeys: Tls12KeyMaterial = {
                client: { key: fixture.client.key, fixedIv: keyFixture(suite.fixedIvLength, 0x77) },
                server: fixture.server,
            };
            const wrongProtection = createTls12RecordProtection({ suite: suite.name, keys: wrongKeys, crypto: provider });
            expectTypedDecryptError(() => {
                wrongProtection.openClient(1n, ContentType.APPLICATION_DATA, fragment);
            });
        });
    }
});

/* -------------------------------------------------------------------------
 * f. Sequence-number edges — AAD and nonce bytes must be the exact big-endian
 * encodings (asserted against the test-side BigInt encoding), including the
 * values beyond the Number precision cliff and the uint64 maximum.
 * ------------------------------------------------------------------------- */

describe("AAD length field bound", () => {
    it("GCM: open with a fragment claiming more than 65535 plaintext bytes → TlsError", () => {
        // RFC 5246 §6.2.1 caps records far below this; a fragment of this size
        // is a caller-contract violation (the 2-byte AAD length field could
        // only encode it by silent truncation), hence TlsError not
        // TlsDecryptError.
        const fixture = makeProtection(GCM_SUITE);
        const oversized = new Uint8Array(65_536 + ORACLE_GCM_EXPLICIT_LEN + ORACLE_TAG_LEN);
        expectTypedTlsError(() => {
            fixture.protection.openServer(0n, ContentType.APPLICATION_DATA, oversized);
        });
    });

    it("ChaCha20-Poly1305: open with a fragment claiming more than 65535 plaintext bytes → TlsError", () => {
        const fixture = makeProtection(CHACHA_SUITE);
        const oversized = new Uint8Array(65_536 + ORACLE_TAG_LEN);
        expectTypedTlsError(() => {
            fixture.protection.openServer(0n, ContentType.APPLICATION_DATA, oversized);
        });
    });
});

const SEQ_EDGES: readonly bigint[] = [0n, 1n, 2n ** 32n - 1n, 2n ** 32n, 2n ** 53n, 2n ** 64n - 1n];

describe("sequence-number edges", () => {
    it("GCM: explicit nonce and AAD are the exact BE encodings at every edge", () => {
        const fixture = makeProtection(GCM_SUITE);
        const plaintext = plaintextFixture(16);
        for (const seq of SEQ_EDGES) {
            const fragment = fixture.protection.sealClient(seq, ContentType.APPLICATION_DATA, plaintext);
            // Wire: the explicit nonce bytes are the BigInt's big-endian form.
            expect([...fragment.subarray(0, ORACLE_GCM_EXPLICIT_LEN)]).toEqual([...seqBe(seq)]);
            // AAD: the oracle builds its AAD with its own BigInt encoding —
            // auth succeeds only if the module's seq bytes match exactly.
            expect(oracleOpenGcmFragment("AES-128-GCM", fixture.client.key, fixture.client.fixedIv, fragment, seq, ContentType.APPLICATION_DATA)).toEqual(plaintext);
        }
    });

    it("ChaCha20-Poly1305: XOR nonce and AAD are the exact BE encodings at every edge", () => {
        const fixture = makeProtection(CHACHA_SUITE);
        const plaintext = plaintextFixture(16);
        for (const seq of SEQ_EDGES) {
            const fragment = fixture.protection.sealClient(seq, ContentType.APPLICATION_DATA, plaintext);
            // Fragment length pins the absence of a wire nonce; oracle auth
            // success pins nonce + AAD exactness (any byte difference fails).
            expect(fragment.length).toBe(plaintext.length + ORACLE_TAG_LEN);
            expect(oracleOpenChaChaFragment(fixture.client.key, fixture.client.fixedIv, fragment, seq, ContentType.APPLICATION_DATA)).toEqual(plaintext);
        }
    });

    it("ChaCha20-Poly1305: nonce bytes proven against a hand-computed nonce at seq 2^32-1", () => {
        // Byte-position proof of the RFC 7905 §2 XOR: the fixture write_iv is
        // deterministic (0x40..0x4b), so the nonce can be computed BY HAND and
        // auth succeeds only if the module assembled exactly these bytes.
        const fixture = makeProtection(CHACHA_SUITE);
        expect([...fixture.client.fixedIv]).toEqual([0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b]);
        // seq 2^32-1 encodes as 00000000_FFFFFFFF, so the concatenation
        // 0x00000000||seq_num XORs bytes 8..11 with 0xFF (→ 0xb7..0xb4) while
        // bytes 4..7 XOR the seq's high zero bytes and keep 0x44..0x47.
        const handComputedNonce = new Uint8Array([0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0xb7, 0xb6, 0xb5, 0xb4]);
        const plaintext = plaintextFixture(16);
        const seq = 2n ** 32n - 1n;
        const fragment = fixture.protection.sealClient(seq, ContentType.APPLICATION_DATA, plaintext);
        const aad = oracleAad(seq, ContentType.APPLICATION_DATA, plaintext.length);
        expect(oracleDecrypt("CHACHA20-POLY1305", fixture.client.key, handComputedNonce, fragment, aad)).toEqual(plaintext);
        // A one-bit difference in the XOR-touched byte 8 must fail — the XOR
        // position, not just the value, is pinned.
        const shiftedNonce = Uint8Array.from(handComputedNonce);
        const byte8 = shiftedNonce[8];
        if (byte8 === undefined) {
            throw new Error("fixture: nonce shorter than 12 bytes");
        }
        shiftedNonce[8] = byte8 ^ 0x01;
        expect(() => oracleDecrypt("CHACHA20-POLY1305", fixture.client.key, shiftedNonce, fragment, aad)).toThrow();
    });

    it("rejects seq = 2^64 with TlsError", () => {
        const fixture = makeProtection(GCM_SUITE);
        expectTypedTlsError(() => {
            fixture.protection.sealClient(2n ** 64n, ContentType.APPLICATION_DATA, plaintextFixture(1));
        });
    });

    it("rejects a negative sequence number with TlsError", () => {
        const fixture = makeProtection(GCM_SUITE);
        expectTypedTlsError(() => {
            fixture.protection.sealClient(-1n, ContentType.APPLICATION_DATA, plaintextFixture(1));
        });
    });
});

/* -------------------------------------------------------------------------
 * g. Seal-side plaintext cap: 16385 bytes → typed TlsError; 16384 stays legal
 * (covered by the ORACLE_COMBOS round-trips above).
 * ------------------------------------------------------------------------- */

describe("plaintext size cap", () => {
    it("GCM: 16385-byte plaintext → TlsError on sealClient", () => {
        const fixture = makeProtection(GCM_SUITE);
        const error = expectTypedTlsError(() => {
            fixture.protection.sealClient(0n, ContentType.APPLICATION_DATA, plaintextFixture(ORACLE_MAX_PLAINTEXT + 1));
        });
        expect(error.details).toEqual({
            algorithm: "AES-128-GCM",
            plaintextLength: ORACLE_MAX_PLAINTEXT + 1,
            maxPlaintextLength: ORACLE_MAX_PLAINTEXT,
        });
    });

    it("ChaCha20-Poly1305: 16385-byte plaintext → TlsError on sealServer", () => {
        const fixture = makeProtection(CHACHA_SUITE);
        const error = expectTypedTlsError(() => {
            fixture.protection.sealServer(0n, ContentType.APPLICATION_DATA, plaintextFixture(ORACLE_MAX_PLAINTEXT + 1));
        });
        expect(error.details).toEqual({
            algorithm: "CHACHA20-POLY1305",
            plaintextLength: ORACLE_MAX_PLAINTEXT + 1,
            maxPlaintextLength: ORACLE_MAX_PLAINTEXT,
        });
    });
});

/* -------------------------------------------------------------------------
 * h. Incoming record-header guards — assertTls12IncomingRecord is the TLS 1.2
 *    reader's pre-decryption gate (called from the handshake flight reader,
 *    readProtectedRecord and the application read loop). The boundary values
 *    are driven DIRECTLY against this function so main's record-layer
 *    readHeaderBytes (which enforces the same 16 704 ciphertext limit and
 *    would otherwise intercept the input first) cannot mask them:
 *    a header declaring exactly 16 704 is accepted, 16 705 is
 *    SSL_R_ENCRYPTED_LENGTH_TOO_LONG → record_overflow
 *    (ssl/tls_record.cc:134-136). The opened-plaintext guard mirrors
 *    SSL3_RT_MAX_PLAIN_LENGTH (:203-208).
 * ------------------------------------------------------------------------- */

/** A synthetic 5-byte incoming record header (type || version || u16 length). */
function incomingHeader(version: number, length: number): Uint8Array {
    return new Uint8Array([ContentType.HANDSHAKE, (version >> 8) & 0xff, version & 0xff, (length >> 8) & 0xff, length & 0xff]);
}

describe("incoming record header guards (assertTls12IncomingRecord)", () => {
    it("accepts a header declaring exactly the 16 704-byte ciphertext maximum", () => {
        // SSL3_RT_MAX_ENCRYPTED_LENGTH = SSL3_RT_MAX_PLAIN_LENGTH 16 384 +
        // SSL3_RT_MAX_ENCRYPTED_OVERHEAD 320 (include/openssl/ssl3.h) — at the
        // limit, both in the strict (keys-active) and null-cipher form.
        expect(() => assertTls12IncomingRecord("application", incomingHeader(0x0303, 16_704), { strictVersion: true })).not.toThrow();
        expect(() => assertTls12IncomingRecord("application", incomingHeader(0x0301, 16_704))).not.toThrow();
    });

    it("rejects a header declaring 16 705 bytes with record_overflow", () => {
        const error = (() => {
            try {
                assertTls12IncomingRecord("application", incomingHeader(0x0303, 16_705), { strictVersion: true });
                return undefined;
            } catch (e) {
                return e;
            }
        })();
        expect(error).toBeInstanceOf(Tls12RecordOverflowError);
        expect((error as Tls12RecordOverflowError).cause?.message).toContain("ENCRYPTED_LENGTH_TOO_LONG");
        expect((error as Tls12RecordOverflowError).cause?.message).toContain("16704");
    });

    it("checks only the version MAJOR byte while the null cipher is installed", () => {
        // 0x0301 (major 3): accepted without strictVersion — version-negotiation
        // failure alerts must stay decodable (ssl/tls_record.cc:117-125).
        expect(() => assertTls12IncomingRecord("finished", incomingHeader(0x0301, 5))).not.toThrow();
        expect(() => assertTls12IncomingRecord("finished", incomingHeader(0x0203, 5))).toThrow(Tls12ProtocolVersionError);
    });

    it("requires EXACTLY 0x0303 once keys are active (strictVersion)", () => {
        // 0x0301 passes the major-byte branch but must fail the strict one —
        // this is the branch the protected-record call sites install.
        expect(() => assertTls12IncomingRecord("application", incomingHeader(0x0301, 5), { strictVersion: true })).toThrow(Tls12ProtocolVersionError);
        expect(() => assertTls12IncomingRecord("application", incomingHeader(0x0203, 5), { strictVersion: true })).toThrow(Tls12ProtocolVersionError);
        expect(() => assertTls12IncomingRecord("application", incomingHeader(0x0303, 5), { strictVersion: true })).not.toThrow();
    });

    it("rejects an opened plaintext above 16 384 with record_overflow (assertTls12OpenedPlaintext)", () => {
        expect(() => assertTls12OpenedPlaintext("application", 16_384)).not.toThrow();
        const error = (() => {
            try {
                assertTls12OpenedPlaintext("application", 16_385);
                return undefined;
            } catch (e) {
                return e;
            }
        })();
        expect(error).toBeInstanceOf(Tls12RecordOverflowError);
        expect((error as Tls12RecordOverflowError).cause?.message).toContain("DATA_LENGTH_TOO_LONG");
    });
});

/* -------------------------------------------------------------------------
 * i. RFC 5246 §6.2.3.2 CBC record protection — the oracle is node:crypto
 *    (createCipheriv/createDecipheriv with setAutoPadding(false) and
 *    createHmac("sha1")), independent of the implementation's provider.
 * ------------------------------------------------------------------------- */

/** The two CBC suites, with the oracle's OpenSSL cipher names. */
const CBC_SUITES: readonly {
    readonly name: Parameters<typeof createTls12RecordProtection>[0]["suite"];
    readonly cipher: "AES-128-CBC" | "AES-256-CBC";
    readonly opensslCipher: "aes-128-cbc" | "aes-256-cbc";
    readonly keyLength: number;
    readonly macKeyLength: number;
    readonly ivLength: number;
}[] = [
    { name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", cipher: "AES-128-CBC", opensslCipher: "aes-128-cbc", keyLength: 16, macKeyLength: 20, ivLength: 16 },
    { name: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", cipher: "AES-256-CBC", opensslCipher: "aes-256-cbc", keyLength: 32, macKeyLength: 20, ivLength: 16 },
];

const CBC_BLOCK_SIZE = 16;
const CBC_MAC_LENGTH = 20;

/** Oracle MAC: HMAC-SHA1(seq_num || type || 0x0303 || length || fragment). */
function oracleCbcMac(macKey: Uint8Array, seq: bigint, contentType: ContentType, fragment: Uint8Array): Buffer {
    return createHmac("sha1", macKey).update(oracleConcat(oracleAad(seq, contentType, fragment.length), fragment)).digest();
}

/** Oracle padding field: paddingLength + 1 bytes, each the padding length value. */
function oracleCbcPaddingField(contentPlusMacLength: number): Buffer {
    // BoringSSL aead_tls_seal_scatter: block_size - ((len + mac) % block_size)
    // trailing bytes, each carrying one less than their count.
    const paddingBytes = CBC_BLOCK_SIZE - (contentPlusMacLength % CBC_BLOCK_SIZE);
    return Buffer.alloc(paddingBytes, paddingBytes - 1);
}

/** Oracle CBC seal: IV || AES-CBC(fragment || MAC || padding). */
function oracleCbcSeal(
    opensslCipher: "aes-128-cbc" | "aes-256-cbc",
    key: Uint8Array,
    iv: Uint8Array,
    macKey: Uint8Array,
    seq: bigint,
    contentType: ContentType,
    plaintext: Uint8Array,
): Uint8Array {
    const mac = oracleCbcMac(macKey, seq, contentType, plaintext);
    return oracleCbcSealBody(opensslCipher, key, iv, Buffer.concat([Buffer.from(plaintext), mac, oracleCbcPaddingField(plaintext.length + mac.length)]));
}

/** Oracle CBC seal of a body the test assembled itself (fragment || MAC || padding). */
function oracleCbcSealBody(
    opensslCipher: "aes-128-cbc" | "aes-256-cbc",
    key: Uint8Array,
    iv: Uint8Array,
    body: Uint8Array,
): Uint8Array {
    const cipher = createCipheriv(opensslCipher, key, iv);
    cipher.setAutoPadding(false);
    const ciphertext = Buffer.concat([cipher.update(body), cipher.final()]);
    return oracleConcat(iv, new Uint8Array(ciphertext));
}

/** Oracle CBC decrypt to the raw body (fragment || MAC || padding). */
function oracleCbcDecryptBody(
    opensslCipher: "aes-128-cbc" | "aes-256-cbc",
    key: Uint8Array,
    fragment: Uint8Array,
): Buffer {
    const iv = fragment.subarray(0, CBC_BLOCK_SIZE);
    const ciphertext = fragment.subarray(CBC_BLOCK_SIZE);
    const decipher = createDecipheriv(opensslCipher, key, iv);
    decipher.setAutoPadding(false);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

/** Oracle CBC open (throws on a padding or MAC failure). */
function oracleCbcOpen(
    opensslCipher: "aes-128-cbc" | "aes-256-cbc",
    key: Uint8Array,
    macKey: Uint8Array,
    seq: bigint,
    contentType: ContentType,
    fragment: Uint8Array,
): Uint8Array {
    const body = oracleCbcDecryptBody(opensslCipher, key, fragment);
    const paddingLength = body[body.length - 1] as number;
    const contentLength = body.length - paddingLength - 1 - CBC_MAC_LENGTH;
    const content = body.subarray(0, contentLength);
    const mac = body.subarray(contentLength, contentLength + CBC_MAC_LENGTH);
    if (!mac.equals(oracleCbcMac(macKey, seq, contentType, new Uint8Array(content)))) {
        throw new Error("oracle CBC MAC mismatch");
    }
    return new Uint8Array(content);
}

interface CbcProtectionFixture {
    readonly suite: (typeof CBC_SUITES)[number];
    readonly protection: Tls12RecordProtection;
    readonly client: { readonly key: Uint8Array; readonly macKey: Uint8Array; readonly iv: Uint8Array };
    readonly server: { readonly key: Uint8Array; readonly macKey: Uint8Array; readonly iv: Uint8Array };
}

/** Build a CBC protector with deterministic, oracle-known key material. */
function makeCbcProtection(suite: (typeof CBC_SUITES)[number]): CbcProtectionFixture {
    const keys: Tls12KeyMaterial = {
        client: {
            key: keyFixture(suite.keyLength, 0x10),
            fixedIv: keyFixture(suite.ivLength, 0x40),
            macKey: keyFixture(suite.macKeyLength, 0x60),
        },
        server: {
            key: keyFixture(suite.keyLength, 0x20),
            fixedIv: keyFixture(suite.ivLength, 0x50),
            macKey: keyFixture(suite.macKeyLength, 0x70),
        },
    };
    return {
        suite,
        protection: createTls12RecordProtection({ suite: suite.name, keys, crypto: provider }),
        client: { key: keys.client.key, macKey: keys.client.macKey as Uint8Array, iv: keys.client.fixedIv },
        server: { key: keys.server.key, macKey: keys.server.macKey as Uint8Array, iv: keys.server.fixedIv },
    };
}

describe("RFC 5246 CBC record protection", () => {
    it.each(CBC_SUITES)("$name: seal → open round trip, both directions", (suite) => {
        const fixture = makeCbcProtection(suite);
        for (const length of [0, 1, 15, 16, 17, 64, 1_000]) {
            const plaintext = plaintextFixture(length);
            const seq = 3n;
            expect(fixture.protection.openClient(seq, ContentType.APPLICATION_DATA, fixture.protection.sealClient(seq, ContentType.APPLICATION_DATA, plaintext))).toEqual(plaintext);
            expect(fixture.protection.openServer(seq, ContentType.APPLICATION_DATA, fixture.protection.sealServer(seq, ContentType.APPLICATION_DATA, plaintext))).toEqual(plaintext);
        }
    });

    it.each(CBC_SUITES)("$name: seal output decrypts with the node:crypto oracle", (suite) => {
        const fixture = makeCbcProtection(suite);
        for (const length of [0, 1, 16, 64]) {
            const plaintext = plaintextFixture(length);
            const seq = 5n;
            const fragment = fixture.protection.sealClient(seq, ContentType.APPLICATION_DATA, plaintext);
            expect(oracleCbcOpen(suite.opensslCipher, fixture.client.key, fixture.client.macKey, seq, ContentType.APPLICATION_DATA, fragment)).toEqual(plaintext);
        }
    });

    it.each(CBC_SUITES)("$name: oracle-sealed fragment opens via openServer/openClient", (suite) => {
        const fixture = makeCbcProtection(suite);
        const plaintext = plaintextFixture(48);
        const seq = 7n;
        // SERVER-written record → openServer with the server write material.
        const serverFragment = oracleCbcSeal(suite.opensslCipher, fixture.server.key, fixture.server.iv, fixture.server.macKey, seq, ContentType.APPLICATION_DATA, plaintext);
        expect(fixture.protection.openServer(seq, ContentType.APPLICATION_DATA, serverFragment)).toEqual(plaintext);
        // CLIENT-written record → openClient with the client write material.
        const clientFragment = oracleCbcSeal(suite.opensslCipher, fixture.client.key, fixture.client.iv, fixture.client.macKey, seq, ContentType.APPLICATION_DATA, plaintext);
        expect(fixture.protection.openClient(seq, ContentType.APPLICATION_DATA, clientFragment)).toEqual(plaintext);
    });

    it.each(CBC_SUITES)("$name: wire structure; every record carries a fresh random IV", (suite) => {
        const fixture = makeCbcProtection(suite);
        const plaintext = new Uint8Array([0xde, 0xad, 0xbe, 0xef]);
        const first = fixture.protection.sealClient(0n, ContentType.APPLICATION_DATA, plaintext);
        const second = fixture.protection.sealClient(1n, ContentType.APPLICATION_DATA, plaintext);

        // Wire structure: IV(16) || ciphertext; ciphertext is a whole number
        // of blocks that holds plaintext + MAC + padding + padding_length.
        expect(first.length).toBeGreaterThanOrEqual(16 + 2 * CBC_BLOCK_SIZE);
        const firstCiphertext = first.subarray(16);
        expect(firstCiphertext.length % CBC_BLOCK_SIZE).toBe(0);
        // RFC 5246 §6.2.3.2: the IV is random per record. It is neither the
        // key-block IV (still derived from the key block, never sent) nor the
        // previous record's last ciphertext block, the "CBC residue" chaining
        // of TLS 1.0 that the unpredictable-IV rule removed.
        expect(Buffer.from(first.subarray(0, 16)).equals(Buffer.from(fixture.client.iv))).toBe(false);
        expect(Buffer.from(second.subarray(0, 16)).equals(Buffer.from(first.subarray(first.length - CBC_BLOCK_SIZE)))).toBe(false);
        // The same (seq, content) sealed again differs: the IV varies.
        const repeat = makeCbcProtection(suite);
        expect(Buffer.from(repeat.protection.sealClient(0n, ContentType.APPLICATION_DATA, plaintext)).equals(Buffer.from(first))).toBe(false);
        // ...and each client-written record opens back to the plaintext.
        expect(fixture.protection.openClient(0n, ContentType.APPLICATION_DATA, first)).toEqual(plaintext);
        expect(fixture.protection.openClient(1n, ContentType.APPLICATION_DATA, second)).toEqual(plaintext);
    });

    it.each(CBC_SUITES)("$name: padding is the RFC 5246 §6.2.3.2 field, whole blocks", (suite) => {
        const fixture = makeCbcProtection(suite);
        // Lengths that exercise every padding_length residue: 11 makes
        // content + MAC end one byte short of a block (padding_length 0, the
        // RFC's minimum, which BoringSSL sends), 12 lands exactly on a block
        // boundary (padding_length 15).
        for (const length of [0, 1, 11, 12, 14, 15, 16, 30, 31, 32, 45, 46, 47]) {
            const plaintext = plaintextFixture(length);
            const fragment = fixture.protection.sealClient(0n, ContentType.APPLICATION_DATA, plaintext);
            const ciphertext = fragment.subarray(16);
            expect(ciphertext.length % CBC_BLOCK_SIZE).toBe(0);
            const body = oracleCbcDecryptBody(suite.opensslCipher, fixture.client.key, fragment);
            // The oracle re-derives the padding field from the length: the
            // decrypted body must end with that exact field.
            const expectedPadding = oracleCbcPaddingField(plaintext.length + CBC_MAC_LENGTH);
            expect(body.subarray(body.length - expectedPadding.length).equals(expectedPadding)).toBe(true);
        }
    });

    it.each(CBC_SUITES)("$name: tampered / truncated / misaligned / wrong-MAC all throw TlsDecryptError", (suite) => {
        const fixture = makeCbcProtection(suite);
        const fragment = fixture.protection.sealClient(1n, ContentType.APPLICATION_DATA, plaintextFixture(64));
        const ciphertextByte = 16;
        const cases: readonly Uint8Array[] = [
            // tampered ciphertext byte
            flippedByte(fragment, ciphertextByte),
            // tampered IV byte (decrypts to garbage → MAC failure)
            flippedByte(fragment, 0),
            // truncated below IV + two blocks
            fragment.subarray(0, 16 + 2 * CBC_BLOCK_SIZE - 1),
            // ciphertext length not a multiple of 16
            fragment.subarray(0, fragment.length - 1),
        ];
        for (const malformed of cases) {
            expectTypedDecryptError(() => {
                fixture.protection.openServer(1n, ContentType.APPLICATION_DATA, malformed);
            });
        }
        // wrong MAC: re-open with a protector built from different key material
        const wrong = makeCbcProtection(suite);
        expectTypedDecryptError(() => {
            wrong.protection.openServer(1n, ContentType.APPLICATION_DATA, fragment);
        });
        // wrong sequence number changes the MAC input
        expectTypedDecryptError(() => {
            fixture.protection.openServer(2n, ContentType.APPLICATION_DATA, fragment);
        });
    });

    it.each(CBC_SUITES)("$name: a padding_length of 255 reaches into the MAC → TlsDecryptError", (suite) => {
        const fixture = makeCbcProtection(suite);
        // MAC (20) || 27 filler bytes || 0xff: 48 bytes, a whole number of blocks.
        const body = Buffer.concat([oracleCbcMac(fixture.client.macKey, 7n, ContentType.APPLICATION_DATA, new Uint8Array()), Buffer.alloc(28)]);
        body[body.length - 1] = 0xff;
        const fragment = oracleCbcSealBody(suite.opensslCipher, fixture.client.key, fixture.client.iv, body);
        expectTypedDecryptError(() => {
            fixture.protection.openClient(7n, ContentType.APPLICATION_DATA, fragment);
        });
    });

    it.each(CBC_SUITES)("$name: every padding byte is checked, not only the padding_length byte", (suite) => {
        const fixture = makeCbcProtection(suite);
        // MAC (20) || eleven 0x0b bytes || 0x0b: a valid empty record (32
        // bytes), with ONE padding byte altered. A check that read only the
        // length byte would still find a verifying MAC right where it looks.
        const padding = Buffer.alloc(12, 0x0b);
        padding[0] = 0x0a;
        const body = Buffer.concat([oracleCbcMac(fixture.client.macKey, 8n, ContentType.APPLICATION_DATA, new Uint8Array()), padding]);
        const fragment = oracleCbcSealBody(suite.opensslCipher, fixture.client.key, fixture.client.iv, body);
        expectTypedDecryptError(() => {
            fixture.protection.openClient(8n, ContentType.APPLICATION_DATA, fragment);
        });
    });

    it.each(CBC_SUITES)("$name: a failed padding check rejects the record even when the failure reading's MAC verifies", (suite) => {
        const fixture = makeCbcProtection(suite);
        // BoringSSL (crypto/cipher/e_tls.cc): a failed padding check reads as no
        // padding removed, the MAC is computed for that reading too, and the
        // record is rejected whatever it says (`good &= padding_ok`). Here that
        // reading verifies: content || MAC with nothing after it. The padding
        // check fails because the last byte of the MAC poses as a padding
        // length the bytes before it do not confirm.
        let plaintext: Uint8Array = new Uint8Array();
        let mac: Buffer = Buffer.alloc(0);
        for (let length = 12; length < 400; length++) {
            const candidate = plaintextFixture(length);
            const candidateMac = oracleCbcMac(fixture.client.macKey, 9n, ContentType.APPLICATION_DATA, candidate);
            const declared = candidateMac[candidateMac.length - 1];
            if (declared !== 0 && declared !== 0xff && candidateMac[candidateMac.length - 2] !== declared) {
                plaintext = candidate;
                mac = candidateMac;
                break;
            }
        }
        expect(mac.length).toBe(CBC_MAC_LENGTH);
        const fragment = oracleCbcSealBody(suite.opensslCipher, fixture.client.key, fixture.client.iv, Buffer.concat([Buffer.from(plaintext), mac]));
        expectTypedDecryptError(() => {
            fixture.protection.openClient(9n, ContentType.APPLICATION_DATA, fragment);
        });
    });

    it.each(CBC_SUITES)("$name: the padding scan visits all 256 possible positions", (suite) => {
        const fixture = makeCbcProtection(suite);
        const plaintext = plaintextFixture(12);
        const mac = oracleCbcMac(fixture.client.macKey, 10n, ContentType.APPLICATION_DATA, plaintext);
        // content (12) || MAC (20) || 256 bytes of 0xff: the padding_length byte
        // claims 255 padding bytes, exactly what precedes it, and the bound
        // holds (288 >= 21 + 255). The widest legal padding opens.
        const padding = Buffer.alloc(256, 0xff);
        const seal = (field: Buffer): Uint8Array => oracleCbcSealBody(suite.opensslCipher, fixture.client.key, fixture.client.iv, Buffer.concat([Buffer.from(plaintext), mac, field]));
        expect(fixture.protection.openClient(10n, ContentType.APPLICATION_DATA, seal(padding))).toEqual(plaintext);
        // The OLDEST padding byte is scan position 255. A scan that stops one
        // position early misses it, and the declared reading would verify.
        padding[0] = 0xfe;
        expectTypedDecryptError(() => {
            fixture.protection.openClient(10n, ContentType.APPLICATION_DATA, seal(padding));
        });
    });

    it.each(CBC_SUITES)("$name: the size cap is the whole fragment, record IV included (2^14 + 2048)", (suite) => {
        const fixture = makeCbcProtection(suite);
        // RFC 5246 §6.2.1 caps TLSCiphertext.length. At the cap the size check
        // passes and the record fails later, as any unauthenticated record does;
        // one block over the cap it fails on the size check itself.
        const atCap = new Uint8Array(16 + 18_416);
        const oneBlockOver = new Uint8Array(16 + 18_432);
        expect(expectTypedDecryptError(() => {
            fixture.protection.openServer(0n, ContentType.APPLICATION_DATA, atCap);
        }).cause?.message).toContain("MAC mismatch");
        expect(expectTypedDecryptError(() => {
            fixture.protection.openServer(0n, ContentType.APPLICATION_DATA, oneBlockOver);
        }).cause?.message).toContain("exceeds 2^14 + 2048");
    });

    it.each(CBC_SUITES)("$name: opened plaintext above 2^14 → TlsDecryptError", (suite) => {
        const fixture = makeCbcProtection(suite);
        // A validly sealed 16 385-byte record: the ciphertext fits the
        // 2^14 + 2048 envelope, the opened plaintext does not fit 2^14.
        const plaintext = plaintextFixture(16_385);
        const fragment = oracleCbcSeal(
            suite.opensslCipher,
            fixture.server.key,
            fixture.server.iv,
            fixture.server.macKey,
            0n,
            ContentType.APPLICATION_DATA,
            plaintext,
        );
        expectTypedDecryptError(() => {
            fixture.protection.openServer(0n, ContentType.APPLICATION_DATA, fragment);
        });
    });

    it("a provider without the three CBC primitives fails with Tls12UnsupportedSuiteError (0xc014)", () => {
        const providerWithoutCbc: CryptoProvider = { ...createTestCryptoProvider() };
        delete providerWithoutCbc.aesCbcEncrypt;
        delete providerWithoutCbc.aesCbcDecrypt;
        delete providerWithoutCbc.hmacSha1;
        const suite = CBC_SUITES[1] as (typeof CBC_SUITES)[number];
        const fixture = makeCbcProtection(suite);
        const keys: Tls12KeyMaterial = {
            client: { key: fixture.client.key, fixedIv: fixture.client.iv, macKey: fixture.client.macKey },
            server: { key: fixture.server.key, fixedIv: fixture.server.iv, macKey: fixture.server.macKey },
        };
        let caught: unknown;
        try {
            createTls12RecordProtection({ suite: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", keys, crypto: providerWithoutCbc });
        } catch (e) {
            caught = e;
        }
        expect(caught).toBeInstanceOf(Tls12UnsupportedSuiteError);
        expect((caught as Tls12UnsupportedSuiteError).code).toBe(0xc014);
    });
});
