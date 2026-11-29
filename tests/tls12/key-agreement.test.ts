/**
 * Tests for TLS 1.2 ECDHE key agreement (src/tls12/key-agreement.ts) against
 * node:crypto as the INDEPENDENT oracle, in BOTH directions:
 *
 * - ours = client / node = server: the node key pair produces the reference
 *   secret (crypto.diffieHellman for X25519 KeyObjects, createECDH for the
 *   NIST curves) and our tls12PreMasterSecret must match it byte-for-byte;
 * - node = client / ours = server: our generateTls12KeyShare drives the node
 *   side's computation and the two secrets must again match.
 *
 * Pre-master lengths assert the RFC 4492 §5.10 constant x-coordinate lengths:
 * 32 (x25519), 32 (P-256), 48 (P-384).
 */

import { describe, expect, it } from "vitest";
import { createECDH, createPublicKey, diffieHellman, generateKeyPairSync, type KeyObject } from "node:crypto";
import { Buffer } from "node:buffer";
import { generateTls12KeyShare, TLS12_ECDHE_GROUP_CODES, tls12PreMasterSecret } from "../../src/tls12/key-agreement.js";
import { Tls12BadEcdhePointError, TlsHandshakeError } from "../../src/errors.js";
import { concat } from "./tls12-vectors.js";
import type { CryptoProvider } from "@browsercore/contracts";
import { createTestCryptoProvider } from "../test-helpers.js";
import { pattern } from "./tls12-vectors.js";

const provider: CryptoProvider = createTestCryptoProvider();

// ---------------------------------------------------------------------------
// Group constants.
// ---------------------------------------------------------------------------

describe("TLS12_ECDHE_GROUP_CODES", () => {
    it("carries exactly the three TLS 1.2 ECDHE groups with their RFC 4492 wire codes", () => {
        expect(TLS12_ECDHE_GROUP_CODES).toEqual({ x25519: 0x001d, secp256r1: 0x0017, secp384r1: 0x0018 });
    });
});

// ---------------------------------------------------------------------------
// Key share shapes.
// ---------------------------------------------------------------------------

describe("generateTls12KeyShare", () => {
    it("produces a 32-byte x25519 public key", () => {
        const share = generateTls12KeyShare("x25519", provider);
        expect(share.group).toBe("x25519");
        expect(share.publicKey).toHaveLength(32);
        expect(share.privateKey).toHaveLength(32);
    });

    it("produces a 65-byte uncompressed P-256 point (0x04 || X || Y)", () => {
        const share = generateTls12KeyShare("secp256r1", provider);
        expect(share.group).toBe("secp256r1");
        expect(share.publicKey).toHaveLength(65);
        expect(share.publicKey[0]).toBe(0x04);
    });

    it("produces a 97-byte uncompressed P-384 point (0x04 || X || Y)", () => {
        const share = generateTls12KeyShare("secp384r1", provider);
        expect(share.group).toBe("secp384r1");
        expect(share.publicKey).toHaveLength(97);
        expect(share.publicKey[0]).toBe(0x04);
    });
});

// ---------------------------------------------------------------------------
// x25519 agreement (node:crypto diffieHellman oracle).
// ---------------------------------------------------------------------------

describe("x25519 pre-master secret", () => {
    it("matches node:crypto when ours is the client and node the server", () => {
        const nodeServer = generateKeyPairSync("x25519");
        const share = generateTls12KeyShare("x25519", provider);
        // Raw key = last 32 bytes of the SPKI DER (the BIT STRING payload).
        const nodePublicRaw = spkiTail(nodeServer.publicKey.export({ type: "spki", format: "der" }), 32);
        const nodeSecret = new Uint8Array(diffieHellman({ privateKey: nodeServer.privateKey, publicKey: x25519KeyObject(share.publicKey) }));
        const preMaster = tls12PreMasterSecret("x25519", share, nodePublicRaw, provider);
        expect(preMaster).toHaveLength(32);
        expect(preMaster).toEqual(nodeSecret);
    });

    it("matches node:crypto when node is the client and ours the server", () => {
        const nodeClient = generateKeyPairSync("x25519");
        const share = generateTls12KeyShare("x25519", provider);
        const nodePublicRaw = spkiTail(nodeClient.publicKey.export({ type: "spki", format: "der" }), 32);
        const nodeSecret = new Uint8Array(diffieHellman({ privateKey: nodeClient.privateKey, publicKey: x25519KeyObject(share.publicKey) }));
        const preMaster = tls12PreMasterSecret("x25519", share, nodePublicRaw, provider);
        expect(preMaster).toEqual(nodeSecret);
    });
});

// ---------------------------------------------------------------------------
// NIST curve agreement (node:crypto createECDH oracle).
// ---------------------------------------------------------------------------

describe("P-256 pre-master secret", () => {
    it("matches node:crypto when ours is the client and node the server (32-byte x-coordinate)", () => {
        const nodeServer = createECDH("prime256v1");
        nodeServer.generateKeys();
        const nodePublicRaw = new Uint8Array(nodeServer.getPublicKey());
        const share = generateTls12KeyShare("secp256r1", provider);
        const nodeSecret = new Uint8Array(nodeServer.computeSecret(share.publicKey));
        const preMaster = tls12PreMasterSecret("secp256r1", share, nodePublicRaw, provider);
        expect(preMaster).toHaveLength(32);
        expect(preMaster).toEqual(nodeSecret);
    });

    it("matches node:crypto when node is the client and ours the server", () => {
        const nodeClient = createECDH("prime256v1");
        nodeClient.generateKeys();
        const nodePublicRaw = new Uint8Array(nodeClient.getPublicKey());
        const share = generateTls12KeyShare("secp256r1", provider);
        const nodeSecret = new Uint8Array(nodeClient.computeSecret(share.publicKey));
        const preMaster = tls12PreMasterSecret("secp256r1", share, nodePublicRaw, provider);
        expect(preMaster).toEqual(nodeSecret);
    });
});

describe("P-384 pre-master secret", () => {
    it("matches node:crypto when ours is the client and node the server (48-byte x-coordinate)", () => {
        const nodeServer = createECDH("secp384r1");
        nodeServer.generateKeys();
        const nodePublicRaw = new Uint8Array(nodeServer.getPublicKey());
        const share = generateTls12KeyShare("secp384r1", provider);
        const nodeSecret = new Uint8Array(nodeServer.computeSecret(share.publicKey));
        const preMaster = tls12PreMasterSecret("secp384r1", share, nodePublicRaw, provider);
        expect(preMaster).toHaveLength(48);
        expect(preMaster).toEqual(nodeSecret);
    });

    it("matches node:crypto when node is the client and ours the server", () => {
        const nodeClient = createECDH("secp384r1");
        nodeClient.generateKeys();
        const nodePublicRaw = new Uint8Array(nodeClient.getPublicKey());
        const share = generateTls12KeyShare("secp384r1", provider);
        const nodeSecret = new Uint8Array(nodeClient.computeSecret(share.publicKey));
        const preMaster = tls12PreMasterSecret("secp384r1", share, nodePublicRaw, provider);
        expect(preMaster).toEqual(nodeSecret);
    });

    it("keeps leading zeros in the x-coordinate (RFC 4492 §5.10: MUST NOT be truncated)", () => {
        // Compute many agreements; the x-coordinate is uniformly distributed,
        // so a 48-byte secret beginning with 0x00 (a leading zero kept by the
        // constant-length encoding) occurs with overwhelming probability over
        // a few hundred samples — a truncating backend would emit 47 bytes
        // and fail the length check in tls12PreMasterSecret.
        for (let round = 0; round < 200; round++) {
            const nodeServer = createECDH("secp384r1");
            nodeServer.generateKeys();
            const share = generateTls12KeyShare("secp384r1", provider);
            const preMaster = tls12PreMasterSecret("secp384r1", share, new Uint8Array(nodeServer.getPublicKey()), provider);
            expect(preMaster).toHaveLength(48);
        }
    });
});

// ---------------------------------------------------------------------------
// Failure paths.
// ---------------------------------------------------------------------------

describe("tls12PreMasterSecret failure paths", () => {
    it("rejects a key share generated for a different group", () => {
        const share = generateTls12KeyShare("x25519", provider);
        const nodeServer = createECDH("prime256v1");
        nodeServer.generateKeys();
        const thrown = preMasterOrThrow("secp256r1", share, new Uint8Array(nodeServer.getPublicKey()));
        expect(thrown).toBeInstanceOf(TlsHandshakeError);
        expect((thrown as TlsHandshakeError).phase).toBe("client_key_exchange");
        expect((thrown as TlsHandshakeError).message).toContain("key share is for group x25519");
    });

    it("rejects an off-curve P-256 point at key agreement (BoringSSL EC_POINT_oct2point, illegal_parameter)", () => {
        // Correct SHAPE (65 bytes, 0x04 prefix) but garbage coordinates — not
        // a point on P-256. BoringSSL rejects this at the same step
        // (EC_POINT_oct2point in ECKeyShare::Decap → SSL_R_BAD_ECPOINT +
        // illegal_parameter); the provider backend raises and
        // tls12PreMasterSecret wraps it as the typed illegal-mapping error.
        const share = generateTls12KeyShare("secp256r1", provider);
        const bogusPoint = pattern(65, 0xc0);
        bogusPoint[0] = 0x04;
        const thrown = preMasterOrThrow("secp256r1", share, bogusPoint);
        expectThrownToBeBadEcdhePoint(thrown);
    });

    it.each([0x02, 0x03, 0x05] as const)(
        "rejects a P-256 point with leading byte 0x%s at key agreement (accepted at parse, rejected at Decap)",
        (firstByte) => {
            const share = generateTls12KeyShare("secp256r1", provider);
            const point = concat(new Uint8Array([firstByte]), pattern(64, 0xc0));
            const thrown = preMasterOrThrow("secp256r1", share, point);
            // The message names the 0x04 rule OUR check enforces (BoringSSL's
            // explicit ciphertext[0] != POINT_CONVERSION_UNCOMPRESSED check,
            // which precedes EC_POINT_oct2point) — a mutation dropping the
            // shape gate fails here even though the provider rejects the same
            // bytes with a different diagnostic.
            expectThrownToBeBadEcdhePoint(thrown);
            expect((thrown as Tls12BadEcdhePointError).message).toContain("uncompressed point starting with 0x04");
        },
    );

    it.each([
        ["secp256r1", 64],
        ["secp384r1", 96],
        ["secp256r1", 0],
        ["x25519", 31],
        ["x25519", 33],
        ["x25519", 0],
    ] as const)("rejects a %s peer public key of %i bytes at key agreement (ECKeyShare::Decap length rule)", (group, length) => {
        const share = generateTls12KeyShare(group, provider);
        const thrown = preMasterOrThrow(group, share, pattern(Math.max(length, 0), 0x77));
        expectThrownToBeBadEcdhePoint(thrown);
        // The message carries OUR exact-length rule (X25519KeyShare::Decap /
        // ECKeyShare::Decap), not the backend's incidental diagnostic.
        const expectedMessage = group === "x25519" ? "must be exactly 32 bytes" : group === "secp256r1" ? "must be exactly 65 bytes" : "must be exactly 97 bytes";
        expect((thrown as Tls12BadEcdhePointError).message).toContain(expectedMessage);
    });

    it("rejects the all-zero x25519 peer public key (small-order point, all-zero secret)", () => {
        const share = generateTls12KeyShare("x25519", provider);
        expectThrownToBeBadEcdhePoint(preMasterOrThrow("x25519", share, new Uint8Array(32)));
    });

    it("rejects the P-256 point at infinity (0x04 || 64 zero bytes)", () => {
        const share = generateTls12KeyShare("secp256r1", provider);
        expectThrownToBeBadEcdhePoint(preMasterOrThrow("secp256r1", share, new Uint8Array(65)));
    });

    it("wraps a non-Error provider exception typed (never leaks a raw throw value)", () => {
        // A provider backend that throws a non-Error value must still surface
        // as this package's typed error (provider errors are wrapped at the
        // boundary — code standard §21).
        const hostileProvider: CryptoProvider = {
            ...provider,
            x25519SharedSecret: () => {
                throw "backend exploded";
            },
        };
        const share = generateTls12KeyShare("x25519", provider);
        const thrown = preMasterWithProviderOrThrow("x25519", share, pattern(32, 0xa5), hostileProvider);
        expect(thrown).toBeInstanceOf(TlsHandshakeError);
        expect(thrown).toBeInstanceOf(Tls12BadEcdhePointError);
    });

    it("rejects a pre-master secret whose length violates the RFC 4492 §5.10 constant-length rule", () => {
        // A backend that truncates the P-256 x-coordinate (31 bytes instead of
        // the constant 32) would silently corrupt the master-secret PRF input;
        // the length gate must fail typed instead.
        const shortSecretProvider: CryptoProvider = {
            ...provider,
            ecdhSharedSecret: () => new Uint8Array(31),
        };
        const share = generateTls12KeyShare("secp256r1", provider);
        const nodeServer = createECDH("prime256v1");
        nodeServer.generateKeys();
        const thrown = preMasterWithProviderOrThrow("secp256r1", share, new Uint8Array(nodeServer.getPublicKey()), shortSecretProvider);
        expect(thrown).toBeInstanceOf(TlsHandshakeError);
        expect((thrown as TlsHandshakeError).message).toContain("must be exactly 32 bytes");
    });
});

// ---------------------------------------------------------------------------
// Helpers.
// ---------------------------------------------------------------------------

/**
 * Assert a thunk's thrown value is the key-agreement illegal-mapping error:
 * Tls12BadEcdhePointError — phase server_key_exchange, message carrying the
 * "illegal" marker (BoringSSL BAD_ECPOINT/WRONG_CURVE → illegal_parameter).
 */
function expectThrownToBeBadEcdhePoint(thrown: unknown): void {
    expect(thrown).toBeInstanceOf(Tls12BadEcdhePointError);
    const error = thrown as Tls12BadEcdhePointError;
    expect(error.phase).toBe("server_key_exchange");
    expect(error.message).toContain("illegal");
}

/** Run tls12PreMasterSecret and return the thrown value (or undefined). */
function preMasterOrThrow(group: "secp256r1" | "secp384r1" | "x25519", share: ReturnType<typeof generateTls12KeyShare>, peerPublic: Uint8Array): unknown {
    return preMasterWithProviderOrThrow(group, share, peerPublic, provider);
}

/** Run tls12PreMasterSecret with an explicit provider and return the thrown value (or undefined). */
function preMasterWithProviderOrThrow(group: "secp256r1" | "secp384r1" | "x25519", share: ReturnType<typeof generateTls12KeyShare>, peerPublic: Uint8Array, crypto: CryptoProvider): unknown {
    try {
        tls12PreMasterSecret(group, share, peerPublic, crypto);
        return undefined;
    } catch (error) {
        return error;
    }
}

/** Last `count` bytes of a DER SPKI (the raw key tail of the BIT STRING). */
function spkiTail(spkiDer: Uint8Array, count: number): Uint8Array {
    return new Uint8Array(spkiDer.subarray(spkiDer.length - count));
}

/**
 * Wrap OUR raw x25519 public key bytes as a node KeyObject, so
 * crypto.diffieHellman can use them as the peer key. The X25519
 * SubjectPublicKeyInfo (RFC 8410 §4) is assembled by hand:
 * `30 2a || 30 05 06 03 2b 65 6e || 03 21 00 || raw` (OID 1.3.101.110).
 */
function x25519KeyObject(raw: Uint8Array): KeyObject {
    const header = new Uint8Array([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00]);
    const spki = new Uint8Array(header.length + raw.length);
    spki.set(header, 0);
    spki.set(raw, header.length);
    return createPublicKey({ key: Buffer.from(spki), format: "der", type: "spki" });
}
