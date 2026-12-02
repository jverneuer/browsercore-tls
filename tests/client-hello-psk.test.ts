/**
 * ClientHello PSK-offer tests (RFC 8446 §4.2.11).
 *
 * Rules under test, each with its BoringSSL citation (pinned
 * 0a0009998fa180695f3e2071805dc03c9a5f3124):
 *
 *   1. WITHOUT a PSK identity the ClientHello is byte-identical to the
 *      origin/main encoder (golden captured on pristine ff0a7cc with a
 *      deterministic provider) — kills any accidental ext-41 emission
 *      (fingerprint regression on the FIRST connection).
 *   2. WITH a PSK identity, `pre_shared_key` is the ABSOLUTE LAST extension,
 *      after the trailing GREASE and after padding ("The PSK extension must be
 *      last, including after the padding", bssl:extensions.cc
 *      `ssl_add_clienthello_tlsext`; servers reject with
 *      SSL_R_PRE_SHARED_KEY_MUST_BE_LAST → illegal_parameter).
 *   3. The extension body decodes as ONE identity { ticket<16>, age u32 } +
 *      ONE zero placeholder binder of the TICKET hash's length
 *      (bssl:extensions.cc `ext_pre_shared_key_add_clienthello`).
 *   4. The padding probe includes the PSK extension's bytes
 *      (bssl:extensions.cc folds `psk_extension_len` into the header length).
 *   5. `psk_key_exchange_modes` (45) is present with the single
 *      psk_dhe_ke(1) value — unchanged by resumption; key_share stays.
 */

import { describe, it, expect } from "vitest";
import { createHash, createHmac } from "node:crypto";
import { createTestCryptoProvider } from "./test-helpers.js";
import { buildClientHello } from "../src/handshake/client-hello.js";
import { TlsPskError } from "../src/errors.js";
import { ExtensionType } from "../src/extensions/extensions.js";
import { TLS_1_3 } from "../src/types.js";
import type { CipherSuite, ClientHelloConfig, KeyPair, PskIdentity } from "../src/types.js";
import type { CryptoProvider } from "@browsercore/contracts";
import { mayOfferTicket, obfuscatedTicketAge, buildPskIdentity } from "../src/session/psk-offer.js";
import { buildPskExtensionBody, patchPskBinder } from "../src/session/psk-extension.js";
import { computePskBinder, truncateClientHelloForBinder } from "../src/session/binder.js";

const crypto = createTestCryptoProvider();

// ---------------------------------------------------------------------------
// Deterministic fixtures — byte-identical to the golden-capture harness run on
// pristine origin/main.
// ---------------------------------------------------------------------------

/** Deterministic byte pattern (identical to the golden-capture harness). */
function deterministicRandomBytes(length: number): Uint8Array {
    const out = new Uint8Array(length);
    for (let i = 0; i < length; i++) {
        out[i] = (i * 37 + 0x9e) & 0xff;
    }
    return out;
}

function deterministicProvider(): CryptoProvider {
    const real = createTestCryptoProvider();
    return { ...real, randomBytes: (length: number) => deterministicRandomBytes(length) };
}

/** The chrome-140-like profile used for the golden (identical to the capture). */
function goldenConfig(): ClientHelloConfig {
    return {
        cipherSuites: [
            "TLS_GREASE_RESERVED_0",
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
            "TLS_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_RSA_WITH_AES_128_CBC_SHA",
            "TLS_RSA_WITH_AES_256_CBC_SHA",
        ],
        extensionOrder: [
            ExtensionType.SERVER_NAME,
            ExtensionType.EXTENDED_MASTER_SECRET,
            ExtensionType.SUPPORTED_GROUPS,
            ExtensionType.EC_POINT_FORMATS,
            ExtensionType.SESSION_TICKET,
            ExtensionType.ENCRYPTED_CLIENT_HELLO,
            ExtensionType.APPLICATION_LAYER_PROTOCOL_NEGOTIATION,
            ExtensionType.SIGNATURE_ALGORITHMS,
            ExtensionType.APPLICATION_SETTINGS,
            ExtensionType.SIGNED_CERTIFICATE_TIMESTAMP,
            ExtensionType.PSK_KEY_EXCHANGE_MODES,
            ExtensionType.SUPPORTED_VERSIONS,
            ExtensionType.KEY_SHARE,
        ],
        keyShareGroups: ["x25519"],
        signatureAlgorithms: [
            "ecdsa_secp256r1_sha256",
            "rsa_pss_rsae_sha256",
            "rsa_pkcs1_sha256",
        ],
        supportedVersions: [TLS_1_3],
        serverName: "example.com",
        alpnProtocols: ["h2", "http/1.1"],
        grease: true,
        recordPadding: 512,
    };
}

function goldenKeyPairs(): readonly KeyPair[] {
    return [
        {
            algorithm: "x25519",
            privateKey: deterministicRandomBytes(32),
            publicKey: deterministicRandomBytes(32).map((b) => (b & 0x3f) | 0x40),
        },
    ];
}

/** Sequential byte-pattern fixture generator. */
function pattern(length: number, seed: number): Uint8Array {
    return new Uint8Array(Array.from({ length }, (_, i) => (i * 11 + seed) & 0xff));
}

/** A SHA-256-suite PSK identity for the golden config. */
function pskIdentity(): PskIdentity {
    return {
        ticket: pattern(24, 7),
        obfuscatedTicketAge: 0x51a4f009,
        psk: pattern(32, 99),
        hash: "SHA-256",
    };
}

/** Walk a serialized ClientHello to its length-prefixed extensions block. */
function extractExtensionsBlock(hello: Uint8Array): Uint8Array {
    let o = 4; // handshake header: type(1) + length(3)
    o += 2 + 32; // legacy_version(2) + random(32)
    const sidLen = hello[o] ?? 0;
    o += 1 + sidLen;
    const csLen = ((hello[o] ?? 0) << 8) | (hello[o + 1] ?? 0);
    o += 2 + csLen;
    const compLen = hello[o] ?? 0;
    o += 1 + compLen;
    const extStart = o;
    const extLen = ((hello[o] ?? 0) << 8) | (hello[o + 1] ?? 0);
    return hello.subarray(extStart, extStart + 2 + extLen);
}

/** Extract the length-prefixed cipher_suites vector from a serialized ClientHello. */
function extractCipherSuites(hello: Uint8Array): Uint8Array {
    let o = 4; // handshake header: type(1) + length(3)
    o += 2 + 32; // legacy_version(2) + random(32)
    const sidLen = hello[o] ?? 0;
    o += 1 + sidLen;
    const csLen = ((hello[o] ?? 0) << 8) | (hello[o + 1] ?? 0);
    return hello.subarray(o, o + 2 + csLen); // u16 list length + suite bytes
}

/** Parse the extensions block into ordered { type, data } records. */
function parseExtensions(buf: Uint8Array): ReadonlyArray<{ type: number; data: Uint8Array }> {
    let o = 0;
    const total = ((buf[o] ?? 0) << 8) | (buf[o + 1] ?? 0);
    o += 2;
    const end = o + total;
    const out: { type: number; data: Uint8Array }[] = [];
    while (o < end) {
        const type = ((buf[o] ?? 0) << 8) | (buf[o + 1] ?? 0);
        const dataLen = ((buf[o + 2] ?? 0) << 8) | (buf[o + 3] ?? 0);
        out.push({ type, data: buf.subarray(o + 4, o + 4 + dataLen) });
        o += 4 + dataLen;
    }
    return out;
}

const toHex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");

// ---------------------------------------------------------------------------
// 1. Byte identity — no PSK argument ⇒ byte-identical to the origin/main encoder.
// ---------------------------------------------------------------------------

describe("no-PSK ClientHello is byte-identical to the origin/main encoder", () => {
    // Captured on pristine origin/main (ff0a7cc) with the same deterministic
    // provider, config, key pairs, and random source as below.
    // 0.6.4: the ECH GREASE payload length is drawn from {144,176,208,240}
    // (random()=0.0 → index 0 → 144), so the ECH body is 186 bytes (was 218) and
    // the padding extension compensates to keep the message at 512.
    const GOLDEN_HEX =
        "010001fc03039ec3e80d32577ca1c6eb10355a7fa4c9ee13385d82a7ccf1163b6085aacff419209ec3e80d32577ca1c6eb10355a7fa4c9ee13385d82a7ccf1163b6085aacff41900200a0a130113021303c02bc02fc02cc030cca9cca8c013c014009c009d002f0035010001930a0a000000000010000e00000b6578616d706c652e636f6d00170000000a000600040a0a001d000b0002010000230000fe0d00ba00000100019e00209ec3e80d32577ca1c6eb10355a7fa4c9ee13385d82a7ccf1163b6085aacff41900909ec3e80d32577ca1c6eb10355a7fa4c9ee13385d82a7ccf1163b6085aacff4193e6388add2f71c41668bb0d5fa1f44698eb3d8fd22476c91b6db00254a6f94b9de03284d7297bce1062b50759abfe4092e53789dc2e70c31567ba0c5ea0f34597ea3c8ed12375c81a6cbf0153a5f84a9cef3183d6287acd1f61b40658aafd4f91e43688db2d7fc21466b90b5daff24490010000e000c02683208687474702f312e31000d0008000604030804040144cd0005000302683200120000002d00020101002b0007060a0a030403030033002b00290a0a000100001d00205e43684d72577c61466b50755a7f64496e53785d42674c71567b60456a4f745900150031000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001a1a000100";

    it("reproduces the captured 512-byte golden message exactly", () => {
        const hello = buildClientHello(goldenConfig(), goldenKeyPairs(), () => 0.0, deterministicProvider());
        expect(hello).toHaveLength(512);
        expect(toHex(hello)).toBe(GOLDEN_HEX);
        // No ext 41 anywhere in the fingerprint order.
        const types = parseExtensions(extractExtensionsBlock(hello)).map((e) => e.type);
        expect(types).not.toContain(ExtensionType.PRE_SHARED_KEY);
    });
});

// ---------------------------------------------------------------------------
// 2. With a PSK identity — pre_shared_key is the last extension, after the
//    trailing GREASE; body shape per RFC 8446 §4.2.11.
// ---------------------------------------------------------------------------

describe("PSK-offering ClientHello structure", () => {
    it("appends pre_shared_key as the absolute last extension, after the trailing GREASE", () => {
        const hello = buildClientHello(goldenConfig(), goldenKeyPairs(), () => 0.0, deterministicProvider(), undefined, pskIdentity());
        const extensions = parseExtensions(extractExtensionsBlock(hello));
        const last = extensions[extensions.length - 1]!;
        const secondToLast = extensions[extensions.length - 2]!;
        // Tail: [.., trailing GREASE (1-byte 0x00 body), pre_shared_key].
        expect(last.type).toBe(ExtensionType.PRE_SHARED_KEY);
        expect(secondToLast.type).toBe(0x1a1a); // trailing GREASE sentinel (random()=0.0 escape)
        expect(secondToLast.data).toHaveLength(1);
        // Exactly one PSK extension, and it only appears at the end.
        expect(extensions.filter((e) => e.type === ExtensionType.PRE_SHARED_KEY)).toHaveLength(1);
        // The message ends with the full PSK extension (header + body) —
        // nothing follows it on the wire.
        const tailStart = hello.length - (4 + last.data.length);
        expect(Array.from(hello.subarray(tailStart, tailStart + 4))).toEqual([
            0x00, 0x29, // extension type 41
            (last.data.length >> 8) & 0xff, last.data.length & 0xff,
        ]);
        expect(toHex(hello.subarray(tailStart + 4))).toBe(toHex(last.data));
    });

    it("carries a zero placeholder binder of the TICKET hash's length (SHA-256 → 32)", () => {
        const hello = buildClientHello(goldenConfig(), goldenKeyPairs(), () => 0.0, deterministicProvider(), undefined, pskIdentity());
        const pskExt = parseExtensions(extractExtensionsBlock(hello))
            .find((e) => e.type === ExtensionType.PRE_SHARED_KEY)!;
        const body = pskExt.data;
        // identities<16> at [0..1]; identity = ticket<16> + age u32.
        const identityLen = (body[0]! << 8) | body[1]!;
        const ticketLen = (body[2]! << 8) | body[3]!;
        expect(identityLen).toBe(2 + ticketLen + 4);
        // binders<16> starts right after the identities list.
        const bindersStart = 2 + identityLen;
        const bindersLen = (body[bindersStart]! << 8) | body[bindersStart + 1]!;
        const binderLenByte = body[bindersStart + 2]!;
        expect(binderLenByte).toBe(32); // hashLengthFor("SHA-256") — the TICKET's hash
        expect(bindersLen).toBe(1 + 32);
        // The placeholder: 32 zero bytes, the final bytes of the extension.
        expect(Array.from(body.subarray(bindersStart + 3))).toEqual(new Array<number>(32).fill(0));
    });

    it("sizes the placeholder by the ticket hash for SHA-384 tickets (48)", () => {
        const identity: PskIdentity = { ...pskIdentity(), hash: "SHA-384" };
        const hello = buildClientHello(goldenConfig(), goldenKeyPairs(), () => 0.0, deterministicProvider(), undefined, identity);
        const body = parseExtensions(extractExtensionsBlock(hello))
            .find((e) => e.type === ExtensionType.PRE_SHARED_KEY)!.data;
        const identityLen = (body[0]! << 8) | body[1]!;
        const bindersStart = 2 + identityLen;
        expect(body[bindersStart + 2]).toBe(48); // hashLengthFor("SHA-384")
        expect(bindersStart + 3 + 48).toBe(body.length);
    });

    it("matches a hand-built expected byte string for the whole extension", () => {
        // Fully manual RFC 8446 §4.2.11 layout for a 16-byte ticket, age
        // 0x01020304, 32-byte zero placeholder:
        //   0029 (type 41) | 003b (body 59)
        //   0016 (identities 22) | 0010 (ticket 16) | ticket | 01020304 (age)
        //   0021 (binders 33) | 20 (binder 32) | 32 zero bytes.
        const ticket = pattern(16, 160);
        const identity: PskIdentity = {
            ticket,
            obfuscatedTicketAge: 0x01020304,
            psk: pattern(32, 161),
            hash: "SHA-256",
        };
        const hello = buildClientHello(goldenConfig(), goldenKeyPairs(), () => 0.0, deterministicProvider(), undefined, identity);
        const pskExt = parseExtensions(extractExtensionsBlock(hello))
            .find((e) => e.type === ExtensionType.PRE_SHARED_KEY)!;
        const expected = [
            // body only — the type/length wrapper (00 29 00 3b) is stripped by
            // the test's extension parser
            "0016", "0010", toHex(ticket), "01020304",
            "0021", "20",
            ...new Array<string>(32).fill("00"),
        ].join("");
        expect(toHex(pskExt.data)).toBe(expected);
    });

    it("places obfuscatedTicketAge verbatim as the identity's u32 tail", () => {
        const age = 0xfedcba98;
        const hello = buildClientHello(goldenConfig(), goldenKeyPairs(), () => 0.0, deterministicProvider(), undefined, { ...pskIdentity(), obfuscatedTicketAge: age });
        const body = parseExtensions(extractExtensionsBlock(hello))
            .find((e) => e.type === ExtensionType.PRE_SHARED_KEY)!.data;
        const identityLen = (body[0]! << 8) | body[1]!;
        const ticketLen = (body[2]! << 8) | body[3]!;
        const ageOffset = 4 + ticketLen;
        expect(Array.from(body.subarray(ageOffset, ageOffset + 4))).toEqual([0xfe, 0xdc, 0xba, 0x98]);
        expect(identityLen).toBe(2 + ticketLen + 4);
    });

    it("still advertises psk_key_exchange_modes with the single psk_dhe_ke value", () => {
        const hello = buildClientHello(goldenConfig(), goldenKeyPairs(), () => 0.0, deterministicProvider(), undefined, pskIdentity());
        const modes = parseExtensions(extractExtensionsBlock(hello))
            .find((e) => e.type === ExtensionType.PSK_KEY_EXCHANGE_MODES);
        expect(modes).toBeDefined();
        expect(toHex(modes!.data)).toBe("0101"); // list of one: psk_dhe_ke (1)
        // key_share is still offered (psk_dhe_ke ⇒ PSK+(EC)DHE, bssl:tls13_client.cc
        // requires key_share on any non-PAKE handshake).
        expect(parseExtensions(extractExtensionsBlock(hello)).map((e) => e.type))
            .toContain(ExtensionType.KEY_SHARE);
    });

    it("offers the byte-identical cipher-suite list with and without a PSK", () => {
        // The list is part of the wire fingerprint, and the offer must not
        // reorder, drop, or substitute suites: BoringSSL's cipher-list writer
        // never consults the session (bssl:handshake_client.cc
        // `ssl_write_client_cipher_list`), so neither does ours.
        const withPsk = buildClientHello(goldenConfig(), goldenKeyPairs(), () => 0.0, deterministicProvider(), undefined, pskIdentity());
        const withoutPsk = buildClientHello(goldenConfig(), goldenKeyPairs(), () => 0.0, deterministicProvider());
        expect(toHex(extractCipherSuites(withPsk))).toBe(toHex(extractCipherSuites(withoutPsk)));
    });
});

// ---------------------------------------------------------------------------
// 3. Padding probe includes the PSK bytes.
// ---------------------------------------------------------------------------

describe("record padding accounts for the PSK extension", () => {
    it("hits the padding target with a PSK offer (probe includes the PSK bytes)", () => {
        // Target 1024 so both variants have padding headroom even after the
        // PSK extension pushes the probe up (BoringSSL folds psk_extension_len
        // into the header length before choosing the padding — with the 512
        // chrome target the PSK-bearing probe would already exceed it and
        // padding would be skipped, as in real Chrome).
        const configWithTarget = { ...goldenConfig(), recordPadding: 1024 };
        const withPsk = buildClientHello(configWithTarget, goldenKeyPairs(), () => 0.0, deterministicProvider(), undefined, pskIdentity());
        const withoutPsk = buildClientHello(configWithTarget, goldenKeyPairs(), () => 0.0, deterministicProvider());
        // Both messages land exactly on the 1024-byte target…
        expect(withPsk).toHaveLength(1024);
        expect(withoutPsk).toHaveLength(1024);
        // …so the PSK extension's bytes must have been subtracted from the
        // padding body: withPsk's padding = withoutPsk's padding − pskExtLen.
        const pskExtLen = parseExtensions(extractExtensionsBlock(withPsk))
            .find((e) => e.type === ExtensionType.PRE_SHARED_KEY)!;
        const pskExtTotal = 4 + pskExtLen.data.length;
        const paddingOf = (hello: Uint8Array): number => {
            const p = parseExtensions(extractExtensionsBlock(hello))
                .find((e) => e.type === ExtensionType.PADDING);
            return p === undefined ? 0 : p.data.length;
        };
        expect(paddingOf(withPsk)).toBe(paddingOf(withoutPsk) - pskExtTotal);
    });

    it("skips padding when the PSK offer already exceeds the target (Chrome behaviour)", () => {
        // At the chrome 512 target the resumed ClientHello cannot shrink below
        // its own size: no padding is added and the message stays at its
        // natural length (bssl:extensions.cc only ADDS padding).
        const withPsk = buildClientHello(goldenConfig(), goldenKeyPairs(), () => 0.0, deterministicProvider(), undefined, pskIdentity());
        const withoutPsk = buildClientHello(goldenConfig(), goldenKeyPairs(), () => 0.0, deterministicProvider());
        expect(withoutPsk).toHaveLength(512);
        // Natural resumed length: the 512-byte padded base minus its PADDING
        // extension (header + body), plus the pre_shared_key extension (4 + 67 —
        // the 24-byte ticket makes the extension body 67). Derived rather than
        // hard-coded so the ECH GREASE payload length (0.6.4) does not matter.
        const withoutPskPadding = parseExtensions(extractExtensionsBlock(withoutPsk))
            .find((e) => e.type === ExtensionType.PADDING)!;
        const naturalBase = withoutPsk.length - (4 + withoutPskPadding.data.length);
        const pskExt = parseExtensions(extractExtensionsBlock(withPsk))
            .find((e) => e.type === ExtensionType.PRE_SHARED_KEY)!;
        expect(withPsk).toHaveLength(naturalBase + 4 + pskExt.data.length);
        expect(parseExtensions(extractExtensionsBlock(withPsk)).some((e) => e.type === ExtensionType.PADDING)).toBe(false);
    });
});

// ---------------------------------------------------------------------------
// 4. Binder round trip — truncate the built message, compute, patch.
// ---------------------------------------------------------------------------

describe("build → truncate → compute → patch round trip", () => {
    it("patches the oracle binder over the zero placeholder", () => {
        const identity = pskIdentity();
        const hello = buildClientHello(goldenConfig(), goldenKeyPairs(), () => 0.0, deterministicProvider(), undefined, identity);
        const truncated = truncateClientHelloForBinder(hello, identity.hash);
        const binder = computePskBinder(identity.psk, identity.hash, crypto, [], truncated);
        const patched = patchPskBinder(hello, binder);
        // The patched message ends with the oracle binder…
        expect(toHex(patched.subarray(-32))).toBe(toHex(binder));
        // …differs from the placeholder build in exactly those 32 bytes…
        expect(patched.length).toBe(hello.length);
        const differing = [];
        for (let i = 0; i < hello.length; i++) {
            if (patched[i] !== hello[i]) differing.push(i);
        }
        expect(differing).toEqual([...Array(32).keys()].map((i) => hello.length - 32 + i));
        // …and the binder equals the independent node:crypto transcription
        // (RFC 8446 §4.2.11.2: HMAC(finished_key, Transcript-Hash(truncated))).
        const early = createHmac("sha256", Buffer.alloc(32)).update(Buffer.from(identity.psk)).digest();
        const label = (secret: Buffer, label_: string, context: Buffer, length: number): Buffer => {
            const labelBytes = Buffer.from(`tls13 ${label_}`);
            const info = Buffer.concat([
                Buffer.from([length >> 8, length & 0xff, labelBytes.length]),
                labelBytes,
                Buffer.from([context.length]),
                context,
            ]);
            // HKDF-Expand (single block suffices for 32/48).
            const t1 = createHmac("sha256", secret).update(Buffer.concat([info, Buffer.from([1])])).digest();
            return Buffer.from(t1.subarray(0, length));
        };
        const binderKey = label(Buffer.from(early), "res binder", createHash("sha256").update(Buffer.alloc(0)).digest(), 32);
        const finishedKey = label(binderKey, "finished", Buffer.alloc(0), 32);
        const transcriptHash = createHash("sha256").update(Buffer.from(truncated)).digest();
        const expectedBinder = createHmac("sha256", finishedKey).update(transcriptHash).digest();
        expect(toHex(binder)).toBe(expectedBinder.toString("hex"));
    });

    it("rejects a binder longer than the message", () => {
        expect(() => patchPskBinder(new Uint8Array(4), new Uint8Array(33))).toThrow(TlsPskError);
    });

    it("rejects a ticket outside the u16 identity range", () => {
        const oversize: PskIdentity = { ...pskIdentity(), ticket: new Uint8Array(65_536) };
        expect(() => buildPskExtensionBody(oversize)).toThrow(TlsPskError);
        const empty: PskIdentity = { ...pskIdentity(), ticket: new Uint8Array(0) };
        expect(() => buildPskExtensionBody(empty)).toThrow(TlsPskError);
    });

    it("bounds the ticket by the u16 pre_shared_key body, not the ticket range", () => {
        // The body is 11 + ticket.length + binderLen bytes under a u16 length
        // prefix, so the max ticket is 0xffff - 11 - binderLen (65492 for
        // SHA-256, 65476 for SHA-384) even though RFC 8446 §4.6.1 permits
        // tickets up to 2^16-1 bytes. One byte more would overflow the
        // prefix and go on the wire as a corrupt pre_shared_key.
        const sha256Boundary: PskIdentity = { ...pskIdentity(), ticket: new Uint8Array(65_492) };
        expect(buildPskExtensionBody(sha256Boundary)).toHaveLength(0xffff);
        const sha256Over: PskIdentity = { ...pskIdentity(), ticket: new Uint8Array(65_493) };
        expect(() => buildPskExtensionBody(sha256Over)).toThrow(TlsPskError);
        const sha384Boundary: PskIdentity = { ...pskIdentity(), hash: "SHA-384", ticket: new Uint8Array(65_476) };
        expect(buildPskExtensionBody(sha384Boundary)).toHaveLength(0xffff);
        const sha384Over: PskIdentity = { ...pskIdentity(), hash: "SHA-384", ticket: new Uint8Array(65_477) };
        expect(() => buildPskExtensionBody(sha384Over)).toThrow(TlsPskError);
    });
});

// ---------------------------------------------------------------------------
// 5. Offer decision + obfuscated ticket age (psk-offer.ts).
// ---------------------------------------------------------------------------

describe("mayOfferTicket / obfuscatedTicketAge / buildPskIdentity", () => {
    const ticketFixture = (cipherSuite: CipherSuite) => ({
        ticket: pattern(16, 1),
        psk: pattern(32, 2),
        ticketAgeAdd: 0x80000000,
        cipherSuite,
        receivedAt: 1_000,
        maxEarlyDataSize: 0,
    });

    it("offers only when the ticket suite is among the offered suites", () => {
        const offered: readonly CipherSuite[] = ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"];
        expect(mayOfferTicket(ticketFixture("TLS_AES_128_GCM_SHA256"), offered)).toBe(true);
        expect(mayOfferTicket(ticketFixture("TLS_CHACHA20_POLY1305_SHA256"), offered)).toBe(false);
    });

    it("wraps the obfuscated age modulo 2^32 like the server's u32 math", () => {
        // (nowMs - receivedAt + add) mod 2^32: the sum is normalized to the
        // unsigned u32 the identity carries — BoringSSL accumulates in a
        // uint32_t (`ticket_age + ssl->session->ticket_age_add`).
        expect(obfuscatedTicketAge(1_000, 4_000, 0x80000000)).toBe(0x80000bb8); // 2147486648
        expect(obfuscatedTicketAge(0, 0xffff_ffff, 5)).toBe(4); // wrap past 2^32-1
        // A back-dated ticket (now < receivedAt) wraps huge — exactly the
        // signal servers use to reject the offer (RFC 8446 §4.2.11.1 age
        // check), never a negative wire value.
        expect(obfuscatedTicketAge(1_000_000, 1_000, 10)).toBe(4_293_968_306);
    });

    it("builds the wire-ready identity: verbatim age, ticket psk, ticket-suite hash", () => {
        const ticket = ticketFixture("TLS_AES_256_GCM_SHA384");
        const identity = buildPskIdentity(ticket, 4_000);
        expect(identity.obfuscatedTicketAge).toBe(obfuscatedTicketAge(ticket.receivedAt, 4_000, ticket.ticketAgeAdd));
        expect(identity.ticket).toBe(ticket.ticket);
        expect(identity.psk).toBe(ticket.psk);
        expect(identity.hash).toBe("SHA-384"); // from the TICKET's suite, not an offered list
    });

    it("rejects a ticket minted under a non-negotiable (TLS 1.2) suite", () => {
        expect(() => buildPskIdentity(ticketFixture("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"), 0))
            .toThrow(/no HKDF hash mapping/);
    });
});
