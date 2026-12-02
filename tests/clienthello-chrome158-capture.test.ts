/**
 * T1 — the built ClientHello equals the real Chrome 158 capture, field by field.
 *
 * Ground truth: connection 0 of the local-sink capture of Chrome
 * 158.0.8127.91 (headless, macOS arm64), copied into
 * tests/fixtures/chrome-158/connection-0.json (source path recorded there).
 * The test NEVER reads ~/.zcode.
 *
 * The config is the chrome-140 profile PLUS the three enablers from this change:
 * the mldsa44/65/87 schemes first (0x0904/0x0905/0x0906), `opaqueExtensions`
 * carrying the captured 186-byte trust_anchors body,
 * `greaseSignatureAlgorithms: true`, and GREASE on. Chrome permutes its
 * extension order per connection, so the config's
 * extensionOrder is set to connection 0's non-GREASE order and the comparison is
 * by extension TYPE (a map), not by position.
 *
 * Compared: cipher suites (GREASE aside), compression methods, and every
 * extension's type and body. GREASE values, random, session_id, key-share key
 * bytes and the ECH config_id/enc/payload are excepted; the ECH payload length
 * must be one of {144,176,208,240}.
 */

import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { buildClientHello, isGreaseValue } from "../src/handshake/client-hello.js";
import { generateKeyShares, TLS_1_2, TLS_1_3 } from "../src/index.js";
import { ExtensionType } from "../src/extensions/extensions.js";
import type { CipherSuite, ClientHelloConfig, NamedGroup, SignatureScheme } from "../src/types.js";
import { createTestCryptoProvider } from "./test-helpers.js";
import { TRUST_ANCHORS_BODY } from "./fixtures/chrome-158/trust-anchors.js";

const provider = createTestCryptoProvider();

const FIXTURE = JSON.parse(
    readFileSync(fileURLToPath(new URL("./fixtures/chrome-158/connection-0.json", import.meta.url)), "utf8"),
) as {
    source: string;
    legacyVersion: string;
    cipherSuitesWireOrder: number[];
    compressionMethods: string;
    nonGreaseExtensionOrder: string[];
    greaseValues: Record<string, string[]>;
    extensions: ReadonlyArray<{ type: number; length: number; bodyHex: string }>;
};

/** The chrome-140 profile's offered cipher suites (in preference order). */
const CHROME140_CIPHER_SUITES: readonly CipherSuite[] = [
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
];

/** The chrome-140 profile's signature_algorithms list. */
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

const ECH_PAYLOAD_LENGTHS = [144, 176, 208, 240] as const;

function hexToBytes(hex: string): Uint8Array {
    return new Uint8Array(Buffer.from(hex, "hex"));
}

/** The chrome-140 config PLUS the three new enablers, with conn0's extension order. */
async function buildChrome158ClientHello(): Promise<Uint8Array> {
    const extensionOrder = FIXTURE.nonGreaseExtensionOrder.map((h) => Number.parseInt(h, 16));
    const trustAnchors = FIXTURE.extensions.find((e) => e.type === 0xca34);
    if (trustAnchors === undefined) {
        throw new Error("fixture is missing the trust_anchors extension");
    }
    const config: ClientHelloConfig = {
        cipherSuites: [...CHROME140_CIPHER_SUITES],
        extensionOrder,
        keyShareGroups: ["X25519MLKEM768", "x25519"],
        supportedGroups: ["X25519MLKEM768", "x25519", "secp256r1", "secp384r1"] as readonly NamedGroup[],
        signatureAlgorithms: [
            "mldsa44",
            "mldsa65",
            "mldsa87",
            ...CHROME140_SIGNATURE_ALGORITHMS,
        ],
        supportedVersions: [TLS_1_3, TLS_1_2],
        serverName: "localhost",
        alpnProtocols: ["h2", "http/1.1"],
        grease: true,
        ecPointFormats: [0x00],
        compressCertificateAlgorithms: [0x02],
        recordPadding: 512,
        greaseSignatureAlgorithms: true,
        opaqueExtensions: [{ type: 0xca34, body: hexToBytes(trustAnchors.bodyHex) }],
    };
    const keyPairs = await generateKeyShares(["X25519MLKEM768", "x25519"], provider);
    // A fixed random source: every GREASE slot draws 0x8a8a (index 8), the
    // trailing slot steps to 0x9a9a, and the ECH payload index is floor(0.5*4)=2
    // (208). GREASE values are excepted from the comparison.
    return buildClientHello(config, keyPairs, () => 0.5, provider);
}

/** Independent ClientHello parser (NOT the builder): version, ciphers, extensions. */
function parseClientHello(hello: Uint8Array): {
    legacyVersion: number;
    cipherSuites: number[];
    compressionMethods: Uint8Array;
    extensions: ReadonlyArray<{ type: number; body: Uint8Array }>;
} {
    let o = 4; // handshake header
    const legacyVersion = (hello[o]! << 8) | hello[o + 1]!;
    o += 2 + 32;
    o += 1 + hello[o]!;
    const csLen = (hello[o]! << 8) | hello[o + 1]!;
    o += 2;
    const cipherSuites: number[] = [];
    for (let i = 0; i < csLen; i += 2) {
        cipherSuites.push((hello[o + i]! << 8) | hello[o + i + 1]!);
    }
    o += csLen;
    const compLen = hello[o]!;
    o += 1;
    const compressionMethods = hello.subarray(o, o + compLen);
    o += compLen;
    const extLen = (hello[o]! << 8) | hello[o + 1]!;
    o += 2;
    const end = o + extLen;
    const extensions: { type: number; body: Uint8Array }[] = [];
    while (o < end) {
        const type = (hello[o]! << 8) | hello[o + 1]!;
        const len = (hello[o + 2]! << 8) | hello[o + 3]!;
        extensions.push({ type, body: hello.subarray(o + 4, o + 4 + len) });
        o += 4 + len;
    }
    return { legacyVersion, cipherSuites, compressionMethods, extensions };
}

/** Parse a key_share body into (group, keyLength) entries — key BYTES excepted. */
function parseKeyShare(body: Uint8Array): ReadonlyArray<{ group: number; keyLength: number }> {
    const entriesLen = (body[0]! << 8) | body[1]!;
    let o = 2;
    const end = 2 + entriesLen;
    const out: { group: number; keyLength: number }[] = [];
    while (o < end) {
        const group = (body[o]! << 8) | body[o + 1]!;
        const keyLength = (body[o + 2]! << 8) | body[o + 3]!;
        out.push({ group, keyLength });
        o += 4 + keyLength;
    }
    return out;
}

/** Parse a 2-byte-length list body (signature_algorithms, supported_groups). */
function parseSchemeList(body: Uint8Array): number[] {
    const listLen = (body[0]! << 8) | body[1]!;
    const out: number[] = [];
    for (let i = 0; i < listLen; i += 2) {
        out.push((body[2 + i]! << 8) | body[2 + i + 1]!);
    }
    return out;
}

/** Parse the supported_versions client body (1-byte length + codes). */
function parseSupportedVersions(body: Uint8Array): number[] {
    const listLen = body[0]!;
    const out: number[] = [];
    for (let i = 0; i < listLen; i += 2) {
        out.push((body[1 + i]! << 8) | body[1 + i + 1]!);
    }
    return out;
}

describe("T1: the built ClientHello equals Chrome 158 connection 0", () => {
    it("matches the capture field by field (17 non-GREASE extensions)", async () => {
        const built = parseClientHello(await buildChrome158ClientHello());

        // --- legacy version + compression methods ---
        expect(built.legacyVersion).toBe(0x0303);
        expect(built.compressionMethods).toEqual(hexToBytes(FIXTURE.compressionMethods));

        // --- cipher suites (GREASE aside) ---
        const builtCiphers = built.cipherSuites.filter((c) => !isGreaseValue(c));
        const capturedCiphers = FIXTURE.cipherSuitesWireOrder.filter((c) => !isGreaseValue(c));
        expect(builtCiphers).toEqual(capturedCiphers);
        expect(built.cipherSuites).toHaveLength(FIXTURE.cipherSuitesWireOrder.length);
        expect(isGreaseValue(built.cipherSuites[0]!)).toBe(true);

        // --- extension SET and order ---
        const builtNonGrease = built.extensions.filter((e) => !isGreaseValue(e.type));
        const capturedNonGrease = FIXTURE.extensions.filter((e) => !isGreaseValue(e.type));
        expect(builtNonGrease).toHaveLength(17);
        expect(capturedNonGrease).toHaveLength(17);
        // The config's extensionOrder IS conn0's non-GREASE order, so the built
        // order must reproduce it exactly (Chrome's permutation aside).
        expect(builtNonGrease.map((e) => e.type)).toEqual(FIXTURE.nonGreaseExtensionOrder.map((h) => Number.parseInt(h, 16)));

        const builtByType = new Map(builtNonGrease.map((e) => [e.type, e.body]));
        const capturedByType = new Map(capturedNonGrease.map((e) => [e.type, hexToBytes(e.bodyHex)]));

        // Every captured extension type is present, and the 16 exact bodies are
        // byte-identical. ECH and key_share get structural comparisons.
        for (const [type, capturedBody] of capturedByType) {
            const builtBody = builtByType.get(type);
            expect(builtBody, `extension ${type} present`).toBeDefined();
            if (type === ExtensionType.ENCRYPTED_CLIENT_HELLO) {
                // Shape: 00 00 01 00 01 | 00 20 | 32B enc | <2B len> <payload>.
                expect(Array.from(builtBody!.subarray(0, 5))).toEqual([0x00, 0x00, 0x01, 0x00, 0x01]);
                expect((builtBody![6]! << 8) | builtBody![7]!).toBe(32);
                const payloadLength = (builtBody![40]! << 8) | builtBody![41]!;
                expect(ECH_PAYLOAD_LENGTHS).toContain(payloadLength);
                expect(builtBody!.length).toBe(42 + payloadLength);
                continue;
            }
            if (type === ExtensionType.KEY_SHARE) {
                // Key bytes excepted; the (group, keyLength) list and the total
                // body length are compared.
                expect(builtBody!.length).toBe(capturedBody.length);
                const builtEntries = parseKeyShare(builtBody!);
                const capturedEntries = parseKeyShare(capturedBody);
                // The GREASE key-share group (entry 0) is excepted; the real
                // groups and every key length are compared.
                expect(isGreaseValue(builtEntries[0]!.group)).toBe(true);
                expect(isGreaseValue(capturedEntries[0]!.group)).toBe(true);
                expect(builtEntries.slice(1).map((e) => e.group)).toEqual(capturedEntries.slice(1).map((e) => e.group));
                expect(builtEntries.map((e) => e.keyLength)).toEqual(capturedEntries.map((e) => e.keyLength));
                continue;
            }
            if (type === ExtensionType.SIGNATURE_ALGORITHMS) {
                // GREASE aside, the 11 codes must be identical and in order.
                const builtCodes = parseSchemeList(builtBody!);
                const capturedCodes = parseSchemeList(capturedBody);
                expect(builtCodes).toHaveLength(capturedCodes.length);
                expect(isGreaseValue(builtCodes[0]!)).toBe(true);
                expect(builtCodes.slice(1)).toEqual(capturedCodes.slice(1));
                continue;
            }
            if (type === ExtensionType.SUPPORTED_VERSIONS) {
                const builtCodes = parseSupportedVersions(builtBody!);
                const capturedCodes = parseSupportedVersions(capturedBody);
                expect(isGreaseValue(builtCodes[0]!)).toBe(true);
                expect(builtCodes.slice(1)).toEqual(capturedCodes.slice(1));
                continue;
            }
            if (type === ExtensionType.SUPPORTED_GROUPS) {
                const builtCodes = parseSchemeList(builtBody!);
                const capturedCodes = parseSchemeList(capturedBody);
                expect(isGreaseValue(builtCodes[0]!)).toBe(true);
                expect(builtCodes.slice(1)).toEqual(capturedCodes.slice(1));
                continue;
            }
            expect(Buffer.from(builtBody!).equals(Buffer.from(capturedBody)), `extension ${type} body`).toBe(true);
            expect(builtBody!.length).toBe(capturedBody.length);
        }
    });

    it("carries the GREASE slots the capture shows (leading/trailing ext, cipher, versions, groups, sigalgs)", async () => {
        const built = parseClientHello(await buildChrome158ClientHello());
        expect(isGreaseValue(built.extensions[0]!.type)).toBe(true);
        expect(isGreaseValue(built.extensions[built.extensions.length - 1]!.type)).toBe(true);
        const versions = built.extensions.find((e) => e.type === ExtensionType.SUPPORTED_VERSIONS)!;
        expect(isGreaseValue(parseSupportedVersions(versions.body)[0]!)).toBe(true);
        const groups = built.extensions.find((e) => e.type === ExtensionType.SUPPORTED_GROUPS)!;
        expect(isGreaseValue(parseSchemeList(groups.body)[0]!)).toBe(true);
        const keyShare = built.extensions.find((e) => e.type === ExtensionType.KEY_SHARE)!;
        expect(isGreaseValue(parseKeyShare(keyShare.body)[0]!.group)).toBe(true);
        const sigalgs = built.extensions.find((e) => e.type === ExtensionType.SIGNATURE_ALGORITHMS)!;
        expect(isGreaseValue(parseSchemeList(sigalgs.body)[0]!)).toBe(true);
    });

    it("emits trust_anchors (0xCA34) with the captured 186-byte body verbatim", async () => {
        const built = parseClientHello(await buildChrome158ClientHello());
        const trustAnchors = built.extensions.find((e) => e.type === 0xca34);
        expect(trustAnchors).toBeDefined();
        expect(trustAnchors!.body.length).toBe(186);
        const captured = FIXTURE.extensions.find((e) => e.type === 0xca34)!;
        // Independent oracle: the fixture's own body must equal the known
        // capture literal, so a mutated fixture cannot be both input and oracle.
        expect(TRUST_ANCHORS_BODY.length).toBe(186);
        expect(Buffer.from(hexToBytes(captured.bodyHex)).equals(TRUST_ANCHORS_BODY)).toBe(true);
        expect(Buffer.from(trustAnchors!.body).equals(TRUST_ANCHORS_BODY)).toBe(true);
    });
});
