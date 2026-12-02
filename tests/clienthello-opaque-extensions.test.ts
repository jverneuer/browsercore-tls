/**
 * Opaque ClientHello extensions (tests for ClientHelloConfig.opaqueExtensions).
 *
 * Cross-repo contract: `@browsercore/profiles` carries
 * `tls.opaqueExtensions: { type, body: string }[]` (body hex-encoded) and
 * `@browsercore/fetch` forwards it; the field name must not change. The body is
 * NOT parsed — BoringSSL's provisional `trust_anchors` (0xCA34) is the first
 * user (the 186-byte body real Chrome 158 sends, capture connection 0).
 *
 * The builder emits each opaque extension as `uint16 type || uint16 length ||
 * body` at the position its type has in `extensionOrder`, and fails loudly on
 * the three profile mistakes: a type absent from extensionOrder, a type the
 * builder encodes itself, and a duplicate type.
 */

import { describe, expect, it } from "vitest";
import { buildClientHello, isGreaseValue } from "../src/handshake/client-hello.js";
import { ExtensionType } from "../src/extensions/extensions.js";
import { TLS_1_3 } from "../src/types.js";
import type { ClientHelloConfig } from "../src/types.js";
import { TlsHandshakeError } from "../src/errors.js";
import { createTestCryptoProvider } from "./test-helpers.js";

const provider = createTestCryptoProvider();

/** The captured trust_anchors body (186 bytes, byte-identical in all 39 connections). */
const TRUST_ANCHORS_BODY = new Uint8Array(
    Buffer.from(
        "00b80582df1302010582df1302060582df13020d0582df13020e0582df13020f0582df1302120582df1302130582df13021408839a648c9b2d010708839a648c9b2d010808839a648c9b2d010908839a648c9b2d010a08839a648c9b2d010b08839a648c9b2d010c08839a648c9b2d010d08839a648c9b2d011208839a648c9b2d011304d679090104d679090404d679090504d679090604d679090704d679090804d679090a04d679090b04d679090c04d679090d04d679090f",
        "hex",
    ),
);

const KEY_PAIR = { algorithm: "x25519" as const, privateKey: new Uint8Array(32), publicKey: new Uint8Array(32) };

function configWith(order: readonly number[], opaque?: ClientHelloConfig["opaqueExtensions"]): ClientHelloConfig {
    return {
        cipherSuites: ["TLS_AES_128_GCM_SHA256"],
        extensionOrder: order,
        keyShareGroups: ["x25519"],
        signatureAlgorithms: ["ecdsa_secp256r1_sha256"],
        supportedVersions: [TLS_1_3],
        serverName: "example.com",
        grease: false,
        // exactOptionalPropertyTypes: omit the key entirely when absent.
        ...(opaque === undefined ? {} : { opaqueExtensions: opaque }),
    };
}

/** Parse the extensions block of a built ClientHello into ordered type/body records. */
function parseExtensions(hello: Uint8Array): ReadonlyArray<{ type: number; body: Uint8Array }> {
    let o = 4 + 2 + 32;
    o += 1 + hello[o]!;
    o += 2 + ((hello[o]! << 8) | hello[o + 1]!);
    o += 1 + hello[o]!;
    const extLen = (hello[o]! << 8) | hello[o + 1]!;
    o += 2;
    const end = o + extLen;
    const out: { type: number; body: Uint8Array }[] = [];
    while (o < end) {
        const type = (hello[o]! << 8) | hello[o + 1]!;
        const len = (hello[o + 2]! << 8) | hello[o + 3]!;
        out.push({ type, body: hello.subarray(o + 4, o + 4 + len) });
        o += 4 + len;
    }
    return out;
}

describe("opaqueExtensions: emission", () => {
    it("emits the 186-byte trust_anchors body verbatim at its extensionOrder position", () => {
        const config = configWith(
            [ExtensionType.SERVER_NAME, ExtensionType.KEY_SHARE, 0xca34],
            [{ type: 0xca34, body: TRUST_ANCHORS_BODY }],
        );
        const hello = buildClientHello(config, [KEY_PAIR], () => 0, provider);
        const extensions = parseExtensions(hello);
        expect(extensions.map((e) => e.type)).toEqual([0, 51, 0xca34]);
        const trustAnchors = extensions[2]!;
        expect(trustAnchors.body.length).toBe(186);
        expect(Buffer.from(trustAnchors.body).equals(Buffer.from(TRUST_ANCHORS_BODY))).toBe(true);
    });

    it("keeps the opaque position when GREASE is on (leading/trailing GREASE stay outside the order)", () => {
        const config: ClientHelloConfig = {
            ...configWith([ExtensionType.SERVER_NAME, 0xca34, ExtensionType.KEY_SHARE], [
                { type: 0xca34, body: TRUST_ANCHORS_BODY },
            ]),
            grease: true,
        };
        const hello = buildClientHello(config, [KEY_PAIR], () => 0, provider);
        const extensions = parseExtensions(hello);
        const nonGrease = extensions.filter((e) => !isGreaseValue(e.type));
        expect(nonGrease.map((e) => e.type)).toEqual([0, 0xca34, 51]);
        expect(nonGrease[1]!.body.length).toBe(186);
    });

    it("emits an opaque extension with an empty body", () => {
        const config = configWith([0xca34], [{ type: 0xca34, body: new Uint8Array(0) }]);
        const hello = buildClientHello(config, [KEY_PAIR], () => 0, provider);
        expect(parseExtensions(hello)).toHaveLength(1);
        expect(parseExtensions(hello)[0]!.body.length).toBe(0);
    });
});

describe("opaqueExtensions: fail-loud validation", () => {
    it("rejects a type that is not in extensionOrder (it would be silently dropped)", () => {
        const config = configWith([ExtensionType.SERVER_NAME], [{ type: 0xca34, body: TRUST_ANCHORS_BODY }]);
        try {
            buildClientHello(config, [KEY_PAIR], () => 0, provider);
            expect.unreachable("must throw");
        } catch (error) {
            expect(error).toBeInstanceOf(TlsHandshakeError);
            expect((error as TlsHandshakeError).phase).toBe("client_hello");
            expect((error as TlsHandshakeError).message).toContain("0xca34");
            expect((error as TlsHandshakeError).message).toContain("extensionOrder");
        }
    });

    it.each([
        ["server_name", ExtensionType.SERVER_NAME],
        ["supported_versions", ExtensionType.SUPPORTED_VERSIONS],
        ["signature_algorithms", ExtensionType.SIGNATURE_ALGORITHMS],
        ["key_share", ExtensionType.KEY_SHARE],
        ["ECH", ExtensionType.ENCRYPTED_CLIENT_HELLO],
        ["ALPS", ExtensionType.APPLICATION_SETTINGS],
        ["cookie", ExtensionType.COOKIE],
    ] as const)("rejects a type the builder encodes itself (%s)", (_name, type) => {
        const config = configWith([type], [{ type, body: new Uint8Array([1, 2, 3]) }]);
        try {
            buildClientHello(config, [KEY_PAIR], () => 0, provider);
            expect.unreachable("must throw");
        } catch (error) {
            expect(error).toBeInstanceOf(TlsHandshakeError);
            expect((error as TlsHandshakeError).phase).toBe("client_hello");
            expect((error as TlsHandshakeError).message).toContain("builder");
        }
    });

    it("rejects the same opaque type listed twice", () => {
        const config = configWith([0xca34], [
            { type: 0xca34, body: new Uint8Array([1]) },
            { type: 0xca34, body: new Uint8Array([2]) },
        ]);
        try {
            buildClientHello(config, [KEY_PAIR], () => 0, provider);
            expect.unreachable("must throw");
        } catch (error) {
            expect(error).toBeInstanceOf(TlsHandshakeError);
            expect((error as TlsHandshakeError).phase).toBe("client_hello");
            expect((error as TlsHandshakeError).message).toContain("twice");
        }
    });

    it("validates before any randomness is consumed (a bad config throws even with a throwing random source)", () => {
        const config = configWith([ExtensionType.SERVER_NAME], [{ type: 0xca34, body: TRUST_ANCHORS_BODY }]);
        expect(() => buildClientHello(config, [KEY_PAIR], () => { throw new Error("random must not be read"); }, provider))
            .toThrow(TlsHandshakeError);
    });
});
