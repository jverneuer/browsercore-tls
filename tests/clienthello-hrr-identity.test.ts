/**
 * ClientHello_2 identity after a HelloRetryRequest — tls#145 (RFC 8446 §4.1.2).
 *
 * The RFC requires the second ClientHello to be the first one "without
 * modification", except three changes: replace key_share with a SINGLE
 * KeyShareEntry for the group the HRR named, echo the cookie extension when the
 * HRR carried one, and remove early_data. Rebuilding with fresh randomness (the
 * pre-0.6.8 behaviour) regenerated the legacy_session_id, every GREASE value
 * and the ECH GREASE payload, and real servers (bing.com) reset the connection.
 * Chrome 158's captured CH2 is byte-identical to its CH1 except the key_share
 * body.
 *
 * Unit tests pin the derivation helper's shapes and guards; the integration
 * tests drive the full handshake through the loopback forced-HRR
 * {@link TlsServerSim}, capture the two ClientHello messages the transport
 * actually wrote, and assert the identity rule on those bytes.
 */

import { describe, it, expect } from "vitest";
import {
    buildClientHello,
    deriveClientHelloAfterHelloRetryRequest,
} from "../src/handshake/client-hello.js";
import { buildOfferedClientHello } from "../src/session/psk-offer.js";
import { ExtensionType, isGreaseValue } from "../src/extensions/extensions.js";
import { ContentType } from "../src/record/record.js";
import { TLS_1_3 } from "../src/types.js";
import type { ClientHelloConfig, KeyPair, PskIdentity } from "../src/types.js";
import { connectTls } from "../src/tls.js";
import { FakeTransport } from "./fake-transport.js";
import { TlsServerSim } from "./server-sim.js";
import { createMockEventProvider, createTestCryptoProvider } from "./test-helpers.js";

const crypto = createTestCryptoProvider();

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function x25519Pair(fill: number): KeyPair {
    const kp = crypto.x25519GenerateKeyPair();
    return { algorithm: "x25519", privateKey: kp.secretKey, publicKey: new Uint8Array(kp.publicKey).fill(fill) };
}

function baseConfig(overrides: Partial<ClientHelloConfig> = {}): ClientHelloConfig {
    return {
        cipherSuites: ["TLS_AES_128_GCM_SHA256"],
        extensionOrder: [
            ExtensionType.SUPPORTED_GROUPS,
            ExtensionType.SUPPORTED_VERSIONS,
            ExtensionType.SIGNATURE_ALGORITHMS,
            ExtensionType.KEY_SHARE,
        ],
        keyShareGroups: ["x25519"],
        signatureAlgorithms: ["ecdsa_secp256r1_sha256"],
        supportedVersions: [TLS_1_3],
        serverName: "example.com",
        grease: true,
        greaseSignatureAlgorithms: true,
        ...overrides,
    };
}

function hex(bytes: Uint8Array): string {
    let out = "";
    for (const b of bytes) {
        out += b.toString(16).padStart(2, "0");
    }
    return out;
}

function asU16(hi: number | undefined, lo: number | undefined): number | undefined {
    if (hi === undefined || lo === undefined) {
        return undefined;
    }
    return (hi << 8) | lo;
}

function concat(parts: readonly Uint8Array[]): Uint8Array {
    let total = 0;
    for (const part of parts) {
        total += part.length;
    }
    const out = new Uint8Array(total);
    let o = 0;
    for (const part of parts) {
        out.set(part, o);
        o += part.length;
    }
    return out;
}

function wrapExtension(type: number, data: Uint8Array): Uint8Array {
    const out = new Uint8Array(4 + data.length);
    out[0] = (type >> 8) & 0xff;
    out[1] = type & 0xff;
    out[2] = (data.length >> 8) & 0xff;
    out[3] = data.length & 0xff;
    out.set(data, 4);
    return out;
}

interface ParsedHello {
    readonly raw: Uint8Array;
    /** Offset of the 2-byte extensions-length field. */
    readonly prefixEnd: number;
    readonly random: Uint8Array;
    readonly sessionId: Uint8Array;
    readonly cipherSuites: Uint8Array;
    readonly compression: Uint8Array;
    readonly extensions: ReadonlyArray<{ readonly type: number; readonly data: Uint8Array }>;
}

/** Split a serialized ClientHello for assertions (no type validation). */
function parseHello(message: Uint8Array): ParsedHello {
    let o = 4 + 2;
    const random = message.subarray(o, o + 32);
    o += 32;
    const sidLen = message[o] ?? 0;
    const sessionId = message.subarray(o + 1, o + 1 + sidLen);
    o += 1 + sidLen;
    const csLen = ((message[o] ?? 0) << 8) | (message[o + 1] ?? 0);
    const cipherSuites = message.subarray(o + 2, o + 2 + csLen);
    o += 2 + csLen;
    const compLen = message[o] ?? 0;
    const compression = message.subarray(o + 1, o + 1 + compLen);
    o += 1 + compLen;
    const prefixEnd = o;
    const extLen = ((message[o] ?? 0) << 8) | (message[o + 1] ?? 0);
    o += 2;
    const end = o + extLen;
    const extensions: { type: number; data: Uint8Array }[] = [];
    while (o < end) {
        const type = ((message[o] ?? 0) << 8) | (message[o + 1] ?? 0);
        const dataLen = ((message[o + 2] ?? 0) << 8) | (message[o + 3] ?? 0);
        extensions.push({ type, data: message.subarray(o + 4, o + 4 + dataLen) });
        o += 4 + dataLen;
    }
    return { raw: message, prefixEnd, random, sessionId, cipherSuites, compression, extensions };
}

function findExtension(hello: ParsedHello, type: number): Uint8Array | undefined {
    return hello.extensions.find((extension) => extension.type === type)?.data;
}

/** First GREASE value in a length-prefixed 16-bit list, skipping the prefix. */
function firstGrease(body: Uint8Array, prefixBytes: number): number | undefined {
    const value = asU16(body[prefixBytes], body[prefixBytes + 1]);
    return value !== undefined && isGreaseValue(value) ? value : undefined;
}

/** Append an extension to a built ClientHello (test-only re-encode). */
function injectExtension(message: Uint8Array, type: number, data: Uint8Array): Uint8Array {
    const parsed = parseHello(message);
    const block = concat([...parsed.extensions.map((e) => wrapExtension(e.type, e.data)), wrapExtension(type, data)]);
    const extBlock = concat([new Uint8Array([(block.length >> 8) & 0xff, block.length & 0xff]), block]);
    const body = concat([message.subarray(4, parsed.prefixEnd), extBlock]);
    const out = new Uint8Array(4 + body.length);
    out[0] = 0x01;
    out[1] = (body.length >> 16) & 0xff;
    out[2] = (body.length >> 8) & 0xff;
    out[3] = body.length & 0xff;
    out.set(body, 4);
    return out;
}

/** Frame a body with a client_hello handshake header. */
function frameClientHello(body: Uint8Array, type = 0x01, declared?: number): Uint8Array {
    const out = new Uint8Array(4 + body.length);
    out[0] = type;
    const length = declared ?? body.length;
    out[1] = (length >> 16) & 0xff;
    out[2] = (length >> 8) & 0xff;
    out[3] = length & 0xff;
    out.set(body, 4);
    return out;
}

/** One-line-per-field wire summary printed by the identity tests. */
function summarize(label: string, hello: ParsedHello): string {
    const leading = hello.extensions[0];
    const trailing = hello.extensions[hello.extensions.length - 1];
    const ks = findExtension(hello, ExtensionType.KEY_SHARE);
    const sv = findExtension(hello, ExtensionType.SUPPORTED_VERSIONS);
    const sig = findExtension(hello, ExtensionType.SIGNATURE_ALGORITHMS);
    const ech = findExtension(hello, ExtensionType.ENCRYPTED_CLIENT_HELLO);
    const greaseCipher = firstGrease(hello.cipherSuites, 0);
    const greaseSV = sv === undefined ? undefined : firstGrease(sv, 1);
    const greaseSig = sig === undefined ? undefined : firstGrease(sig, 2);
    const greaseKS = ks === undefined ? undefined : asU16(ks[2], ks[3]);
    const fmt = (value: number | undefined): string => value === undefined ? "-" : `0x${value.toString(16)}`;
    return [
        `[${label}] len=${hello.raw.length} sid=${hex(hello.sessionId)} random=${hex(hello.random.slice(0, 8))}…`,
        `  greaseCipher=${fmt(greaseCipher)} greaseLeading=${fmt(leading !== undefined && isGreaseValue(leading.type) ? leading.type : undefined)} ` +
            `greaseSV=${fmt(greaseSV)} greaseSig=${fmt(greaseSig)} greaseKS=${fmt(greaseKS)} ` +
            `greaseTrailing=${fmt(trailing !== undefined && isGreaseValue(trailing.type) ? trailing.type : undefined)}`,
        `  echLen=${ech === undefined ? "-" : ech.length} exts=[${hello.extensions.map((e) => e.type.toString(16)).join(",")}]`,
        `  keyShare=${ks === undefined ? "-" : `${hex(ks.slice(0, Math.min(ks.length, 12)))}…(${ks.length}B)`}`,
    ].join("\n");
}

function logComparison(ch1: ParsedHello, ch2: ParsedHello): void {
    console.log(summarize("CH1", ch1));
    console.log(summarize("CH2", ch2));
    // The carried prefix excludes the two length fields the derivation
    // re-encodes: the 3-byte handshake length and the 2-byte extensions length.
    const bodyPrefixLength = ch1.prefixEnd - 2;
    const prefixEqual =
        ch1.raw[0] === ch2.raw[0] &&
        hex(ch1.raw.subarray(4, bodyPrefixLength)) === hex(ch2.raw.subarray(4, bodyPrefixLength));
    const skip = new Set<number>([ExtensionType.KEY_SHARE, ExtensionType.COOKIE]);
    const carried1 = ch1.extensions.filter((extension) => !skip.has(extension.type));
    const carried2 = ch2.extensions.filter((extension) => !skip.has(extension.type));
    const carriedEqual =
        carried1.length === carried2.length &&
        carried1.every((extension, index) => {
            const other = carried2[index]!;
            return extension.type === other.type && hex(extension.data) === hex(other.data);
        });
    const cookieAdded =
        ch2.extensions.filter((extension) => extension.type === ExtensionType.COOKIE).length >
        ch1.extensions.filter((extension) => extension.type === ExtensionType.COOKIE).length;
    const ks1 = findExtension(ch1, ExtensionType.KEY_SHARE);
    const ks2 = findExtension(ch2, ExtensionType.KEY_SHARE);
    console.log(
        `[identity] carriedPrefixEqual=${prefixEqual} carriedExtensionsEqual=${carriedEqual} ` +
            `cookieAdded=${cookieAdded} extCount ${ch1.extensions.length}→${ch2.extensions.length} ` +
            `keyShare ${ks1?.length ?? 0}B→${ks2?.length ?? 0}B`,
    );
}

// ---------------------------------------------------------------------------
// Unit: the derivation helper
// ---------------------------------------------------------------------------

describe("deriveClientHelloAfterHelloRetryRequest", () => {
    it("carries session id, random, ciphers and every non-key_share extension over byte-for-byte", () => {
        const config = baseConfig({
            extensionOrder: [
                ExtensionType.SERVER_NAME,
                ExtensionType.SUPPORTED_GROUPS,
                ExtensionType.SUPPORTED_VERSIONS,
                ExtensionType.SIGNATURE_ALGORITHMS,
                ExtensionType.ENCRYPTED_CLIENT_HELLO,
                ExtensionType.KEY_SHARE,
            ],
        });
        const first = [x25519Pair(0x11)];
        const fresh = [x25519Pair(0x22)];
        const hello1 = buildClientHello(config, first, () => 0, crypto);
        const hello2 = deriveClientHelloAfterHelloRetryRequest(hello1, "x25519", fresh);
        const a = parseHello(hello1);
        const b = parseHello(hello2);

        expect(hex(b.sessionId)).toBe(hex(a.sessionId));
        expect(hex(b.random)).toBe(hex(a.random));
        expect(hex(b.cipherSuites)).toBe(hex(a.cipherSuites));
        expect(hex(b.compression)).toBe(hex(a.compression));
        expect(b.extensions.map((e) => e.type)).toEqual(a.extensions.map((e) => e.type));
        for (let i = 0; i < a.extensions.length; i++) {
            const ea = a.extensions[i]!;
            const eb = b.extensions[i]!;
            if (ea.type !== ExtensionType.KEY_SHARE) {
                expect(hex(eb.data)).toBe(hex(ea.data));
            }
        }
        // ECH GREASE bytes are carried verbatim (they are random per build).
        const ech1 = findExtension(a, ExtensionType.ENCRYPTED_CLIENT_HELLO);
        const ech2 = findExtension(b, ExtensionType.ENCRYPTED_CLIENT_HELLO);
        expect(ech1).toBeDefined();
        expect(hex(ech2!)).toBe(hex(ech1!));

        // The new key_share is exactly one KeyShareEntry for x25519 (0x001d),
        // with the freshly generated public key and no GREASE entry.
        const ks2 = findExtension(b, ExtensionType.KEY_SHARE)!;
        expect(ks2.length).toBe(2 + 4 + fresh[0]!.publicKey.length);
        expect(asU16(ks2[0], ks2[1])).toBe(ks2.length - 2);
        expect(asU16(ks2[2], ks2[3])).toBe(0x001d);
        expect(asU16(ks2[4], ks2[5])).toBe(fresh[0]!.publicKey.length);
        expect(hex(ks2.subarray(6))).toBe(hex(fresh[0]!.publicKey));
    });

    it("keeps the original share list when the HRR named no group", () => {
        const config = baseConfig();
        const hello1 = buildClientHello(config, [x25519Pair(0x11)], () => 0, crypto);
        const hello2 = deriveClientHelloAfterHelloRetryRequest(hello1, undefined, []);
        const ks1 = findExtension(parseHello(hello1), ExtensionType.KEY_SHARE)!;
        const ks2 = findExtension(parseHello(hello2), ExtensionType.KEY_SHARE)!;
        expect(hex(ks2)).toBe(hex(ks1));
        expect(hex(hello2)).toBe(hex(hello1));
    });

    it("removes an early_data extension", () => {
        const config = baseConfig();
        const hello1 = injectExtension(buildClientHello(config, [x25519Pair(0x11)], () => 0, crypto), ExtensionType.EARLY_DATA, new Uint8Array([0x00, 0x00]));
        expect(findExtension(parseHello(hello1), ExtensionType.EARLY_DATA)).toBeDefined();
        const hello2 = deriveClientHelloAfterHelloRetryRequest(hello1, "x25519", [x25519Pair(0x22)]);
        expect(findExtension(parseHello(hello2), ExtensionType.EARLY_DATA)).toBeUndefined();
        expect(parseHello(hello2).extensions.map((e) => e.type)).toEqual(
            parseHello(hello1).extensions.filter((e) => e.type !== ExtensionType.EARLY_DATA).map((e) => e.type),
        );
    });

    it("throws a typed error when the HRR named a group but no key pair was generated", () => {
        const hello1 = buildClientHello(baseConfig(), [x25519Pair(0x11)], () => 0, crypto);
        expect(() => deriveClientHelloAfterHelloRetryRequest(hello1, "x25519", [])).toThrow(/no key share was generated/);
    });

    it("inserts the cookie before the trailing GREASE extension", () => {
        const config = baseConfig({ extensionOrder: [ExtensionType.KEY_SHARE] });
        const hello1 = buildClientHello(config, [x25519Pair(0x11)], () => 0, crypto);
        const cookie = new Uint8Array([0xde, 0xad, 0xbe, 0xef]);
        const hello2 = deriveClientHelloAfterHelloRetryRequest(hello1, "x25519", [x25519Pair(0x22)], cookie);
        const types1 = parseHello(hello1).extensions.map((e) => e.type);
        const parsed2 = parseHello(hello2);
        const types2 = parsed2.extensions.map((e) => e.type);
        expect(types2).toEqual([...types1.slice(0, -1), ExtensionType.COOKIE, types1[types1.length - 1]!]);
        const body = findExtension(parsed2, ExtensionType.COOKIE)!;
        expect(body.length).toBe(2 + cookie.length);
        expect(asU16(body[0], body[1])).toBe(cookie.length);
        expect(hex(body.subarray(2))).toBe(hex(cookie));
    });

    it("inserts the cookie before the pre_shared_key extension (PSK stays last)", () => {
        const config = baseConfig({ grease: false, extensionOrder: [ExtensionType.KEY_SHARE] });
        const identity: PskIdentity = {
            ticket: new Uint8Array(24).fill(0x5a),
            obfuscatedTicketAge: 1234,
            psk: new Uint8Array(32).fill(0x77),
            hash: "SHA-256",
        };
        const hello1 = buildOfferedClientHello(crypto, config, [x25519Pair(0x11)], () => 0, identity, identity.psk, undefined, []);
        const cookie = new Uint8Array([0x01, 0x02, 0x03]);
        const hello2 = deriveClientHelloAfterHelloRetryRequest(hello1, "x25519", [x25519Pair(0x22)], cookie);
        const types2 = parseHello(hello2).extensions.map((e) => e.type);
        expect(types2).toEqual([ExtensionType.KEY_SHARE, ExtensionType.COOKIE, ExtensionType.PRE_SHARED_KEY]);
        // The PSK identity bytes ride along; only the binder moves.
        const psk1 = findExtension(parseHello(hello1), ExtensionType.PRE_SHARED_KEY)!;
        const psk2 = findExtension(parseHello(hello2), ExtensionType.PRE_SHARED_KEY)!;
        expect(psk2.length).toBe(psk1.length);
        expect(hex(psk2.subarray(0, psk2.length - 32))).toBe(hex(psk1.subarray(0, psk1.length - 32)));
    });

    it("drops the carried pre_shared_key when the driver must not re-offer it", () => {
        const config = baseConfig({ grease: false, extensionOrder: [ExtensionType.KEY_SHARE] });
        const identity: PskIdentity = {
            ticket: new Uint8Array(24).fill(0x5a),
            obfuscatedTicketAge: 1234,
            psk: new Uint8Array(32).fill(0x77),
            hash: "SHA-256",
        };
        const hello1 = buildOfferedClientHello(crypto, config, [x25519Pair(0x11)], () => 0, identity, identity.psk, undefined, []);
        const hello2 = deriveClientHelloAfterHelloRetryRequest(hello1, "x25519", [x25519Pair(0x22)], undefined, true);
        expect(parseHello(hello2).extensions.map((e) => e.type)).toEqual([ExtensionType.KEY_SHARE]);
    });

    it("inserts the cookie before an appended PADDING extension", () => {
        const config = baseConfig({ grease: false, extensionOrder: [ExtensionType.KEY_SHARE], recordPadding: 600 });
        const hello1 = buildClientHello(config, [x25519Pair(0x11)], () => 0, crypto);
        const hello2 = deriveClientHelloAfterHelloRetryRequest(hello1, "x25519", [x25519Pair(0x22)], new Uint8Array([0x99]));
        expect(parseHello(hello2).extensions.map((e) => e.type)).toEqual([
            ExtensionType.KEY_SHARE,
            ExtensionType.COOKIE,
            ExtensionType.PADDING,
        ]);
    });

    it("appends the cookie after the profile extensions when there is no builder tail", () => {
        const config = baseConfig({ grease: false, extensionOrder: [ExtensionType.SUPPORTED_GROUPS, ExtensionType.KEY_SHARE] });
        const hello1 = buildClientHello(config, [x25519Pair(0x11)], () => 0, crypto);
        const hello2 = deriveClientHelloAfterHelloRetryRequest(hello1, "x25519", [x25519Pair(0x22)], new Uint8Array([0x42]));
        expect(parseHello(hello2).extensions.map((e) => e.type)).toEqual([
            ExtensionType.SUPPORTED_GROUPS,
            ExtensionType.KEY_SHARE,
            ExtensionType.COOKIE,
        ]);
    });

    it("still exercises buildClientHello's own cookie append (the builder path the derivation replaces)", () => {
        const hello = buildClientHello(
            baseConfig({ extensionOrder: [ExtensionType.KEY_SHARE] }),
            [x25519Pair(0x11)],
            () => 0,
            crypto,
            new Uint8Array([0xde, 0xad]),
        );
        const parsed = parseHello(hello);
        const types = parsed.extensions.map((e) => e.type);
        expect(types).toContain(ExtensionType.COOKIE);
        // buildClientHello appends the cookie BEFORE the trailing GREASE ext.
        expect(types[types.length - 1]).not.toBe(ExtensionType.COOKIE);
    });

    it("ignores a zero-length cookie like buildClientHello does", () => {
        const hello1 = buildClientHello(baseConfig(), [x25519Pair(0x11)], () => 0, crypto);
        const hello2 = deriveClientHelloAfterHelloRetryRequest(hello1, "x25519", [x25519Pair(0x22)], new Uint8Array(0));
        expect(parseHello(hello2).extensions.map((e) => e.type)).not.toContain(ExtensionType.COOKIE);
    });

    describe("malformed ClientHello_1", () => {
        const valid = () => buildClientHello(baseConfig(), [x25519Pair(0x11)], () => 0, crypto);

        it("rejects a message shorter than a handshake header", () => {
            expect(() => deriveClientHelloAfterHelloRetryRequest(new Uint8Array([0x01, 0x00, 0x00]), "x25519", []))
                .toThrow(/malformed ClientHello/);
        });
        it("rejects a non-client_hello handshake type", () => {
            const hello = valid();
            hello[0] = 0x02;
            expect(() => deriveClientHelloAfterHelloRetryRequest(hello, "x25519", [])).toThrow(/not client_hello/);
        });
        it("rejects a declared length that disagrees with the body", () => {
            const hello = valid();
            hello[1] = (hello[1] ?? 0) ^ 0x01;
            expect(() => deriveClientHelloAfterHelloRetryRequest(hello, "x25519", [])).toThrow(/does not match/);
        });
        it("rejects a body truncated before the extensions-length field", () => {
            expect(() => deriveClientHelloAfterHelloRetryRequest(frameClientHello(new Uint8Array(0)), "x25519", []))
                .toThrow(/body truncated/);
        });
        it("rejects an extensions length beyond the buffer", () => {
            const prefix = new Uint8Array(40);
            prefix[38] = 0x03;
            prefix[39] = 0xe8;
            expect(() => deriveClientHelloAfterHelloRetryRequest(frameClientHello(prefix), "x25519", []))
                .toThrow(/exceeds/);
        });
        it("rejects a truncated extension header", () => {
            const prefix = new Uint8Array(40);
            prefix[38] = 0x00;
            prefix[39] = 0x02;
            const body = concat([prefix, new Uint8Array([0x00, 0x33])]);
            expect(() => deriveClientHelloAfterHelloRetryRequest(frameClientHello(body), "x25519", []))
                .toThrow(/extension header truncated/);
        });
        it("rejects truncated extension data", () => {
            const prefix = new Uint8Array(40);
            prefix[38] = 0x00;
            prefix[39] = 0x06;
            const body = concat([prefix, new Uint8Array([0x00, 0x33, 0x00, 0x64, 0xaa, 0xbb])]);
            expect(() => deriveClientHelloAfterHelloRetryRequest(frameClientHello(body), "x25519", []))
                .toThrow(/data truncated/);
        });
    });
});

// ---------------------------------------------------------------------------
// Integration: forced-HRR loopback handshake, bytes off the transport
// ---------------------------------------------------------------------------

const PROFILE: ClientHelloConfig = {
    cipherSuites: ["TLS_AES_128_GCM_SHA256"],
    extensionOrder: [
        ExtensionType.SERVER_NAME,
        ExtensionType.SUPPORTED_GROUPS,
        ExtensionType.EC_POINT_FORMATS,
        ExtensionType.SIGNATURE_ALGORITHMS,
        ExtensionType.ENCRYPTED_CLIENT_HELLO,
        ExtensionType.SIGNED_CERTIFICATE_TIMESTAMP,
        ExtensionType.EXTENDED_MASTER_SECRET,
        ExtensionType.STATUS_REQUEST,
        ExtensionType.SUPPORTED_VERSIONS,
        ExtensionType.PSK_KEY_EXCHANGE_MODES,
        ExtensionType.KEY_SHARE,
        ExtensionType.RENEGOTIATION_INFO,
    ],
    keyShareGroups: ["x25519"],
    signatureAlgorithms: ["ecdsa_secp256r1_sha256", "rsa_pss_rsae_sha256"],
    supportedVersions: [TLS_1_3],
    serverName: "example.com",
    grease: true,
    greaseSignatureAlgorithms: true,
};

/** A transport that drives the sim on every plaintext HANDSHAKE write. */
class HrrCaptureTransport extends FakeTransport {
    private readonly sim: TlsServerSim;

    constructor(sim: TlsServerSim) {
        super();
        this.sim = sim;
    }

    public override async write(data: Uint8Array): Promise<void> {
        await super.write(data);
        if (data.length > 0 && data[0] === ContentType.HANDSHAKE) {
            this.sim.onClientHello(data);
            for (const response of this.sim.responses) {
                this.readQueue.push(response);
            }
        }
    }
}

/** The plaintext handshake messages the client wrote (ClientHello_1, ClientHello_2). */
function writtenClientHellos(transport: FakeTransport): Uint8Array[] {
    const out: Uint8Array[] = [];
    for (const write of transport.written) {
        if (write.length > 5 && write[0] === ContentType.HANDSHAKE) {
            const recordLength = ((write[3] ?? 0) << 8) | (write[4] ?? 0);
            expect(recordLength).toBe(write.length - 5);
            out.push(write.subarray(5));
        }
    }
    return out;
}

async function runForcedHrr(profile: ClientHelloConfig, hrr: { selectedGroup?: "x25519"; cookie?: Uint8Array }): Promise<{
    transport: HrrCaptureTransport;
    hellos: Uint8Array[];
}> {
    const sim = new TlsServerSim({ helloRetryRequest: hrr });
    const transport = new HrrCaptureTransport(sim);
    const conn = await connectTls({
        transport,
        crypto,
        serverName: "example.com",
        profile,
        certificateVerification: "none",
        events: createMockEventProvider(),
    });
    expect(conn.state.state).toBe("open");
    return { transport, hellos: writtenClientHellos(transport) };
}

describe("forced-HRR loopback: ClientHello_2 identity (tls#145)", () => {
    it("sends ClientHello_2 byte-identical to ClientHello_1 except the key_share body", async () => {
        const { hellos } = await runForcedHrr(PROFILE, { selectedGroup: "x25519" });
        expect(hellos.length).toBe(2);
        const ch1 = parseHello(hellos[0]!);
        const ch2 = parseHello(hellos[1]!);
        logComparison(ch1, ch2);

        expect(hex(ch2.sessionId)).toBe(hex(ch1.sessionId));
        expect(hex(ch2.random)).toBe(hex(ch1.random));
        expect(hex(ch2.cipherSuites)).toBe(hex(ch1.cipherSuites));
        expect(hex(ch2.compression)).toBe(hex(ch1.compression));
        // Same extension order and count.
        expect(ch2.extensions.map((e) => e.type)).toEqual(ch1.extensions.map((e) => e.type));
        // Every extension except key_share is byte-identical (GREASE values, ECH
        // GREASE bytes, ALPS/SCT/EMS, SNI, …).
        for (let i = 0; i < ch1.extensions.length; i++) {
            const ea = ch1.extensions[i]!;
            const eb = ch2.extensions[i]!;
            if (ea.type !== ExtensionType.KEY_SHARE) {
                expect(hex(eb.data)).toBe(hex(ea.data));
            }
        }
        // The whole messages still differ (the key_share did change).
        expect(hex(ch2.raw)).not.toBe(hex(ch1.raw));

        // New key_share: exactly ONE entry for x25519, no GREASE entry.
        const ks2 = findExtension(ch2, ExtensionType.KEY_SHARE)!;
        const sharesLength = asU16(ks2[0], ks2[1]);
        expect(sharesLength).toBe(ks2.length - 2);
        expect(asU16(ks2[2], ks2[3])).toBe(0x001d);
        const keyLength = asU16(ks2[4], ks2[5]);
        expect(keyLength).toBe(ks2.length - 6);
    });

    it("adds the cookie extension and is otherwise identical", async () => {
        const cookie = new Uint8Array([0xde, 0xad, 0xbe, 0xef, 0x00, 0x11]);
        const { hellos } = await runForcedHrr(PROFILE, { selectedGroup: "x25519", cookie });
        expect(hellos.length).toBe(2);
        const ch1 = parseHello(hellos[0]!);
        const ch2 = parseHello(hellos[1]!);
        logComparison(ch1, ch2);

        const types1 = ch1.extensions.map((e) => e.type);
        const types2 = ch2.extensions.map((e) => e.type);
        const cookieCount = types2.filter((type) => type === ExtensionType.COOKIE).length;
        expect(cookieCount).toBe(1);
        // Removing the cookie reproduces CH1's exact extension order/count.
        expect(types2.filter((type) => type !== ExtensionType.COOKIE)).toEqual(types1);
        // Everything else — session id, GREASE values, ECH bytes — is unchanged.
        expect(hex(ch2.sessionId)).toBe(hex(ch1.sessionId));
        expect(hex(ch2.random)).toBe(hex(ch1.random));
        expect(hex(ch2.cipherSuites)).toBe(hex(ch1.cipherSuites));
        const cookieIndex = types2.indexOf(ExtensionType.COOKIE);
        const paired1 = ch1.extensions.filter((e) => e.type !== ExtensionType.KEY_SHARE);
        const paired2 = ch2.extensions.filter((e) => e.type !== ExtensionType.KEY_SHARE && e.type !== ExtensionType.COOKIE);
        expect(paired2.length).toBe(paired1.length);
        for (let i = 0; i < paired1.length; i++) {
            expect(hex(paired2[i]!.data)).toBe(hex(paired1[i]!.data));
        }
        // Cookie body: cookie_length(2) || cookie.
        const body = findExtension(ch2, ExtensionType.COOKIE)!;
        expect(asU16(body[0], body[1])).toBe(cookie.length);
        expect(hex(body.subarray(2))).toBe(hex(cookie));
        // Placement: before the trailing GREASE extension the builder appends.
        expect(types2[cookieIndex + 1]).toBe(types1[types1.length - 1]);
    });

    it("characterizes the regression: rebuilding with fresh randomness breaks identity", () => {
        const first = [x25519Pair(0x11)];
        const hello1 = buildClientHello(PROFILE, first, () => 0, crypto);
        // The old CH2 path: same builder, fresh random source.
        const rebuilt = buildClientHello(PROFILE, [x25519Pair(0x22)], () => 0.5, crypto);
        const a = parseHello(hello1);
        const b = parseHello(rebuilt);
        // Session id is fresh …
        expect(hex(b.sessionId)).not.toBe(hex(a.sessionId));
        // … and at least one GREASE slot moved (here the cipher head: index 8
        // of GREASE_VALUES from random 0.5 vs index 0 from random 0).
        const greaseA = firstGrease(a.cipherSuites, 0);
        const greaseB = firstGrease(b.cipherSuites, 0);
        expect(greaseB).not.toBe(greaseA);
        // So an identity assertion over these bytes is RED — this is the
        // mutation the byte-identity test above catches.
    });
});
