/**
 * TLS 1.3 ServerHello policy alerts (tls#134, block B).
 *
 * A rejected TLS 1.3 ServerHello used to throw a bare `TlsHandshakeError`,
 * which `errorToAlertDescription` mapped to handshake_failure (40). BoringSSL
 * names the alert per violation (ssl/tls13_client.cc
 * `do_read_hello_retry_request` / `do_read_server_hello`, ssl/handshake_client.cc
 * `ssl_parse_server_hello` / `parse_server_version` / `ssl_supports_version`),
 * and Chrome 158's capture answers an unoffered cipher suite with a plaintext
 * fatal `illegal_parameter` (47).
 *
 * The wire tests drive the real `connectTls` over a scripted in-memory
 * transport and assert the alert byte; the parser tests assert the typed class,
 * its `reason` and its `alert` for every gate, including the ones the version
 * seam intercepts before `parseServerHello`.
 *
 * The plaintext record version follows the version seam (tls#139): a rejection
 * after the seam (unoffered cipher suite) carries 0x0303, a rejection at the
 * seam (unoffered version, truncated ServerHello) carries 0x0301.
 */

import { describe, expect, it } from "vitest";
import type { CryptoProvider } from "@browsercore/contracts";
import { connectTls } from "../src/tls.js";
import {
    AlertDescription,
    Tls13ServerHelloDecodeError,
    Tls13ServerHelloError,
    Tls13ServerHelloLegacyVersionError,
    TlsHandshakeError,
} from "../src/errors.js";
import { parseServerHello, type ServerHelloValidation } from "../src/handshake/server-hello.js";
import { ContentType } from "../src/record/record.js";
import { ExtensionType } from "../src/extensions/extensions.js";
import { TLS_1_3 } from "../src/types.js";
import type { ClientHelloConfig, ProtocolVersion } from "../src/types.js";
import { FakeTransport } from "./fake-transport.js";
import { createMockEventProvider, createTestCryptoProvider } from "./test-helpers.js";

const crypto = createTestCryptoProvider();

const PROFILE: ClientHelloConfig = {
    cipherSuites: ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"],
    extensionOrder: [0, 10, 11, 13, 16, 18, 23, 35, 43, 51, 5, 65281],
    keyShareGroups: ["x25519"],
    signatureAlgorithms: ["ecdsa_secp256r1_sha256"],
    supportedVersions: [TLS_1_3],
    serverName: "example.com",
    grease: false,
};

const OFFERED: ServerHelloValidation = {
    cipherSuites: ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"],
    supportedVersions: [TLS_1_3],
};

const SERVER_RANDOM = new Uint8Array(32).fill(0x5a);
/**
 * The plaintext fatal alert record AFTER the version seam has selected TLS 1.3
 * (TLS 1.3 freezes the record version at TLS 1.2; Chrome 158's `15 03 03 …`).
 */
const PLAINTEXT_ALERT_PREFIX = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02];
/**
 * The plaintext fatal alert record BEFORE the version seam selected a version
 * (BoringSSL `tls_record_version`, ssl/tls_record.cc:78-88; Chrome 158's
 * `15 03 01 …` for a truncated ServerHello or an unoffered version).
 */
const SEAM_ALERT_PREFIX = [0x15, 0x03, 0x01, 0x00, 0x02, 0x02];

function handshakeMessage(type: number, body: readonly number[]): Uint8Array {
    const message = new Uint8Array(4 + body.length);
    message[0] = type;
    message[1] = 0;
    message[2] = (body.length >> 8) & 0xff;
    message[3] = body.length & 0xff;
    message.set(new Uint8Array(body), 4);
    return message;
}

/** A TLS 1.3 ServerHello body (legacy_version 0x0303) with one supported_versions. */
function tls13ServerHelloMessage(
    serverRandom: Uint8Array,
    options: {
        readonly cipherSuite: readonly [number, number];
        readonly extensions: readonly { readonly type: number; readonly data: readonly number[] }[];
    },
): Uint8Array {
    const entries: number[] = [];
    for (const extension of options.extensions) {
        entries.push(
            (extension.type >> 8) & 0xff,
            extension.type & 0xff,
            (extension.data.length >> 8) & 0xff,
            extension.data.length & 0xff,
            ...extension.data,
        );
    }
    const body: number[] = [
        0x03,
        0x03,
        ...serverRandom,
        0x00, // empty session_id
        ...options.cipherSuite,
        0x00, // null compression
        (entries.length >> 8) & 0xff,
        entries.length & 0xff,
        ...entries,
    ];
    return handshakeMessage(2, body);
}

function record(type: number, fragment: Uint8Array): Uint8Array {
    const out = new Uint8Array(5 + fragment.length);
    out[0] = type;
    out[1] = 0x03;
    out[2] = 0x03;
    out[3] = (fragment.length >> 8) & 0xff;
    out[4] = fragment.length & 0xff;
    out.set(fragment, 5);
    return out;
}

/** A transport that answers the first client write with queued records. */
class ServerHelloTransport extends FakeTransport {
    private responded = false;

    constructor(private readonly respond: () => readonly Uint8Array[]) {
        super();
    }

    public override async write(data: Uint8Array): Promise<void> {
        await super.write(data);
        if (!this.responded) {
            this.responded = true;
            for (const bytes of this.respond()) {
                this.readQueue.push(bytes);
            }
        }
    }
}

async function connectWith(
    transport: FakeTransport,
    provider: CryptoProvider = crypto,
): Promise<unknown> {
    return connectTls({
        transport,
        crypto: provider,
        serverName: "example.com",
        profile: PROFILE,
        certificateVerification: "none",
        events: createMockEventProvider(),
    }).catch((error: unknown) => error);
}

function writeAt(transport: FakeTransport, index: number): Uint8Array {
    const write = transport.written[index];
    if (write === undefined) {
        throw new Error(`expected write #${index}, got ${transport.written.length} write(s)`);
    }
    return write;
}

/** The last write (the alert record) — robust to whether a CCS preceded it. */
function lastWrite(transport: FakeTransport): Uint8Array {
    return writeAt(transport, transport.written.length - 1);
}

/** Build a ServerHello body from logical fields (same shape as server-hello.test.ts). */
function buildServerHelloBody(opts: {
    cipherSuite?: number;
    compression?: number;
    sessionId?: Uint8Array;
    versionWire?: number;
    random?: Uint8Array;
    legacyVersion?: number;
    extensions?: readonly { readonly type: number; readonly data: readonly number[] }[];
} = {}): Uint8Array {
    const random = opts.random ?? new Uint8Array(32).fill(0x5a);
    const sessionId = opts.sessionId ?? new Uint8Array(0);
    const cipherSuite = opts.cipherSuite ?? 0x1301;
    const compression = opts.compression ?? 0x00;
    const versionWire = opts.versionWire ?? TLS_1_3.wire;
    const legacyVersion = opts.legacyVersion ?? 0x0303;
    const extensions = opts.extensions ?? [{ type: ExtensionType.SUPPORTED_VERSIONS, data: [(versionWire >> 8) & 0xff, versionWire & 0xff] }];
    const entries: number[] = [];
    for (const extension of extensions) {
        entries.push(
            (extension.type >> 8) & 0xff,
            extension.type & 0xff,
            (extension.data.length >> 8) & 0xff,
            extension.data.length & 0xff,
            ...extension.data,
        );
    }
    const body = new Uint8Array(2 + 32 + 1 + sessionId.length + 2 + 1 + 2 + entries.length);
    let o = 0;
    body[o++] = (legacyVersion >> 8) & 0xff;
    body[o++] = legacyVersion & 0xff;
    body.set(random, o);
    o += 32;
    body[o++] = sessionId.length;
    body.set(sessionId, o);
    o += sessionId.length;
    body[o++] = (cipherSuite >> 8) & 0xff;
    body[o++] = cipherSuite & 0xff;
    body[o++] = compression;
    body[o++] = (entries.length >> 8) & 0xff;
    body[o++] = entries.length & 0xff;
    body.set(new Uint8Array(entries), o);
    return body;
}

describe("TLS 1.3 ServerHello alert bytes on the wire (tls#134)", () => {
    it("unoffered cipher suite → plaintext fatal illegal_parameter (… 02 2f)", async () => {
        // Chrome 158 capture (2026-12-02). BoringSSL: SSL_R_WRONG_CIPHER_RETURNED
        // + SSL_AD_ILLEGAL_PARAMETER, ssl/tls13_client.cc:208-216.
        const transport = new ServerHelloTransport(() => [
            record(
                ContentType.HANDSHAKE,
                tls13ServerHelloMessage(SERVER_RANDOM, {
                    cipherSuite: [0x13, 0x04], // TLS_AES_128_CCM_SHA256 — not offered
                    extensions: [{ type: 43, data: [0x03, 0x04] }],
                }),
            ),
        ]);
        const error = await connectWith(transport);
        expect(error).toBeInstanceOf(Tls13ServerHelloError);
        expect((error as Tls13ServerHelloError).reason).toBe("cipher-suite-not-offered");
        expect((error as Tls13ServerHelloError).alert).toBe(AlertDescription.ILLEGAL_PARAMETER);
        expect((error as Tls13ServerHelloError).phase).toBe("server_hello");
        // Rejected AFTER the version seam selected TLS 1.3, so the alert keeps
        // the negotiated record version 0x0303 (Chrome 158's `15 03 03 …`).
        expect(Array.from(writeAt(transport, 2))).toEqual([...PLAINTEXT_ALERT_PREFIX, 0x2f]);
    });

    it("unoffered version → plaintext fatal protocol_version (… 02 46)", async () => {
        // supported_versions selects 0x0305, which this client did not offer and
        // does not support. The version seam rejects it (Tls12ProtocolVersionError,
        // BoringSSL ssl_supports_version → SSL_AD_PROTOCOL_VERSION,
        // ssl/handshake_client.cc:573-576); the alert byte matches the TLS 1.3
        // parser's own `version-not-offered` / `unsupported-version` outcome.
        const transport = new ServerHelloTransport(() => [
            record(
                ContentType.HANDSHAKE,
                tls13ServerHelloMessage(SERVER_RANDOM, {
                    cipherSuite: [0x13, 0x01],
                    extensions: [{ type: 43, data: [0x03, 0x05] }],
                }),
            ),
        ]);
        const error = await connectWith(transport);
        expect(error).toBeInstanceOf(TlsHandshakeError);
        expect((error as TlsHandshakeError).phase).toBe("server_hello");
        // Rejected AT the version seam: no version was selected, so the alert
        // carries 0x0301 (Chrome 158's `15 03 01 00 02 02 46`).
        expect(Array.from(lastWrite(transport))).toEqual([...SEAM_ALERT_PREFIX, 0x46]);
    });

    it("truncated ServerHello → plaintext fatal decode_error (… 02 32)", async () => {
        // A complete handshake message whose body is shorter than the fixed
        // prefix: BoringSSL's ServerHello grammar reader answers every truncated
        // CBS read with SSL_R_DECODE_ERROR + SSL_AD_DECODE_ERROR
        // (ssl_parse_server_hello, ssl/handshake_client.cc:547-566).
        const truncated = handshakeMessage(2, [0x03, 0x03]); // legacy_version only
        const transport = new ServerHelloTransport(() => [record(ContentType.HANDSHAKE, truncated)]);
        const error = await connectWith(transport);
        expect(error).toBeInstanceOf(TlsHandshakeError);
        expect((error as TlsHandshakeError).phase).toBe("server_hello");
        // The grammar read fails before the version is selected, so the alert
        // carries 0x0301 (Chrome 158's `15 03 01 00 02 02 32`).
        expect(Array.from(lastWrite(transport))).toEqual([...SEAM_ALERT_PREFIX, 0x32]);
    });
});

describe("Tls13ServerHelloError — every gate's typed reason and alert", () => {
    function catchParse(body: Uint8Array, offered: ServerHelloValidation = OFFERED): TlsHandshakeError {
        try {
            parseServerHello(body, offered);
            expect.unreachable("expected a throw");
        } catch (e) {
            return e as TlsHandshakeError;
        }
    }

    it("cipher suite not offered → illegal_parameter (47)", () => {
        const err = catchParse(buildServerHelloBody({ cipherSuite: 0x1304 }));
        expect(err).toBeInstanceOf(Tls13ServerHelloError);
        expect((err as Tls13ServerHelloError).reason).toBe("cipher-suite-not-offered");
        expect((err as Tls13ServerHelloError).alert).toBe(47);
        expect(err.phase).toBe("server_hello");
    });

    it("TLS 1.2 cipher suite in a TLS 1.3 ServerHello → illegal_parameter (47)", () => {
        const err = catchParse(buildServerHelloBody({ cipherSuite: 0x002f }));
        expect(err).toBeInstanceOf(Tls13ServerHelloError);
        expect((err as Tls13ServerHelloError).reason).toBe("cipher-suite-not-offered");
        expect((err as Tls13ServerHelloError).alert).toBe(47);
    });

    it("version not offered → protocol_version (70)", () => {
        // The server selects a version absent from the offered list. BoringSSL's
        // ssl_supports_version failure answers SSL_AD_PROTOCOL_VERSION
        // (ssl/handshake_client.cc:573-576).
        const err = catchParse(buildServerHelloBody({ versionWire: 0x0303 }));
        expect(err).toBeInstanceOf(Tls13ServerHelloError);
        expect((err as Tls13ServerHelloError).reason).toBe("version-not-offered");
        expect((err as Tls13ServerHelloError).alert).toBe(70);
    });

    it("unsupported version → protocol_version (70)", () => {
        // Offered (so selectVersion accepts it) but outside the client's
        // supported set {TLS 1.2, TLS 1.3} — assertVersionSupported rejects it.
        const offered = {
            cipherSuites: OFFERED.cipherSuites,
            supportedVersions: [{ name: "TLS 1.0", wire: 0x0305 } as unknown as ProtocolVersion],
        };
        const err = catchParse(buildServerHelloBody({ versionWire: 0x0305 }), offered);
        expect(err).toBeInstanceOf(Tls13ServerHelloError);
        expect((err as Tls13ServerHelloError).reason).toBe("unsupported-version");
        expect((err as Tls13ServerHelloError).alert).toBe(70);
    });

    it("downgrade sentinel → illegal_parameter (47)", () => {
        const random = new Uint8Array(32).fill(0x5a);
        random.set([0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01], 24);
        const err = catchParse(buildServerHelloBody({ random }));
        expect(err).toBeInstanceOf(Tls13ServerHelloError);
        expect((err as Tls13ServerHelloError).reason).toBe("downgrade-sentinel");
        expect((err as Tls13ServerHelloError).alert).toBe(47);
    });

    it("non-null compression method → decode_error (50)", () => {
        // The TLS 1.3 re-parse groups compression_method with the fixed legacy
        // values and answers SSL_AD_DECODE_ERROR
        // (parse_server_hello_tls13, ssl/tls13_client.cc:125-131).
        const err = catchParse(buildServerHelloBody({ compression: 0x01 }));
        expect(err).toBeInstanceOf(Tls13ServerHelloError);
        expect((err as Tls13ServerHelloError).reason).toBe("compression-method");
        expect((err as Tls13ServerHelloError).alert).toBe(50);
    });

    it("missing supported_versions → illegal_parameter (47)", () => {
        // BoringSSL's supported_versions recheck: an absent extension is
        // SSL_R_SECOND_SERVERHELLO_VERSION_MISMATCH + SSL_AD_ILLEGAL_PARAMETER
        // (ssl/tls13_client.cc:498-507).
        const err = catchParse(buildServerHelloBody({ extensions: [] }));
        expect(err).toBeInstanceOf(Tls13ServerHelloError);
        expect((err as Tls13ServerHelloError).reason).toBe("missing-supported-versions");
        expect((err as Tls13ServerHelloError).alert).toBe(47);
    });

    it("malformed supported_versions length → decode_error (50)", () => {
        // BoringSSL's parse_server_version answers the CBS read failure with
        // SSL_R_DECODE_ERROR + SSL_AD_DECODE_ERROR
        // (ssl/handshake_client.cc:229-232).
        const err = catchParse(
            buildServerHelloBody({
                extensions: [{ type: ExtensionType.SUPPORTED_VERSIONS, data: [0x03, 0x04, 0x00] }],
            }),
        );
        expect(err).toBeInstanceOf(Tls13ServerHelloError);
        expect((err as Tls13ServerHelloError).reason).toBe("malformed-supported-versions");
        expect((err as Tls13ServerHelloError).alert).toBe(50);
    });

    it("the pre-existing decode classes keep their names, phase and no policy alert", () => {
        // The decode classes are NOT Tls13ServerHelloError: a grammar failure
        // carries no per-violation reason/alert (errorToAlertDescription maps
        // them to decode_error by the explicit class branch in tls.ts).
        const truncated = catchParse(new Uint8Array(2 + 32));
        expect(truncated).toBeInstanceOf(Tls13ServerHelloDecodeError);
        expect(truncated).not.toBeInstanceOf(Tls13ServerHelloError);
        expect((truncated as unknown as { alert?: number }).alert).toBeUndefined();
        expect((truncated as unknown as { reason?: string }).reason).toBeUndefined();
        expect(truncated.phase).toBe("server_hello");
        const legacy = catchParse(buildServerHelloBody({ legacyVersion: 0x0304 }));
        expect(legacy).toBeInstanceOf(Tls13ServerHelloLegacyVersionError);
        expect(legacy).not.toBeInstanceOf(Tls13ServerHelloError);
        expect((legacy as unknown as { alert?: number }).alert).toBeUndefined();
        expect((legacy as unknown as { reason?: string }).reason).toBeUndefined();
        expect(legacy.phase).toBe("server_hello");
    });
});
