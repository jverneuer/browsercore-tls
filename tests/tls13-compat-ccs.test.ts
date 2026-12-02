/**
 * TLS 1.3 middlebox-compatibility ChangeCipherSpec (tls#134, RFC 8446
 * Appendix D.4).
 *
 * Chrome sends a dummy `change_cipher_spec` record (`14 03 03 00 01 01`)
 * immediately before its second flight — before the second ClientHello after a
 * HelloRetryRequest, or before the encrypted handshake flight on a normal
 * handshake. It does NOT precede a rejection at the version seam: Chrome
 * 158.0.8127.91 answers a truncated ServerHello with `15 03 01 00 02 02 32`
 * alone and an unoffered version with `15 03 01 00 02 02 46` alone; only the TLS
 * 1.3 rejections after the seam get the CCS first (`14 03 03 00 01 01` then
 * `15 03 03 00 02 02 2f`). This client matches that — the CCS is written only
 * after the seam has selected TLS 1.3.
 *
 * Every test drives the real `connectTls` entry point over a scripted
 * in-memory transport (the pattern of tests/early-handshake-alert.test.ts), so
 * the asserted bytes are what would go on the wire. The final test is a
 * loopback `node:tls` TLS 1.3 server: the CCS is not encrypted, so it must not
 * consume an AEAD sequence number or the server's flight would not decrypt.
 */

import { describe, expect, it } from "vitest";
import type { CryptoProvider } from "@browsercore/contracts";
import { connect as netConnect } from "node:net";
import { createServer as createTlsServer, type Server as TlsServer } from "node:tls";
import { readFileSync } from "node:fs";
import { connect } from "@browsercore/transport";
import type { DnsResolver, Net } from "@browsercore/contracts";
import { connectTls } from "../src/tls.js";
import { buildClientHello } from "../src/handshake/client-hello.js";
import { pemToDer } from "../src/certificates/pem.js";
import { ContentType } from "../src/record/record.js";
import { Tls13ServerHelloError } from "../src/errors.js";
import { TLS_1_3, type ClientHelloConfig } from "../src/types.js";
import { FakeTransport } from "./fake-transport.js";
import { TlsServerSim } from "./server-sim.js";
import { createMockEventProvider, createTestCryptoProvider } from "./test-helpers.js";

const crypto = createTestCryptoProvider();

/** The exact record this change must produce (RFC 8446 §5, third paragraph). */
const COMPATIBILITY_CCS = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];

const PROFILE: ClientHelloConfig = {
    cipherSuites: ["TLS_AES_128_GCM_SHA256"],
    extensionOrder: [0, 10, 11, 13, 16, 18, 23, 35, 43, 51, 5, 65281],
    keyShareGroups: ["x25519"],
    signatureAlgorithms: ["ecdsa_secp256r1_sha256"],
    supportedVersions: [TLS_1_3],
    serverName: "example.com",
    grease: false,
};

const SERVER_RANDOM = new Uint8Array(32).fill(0x5a);

/** Build a handshake message (4-byte header + body). */
function handshakeMessage(type: number, body: readonly number[]): Uint8Array {
    const message = new Uint8Array(4 + body.length);
    message[0] = type;
    message[1] = 0;
    message[2] = (body.length >> 8) & 0xff;
    message[3] = body.length & 0xff;
    message.set(new Uint8Array(body), 4);
    return message;
}

/** A TLS 1.3 ServerHello message (supported_versions 0x0304). */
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

/** Wrap a fragment in a plaintext record (type, version 0x0303). */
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

/** The transport write at `index`, with a clear failure when it is missing. */
function writeAt(transport: FakeTransport, index: number): Uint8Array {
    const write = transport.written[index];
    if (write === undefined) {
        throw new Error(`expected write #${index}, got ${transport.written.length} write(s)`);
    }
    return write;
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

/** A transport that drives the sim on every HANDSHAKE write (supports HRR). */
class HandshakeTransport extends FakeTransport {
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

async function connectWith(
    transport: FakeTransport,
    profile: ClientHelloConfig = PROFILE,
    provider: CryptoProvider = crypto,
): Promise<Awaited<ReturnType<typeof connectTls>>> {
    return connectTls({
        transport,
        crypto: provider,
        serverName: "example.com",
        profile,
        certificateVerification: "none",
        events: createMockEventProvider(),
    });
}

describe("TLS 1.3 compatibility ChangeCipherSpec (tls#134)", () => {
    it("(a) a valid ServerHello is followed by 14 03 03 00 01 01 then the encrypted second flight", async () => {
        // BoringSSL queues the record in do_read_hello_retry_request
        // (ssl/tls13_client.cc:192-198), the state that reads the FIRST
        // ServerHello; a normal ServerHello then moves to do_read_server_hello
        // without queueing again. The record therefore precedes the client's
        // encrypted second flight.
        const sim = new TlsServerSim();
        const transport = new HandshakeTransport(sim);
        const conn = await connectWith(transport);
        expect(conn.state.state).toBe("open");
        expect(transport.written.length).toBe(3);
        expect(transport.written[0]![0]).toBe(ContentType.HANDSHAKE); // ClientHello
        expect(Array.from(writeAt(transport, 1))).toEqual(COMPATIBILITY_CCS);
        expect(transport.written[2]![0]).toBe(ContentType.APPLICATION_DATA); // encrypted Finished
    });

    it("(b) a HelloRetryRequest is followed by the CCS, then the second ClientHello, and NO second CCS after the real ServerHello", async () => {
        // BoringSSL's own comment at the queue site: "This will be before the
        // second ClientHello." The record is queued once, in the first
        // ServerHello read; do_read_server_hello (which reads the real
        // ServerHello after an HRR) does not queue another.
        const sim = new TlsServerSim({ helloRetryRequest: { selectedGroup: "x25519" } });
        const transport = new HandshakeTransport(sim);
        const conn = await connectWith(transport);
        expect(conn.state.state).toBe("open");
        expect(transport.written.length).toBe(4);
        expect(transport.written[0]![0]).toBe(ContentType.HANDSHAKE); // ClientHello_1
        expect(Array.from(writeAt(transport, 1))).toEqual(COMPATIBILITY_CCS);
        expect(transport.written[2]![0]).toBe(ContentType.HANDSHAKE); // ClientHello_2 (plaintext)
        expect(transport.written[3]![0]).toBe(ContentType.APPLICATION_DATA); // encrypted second flight
        // Exactly one CCS in the whole handshake.
        const ccsWrites = transport.written.filter((w) => w[0] === ContentType.CHANGE_CIPHER_SPEC);
        expect(ccsWrites).toHaveLength(1);
    });

    it("(c) a rejected ServerHello is followed by the CCS then the plaintext fatal illegal_parameter alert (the Chrome bytes)", async () => {
        // Chrome 158 capture (2026-12-02): a ServerHello selecting an unoffered
        // cipher suite is rejected AFTER the version seam, so it drew
        // `14 03 03 00 01 01` then `15 03 03 00 02 02 2f`.
        const transport = new ServerHelloTransport(() => [
            record(
                ContentType.HANDSHAKE,
                tls13ServerHelloMessage(SERVER_RANDOM, {
                    cipherSuite: [0x13, 0x04], // TLS_AES_128_CCM_SHA256 — not offered
                    extensions: [{ type: 43, data: [0x03, 0x04] }],
                }),
            ),
        ]);
        const error = await connectWith(transport).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(Tls13ServerHelloError);
        expect((error as Tls13ServerHelloError).reason).toBe("cipher-suite-not-offered");
        expect(transport.written.length).toBe(3);
        expect(Array.from(writeAt(transport, 1))).toEqual(COMPATIBILITY_CCS);
        expect(Array.from(writeAt(transport, 2))).toEqual([0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x2f]);
    });

    it("(d) an empty legacy_session_id would skip the record — the builder always emits 32 bytes, so that branch is unreachable", () => {
        // RFC 8446 §4.1.2 requires a non-empty legacy_session_id in
        // compatibility mode, and buildClientHello (src/handshake/client-hello.ts:231)
        // always generates `provider.randomBytes(32)`. There is no ClientHelloConfig
        // field that produces an empty session id, so the "no CCS without a session
        // id" branch cannot be reached through the public builder; the guard is
        // implemented in writeCompatibilityChangeCipherSpec and pinned here by
        // building a real ClientHello and reading its legacy_session_id length.
        const kp = crypto.x25519GenerateKeyPair();
        const keyPair = { algorithm: "x25519" as const, privateKey: kp.secretKey, publicKey: kp.publicKey };
        const hello = buildClientHello(PROFILE, [keyPair], () => 0.5, crypto);
        // Body: legacy_version(2) + random(32) then the 1-byte session_id length.
        const sessionIdLength = hello[4 + 2 + 32];
        expect(sessionIdLength).toBe(32);
    });
});

// ---------------------------------------------------------------------------
// (e) Loopback node:tls TLS 1.3: the CCS is not encrypted, so it must not
// consume an AEAD sequence number. If it did, the server's encrypted flight
// would fail to decrypt and the handshake would never reach "open".
// ---------------------------------------------------------------------------

const nodeNet: Net = {
    connect(options) {
        return netConnect({
            host: options.host,
            port: options.port,
            noDelay: options.noDelay,
        }) as unknown as ReturnType<Net["connect"]>;
    },
};
const nodeDns: DnsResolver = {
    lookup(hostname, family) {
        return Promise.resolve([{ address: hostname, family: family === 6 ? 6 : 4 }]);
    },
};

interface LoopbackServer {
    readonly port: number;
    readonly close: () => Promise<void>;
}

describe("TLS 1.3 compatibility ChangeCipherSpec against a loopback node:tls server", () => {
    it("(e) completes the handshake and echoes data (the CCS consumed no AEAD sequence number)", async () => {
        const fixtures = new URL("./fixtures/certs/ecdsa-p256/", import.meta.url);
        const readFixture = (file: string): string => readFileSync(new URL(file, fixtures), "utf8");
        let server: TlsServer | undefined;
        const sockets: { destroy(): void }[] = [];
        server = createTlsServer(
            {
                key: readFixture("leaf-key.pem"),
                cert: readFixture("leaf.pem"),
                minVersion: "TLSv1.3",
                maxVersion: "TLSv1.3",
            },
            (socket) => {
                sockets.push(socket);
                socket.on("error", () => {
                    // Client-side close during teardown is not a failure.
                });
                socket.on("data", (chunk: Buffer) => {
                    socket.write(chunk);
                });
            },
        );
        await new Promise<void>((resolve) => {
            server?.listen(0, "127.0.0.1", resolve);
        });
        const address = server?.address();
        if (address === null || typeof address === "string") {
            throw new Error("loopback server did not report a port");
        }
        const loopback: LoopbackServer = {
            port: address.port,
            close: () =>
                new Promise<void>((resolve, reject) => {
                    server?.close((error) => (error === undefined ? resolve() : reject(error)));
                }),
        };

        let transport: Awaited<ReturnType<typeof connect>> | undefined;
        try {
            transport = await connect({
                host: "127.0.0.1",
                port: loopback.port,
                connectTimeoutMs: 10_000,
                net: nodeNet,
                dns: nodeDns,
                events: createMockEventProvider(),
            });
            const conn = await connectTls({
                transport,
                crypto,
                serverName: "example.com",
                profile: PROFILE,
                handshakeTimeoutMs: 15_000,
                events: createMockEventProvider(),
                trustAnchors: [pemToDer(readFixture("ca.pem"))],
            });
            expect(conn.state.state).toBe("open");
            expect(conn.protocolVersion).toEqual(TLS_1_3);
            await conn.write(new TextEncoder().encode("ping via tls13"));
            const echoed = await conn.read();
            expect(new TextDecoder().decode(echoed.payload)).toBe("ping via tls13");
            await conn.close();
        } finally {
            await transport?.close();
            for (const socket of sockets) {
                socket.destroy();
            }
            await loopback.close();
        }
    }, 25_000);
});
