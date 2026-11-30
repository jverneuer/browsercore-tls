/**
 * The DEFAULT certificate-verification mode (absent `certificateVerification`)
 * is Chrome-style verification, end to end over loopback node:tls servers
 * serving the committed fixtures:
 *
 * - an anchored default-mode handshake OPENS (TLS 1.3 and TLS 1.2);
 * - an expired / self-signed / untrusted-root / wrong-host / weak-key /
 *   keyEncipherment-only / CN-only leaf rejects with the typed reason;
 * - an iPAddress SAN requested by IP opens;
 * - NO anchors anywhere rejects with the typed `TlsOptionsError` BEFORE any
 *   I/O — the connection sends zero bytes (asserted with a raw TCP server
 *   that records everything it receives), and the engine entry point
 *   (`runHandshake`, the contracts surface QUIC drives) rejects the same way
 *   before its transport is written to;
 * - "none" and "custom" keep accepting what the default rejects;
 * - the signature-algorithm sweep runs in the default mode.
 *
 * Hermetic: loopback only, fixture CA anchors — the same harness shape as
 * driver-loopback.test.ts and session-resumption-e2e.test.ts.
 */

import { describe, expect, it, afterAll } from "vitest";
import { createServer as createTlsServer, type Server as TlsServer } from "node:tls";
import { createServer as createNetServer, type Server as NetServer, type Socket as NetSocket } from "node:net";
import { readFileSync } from "node:fs";
import { connect as netConnect } from "node:net";
import { connect, type DnsResolver, type Net } from "@browsercore/transport";
import { createMockEventProvider, createTestCryptoProvider } from "./test-helpers.js";
import { connectTls } from "../src/tls.js";
import { runHandshake, type HandshakeContext } from "../src/connection/index.js";
import { generateKeyShares } from "../src/tls.js";
import { pemToDer } from "../src/certificates/pem.js";
import { FakeTransport } from "./fake-transport.js";
import { TlsLeafKeyUsageError, TlsOptionsError } from "../src/errors.js";
import { TLS_1_2, TLS_1_3, type ClientHelloConfig, type TlsOptions } from "../src/types.js";

const crypto = createTestCryptoProvider();
const FIXTURES = new URL("./fixtures/certs/", import.meta.url);
const readFixture = (pair: string, file: string): string => readFileSync(new URL(`${pair}/${file}`, FIXTURES), "utf8");
const fixtureDer = (pair: string, file: string): Uint8Array => pemToDer(readFixture(pair, file));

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
        // Loopback targets are literal addresses; resolve synchronously.
        return Promise.resolve([{ address: hostname, family: family === 6 ? 6 : 4 }]);
    },
};

/** A TLS 1.3-capable profile offering every scheme the fixture keys can sign with. */
function tls13Profile(serverName = "example.com"): ClientHelloConfig {
    return {
        cipherSuites: [
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        ],
        extensionOrder: [0, 10, 11, 13, 16, 18, 23, 27, 35, 43, 45, 5, 51, 65281],
        keyShareGroups: ["x25519", "secp256r1"],
        signatureAlgorithms: [
            "ecdsa_secp256r1_sha256",
            "rsa_pss_rsae_sha256",
            "rsa_pss_rsae_sha384",
            "rsa_pkcs1_sha256",
            "rsa_pkcs1_sha384",
            "ed25519",
        ],
        supportedVersions: [TLS_1_3],
        serverName,
        grease: false,
        alpnProtocols: ["http/1.1"],
    };
}

/** A TLS 1.2-capable profile (the shape driver-loopback.test.ts uses). */
function tls12Profile(serverName = "example.com"): ClientHelloConfig {
    return {
        cipherSuites: ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"],
        extensionOrder: [0, 10, 11, 13, 16, 18, 23, 35, 43, 51, 5, 65281],
        keyShareGroups: ["x25519"],
        supportedGroups: ["x25519", "secp256r1", "secp384r1"],
        signatureAlgorithms: ["rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pkcs1_sha256"],
        // The version seam negotiates TLS 1.2 from the ServerHello the server selects.
        supportedVersions: [TLS_1_3],
        serverName,
        grease: false,
    };
}

interface LoopbackServer {
    readonly port: number;
    readonly close: () => Promise<void>;
}

/**
 * A node:tls loopback server serving `certChain` (leaf first, extras follow)
 * pinned to ONE protocol version. `securityLevel0` drops OpenSSL 3's security
 * floor so the weak-key fixture (RSA-512) can be served at all.
 */
async function startFixtureTlsServer(
    version: "tls12" | "tls13",
    pair: string,
    files: readonly { cert: string; key: string }[],
    opts: { host?: string; securityLevel0?: boolean } = {},
): Promise<LoopbackServer> {
    const server: TlsServer = createTlsServer(
        {
            key: readFixture(pair, files[0]!.key),
            // The leaf first, extra chain certificates concatenated after it —
            // node:tls rejects a cert ARRAY whose length differs from the key
            // array's, but accepts a single multi-PEM chain string.
            cert: files.map((f) => readFixture(pair, f.cert)).join(""),
            minVersion: version === "tls12" ? "TLSv1.2" : "TLSv1.3",
            maxVersion: version === "tls12" ? "TLSv1.2" : "TLSv1.3",
            ...(opts.securityLevel0 ? { ciphers: "ALL:@SECLEVEL=0" } : {}),
            ALPNCallback: ({ protocols }: { protocols: readonly string[] }): string | undefined =>
                protocols.length > 0 ? (protocols[0] ?? undefined) : undefined,
        },
        (socket) => {
            socket.on("error", () => {});
            socket.once("data", (chunk: Buffer) => {
                socket.write(chunk);
            });
        },
    );
    await new Promise<void>((resolve) => server.listen(0, opts.host ?? "127.0.0.1", resolve));
    const address = server.address();
    if (address === null || typeof address === "string") {
        throw new Error("loopback server did not report a port");
    }
    return { port: address.port, close: () => new Promise<void>((resolve) => server.close(() => resolve())) };
}

async function dial(host: string, port: number) {
    return connect({
        host,
        port,
        connectTimeoutMs: 5_000,
        net: nodeNet,
        dns: nodeDns,
        events: createMockEventProvider(),
    });
}

/** Default-mode options over `anchors` — `certificateVerification` stays ABSENT. */
function defaultModeOptions(transport: Awaited<ReturnType<typeof dial>>, profile: ClientHelloConfig, anchors?: readonly Uint8Array[]): TlsOptions {
    return {
        transport,
        crypto,
        serverName: profile.serverName,
        profile,
        handshakeTimeoutMs: 15_000,
        ...(anchors === undefined ? {} : { trustAnchors: anchors }),
        events: createMockEventProvider(),
    };
}

/** A raw TCP server that records every byte it receives. */
async function startRecordingTcpServer(): Promise<{ port: number; received: () => number; close: () => Promise<void> }> {
    let total = 0;
    const sockets = new Set<NetSocket>();
    const server: NetServer = createNetServer((socket) => {
        sockets.add(socket);
        socket.on("data", (chunk: Buffer) => {
            total += chunk.length;
        });
        socket.on("error", () => {});
        socket.on("close", () => sockets.delete(socket));
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    if (address === null || typeof address === "string") {
        throw new Error("recording server did not report a port");
    }
    return {
        port: address.port,
        received: () => total,
        close: async () => {
            for (const socket of sockets) {
                socket.destroy();
            }
            await new Promise<void>((resolve) => server.close(() => resolve()));
        },
    };
}

const openedServers: Promise<LoopbackServer>[] = [];
function track(server: Promise<LoopbackServer>): Promise<LoopbackServer> {
    openedServers.push(server);
    return server;
}
afterAll(async () => {
    for (const server of await Promise.all(openedServers)) {
        await server.close();
    }
});

const GOOD_PAIR = "rsa-pss-sha384";
const goodAnchor = [fixtureDer(GOOD_PAIR, "ca.pem")];

describe("the default mode (absent certificateVerification) is Chrome-style verification", () => {
    // (a) The positive control: with the fixture's CA as anchor the handshake
    // OPENS in the default mode — TLS 1.3 and TLS 1.2.
    it("opens a verified handshake over TLS 1.3 with the fixture CA as anchor", async () => {
        const server = await track(startFixtureTlsServer("tls13", GOOD_PAIR, [{ cert: "leaf.pem", key: "leaf-key.pem" }]));
        const transport = await dial("127.0.0.1", server.port);
        try {
            const conn = await connectTls(defaultModeOptions(transport, tls13Profile(), goodAnchor));
            expect(conn.state.state).toBe("open");
            expect(conn.protocolVersion).toEqual(TLS_1_3);
            await conn.close();
        } finally {
            await transport.close();
        }
    }, 20_000);

    it("opens a verified handshake over TLS 1.2 with the fixture CA as anchor", async () => {
        const server = await track(startFixtureTlsServer("tls12", GOOD_PAIR, [{ cert: "leaf.pem", key: "leaf-key.pem" }]));
        const transport = await dial("127.0.0.1", server.port);
        try {
            const conn = await connectTls(defaultModeOptions(transport, tls12Profile(), goodAnchor));
            expect(conn.state.state).toBe("open");
            expect(conn.protocolVersion).toEqual(TLS_1_2);
            await conn.close();
        } finally {
            await transport.close();
        }
    }, 20_000);

    // (b) The rejection matrix, each with the typed reason.
    it("rejects an expired leaf with the typed reason expired", async () => {
        const server = await track(startFixtureTlsServer("tls13", "live-expired", [{ cert: "leaf.pem", key: "leaf-key.pem" }]));
        const transport = await dial("127.0.0.1", server.port);
        try {
            await expect(
                connectTls(defaultModeOptions(transport, tls13Profile(), [fixtureDer("live-expired", "ca.pem")])),
            ).rejects.toMatchObject({ reason: "expired" });
        } finally {
            await transport.close();
        }
    }, 20_000);

    it("rejects a self-signed leaf with the typed reason self-signed", async () => {
        const server = await track(startFixtureTlsServer("tls13", "pinned", [{ cert: "cert.pem", key: "cert-key.pem" }]));
        const transport = await dial("127.0.0.1", server.port);
        try {
            await expect(
                connectTls(defaultModeOptions(transport, tls13Profile(), [fixtureDer("unrelated-ca", "ca.pem")])),
            ).rejects.toMatchObject({ reason: "self-signed" });
        } finally {
            await transport.close();
        }
    }, 20_000);

    it("rejects a chain rooted in an untrusted self-signed certificate with the typed reason untrusted-root", async () => {
        // The server sends leaf + its self-signed root; the anchor is an
        // unrelated CA. The chain terminates in a self-signed certificate the
        // caller never anchored — untrusted-root, not a bare no-issuer.
        const server = await track(startFixtureTlsServer("tls13", "ecdsa-p256", [
            { cert: "leaf.pem", key: "leaf-key.pem" },
            { cert: "ca.pem", key: "leaf-key.pem" },
        ]));
        const transport = await dial("127.0.0.1", server.port);
        try {
            await expect(
                connectTls(defaultModeOptions(transport, tls13Profile(), [fixtureDer("unrelated-ca", "ca.pem")])),
            ).rejects.toMatchObject({ reason: "untrusted-root" });
        } finally {
            await transport.close();
        }
    }, 20_000);

    it("rejects a wrong-host leaf with the typed reason hostname-mismatch", async () => {
        const server = await track(startFixtureTlsServer("tls13", GOOD_PAIR, [{ cert: "leaf.pem", key: "leaf-key.pem" }]));
        const transport = await dial("127.0.0.1", server.port);
        try {
            await expect(
                connectTls(defaultModeOptions(transport, tls13Profile("other.example"), goodAnchor)),
            ).rejects.toMatchObject({ reason: "hostname-mismatch" });
        } finally {
            await transport.close();
        }
    }, 20_000);

    it("accepts an iPAddress SAN leaf requested by IP", async () => {
        // ip-san-v6 carries iPAddress ::1 — the IPv6 loopback, dialable here.
        // The reference is the IP literal; the iPAddress SAN matches it.
        const server = await track(startFixtureTlsServer("tls13", "ip-san-v6", [{ cert: "leaf.pem", key: "leaf-key.pem" }], { host: "::1" }));
        const transport = await dial("::1", server.port);
        try {
            const conn = await connectTls(
                defaultModeOptions(transport, tls13Profile("::1"), [fixtureDer("ip-san-v6", "ca.pem")]),
            );
            expect(conn.state.state).toBe("open");
            await conn.close();
        } finally {
            await transport.close();
        }
    }, 20_000);

    it("rejects a below-floor RSA key with the typed reason weak-key (Chrome's 1024-bit floor)", async () => {
        // OpenSSL refuses a TLS 1.3 CertificateVerify from a 512-bit key, so
        // the pin rides the TLS 1.2 loopback server (SECLEVEL=0, PKCS#1
        // ServerKeyExchange scheme — driver-loopback's shape for the weak
        // fixtures). The weak-key rule is version-agnostic.
        const server = await track(startFixtureTlsServer("tls12", "weak-rsa-512", [{ cert: "leaf.pem", key: "leaf-key.pem" }], { securityLevel0: true }));
        const transport = await dial("127.0.0.1", server.port);
        try {
            await expect(
                connectTls(defaultModeOptions(transport, tls12Profile(), [fixtureDer("weak-rsa-512", "ca.pem")])),
            ).rejects.toMatchObject({ reason: "weak-key" });
        } finally {
            await transport.close();
        }
    }, 20_000);

    it("rejects a keyEncipherment-only leaf with TlsLeafKeyUsageError (TLS 1.3 signs with the certificate key)", async () => {
        const server = await track(startFixtureTlsServer("tls13", "no-digitalsignature", [{ cert: "leaf.pem", key: "leaf-key.pem" }]));
        const transport = await dial("127.0.0.1", server.port);
        try {
            await expect(
                connectTls(defaultModeOptions(transport, tls13Profile(), [fixtureDer("no-digitalsignature", "ca.pem")])),
            ).rejects.toThrow(TlsLeafKeyUsageError);
        } finally {
            await transport.close();
        }
    }, 20_000);

    it("rejects a CN-only leaf (the Chromium matcher reads SAN dNSNames only)", async () => {
        const server = await track(startFixtureTlsServer("tls13", "cn-only", [{ cert: "leaf.pem", key: "leaf-key.pem" }]));
        const transport = await dial("127.0.0.1", server.port);
        try {
            await expect(
                connectTls(defaultModeOptions(transport, tls13Profile(), [fixtureDer("cn-only", "ca.pem")])),
            ).rejects.toMatchObject({ reason: "hostname-mismatch" });
        } finally {
            await transport.close();
        }
    }, 20_000);

    // (c) NO anchors anywhere → the typed option error BEFORE any I/O.
    it("rejects the default mode without anchors with TlsOptionsError before any byte is sent", async () => {
        const recorder = await startRecordingTcpServer();
        const transport = await dial("127.0.0.1", recorder.port);
        try {
            await expect(
                connectTls(defaultModeOptions(transport, tls13Profile())),
            ).rejects.toThrow(TlsOptionsError);
            // The connection wrote NOTHING to the wire — the failure is at
            // option resolution, not mid-handshake.
            expect(recorder.received()).toBe(0);
        } finally {
            await transport.close();
            await recorder.close();
        }
    }, 20_000);

    it("the engine entry point rejects the default mode without anchors before writing to the transport", async () => {
        // `runHandshake` is the contracts surface QUIC drives: a consumer that
        // sets no certificatePolicy on the context and passes empty anchors
        // gets the same typed, pre-I/O rejection.
        const transport = new FakeTransport();
        const ctx: HandshakeContext = {
            transport,
            crypto,
            compression: undefined,
            readBuffer: new Uint8Array(0),
            sessionReused: false,
            transcript: [],
            cipherSuite: "TLS_AES_128_GCM_SHA256",
            aead: "AES-128-GCM",
            hash: "SHA-256",
            serverHello: null as never,
            clientHsTraffic: null as never,
            serverHsTraffic: null as never,
            clientHsTrafficSecret: new Uint8Array(0),
            serverHsTrafficSecret: new Uint8Array(0),
            masterSecret: new Uint8Array(0),
            clientAppSecret: new Uint8Array(0),
            serverAppSecret: new Uint8Array(0),
            clientHsSeq: 0,
            serverHsSeq: 0,
            hsTrafficReady: false,
            currentPhase: "init",
            onDebug: undefined,
            sendAlert: async () => {},
        };
        await expect(
            runHandshake(ctx, tls13Profile(), "example.com", [], (groups) => generateKeyShares(groups, crypto), 1_800_000_000),
        ).rejects.toThrow(TlsOptionsError);
        expect(transport.written.length).toBe(0);
    });

    // (d) "none" and "custom" keep accepting what the default rejects.
    it('"none" still accepts the self-signed leaf', async () => {
        const server = await track(startFixtureTlsServer("tls13", "pinned", [{ cert: "cert.pem", key: "cert-key.pem" }]));
        const transport = await dial("127.0.0.1", server.port);
        try {
            const conn = await connectTls({
                ...defaultModeOptions(transport, tls13Profile()),
                certificateVerification: "none",
            });
            expect(conn.state.state).toBe("open");
            await conn.close();
        } finally {
            await transport.close();
        }
    }, 20_000);

    it('"custom" still applies a custom policy (allowSelfSigned opens the self-signed server)', async () => {
        const server = await track(startFixtureTlsServer("tls13", "pinned", [{ cert: "cert.pem", key: "cert-key.pem" }]));
        const transport = await dial("127.0.0.1", server.port);
        try {
            const conn = await connectTls({
                ...defaultModeOptions(transport, tls13Profile(), [fixtureDer("unrelated-ca", "ca.pem")]),
                certificateVerification: "custom",
                certificatePolicy: { allowSelfSigned: true },
            });
            expect(conn.state.state).toBe("open");
            await conn.close();
        } finally {
            await transport.close();
        }
    }, 20_000);

    // (e) The signature-algorithm sweep runs in the default mode.
    it("rejects a SHA-1 leaf signed by its (anchored) CA with the typed reason weak-signature", async () => {
        const server = await track(startFixtureTlsServer("tls13", "sha1", [{ cert: "leaf.pem", key: "leaf-key.pem" }], { securityLevel0: true }));
        const transport = await dial("127.0.0.1", server.port);
        try {
            await expect(
                connectTls(defaultModeOptions(transport, tls13Profile(), [fixtureDer("sha1", "ca.pem")])),
            ).rejects.toMatchObject({ reason: "weak-signature" });
        } finally {
            await transport.close();
        }
    }, 20_000);
});
