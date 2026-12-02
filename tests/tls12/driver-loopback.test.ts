/**
 * End-to-end TLS 1.2 handshake tests over real loopback TCP (127.0.0.1).
 *
 * The server is node:tls pinned to TLSv1.2 (ECDHE + AES-GCM and the two CBC
 * fallback suites, RSA and ECDSA certificates from the committed fixture set —
 * no Node trust store: the client validates against the fixtures' own CA).
 * These are HERMETIC tests: loopback only, no external network, deterministic
 * fixtures.
 *
 * A server that is capable of TLS 1.3 but negotiates TLS 1.2 sets the RFC
 * 8446 §4.1.3 downgrade sentinel in ServerHello.random; node:tls cannot be
 * coaxed into that state (maxVersion disables 1.3 entirely, and a
 * 1.3-capable server always selects 1.3), so the sentinel abort is covered
 * at the version-seam level in driver.test.ts.
 */

import { describe, expect, it } from "vitest";
import { createServer as createTlsServer, type Server as TlsServer } from "node:tls";
import { readFileSync } from "node:fs";
import { connect as netConnect } from "node:net";
import { connect, type DnsResolver, type Net, type Transport } from "@browsercore/transport";
import { createTestCryptoProvider, createMockEventProvider } from "../test-helpers.js";
import { connectTls } from "../../src/tls.js";
import { pemToDer } from "../../src/certificates/pem.js";
import { TLS_1_2, TLS_1_3, type ClientHelloConfig } from "../../src/types.js";

const crypto = createTestCryptoProvider();
const FIXTURES = new URL("../fixtures/certs/", import.meta.url);
const readFixture = (pair: string, file: string): string => readFileSync(new URL(`${pair}/${file}`, FIXTURES), "utf8");

/** Loopback TCP adapters (the same wiring the live handshake tests use). */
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

interface LoopbackServer {
    readonly port: number;
    readonly close: () => Promise<void>;
    /** Peer-certificate subject the server saw ("" when the client sent none). */
    readonly seenClientCertSubject: () => string;
    /** Negotiated suite name the server reports ("" before the handshake). */
    readonly cipher: () => string;
}

interface LoopbackServerOptions {
    readonly pair: string;
    readonly ciphers: string;
    /** Request a client certificate (accepting clients that send none). */
    readonly requestCert?: boolean;
    /** Echo every data chunk instead of only the first. */
    readonly echoAll?: boolean;
    readonly alpn?: readonly string[];
}

/**
 * Start a loopback TLS server pinned to TLS 1.2 that echoes the first
 * application-data payload it receives.
 */
async function startLoopbackServer(options: LoopbackServerOptions): Promise<LoopbackServer> {
    let clientCertSubject = "";
    let cipher = "";
    const server: TlsServer = createTlsServer(
        {
            key: readFixture(options.pair, "leaf-key.pem"),
            cert: readFixture(options.pair, "leaf.pem"),
            minVersion: "TLSv1.2",
            maxVersion: "TLSv1.2",
            ciphers: options.ciphers,
            ...(options.requestCert === true ? { requestCert: true, rejectUnauthorized: false } : {}),
            ...(options.alpn === undefined ? {} : { ALPNProtocols: [...options.alpn] }),
        },
        (socket) => {
            const peer = socket.getPeerCertificate();
            clientCertSubject = peer && "subject" in peer ? JSON.stringify(peer.subject) : "";
            cipher = socket.getCipher().name;
            socket.on("error", () => {
                // Client-side aborts (negative tests) close the socket from
                // under the server — not a test failure by itself.
            });
            if (options.echoAll === true) {
                socket.on("data", (chunk: Buffer) => {
                    socket.write(chunk);
                });
            } else {
                socket.once("data", (chunk: Buffer) => {
                    socket.write(chunk);
                });
            }
        },
    );
    await new Promise<void>((resolve) => {
        server.listen(0, "127.0.0.1", resolve);
    });
    const address = server.address();
    if (address === null || typeof address === "string") {
        throw new Error("loopback server did not report a port");
    }
    return {
        port: address.port,
        seenClientCertSubject: () => clientCertSubject,
        cipher: () => cipher,
        close: () =>
            new Promise<void>((resolve, reject) => {
                server.close((error) => (error === undefined ? resolve() : reject(error)));
            }),
    };
}

const RSA_PAIR = "rsa-pss-sha384";
const ECDSA_PAIR = "ecdsa-p256";

/**
 * A TLS 1.2-capable profile: one TLS 1.2 suite plus the standard extension
 * set, advertising secp256r1 alongside x25519 in supported_groups (TLS 1.2
 * ECDHE lets the server pick the curve from the ADVERTISED list — OpenSSL 3.x
 * defaults exclude X25519 from it, matching real Chrome profiles, which
 * advertise both).
 */
function tls12Profile(suite: ClientHelloConfig["cipherSuites"][number], signatureAlgorithms: ClientHelloConfig["signatureAlgorithms"]): ClientHelloConfig {
    return {
        cipherSuites: [suite],
        extensionOrder: [0, 10, 11, 13, 16, 18, 23, 35, 43, 51, 5, 65281],
        keyShareGroups: ["x25519"],
        // secp384r1 is required for the AES-256-GCM suites: OpenSSL's TLS 1.2
        // server pairs the ECDHE curve strength with the cipher, so
        // AES-256-GCM needs a curve in the client's supported_groups that
        // carries ≥192-bit security (the same list real Chrome advertises).
        supportedGroups: ["x25519", "secp256r1", "secp384r1"],
        signatureAlgorithms,
        supportedVersions: [TLS_1_3],
        serverName: "example.com",
        grease: false,
    };
}

const RSA_PROFILE = tls12Profile("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", ["rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384"]);
const ECDSA_PROFILE = tls12Profile("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", ["ecdsa_secp256r1_sha256"]);

interface LoopbackConnection {
    readonly transport: Transport;
    readonly connection: Awaited<ReturnType<typeof connectTls>>;
}

/** Open a client connection to the loopback server (trust anchored at the fixture CA). */
async function connectToLoopback(server: LoopbackServer, profile: ClientHelloConfig, pair: string): Promise<LoopbackConnection> {
    const transport = await connect({
        host: "127.0.0.1",
        port: server.port,
        connectTimeoutMs: 10_000,
        net: nodeNet,
        dns: nodeDns,
        events: createMockEventProvider(),
    });
    const connection = await connectTls({
        transport,
        crypto,
        serverName: "example.com",
        profile,
        handshakeTimeoutMs: 15_000,
        events: createMockEventProvider(),
        trustAnchors: [pemToDer(readFixture(pair, "ca.pem"))],
    });
    return { transport, connection };
}

// ---------------------------------------------------------------------------
// L6 end-to-end matrix: the six offered ECDHE AEAD suites × the RSA-2048 and
// ECDSA P-256/P-384 key types, with/without ALPN, client-certificate request,
// session tickets (the profile advertises ext 35, node sends one, the client
// discards it) and renegotiation_info (node echoes RI in every TLS 1.2
// ServerHello — every happy path here exercises it).
// ---------------------------------------------------------------------------

const SUITE_MATRIX: readonly {
    readonly suite: ClientHelloConfig["cipherSuites"][number];
    readonly serverCipher: string;
    readonly pair: string;
    readonly signatureAlgorithms: ClientHelloConfig["signatureAlgorithms"];
}[] = [
    { suite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", serverCipher: "ECDHE-RSA-AES128-GCM-SHA256", pair: "rsa-pss-sha384", signatureAlgorithms: ["rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384"] },
    { suite: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", serverCipher: "ECDHE-RSA-AES256-GCM-SHA384", pair: "rsa-pss-sha384", signatureAlgorithms: ["rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384"] },
    { suite: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", serverCipher: "ECDHE-RSA-CHACHA20-POLY1305", pair: "rsa-pss-sha384", signatureAlgorithms: ["rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384"] },
    { suite: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", serverCipher: "ECDHE-ECDSA-AES128-GCM-SHA256", pair: "ecdsa-p256", signatureAlgorithms: ["ecdsa_secp256r1_sha256"] },
    { suite: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", serverCipher: "ECDHE-ECDSA-AES256-GCM-SHA384", pair: "ecdsa-p384", signatureAlgorithms: ["ecdsa_secp384r1_sha384"] },
    { suite: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", serverCipher: "ECDHE-ECDSA-CHACHA20-POLY1305", pair: "ecdsa-p256", signatureAlgorithms: ["ecdsa_secp256r1_sha256"] },
];

describe("L6 matrix — six ECDHE AEAD suites on loopback TLS 1.2", () => {
    for (const entry of SUITE_MATRIX) {
        it(`completes ${entry.suite} against node:tls`, async () => {
            const server = await startLoopbackServer({
                pair: entry.pair,
                ciphers: entry.serverCipher,
            });
            try {
                const profile = tls12Profile(entry.suite, entry.signatureAlgorithms);
                const { transport, connection } = await connectToLoopback(server, profile, entry.pair);
                expect(connection.state.state).toBe("open");
                expect(connection.protocolVersion).toEqual(TLS_1_2);
                expect(connection.cipherSuite).toBe(entry.suite);
                await connection.write(new TextEncoder().encode("matrix"));
                const echoed = await connection.read();
                expect(new TextDecoder().decode(echoed.payload)).toBe("matrix");
                await connection.close();
                await transport.close();
            } finally {
                await server.close();
            }
        }, 20_000);
    }

    it("completes a large response spanning many records (100 KB echo across ~7 records)", async () => {
        const server = await startLoopbackServer({
            pair: RSA_PAIR,
            ciphers: "ECDHE-RSA-AES128-GCM-SHA256",
            echoAll: true,
        });
        try {
            const { transport, connection } = await connectToLoopback(server, RSA_PROFILE, RSA_PAIR);
            // 100 KB: the server's response spans ~7 records at the 2^14 cap;
            // consecutive read() calls reassemble it.
            const payload = new Uint8Array(100_000).map((_, i) => i & 0xff);
            await connection.write(payload);
            const chunks: Uint8Array[] = [];
            let received = 0;
            while (received < payload.length) {
                const data = await connection.read();
                chunks.push(data.payload);
                received += data.payload.length;
            }
            const combined = new Uint8Array(received);
            let offset = 0;
            for (const chunk of chunks) {
                combined.set(chunk, offset);
                offset += chunk.length;
            }
            expect(combined).toEqual(payload);
            await connection.close();
            await transport.close();
        } finally {
            await server.close();
        }
    }, 30_000);
});

describe("TLS 1.2 handshake over loopback TCP (node:tls server, TLSv1.2)", () => {
    it("completes the RSA ECDHE handshake, exchanges application data, and closes", async () => {
        const server = await startLoopbackServer({
            pair: RSA_PAIR,
            ciphers: "ECDHE-RSA-AES128-GCM-SHA256",
        });
        try {
            const { transport, connection } = await connectToLoopback(server, RSA_PROFILE, RSA_PAIR);
            expect(connection.state.state).toBe("open");
            expect(connection.protocolVersion).toEqual(TLS_1_2);
            expect(connection.cipherSuite).toBe("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");
            expect(connection.peerCertificate?.subjectPublicKeyInfo.length).toBeGreaterThan(0);

            // Application data round-trip through the TLS 1.2 record layer
            // (the server echoes the first payload it receives).
            await connection.write(new TextEncoder().encode("ping via tls12"));
            const echoed = await connection.read();
            expect(new TextDecoder().decode(echoed.payload)).toBe("ping via tls12");

            await connection.close();
            expect(connection.state.state).toBe("closed");
            await transport.close();
        } finally {
            await server.close();
        }
    }, 20_000);

    it("completes the ECDSA ECDHE handshake with a chain-validated EC certificate", async () => {
        const server = await startLoopbackServer({
            pair: ECDSA_PAIR,
            ciphers: "ECDHE-ECDSA-AES128-GCM-SHA256",
        });
        try {
            const { transport, connection } = await connectToLoopback(server, ECDSA_PROFILE, ECDSA_PAIR);
            expect(connection.state.state).toBe("open");
            expect(connection.protocolVersion).toEqual(TLS_1_2);
            expect(connection.cipherSuite).toBe("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256");
            await connection.close();
            expect(connection.state.state).toBe("closed");
            await transport.close();
        } finally {
            await server.close();
        }
    }, 20_000);

    it("answers a CertificateRequest with an EMPTY Certificate and completes the handshake", async () => {
        // requestCert with rejectUnauthorized:false accepts clients that send
        // no certificate; the client sends exactly the u24-list-length-0 empty
        // Certificate message and no CertificateVerify (BoringSSL
        // ssl_send_tls12_certificate with no credential).
        const server = await startLoopbackServer({
            pair: RSA_PAIR,
            ciphers: "ECDHE-RSA-AES128-GCM-SHA256",
            requestCert: true,
        });
        try {
            const { transport, connection } = await connectToLoopback(server, RSA_PROFILE, RSA_PAIR);
            expect(connection.state.state).toBe("open");
            expect(connection.protocolVersion).toEqual(TLS_1_2);
            // The server saw NO client certificate: the empty Certificate kept
            // the transcript hash aligned without a credential.
            expect(server.seenClientCertSubject()).toBe("");
            await connection.write(new TextEncoder().encode("after cert request"));
            const echoed = await connection.read();
            expect(new TextDecoder().decode(echoed.payload)).toBe("after cert request");
            await connection.close();
            await transport.close();
        } finally {
            await server.close();
        }
    }, 20_000);

    it("exposes the negotiated ALPN protocol through the public connection surface", async () => {
        const server = await startLoopbackServer({
            pair: RSA_PAIR,
            ciphers: "ECDHE-RSA-AES128-GCM-SHA256",
            alpn: ["http/1.1"],
        });
        try {
            const { transport, connection } = await connectToLoopback(
                server,
                { ...RSA_PROFILE, alpnProtocols: ["http/1.1"] },
                RSA_PAIR,
            );
            expect(connection.state.state).toBe("open");
            expect(connection.alpnProtocol).toBe("http/1.1");
            await connection.close();
            await transport.close();
        } finally {
            await server.close();
        }
    }, 20_000);

    it("rejects a profile whose suites the TLS 1.2 server does not share", async () => {
        const server = await startLoopbackServer({
            pair: ECDSA_PAIR,
            ciphers: "ECDHE-ECDSA-AES128-GCM-SHA256",
        });
        try {
            // RSA suites only — the server has an EC certificate and an
            // ECDSA-only cipher list, so no suite matches and the server
            // aborts the handshake with a fatal alert.
            const profile = tls12Profile("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", ["rsa_pss_rsae_sha256"]);
            await expect(connectToLoopback(server, profile, ECDSA_PAIR)).rejects.toThrow();
        } finally {
            await server.close();
        }
    }, 20_000);
});

// ---------------------------------------------------------------------------
// The two CBC fallback suites (tls #54): a server that accepts only the
// fallback suites (Windows Server 2012 R2 / IIS 8.5) selects 0xC014 for a
// Chrome-shaped offer. Each test pins the server to ONE suite and checks the
// negotiated name, three application records each way, and the server's own
// getCipher() report.
// ---------------------------------------------------------------------------

describe("TLS 1.2 CBC fallback suites on loopback TLS 1.2 (node:tls server)", () => {
    const CBC_MATRIX: readonly {
        readonly suite: ClientHelloConfig["cipherSuites"][number];
        readonly serverCipher: string;
    }[] = [
        { suite: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", serverCipher: "ECDHE-RSA-AES128-SHA" },
        { suite: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", serverCipher: "ECDHE-RSA-AES256-SHA" },
    ];

    for (const entry of CBC_MATRIX) {
        it(`completes ${entry.suite} and exchanges at least three records each way`, async () => {
            const server = await startLoopbackServer({
                pair: RSA_PAIR,
                ciphers: entry.serverCipher,
                echoAll: true,
            });
            try {
                const profile = tls12Profile(entry.suite, ["rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384"]);
                const { transport, connection } = await connectToLoopback(server, profile, RSA_PAIR);
                expect(connection.state.state).toBe("open");
                expect(connection.protocolVersion).toEqual(TLS_1_2);
                expect(connection.cipherSuite).toBe(entry.suite);
                expect(server.cipher()).toBe(entry.serverCipher);

                // 40 000 bytes spans THREE client records (2^14 + 2^14 + 7 232)
                // and the server's echo spans three records back — the record
                // protection must hold across every record boundary.
                const payload = new Uint8Array(40_000).map((_, i) => i & 0xff);
                await connection.write(payload);
                const chunks: Uint8Array[] = [];
                let received = 0;
                while (received < payload.length) {
                    const data = await connection.read();
                    chunks.push(data.payload);
                    received += data.payload.length;
                }
                expect(chunks.length).toBeGreaterThanOrEqual(3);
                const combined = new Uint8Array(received);
                let offset = 0;
                for (const chunk of chunks) {
                    combined.set(chunk, offset);
                    offset += chunk.length;
                }
                expect(combined).toEqual(payload);

                await connection.close();
                await transport.close();
            } finally {
                await server.close();
            }
        }, 20_000);
    }
});

// ---------------------------------------------------------------------------
// The four static-RSA suites (tls #54 step 2): each test pins the node:tls
// server to ONE OpenSSL cipher name and checks the negotiated name, at least
// three application records each way, and the server's own getCipher() report.
// ---------------------------------------------------------------------------

describe("TLS 1.2 static-RSA suites on loopback TLS 1.2 (node:tls server)", () => {
    const RSA_MATRIX: readonly {
        readonly suite: ClientHelloConfig["cipherSuites"][number];
        readonly serverCipher: string;
    }[] = [
        { suite: "TLS_RSA_WITH_AES_128_GCM_SHA256", serverCipher: "AES128-GCM-SHA256" },
        { suite: "TLS_RSA_WITH_AES_256_GCM_SHA384", serverCipher: "AES256-GCM-SHA384" },
        { suite: "TLS_RSA_WITH_AES_128_CBC_SHA", serverCipher: "AES128-SHA" },
        { suite: "TLS_RSA_WITH_AES_256_CBC_SHA", serverCipher: "AES256-SHA" },
    ];

    for (const entry of RSA_MATRIX) {
        it(`completes ${entry.suite} and exchanges at least three records each way`, async () => {
            const server = await startLoopbackServer({
                pair: RSA_PAIR,
                ciphers: entry.serverCipher,
                echoAll: true,
            });
            try {
                const profile = tls12Profile(entry.suite, ["rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384"]);
                const { transport, connection } = await connectToLoopback(server, profile, RSA_PAIR);
                expect(connection.state.state).toBe("open");
                expect(connection.protocolVersion).toEqual(TLS_1_2);
                expect(connection.cipherSuite).toBe(entry.suite);
                expect(server.cipher()).toBe(entry.serverCipher);

                // 40 000 bytes spans THREE client records (2^14 + 2^14 + 7 232)
                // and the server's echo spans three records back — the record
                // protection must hold across every record boundary.
                const payload = new Uint8Array(40_000).map((_, i) => i & 0xff);
                await connection.write(payload);
                const chunks: Uint8Array[] = [];
                let received = 0;
                while (received < payload.length) {
                    const data = await connection.read();
                    chunks.push(data.payload);
                    received += data.payload.length;
                }
                expect(chunks.length).toBeGreaterThanOrEqual(3);
                const combined = new Uint8Array(received);
                let offset = 0;
                for (const chunk of chunks) {
                    combined.set(chunk, offset);
                    offset += chunk.length;
                }
                expect(combined).toEqual(payload);

                await connection.close();
                await transport.close();
            } finally {
                await server.close();
            }
        }, 20_000);
    }
});
