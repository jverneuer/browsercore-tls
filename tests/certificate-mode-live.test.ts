/**
 * Live certificate-verification checks (same gate as live-handshake.test.ts:
 * RUN_LIVE_TESTS=1, so CI without network skips the whole suite). Exactly 3
 * TLS 1.3 connections are opened:
 *
 *   1. a public site (example.com) verifies in "chrome" mode against the
 *      RUNTIME root store — the test harness builds the anchor list from
 *      node:tls rootCertificates (tests may import node built-ins; the
 *      package itself never does — that is the hermeticity rule);
 *   2. an expired-leaf server fails with the typed reason "expired";
 *   3. a self-signed-leaf server fails with the typed reason "self-signed".
 *
 * Checks 2 and 3 run against LOCAL node:tls servers (TLS 1.3 required, real
 * TCP loopback transport, real certificate message) serving the fixture
 * certificates, because badssl.com — the design's suggested targets — serves
 * those hosts TLS 1.2 only, which this TLS-1.3-only client can never
 * negotiate; the node:tls servers are reachable, reproducible stand-ins for
 * the same wire behaviour (the server signs CertificateVerify with the
 * expired/self-signed leaf's key, exactly as a real server would).
 */

import { describe, it, expect, afterAll } from "vitest";
import { readFileSync } from "node:fs";
import { connect } from "@browsercore/transport";
import { rootCertificates, createServer as createTlsServer, type Server as TlsServer } from "node:tls";
import type { Net, DnsResolver, Socket, ConnectOptions, IPAddress } from "@browsercore/contracts";
import { connect as netConnect } from "node:net";
import { lookup as dnsLookup } from "node:dns";
import { fileURLToPath } from "node:url";
import { createMockEventProvider, createTestCryptoProvider } from "./test-helpers.js";
import { connectTls } from "../src/tls.js";
import { pemToDer } from "../src/certificates/pem.js";
import { TLS_1_3 } from "../src/types.js";
import type { ClientHelloConfig, TlsOptions } from "../src/types.js";

const RUN_LIVE_TESTS = process.env["RUN_LIVE_TESTS"] === "1";
const crypto = createTestCryptoProvider();
const FIXTURES = fileURLToPath(new URL("./fixtures/certs/", import.meta.url));

const nodeNet: Net = {
    connect(options: ConnectOptions): Socket {
        return netConnect({
            host: options.host,
            port: options.port,
            noDelay: options.noDelay,
            localAddress: options.localAddress,
            family: options.family,
        }) as unknown as Socket;
    },
};

const nodeDns: DnsResolver = {
    lookup(hostname, family) {
        return new Promise((resolve, reject) => {
            dnsLookup(hostname, { family }, (err, address, resolvedFamily) => {
                if (err) {
                    reject(err);
                    return;
                }
                const result: IPAddress = { address, family: (resolvedFamily ?? family) as 4 | 6 };
                resolve([result]);
            });
        });
    },
};

/**
 * The chrome-140-shaped profile (same shape as client-hello-chrome140.test.ts)
 * — CDNs reject a minimal 5-extension ClientHello before any certificate is
 * sent, and the shape matches what the composition root runs in production.
 */
const PROFILE: ClientHelloConfig = {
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
    ],
    extensionOrder: [0, 10, 11, 13, 16, 17613, 18, 23, 27, 35, 41, 43, 45, 5, 51, 65281],
    keyShareGroups: ["x25519", "secp256r1"],
    signatureAlgorithms: [
        "ecdsa_secp256r1_sha256",
        "rsa_pss_rsae_sha256",
        "rsa_pkcs1_sha256",
        "ecdsa_secp384r1_sha384",
        "rsa_pss_rsae_sha384",
        "rsa_pkcs1_sha384",
    ],
    supportedVersions: [TLS_1_3],
    serverName: "example.com",
    alpnProtocols: ["h2", "http/1.1"],
    grease: true,
};

/** The runtime root store as raw DER — the composition root's job in production. */
const runtimeAnchors: readonly Uint8Array[] = rootCertificates.map((pem) => {
    const body = pem
        .replace("-----BEGIN CERTIFICATE-----", "")
        .replace("-----END CERTIFICATE-----", "")
        .replace(/\s+/g, "");
    return Uint8Array.from(Buffer.from(body, "base64"));
});

/** A node:tls 1.3-only server serving ONE fixture certificate. */
async function startFixtureServer(certFile: string, keyFile: string): Promise<{ server: TlsServer; port: number }> {
    const server = createTlsServer({
        key: readFileSync(`${FIXTURES}${keyFile}`),
        cert: readFileSync(`${FIXTURES}${certFile}`),
        minVersion: "TLSv1.3",
        ALPNProtocols: ["h2", "http/1.1"],
    });
    // The socket handler is unused — the handshake failure happens on the
    // client side; node tears the socket down on the alert.
    server.on("connection", () => {});
    server.on("tlsClientError", () => {});
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    const port = typeof address === "object" && address !== null ? address.port : 0;
    return { server, port };
}

const fixtureServers: TlsServer[] = [];
afterAll(async () => {
    for (const server of fixtureServers) {
        await new Promise<void>((resolve) => server.close(() => resolve()));
    }
});

(RUN_LIVE_TESTS ? describe : describe.skip)("live certificate verification (RUN_LIVE_TESTS=1)", () => {
    it("verifies example.com in chrome mode against the runtime root store", async () => {
        const transport = await connect({
            host: "example.com",
            port: 443,
            connectTimeoutMs: 15_000,
            net: nodeNet,
            dns: nodeDns,
            events: createMockEventProvider(),
        });
        try {
            const options: TlsOptions = {
                transport,
                crypto,
                serverName: "example.com",
                profile: PROFILE,
                handshakeTimeoutMs: 25_000,
                certificateVerification: "chrome",
                trustAnchors: runtimeAnchors,
                events: createMockEventProvider(),
            };
            const conn = await connectTls(options);
            expect(conn.state.state).toBe("open");
            expect(conn.protocolVersion).toEqual(TLS_1_3);
            await conn.close();
        } finally {
            await transport.close();
        }
    }, 30_000);

    it("rejects a live expired-leaf server with the typed reason expired", async () => {
        const { server, port } = await startFixtureServer("live-expired/leaf.pem", "live-expired/leaf-key.pem");
        fixtureServers.push(server);
        const transport = await connect({
            host: "127.0.0.1",
            port,
            connectTimeoutMs: 5_000,
            net: nodeNet,
            dns: nodeDns,
            events: createMockEventProvider(),
        });
        try {
            await expect(
                connectTls({
                    transport,
                    crypto,
                    serverName: "example.com", // matches the fixture's SAN; the failure is the validity window
                    profile: PROFILE,
                    handshakeTimeoutMs: 10_000,
                    certificateVerification: "chrome",
                    trustAnchors: [pemToDer(readFileSync(`${FIXTURES}live-expired/ca.pem`, "utf8"))],
                    events: createMockEventProvider(),
                }),
            ).rejects.toMatchObject({ reason: "expired" });
        } finally {
            await transport.close();
        }
    }, 20_000);

    it("rejects a live self-signed-leaf server with the typed reason self-signed", async () => {
        const { server, port } = await startFixtureServer("pinned/cert.pem", "pinned/cert-key.pem");
        fixtureServers.push(server);
        const transport = await connect({
            host: "127.0.0.1",
            port,
            connectTimeoutMs: 5_000,
            net: nodeNet,
            dns: nodeDns,
            events: createMockEventProvider(),
        });
        try {
            await expect(
                connectTls({
                    transport,
                    crypto,
                    serverName: "example.com", // matches the fixture's SAN; the failure is the missing anchor
                    profile: PROFILE,
                    handshakeTimeoutMs: 10_000,
                    certificateVerification: "chrome",
                    trustAnchors: runtimeAnchors,
                    events: createMockEventProvider(),
                }),
            ).rejects.toMatchObject({ reason: "self-signed" });
        } finally {
            await transport.close();
        }
    }, 20_000);
});
