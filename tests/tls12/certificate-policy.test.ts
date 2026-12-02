/**
 * The certificate-verification modes apply to the TLS 1.2 handshake exactly
 * as to TLS 1.3, minus the version-scoped rule (the leaf keyUsage
 * digitalSignature requirement is a TLS 1.3 wire rule — BoringSSL enforces
 * it in the TLS 1.3 certificate handler, ssl/tls13_both.cc:206-213 — while
 * BoringSSL's TLS 1.2 path and Chromium's verifier are version-agnostic for
 * hostname, path validation, key-size, signature-algorithm, validity,
 * name-constraint and EKU rules).
 *
 * Real TLS 1.2 handshakes over loopback TCP against a node:tls server pinned
 * to TLSv1.2 (the same harness shape as driver-loopback.test.ts) serving the
 * committed fixtures. Hermetic: loopback only, fixture CA anchors.
 */

import { describe, expect, it } from "vitest";
import { createServer as createTlsServer, type Server as TlsServer } from "node:tls";
import { readFileSync } from "node:fs";
import { connect as netConnect } from "node:net";
import { connect, type DnsResolver, type Net } from "@browsercore/transport";
import { createMockEventProvider, createTestCryptoProvider } from "../test-helpers.js";
import { connectTls } from "../../src/tls.js";
import { pemToDer } from "../../src/certificates/pem.js";
import { TlsCertificateError } from "../../src/errors.js";
import { TLS_1_2, TLS_1_3, type ClientHelloConfig } from "../../src/types.js";

const crypto = createTestCryptoProvider();
const FIXTURES = new URL("../fixtures/certs/", import.meta.url);
const readFixture = (pair: string, file: string): string => readFileSync(new URL(`${pair}/${file}`, FIXTURES), "utf8");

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

/** A loopback TLS 1.2 server serving ARBITRARY fixture cert/key files. */
async function startTls12Server(certPair: string, certFile: string, keyFile: string): Promise<{ port: number; close: () => Promise<void> }> {
    const server: TlsServer = createTlsServer(
        {
            key: readFixture(certPair, keyFile),
            cert: readFixture(certPair, certFile),
            minVersion: "TLSv1.2",
            maxVersion: "TLSv1.2",
            // A 512-bit RSA server key sits below OpenSSL 3's default security
            // level — drop the level so the weak-key fixture can be served.
            ciphers: "ALL:@SECLEVEL=0",
        },
        (socket) => {
            socket.on("error", () => {});
            socket.once("data", (chunk: Buffer) => {
                socket.write(chunk);
            });
        },
    );
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    if (address === null || typeof address === "string") {
        throw new Error("loopback server did not report a port");
    }
    return { port: address.port, close: () => new Promise<void>((resolve) => server.close(() => resolve())) };
}

/** A TLS 1.2-capable profile (the shape driver-loopback.test.ts uses). */
function tls12Profile(withPkcs1 = false): ClientHelloConfig {
    return {
        cipherSuites: ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"],
        extensionOrder: [0, 10, 11, 13, 16, 18, 23, 35, 43, 51, 5, 65281],
        keyShareGroups: ["x25519"],
        supportedGroups: ["x25519", "secp256r1", "secp384r1"],
        // rsa_pkcs1_sha256 is required for the WEAK fixtures: OpenSSL's
        // tls_choose_sigalg refuses RSA-PSS for keys below its security
        // floor, so the ServerKeyExchange gate needs a PKCS#1 scheme.
        signatureAlgorithms: withPkcs1
            ? ["rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pkcs1_sha256"]
            : ["rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384"],
        // The profile still advertises TLS 1.3 in supported_versions (the
        // version seam negotiates TLS 1.2 from the ServerHello the server
        // selects) — the same shape driver-loopback.test.ts uses.
        supportedVersions: [TLS_1_3],
        serverName: "example.com",
        grease: false,
    };
}

async function dial(port: number) {
    return connect({
        host: "127.0.0.1",
        port,
        connectTimeoutMs: 10_000,
        net: nodeNet,
        dns: nodeDns,
        events: createMockEventProvider(),
    });
}

describe("certificate-verification modes over TLS 1.2 (loopback node:tls)", () => {
    it("chrome mode accepts a good TLS 1.2 chain", async () => {
        const server = await startTls12Server("weak-rsa-1024", "leaf.pem", "leaf-key.pem");
        const transport = await dial(server.port);
        try {
            const conn = await connectTls({
                transport,
                crypto,
                serverName: "example.com",
                profile: tls12Profile(),
                handshakeTimeoutMs: 15_000,
                certificateVerification: "chrome",
                trustAnchors: [pemToDer(readFixture("weak-rsa-1024", "ca.pem"))],
                events: createMockEventProvider(),
            });
            expect(conn.state.state).toBe("open");
            expect(conn.protocolVersion).toEqual(TLS_1_2);
            await conn.close();
        } finally {
            await transport.close();
            await server.close();
        }
    }, 20_000);

    it("chrome mode rejects an expired leaf over TLS 1.2 with the typed reason expired", async () => {
        const server = await startTls12Server("live-expired", "leaf.pem", "leaf-key.pem");
        const transport = await dial(server.port);
        try {
            await expect(
                connectTls({
                    transport,
                    crypto,
                    serverName: "example.com",
                    profile: tls12Profile(),
                    handshakeTimeoutMs: 15_000,
                    certificateVerification: "chrome",
                    trustAnchors: [pemToDer(readFixture("live-expired", "ca.pem"))],
                    events: createMockEventProvider(),
                }),
            ).rejects.toMatchObject({ reason: "expired" });
        } finally {
            await transport.close();
            await server.close();
        }
    }, 20_000);

    it("chrome mode rejects a wrong-hostname leaf over TLS 1.2 with hostname-mismatch", async () => {
        const server = await startTls12Server("weak-rsa-1024", "leaf.pem", "leaf-key.pem");
        const transport = await dial(server.port);
        try {
            await expect(
                connectTls({
                    transport,
                    crypto,
                    serverName: "other.example", // the fixture's SAN is example.com
                    profile: tls12Profile(),
                    handshakeTimeoutMs: 15_000,
                    certificateVerification: "chrome",
                    trustAnchors: [pemToDer(readFixture("weak-rsa-1024", "ca.pem"))],
                    events: createMockEventProvider(),
                }),
            ).rejects.toSatisfy((e: unknown) => (e as { reason?: string }).reason === "hostname-mismatch" && e instanceof TlsCertificateError);
        } finally {
            await transport.close();
            await server.close();
        }
    }, 20_000);

    it("chrome mode rejects a weak-RSA leaf over TLS 1.2 with weak-key", async () => {
        const server = await startTls12Server("weak-rsa-512", "leaf.pem", "leaf-key.pem");
        const transport = await dial(server.port);
        try {
            await expect(
                connectTls({
                    transport,
                    crypto,
                    serverName: "example.com",
                    profile: tls12Profile(true),
                    handshakeTimeoutMs: 15_000,
                    certificateVerification: "chrome",
                    trustAnchors: [pemToDer(readFixture("weak-rsa-512", "ca.pem"))],
                    events: createMockEventProvider(),
                }),
            ).rejects.toMatchObject({ reason: "weak-key" });
        } finally {
            await transport.close();
            await server.close();
        }
    }, 20_000);

    it("none mode accepts a hostile (expired) TLS 1.2 server", async () => {
        const server = await startTls12Server("live-expired", "leaf.pem", "leaf-key.pem");
        const transport = await dial(server.port);
        try {
            const conn = await connectTls({
                transport,
                crypto,
                serverName: "example.com",
                profile: tls12Profile(),
                handshakeTimeoutMs: 15_000,
                certificateVerification: "none",
                events: createMockEventProvider(),
            });
            expect(conn.state.state).toBe("open");
            await conn.close();
        } finally {
            await transport.close();
            await server.close();
        }
    }, 20_000);

    it("absent mode over TLS 1.2 verifies: an expired leaf rejects with its CA as anchor, an unanchored chain rejects", async () => {
        // The default (chrome) policy over TLS 1.2 enforces validity: the
        // expired leaf fails with the typed reason even when its own CA is the
        // anchor.
        const expiredServer = await startTls12Server("live-expired", "leaf.pem", "leaf-key.pem");
        const expiredTransport = await dial(expiredServer.port);
        try {
            await expect(
                connectTls({
                    transport: expiredTransport,
                    crypto,
                    serverName: "example.com",
                    profile: tls12Profile(true),
                    handshakeTimeoutMs: 15_000,
                    trustAnchors: [pemToDer(readFixture("live-expired", "ca.pem"))],
                    events: createMockEventProvider(),
                }),
            ).rejects.toMatchObject({ reason: "expired" });
        } finally {
            await expiredTransport.close();
            await expiredServer.close();
        }
        // An unanchored chain still fails path validation.
        const goodServer = await startTls12Server("weak-rsa-1024", "leaf.pem", "leaf-key.pem");
        const goodTransport = await dial(goodServer.port);
        try {
            await expect(
                connectTls({
                    transport: goodTransport,
                    crypto,
                    serverName: "example.com",
                    profile: tls12Profile(true),
                    handshakeTimeoutMs: 15_000,
                    trustAnchors: [pemToDer(readFixture("unrelated-ca", "ca.pem"))],
                    events: createMockEventProvider(),
                }),
            ).rejects.toThrow(TlsCertificateError);
        } finally {
            await goodTransport.close();
            await goodServer.close();
        }
    }, 30_000);

    // This leaf is keyEncipherment-ONLY. The TLS 1.2 ECDHE suite used here needs
    // no keyEncipherment, so it is accepted; the TLS 1.3 digitalSignature rule
    // is version-scoped off. (A static-RSA suite WOULD reject this leaf for the
    // missing keyEncipherment — that rule is pinned in driver.test.ts.)
    it("the TLS 1.3-only leaf digitalSignature rule does NOT fire over TLS 1.2: a keyEncipherment-only leaf is accepted in chrome mode", async () => {
        const server = await startTls12Server("no-digitalsignature", "leaf.pem", "leaf-key.pem");
        const transport = await dial(server.port);
        try {
            const conn = await connectTls({
                transport,
                crypto,
                serverName: "example.com",
                profile: tls12Profile(),
                handshakeTimeoutMs: 15_000,
                certificateVerification: "chrome",
                trustAnchors: [pemToDer(readFixture("no-digitalsignature", "ca.pem"))],
                events: createMockEventProvider(),
            });
            expect(conn.state.state).toBe("open");
            await conn.close();
        } finally {
            await transport.close();
            await server.close();
        }
    }, 20_000);
});
