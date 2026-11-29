/**
 * Version-mix combination tests: a single client (same process, the same
 * profile shape) completing a TLS 1.2 and a TLS 1.3 handshake alternately
 * against two loopback servers, proving the version seam dispatches correctly
 * per connection after the 0.4.23 reassembly merge. The alert-mapping pins
 * for the TLS 1.2 classes live in tests/alert-mapping-coverage.test.ts and
 * keep passing across the merge (asserted there, plus a merge-specific pin
 * at the bottom of this file).
 */

import { createServer as createTlsServer, type Server as TlsServer } from "node:tls";
import { readFileSync } from "node:fs";
import { connect as netConnect } from "node:net";
import { describe, expect, it } from "vitest";
import { connect, type DnsResolver, type Net, type Transport } from "@browsercore/transport";
import { createTestCryptoProvider, createMockEventProvider } from "../test-helpers.js";
import { connectTls } from "../../src/tls.js";
import { pemToDer } from "../../src/certificates/pem.js";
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
    lookup(hostname) {
        return Promise.resolve([{ address: hostname, family: 4 as const }]);
    },
};

interface LoopbackServer {
    readonly port: number;
    readonly close: () => Promise<void>;
}

interface LoopbackOptions {
    readonly pair: string;
    readonly ciphers: string;
    /** Cap the server at TLS 1.2; when false, the server offers TLS 1.3. */
    readonly tls12Only: boolean;
}

async function startServer(options: LoopbackOptions): Promise<LoopbackServer> {
    const server: TlsServer = createTlsServer(
        {
            key: readFixture(options.pair, "leaf-key.pem"),
            cert: readFixture(options.pair, "leaf.pem"),
            ...(options.tls12Only
                ? { minVersion: "TLSv1.2", maxVersion: "TLSv1.2", ciphers: options.ciphers }
                : { minVersion: "TLSv1.2" }),
        },
        (socket) => {
            socket.on("error", () => {});
            socket.once("data", (chunk: Buffer) => {
                socket.write(chunk);
            });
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
        close: () =>
            new Promise<void>((resolve, reject) => {
                server.close((error) => (error === undefined ? resolve() : reject(error)));
            }),
    };
}

/** One profile shape used for BOTH versions — the seam, not the profile, decides. */
const SHARED_PROFILE: ClientHelloConfig = {
    cipherSuites: [
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_AES_128_GCM_SHA256",
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256",
    ],
    extensionOrder: [0, 10, 11, 13, 16, 18, 23, 35, 43, 51, 5, 65281],
    keyShareGroups: ["x25519"],
    supportedGroups: ["x25519", "secp256r1", "secp384r1"],
    signatureAlgorithms: ["rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384"],
    supportedVersions: [TLS_1_3],
    serverName: "example.com",
    grease: false,
};

async function connectTo(server: LoopbackServer, profile: ClientHelloConfig = SHARED_PROFILE, pair = "rsa-pss-sha384"): Promise<{ transport: Transport; connection: Awaited<ReturnType<typeof connectTls>> }> {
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
        trustAnchors: [pemToDer(readFixture(pair === "ecdsa-p256" || pair === "ecdsa-p384" ? pair : "rsa-pss-sha384", "ca.pem"))],
    });
    return { transport, connection };
}

describe("version mix — TLS 1.2 and TLS 1.3 from the same client profile", () => {
    it("alternates TLS 1.2 → TLS 1.3 → TLS 1.2 across three connections in one process", async () => {
        const tls12 = await startServer({ pair: "rsa-pss-sha384", ciphers: "ECDHE-RSA-AES128-GCM-SHA256", tls12Only: true });
        const tls13 = await startServer({ pair: "rsa-pss-sha384", ciphers: "ALL", tls12Only: false });
        try {
            // 1. TLS 1.2 (the server caps at TLSv1.2 — the seam branches).
            const first = await connectTo(tls12);
            expect(first.connection.protocolVersion).toEqual(TLS_1_2);
            await first.connection.write(new TextEncoder().encode("one"));
            expect(new TextDecoder().decode((await first.connection.read()).payload)).toBe("one");
            await first.connection.close();
            await first.transport.close();

            // 2. TLS 1.3 (the server offers 1.3 and picks it — the TLS 1.3
            //    machine runs, untouched by the merge).
            const second = await connectTo(tls13);
            expect(second.connection.protocolVersion).toEqual(TLS_1_3);
            await second.connection.write(new TextEncoder().encode("two"));
            expect(new TextDecoder().decode((await second.connection.read()).payload)).toBe("two");
            await second.connection.close();
            await second.transport.close();

            // 3. TLS 1.2 again — the seam dispatch is per-connection, not
            //    process-global state.
            const third = await connectTo(tls12);
            expect(third.connection.protocolVersion).toEqual(TLS_1_2);
            await third.connection.write(new TextEncoder().encode("three"));
            expect(new TextDecoder().decode((await third.connection.read()).payload)).toBe("three");
            await third.connection.close();
            await third.transport.close();
        } finally {
            await tls12.close();
            await tls13.close();
        }
    }, 30_000);

    it("completes the TLS 1.2 handshake across all six suites after the 0.4.23 merge", async () => {
        // Duplicated from driver-loopback's matrix deliberately: this asserts
        // the POST-MERGE tree still drives every suite end-to-end.
        const suites: readonly { readonly suite: ClientHelloConfig["cipherSuites"][number]; readonly serverCipher: string; readonly pair: string }[] = [
            { suite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", serverCipher: "ECDHE-RSA-AES128-GCM-SHA256", pair: "rsa-pss-sha384" },
            { suite: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", serverCipher: "ECDHE-RSA-AES256-GCM-SHA384", pair: "rsa-pss-sha384" },
            { suite: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", serverCipher: "ECDHE-RSA-CHACHA20-POLY1305", pair: "rsa-pss-sha384" },
            { suite: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", serverCipher: "ECDHE-ECDSA-AES128-GCM-SHA256", pair: "ecdsa-p256" },
            { suite: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", serverCipher: "ECDHE-ECDSA-AES256-GCM-SHA384", pair: "ecdsa-p384" },
            { suite: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", serverCipher: "ECDHE-ECDSA-CHACHA20-POLY1305", pair: "ecdsa-p256" },
        ];
        for (const entry of suites) {
            const server = await startServer({ pair: entry.pair, ciphers: entry.serverCipher, tls12Only: true });
            try {
                const profile: ClientHelloConfig = {
                    ...SHARED_PROFILE,
                    cipherSuites: [entry.suite],
                    signatureAlgorithms: entry.pair.startsWith("ecdsa")
                        ? ["ecdsa_secp256r1_sha256", "ecdsa_secp384r1_sha384"]
                        : ["rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384"],
                };
                const { transport, connection } = await connectTo(server, profile, entry.pair);
                expect(connection.protocolVersion).toEqual(TLS_1_2);
                expect(connection.cipherSuite).toBe(entry.suite);
                await connection.close();
                await transport.close();
            } finally {
                await server.close();
            }
        }
    }, 60_000);
});
