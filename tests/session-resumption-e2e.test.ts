/**
 * End-to-end session resumption against a real node:tls server (loopback).
 *
 * The definitive proof of a resumed handshake: connection 1 obtains a
 * NewSessionTicket from the server (parsed into the per-connection
 * SessionCache), connection 2 offers it via `TlsOptions.resumptionTicket`,
 * and the SERVER reports `isSessionReused() === true` — OpenSSL's own verdict
 * that the PSK, the binder, and the resumed key schedule all matched. The
 * exchange of application data in both directions proves the derived
 * application traffic secrets agree on both sides of a resumed connection.
 *
 * Hermetic: 127.0.0.1 only, the repo's loopback fixture cert, no network, no
 * Node trust store (hostname + signature-algorithm validation still run).
 */

import { describe, expect, it } from "vitest";
import tls from "node:tls";
import { readFileSync } from "node:fs";
import { connect } from "@browsercore/transport";
import { connectTls } from "../src/tls.js";
import { pemToDer } from "../src/certificates/pem.js";
import { TLS_1_3 } from "../src/types.js";
import type { ClientHelloConfig, TlsConnection } from "../src/types.js";
import type { Net, DnsResolver, ConnectOptions, Socket, IPAddress } from "@browsercore/contracts";
import type { TlsResumptionTicket } from "@browsercore/contracts";
import { connect as netConnect } from "node:net";
import type * as net from "node:net";
import { lookup as dnsLookup } from "node:dns";
import { createMockEventProvider, createTestCryptoProvider } from "./test-helpers.js";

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

/** The self-signed loopback certificate, as a raw-DER trust anchor for the default verification mode. */
const LOOPBACK_ANCHOR: readonly Uint8Array[] = [
    pemToDer(readFileSync(new URL("./fixtures/loopback/server-cert.pem", import.meta.url), "utf8")),
];

const TLS_SERVER_OPTIONS = {
    key: readFileSync(new URL("./fixtures/loopback/server-key.pem", import.meta.url)),
    cert: readFileSync(new URL("./fixtures/loopback/server-cert.pem", import.meta.url)),
    // Node 26 negotiates ALPN through the callback (the static alpnProtocols
    // server option no longer selects); accept the first client protocol.
    ALPNCallback: ({ protocols }: { protocols: readonly string[] }): string | undefined => {
        return protocols.length > 0 ? (protocols[0] ?? undefined) : undefined;
    },
};

/** The minimal profile the loopback tests use (mirrors concurrent-writes.test). */
const PROFILE: ClientHelloConfig = {
    cipherSuites: ["TLS_AES_128_GCM_SHA256"],
    extensionOrder: [0, 10, 13, 16, 43, 45, 51],
    keyShareGroups: ["x25519"],
    signatureAlgorithms: ["ecdsa_secp256r1_sha256"],
    supportedVersions: [TLS_1_3],
    serverName: "localhost",
    grease: false,
    alpnProtocols: ["http/1.1"],
};

interface ObservedConnection {
    reused: boolean;
    alpn: string | false | null | undefined;
}

/**
 * Start a node:tls echo server that records `isSessionReused()` + the
 * negotiated ALPN of every connection, in arrival order. The live sockets are
 * tracked so {@link closeServer} can force them shut — a failed assertion
 * must not leave an open socket hanging the teardown. `overrides` patch the
 * default server options (e.g. restricting the cipher suites).
 */
async function startEchoServer(
    observed: ObservedConnection[],
    overrides: { ciphers?: readonly string[] } = {},
): Promise<{ server: tls.Server; sockets: Set<net.Socket> }> {
    const sockets = new Set<net.Socket>();
    const server = tls.createServer({ ...TLS_SERVER_OPTIONS, ciphers: overrides.ciphers?.join(":") }, (sock) => {
        sockets.add(sock);
        sock.on("close", () => sockets.delete(sock));
        sock.on("data", (chunk: Buffer) => {
            sock.write(Buffer.concat([Buffer.from("echo:"), chunk, Buffer.from(";")]));
        });
    });
    server.on("secureConnection", (tlsSock) => {
        observed.push({ reused: tlsSock.isSessionReused(), alpn: tlsSock.alpnProtocol });
    });
    server.on("tlsClientError", (_err, tlsSock) => {
        // A client that aborts mid-handshake must not crash the server.
        observed.push({ reused: false, alpn: undefined });
        sockets.delete(tlsSock);
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    return { server, sockets };
}

/** Close a loopback server for good — force any open socket so a failed assertion cannot hang the teardown. */
async function closeServer(handle: { server: tls.Server; sockets: Set<net.Socket> }): Promise<void> {
    for (const sock of handle.sockets) {
        sock.destroy();
    }
    await new Promise<void>((resolve) => handle.server.close(() => resolve()));
}

async function connectClient(port: number, resumptionTicket?: TlsResumptionTicket): Promise<TlsConnection> {
    return connectTls({
        transport: await connect({
            host: "127.0.0.1",
            port,
            ipv6: false,
            net: nodeNet,
            dns: nodeDns,
            events: createMockEventProvider(),
        }),
        crypto: createTestCryptoProvider(),
        serverName: "localhost",
        profile: PROFILE,
        trustAnchors: LOOPBACK_ANCHOR,
        events: createMockEventProvider(),
        ...(resumptionTicket === undefined ? {} : { resumptionTicket }),
    });
}

/** Write one payload and read the echo back — forces post-handshake records (NewSessionTicket) through. */
async function echoRoundtrip(conn: TlsConnection, payload: string): Promise<string> {
    await conn.write(new TextEncoder().encode(payload));
    const deadline = Date.now() + 5000;
    let received = "";
    while (!received.includes(`echo:${payload};`)) {
        if (Date.now() > deadline) {
            throw new Error(`echo incomplete: "${received}"`);
        }
        const { payload: chunk } = await conn.read();
        received += new TextDecoder().decode(chunk);
    }
    return received;
}

async function closeQuietly(conn: TlsConnection): Promise<void> {
    try {
        await conn.close();
    } catch {
        // already gone
    }
}

describe("session resumption against a real node:tls server", () => {
    it("resumes a second connection from the first connection's NewSessionTicket", async () => {
        const observed: ObservedConnection[] = [];
        const handle = await startEchoServer(observed);
        const port = (handle.server.address() as { port: number }).port;
        try {
            // Handshake 1 — full: obtain the ticket through the existing
            // per-connection SessionCache (getResumptionTicket).
            const conn1 = await connectClient(port);
            expect(conn1.state.state).toBe("open");
            expect(conn1.sessionReused).toBe(false);
            const echoed = await echoRoundtrip(conn1, "first");
            expect(echoed).toBe("echo:first;");
            const ticket = conn1.getResumptionTicket("localhost");
            expect(ticket).toBeDefined();
            expect(ticket!.ticket.length).toBeGreaterThan(0);
            expect(ticket!.psk.length).toBeGreaterThan(0);
            // The NewSessionTicket's lifetime u32 is kept on the record — the
            // data an expiry gate needs (RFC 8446 §4.6.1).
            expect(ticket!.lifetimeSeconds).toBeGreaterThan(0);
            await closeQuietly(conn1);

            // Handshake 2 — offer the ticket: the server must report RESUMED.
            const conn2 = await connectClient(port, ticket);
            expect(conn2.state.state).toBe("open");
            expect(conn2.sessionReused).toBe(true);
            expect(conn2.cipherSuite).toBe("TLS_AES_128_GCM_SHA256");
            expect(conn2.alpnProtocol).toBe("http/1.1");
            expect(conn2.peerCertificate).toBeUndefined();
            // Application data flows both directions under the resumed keys.
            const echoed2 = await echoRoundtrip(conn2, "resumed");
            expect(echoed2).toBe("echo:resumed;");
            await closeQuietly(conn2);

            // The SERVER's verdict is the definitive signal.
            expect(observed.length).toBe(2);
            expect(observed[0]).toEqual({ reused: false, alpn: "http/1.1" });
            expect(observed[1]).toEqual({ reused: true, alpn: "http/1.1" });
        } finally {
            await closeServer(handle);
        }
    }, 20_000);

    it("runs a clean FULL handshake when the server does not recognize the ticket", async () => {
        const observed: ObservedConnection[] = [];
        const issuer = await startEchoServer(observed);
        const issuerPort = (issuer.server.address() as { port: number }).port;
        try {
            const conn1 = await connectClient(issuerPort);
            await echoRoundtrip(conn1, "warmup");
            const ticket = conn1.getResumptionTicket("localhost");
            expect(ticket).toBeDefined();
            await closeQuietly(conn1);

            // A DIFFERENT server instance holds its own ticket keys — the
            // ticket is unknown there, so the server declines the PSK offer
            // and the full handshake must proceed without an error.
            const declined: ObservedConnection[] = [];
            const other = await startEchoServer(declined);
            const otherPort = (other.server.address() as { port: number }).port;
            try {
                const conn2 = await connectClient(otherPort, ticket);
                expect(conn2.state.state).toBe("open");
                expect(conn2.sessionReused).toBe(false);
                expect(conn2.peerCertificate).toBeDefined();
                expect(await echoRoundtrip(conn2, "fallback")).toBe("echo:fallback;");
                await closeQuietly(conn2);
                expect(declined[0]).toEqual({ reused: false, alpn: "http/1.1" });
            } finally {
                await closeServer(other);
            }
        } finally {
            await closeServer(issuer);
        }
    }, 20_000);

    it("resumes end to end under the SHA-384 suite (TLS_AES_256_GCM_SHA384)", async () => {
        const observed: ObservedConnection[] = [];
        const serverHandle = await startEchoServer(observed, {
            ciphers: ["TLS_AES_256_GCM_SHA384"],
        });
        const port = (serverHandle.server.address() as { port: number }).port;
        try {
            const profile: ClientHelloConfig = { ...PROFILE, cipherSuites: ["TLS_AES_256_GCM_SHA384"] };
            const connectWith = async (resumptionTicket?: TlsResumptionTicket): Promise<TlsConnection> =>
                connectTls({
                    transport: await connect({
                        host: "127.0.0.1",
                        port,
                        ipv6: false,
                        net: nodeNet,
                        dns: nodeDns,
                        events: createMockEventProvider(),
                    }),
                    crypto: createTestCryptoProvider(),
                    serverName: "localhost",
                    profile,
                    trustAnchors: LOOPBACK_ANCHOR,
                    events: createMockEventProvider(),
                    ...(resumptionTicket === undefined ? {} : { resumptionTicket }),
                });

            const conn1 = await connectWith();
            expect(conn1.cipherSuite).toBe("TLS_AES_256_GCM_SHA384");
            expect(await echoRoundtrip(conn1, "warm384")).toBe("echo:warm384;");
            const ticket = conn1.getResumptionTicket("localhost");
            expect(ticket).toBeDefined();
            expect(ticket!.cipherSuite).toBe("TLS_AES_256_GCM_SHA384");
            await closeQuietly(conn1);

            const conn2 = await connectWith(ticket);
            expect(conn2.sessionReused).toBe(true);
            expect(conn2.cipherSuite).toBe("TLS_AES_256_GCM_SHA384");
            expect(await echoRoundtrip(conn2, "resumed384")).toBe("echo:resumed384;");
            await closeQuietly(conn2);

            expect(observed.length).toBe(2);
            expect(observed[0]!.reused).toBe(false);
            expect(observed[1]!.reused).toBe(true);
        } finally {
            await closeServer(serverHandle);
        }
    }, 20_000);

    it("never resumes without a supplied ticket (default off)", async () => {
        const observed: ObservedConnection[] = [];
        const handle = await startEchoServer(observed);
        const port = (handle.server.address() as { port: number }).port;
        try {
            for (const payload of ["a", "b"]) {
                const conn = await connectClient(port);
                expect(conn.sessionReused).toBe(false);
                expect(await echoRoundtrip(conn, payload)).toBe(`echo:${payload};`);
                await closeQuietly(conn);
            }
            expect(observed).toEqual([
                { reused: false, alpn: "http/1.1" },
                { reused: false, alpn: "http/1.1" },
            ]);
        } finally {
            await closeServer(handle);
        }
    }, 20_000);
});
