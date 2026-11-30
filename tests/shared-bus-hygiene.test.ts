/**
 * Shared-bus listener hygiene: creating, using and disposing N TLS connections
 * over ONE process-shared EventProvider must leave the provider's listener
 * counts exactly where they started, and one connection's lifecycle events
 * must never reach another connection's listeners.
 *
 * This is the production shape for browsersmith: the composition root injects
 * its process-wide `nodeEventProvider` singleton into every connection, and
 * @browsercore/fetch's TLS adapter attaches `close`/`error` forwarders per
 * connection. Owners run millions of crawls per process, so anything retained
 * per connection grows the shared bus without bound.
 */

import { describe, expect, it } from "vitest";
import { EventEmitter } from "node:events";
import tls from "node:tls";
import type * as net from "node:net";
import { readFileSync } from "node:fs";
import { connect as netConnect, type Socket as NetSocket } from "node:net";
import { lookup as dnsLookup } from "node:dns";
import { connect } from "@browsercore/transport";
import type { EventProvider, Net, DnsResolver, ConnectOptions, Socket, IPAddress } from "@browsercore/contracts";
import { connectTls } from "../src/tls.js";
import { TLS_1_3 } from "../src/types.js";
import type { ClientHelloConfig, TlsConnection } from "../src/types.js";
import { createTestCryptoProvider } from "./test-helpers.js";

const TLS_SERVER_OPTIONS = {
    key: readFileSync(new URL("./fixtures/loopback/server-key.pem", import.meta.url)),
    cert: readFileSync(new URL("./fixtures/loopback/server-cert.pem", import.meta.url)),
    ALPNCallback: ({ protocols }: { protocols: readonly string[] }): string | undefined => {
        return protocols.length > 0 ? (protocols[0] ?? undefined) : undefined;
    },
};

/** The minimal profile the loopback tests use (mirrors session-resumption-e2e). */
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

const nodeNet: Net = {
    connect(options: ConnectOptions): Socket {
        return netConnect({
            host: options.host,
            port: options.port,
            noDelay: options.noDelay,
            family: options.family,
        }) as unknown as NetSocket as Socket;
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

/** An EventProvider backed by a REAL node:events EventEmitter (the production shape). */
function createBusProvider(): { provider: EventProvider; emitter: EventEmitter } {
    const emitter = new EventEmitter();
    const provider: EventProvider = {
        on: (event, listener) => emitter.on(event, listener),
        once: (event, listener) => emitter.once(event, listener),
        off: (event, listener) => emitter.off(event, listener),
        removeListener: (event, listener) => emitter.removeListener(event, listener),
        emit: (event, ...args) => emitter.emit(event, ...args),
        listenerCount: (event) => emitter.listenerCount(event),
        removeAllListeners: (event) => {
            if (event === undefined) emitter.removeAllListeners();
            else emitter.removeAllListeners(event);
        },
    };
    return { provider, emitter };
}

/** Total listeners across every event name of the base emitter. */
function totalListeners(emitter: EventEmitter): number {
    return emitter.eventNames().reduce((sum, name) => sum + emitter.listenerCount(name), 0);
}

interface EchoServer {
    port: number;
    close(): Promise<void>;
}

/** Minimal node:tls echo server on an ephemeral loopback port. */
async function startEchoServer(): Promise<EchoServer> {
    const sockets = new Set<net.Socket>();
    const server = tls.createServer(TLS_SERVER_OPTIONS, (sock) => {
        sockets.add(sock);
        sock.on("error", () => {});
        sock.on("close", () => sockets.delete(sock));
        sock.on("data", (chunk: Buffer) => {
            sock.write(Buffer.concat([Buffer.from("echo:"), chunk, Buffer.from(";")]));
        });
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    if (!address || typeof address === "string") {
        throw new Error("expected ephemeral port");
    }
    return {
        port: address.port,
        async close(): Promise<void> {
            for (const sock of sockets) {
                sock.destroy();
            }
            await new Promise<void>((resolve) => server.close(() => resolve()));
        },
    };
}

async function connectClient(port: number, events: EventProvider): Promise<TlsConnection> {
    return connectTls({
        transport: await connect({
            host: "127.0.0.1",
            port,
            ipv6: false,
            net: nodeNet,
            dns: nodeDns,
            events,
        }),
        crypto: createTestCryptoProvider(),
        serverName: "localhost",
        profile: PROFILE,
        certificateVerification: "none",
        events,
    });
}

/** Write one payload and read the echo back — proves the connection carries data. */
async function echoRoundtrip(conn: TlsConnection, payload: string): Promise<string> {
    await conn.write(new TextEncoder().encode(payload));
    const expected = `echo:${payload};`;
    let received = "";
    while (!received.includes(expected)) {
        const { payload: chunk } = await conn.read();
        received += new TextDecoder().decode(chunk);
    }
    return received;
}

describe("shared-bus listener hygiene", () => {
    it("returns the shared provider's listener counts to baseline after every disposed connection", async () => {
        const server = await startEchoServer();
        try {
            const { provider, emitter } = createBusProvider();
            const baseline = totalListeners(emitter);
            expect(baseline).toBe(0);

            // 25 full connect/use/dispose cycles — comfortably past the
            // 10-listener default EventEmitter warning threshold.
            for (let i = 0; i < 25; i++) {
                const conn = await connectClient(server.port, provider);
                // The @browsercore/fetch adapter shape: close + error forwarders
                // attached through the connection's public event surface.
                const stateAtClose: string[] = [];
                conn.on("close", (): void => {
                    // Ordering contract: the terminal state lands BEFORE the
                    // "close" emission — a callback reading `state` at
                    // delivery sees "closed".
                    stateAtClose.push(conn.state.state);
                });
                conn.on("error", (): void => {});
                expect(await echoRoundtrip(conn, `ping-${i}`)).toBe(`echo:ping-${i};`);
                await conn.close();
                expect(stateAtClose, `cycle ${i}: state at close delivery`).toEqual(["closed"]);
                // The connection is disposed: NOTHING it registered may remain
                // on the shared bus.
                expect(totalListeners(emitter), `cycle ${i}: listeners left on the shared bus`).toBe(baseline);
            }
        } finally {
            await server.close();
        }
    });

    it("fires no MaxListenersExceededWarning while clients churn over the shared provider", async () => {
        const server = await startEchoServer();
        const warnings: string[] = [];
        const onWarning = (w: NodeJS.ErrnoException & { name?: string }): void => {
            if (w.name === "MaxListenersExceededWarning") warnings.push(w.message);
        };
        process.on("warning", onWarning);
        try {
            const { provider } = createBusProvider();
            for (let i = 0; i < 25; i++) {
                const conn = await connectClient(server.port, provider);
                conn.on("close", (): void => {});
                conn.on("error", (): void => {});
                await echoRoundtrip(conn, `ping-${i}`);
                await conn.close();
            }
            expect(warnings).toEqual([]);
        } finally {
            process.off("warning", onWarning);
            await server.close();
        }
    });

    it("never delivers one connection's close to another connection's listeners", async () => {
        const server = await startEchoServer();
        try {
            const { provider, emitter } = createBusProvider();
            const baseline = totalListeners(emitter);

            // Two LIVE connections sharing the process-wide provider.
            const conn1 = await connectClient(server.port, provider);
            const conn2 = await connectClient(server.port, provider);
            let conn2SawClose = false;
            conn2.on("close", (): void => {
                conn2SawClose = true;
            });
            conn2.on("error", (): void => {});

            // Disposing connection 1 must not reach connection 2's listeners:
            // the shared provider carries every connection on its own channel.
            await conn1.close();
            expect(conn2.listenerCount("close")).toBe(1);
            // flush any async delivery
            await new Promise<void>((resolve) => queueMicrotask(resolve));
            expect(conn2SawClose, "connection 1's close reached connection 2").toBe(false);
            // Connection 2 is untouched and still carries data.
            expect(await echoRoundtrip(conn2, "still-alive")).toBe("echo:still-alive;");
            expect(conn2.state.state).toBe("open");

            await conn2.close();
            expect(totalListeners(emitter)).toBe(baseline);
        } finally {
            await server.close();
        }
    });
});
