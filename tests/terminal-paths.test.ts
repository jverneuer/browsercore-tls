/**
 * Terminal-path guarantees: EVERY way a connection ends lands it in the
 * terminal "closed" state, delivers exactly one terminal "close" (state
 * "closed" at delivery), detaches the connection's channels from the injected
 * provider, and leaves no timer or transport-owned listener behind.
 *
 * Paths covered here: transport death under an open connection, the handshake
 * timeout budget, a server-initiated close_notify, a handshake rejected by a
 * fatal server alert, and late listener registration after close.
 */

import { describe, expect, it } from "vitest";
import { EventEmitter } from "node:events";
import tls from "node:tls";
import { readFileSync } from "node:fs";
import { connect as netConnect, type Socket as NetSocket } from "node:net";
import { lookup as dnsLookup } from "node:dns";
import type * as net from "node:net";
import { connect } from "@browsercore/transport";
import type { EventProvider, Net, DnsResolver, ConnectOptions, Socket, IPAddress } from "@browsercore/contracts";
import { connectTls, TlsConnectionImpl } from "../src/tls.js";
import { TLS_1_3 } from "../src/types.js";
import type { ClientHelloConfig, TlsConnection, CloseReason } from "../src/types.js";
import { createTestCryptoProvider } from "./test-helpers.js";
import { FakeTransport } from "./fake-transport.js";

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
    /** Resolves with the next accepted server-side socket (or one taken earlier). */
    nextAccepted(): Promise<NetSocket>;
    close(): Promise<void>;
}

/** Minimal node:tls echo server on an ephemeral loopback port. */
async function startEchoServer(): Promise<EchoServer> {
    const sockets = new Set<NetSocket>();
    const accepted: NetSocket[] = [];
    const waiters: Array<(sock: NetSocket) => void> = [];
    const server = tls.createServer(TLS_SERVER_OPTIONS, (sock) => {
        sockets.add(sock);
        sock.on("error", () => {});
        sock.on("close", () => sockets.delete(sock));
        sock.on("data", (chunk: Buffer) => {
            sock.write(Buffer.concat([Buffer.from("echo:"), chunk, Buffer.from(";")]));
        });
        const waiter = waiters.shift();
        if (waiter !== undefined) {
            waiter(sock);
        } else {
            accepted.push(sock);
        }
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    if (!address || typeof address === "string") {
        throw new Error("expected ephemeral port");
    }
    return {
        port: address.port,
        nextAccepted(): Promise<NetSocket> {
            const existing = accepted.shift();
            if (existing !== undefined) {
                return Promise.resolve(existing);
            }
            return new Promise<NetSocket>((resolve) => {
                waiters.push(resolve);
            });
        },
        async close(): Promise<void> {
            for (const sock of sockets) {
                sock.destroy();
            }
            await new Promise<void>((resolve) => server.close(() => resolve()));
        },
    };
}

async function connectClient(port: number, events: EventProvider, overrides: { handshakeTimeoutMs?: number } = {}): Promise<TlsConnection> {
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
        events,
        ...(overrides.handshakeTimeoutMs === undefined ? {} : { handshakeTimeoutMs: overrides.handshakeTimeoutMs }),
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

/** Watcher bundle in the @browsercore/fetch adapter shape. */
interface TerminalWatch {
    closeReasons: CloseReason[];
    errorReasons: unknown[];
    closed: Promise<void>;
}

function watchTerminal(conn: TlsConnection): TerminalWatch {
    const watch: TerminalWatch = {
        closeReasons: [],
        errorReasons: [],
        closed: undefined as unknown as Promise<void>,
    };
    watch.closed = new Promise<void>((resolve) => {
        conn.on("close", (arg) => {
            watch.closeReasons.push(arg as CloseReason);
            resolve();
        });
    });
    conn.on("error", (arg) => {
        watch.errorReasons.push(arg);
    });
    return watch;
}

/** Bounded wait so a missing delivery FAILS instead of hanging the suite. */
function within<T>(promise: Promise<T>, label: string): Promise<T> {
    return Promise.race([
        promise,
        new Promise<never>((_, reject) => {
            setTimeout(() => reject(new Error(`timed out waiting for ${label}`)), 5_000);
        }),
    ]);
}

describe("terminal paths", () => {
    it("transport death under an open connection terminals it and detaches the channels", async () => {
        const server = await startEchoServer();
        try {
            const { provider, emitter } = createBusProvider();
            const conn = await connectClient(server.port, provider);
            const watch = watchTerminal(conn);
            expect(await echoRoundtrip(conn, "alive")).toBe("echo:alive;");
            // Kill the server side of an open, IDLE TLS connection — read()
            // is NOT pending, so only the transport-close subscription can
            // notice the death.
            const serverSock = await server.nextAccepted();
            serverSock.destroy();
            await within(watch.closed, "the terminal close event (transport death)");
            expect(watch.closeReasons).toEqual([{ kind: "transport_closed" }]);
            expect(conn.state).toEqual({ state: "closed", reason: { kind: "transport_closed" } });
            expect(totalListeners(emitter)).toBe(0);
        } finally {
            await server.close();
        }
    });

    it("the handshake timeout lands the connection in closed/timeout and detaches", async () => {
        const { provider, emitter } = createBusProvider();
        // A transport whose reads park forever: the handshake driver never
        // completes, so ONLY the timeout budget can terminal-ize.
        const hanging = new FakeTransport("hanging-handshake");
        let transportClosed = false;
        hanging.close = async (): Promise<void> => {
            transportClosed = true;
            hanging.state = { state: "closed", reason: { kind: "client_close" } };
        };
        const conn = new TlsConnectionImpl(
            {
                transport: hanging,
                crypto: createTestCryptoProvider(),
                serverName: "localhost",
                profile: PROFILE,
                events: provider,
            },
            createTestCryptoProvider(),
        );
        const watch = watchTerminal(conn);
        await expect(conn.handshake(150)).rejects.toThrow(/handshake timed out after 150ms/);
        expect(conn.state).toEqual({ state: "closed", reason: { kind: "timeout", afterMs: 150 } });
        await within(watch.closed, "the terminal close event (handshake timeout)");
        expect(watch.closeReasons).toEqual([{ kind: "timeout", afterMs: 150 }]);
        // The stalled transport was torn down best-effort so neither a socket
        // nor this connection's channels outlive the budget.
        expect(transportClosed).toBe(true);
        expect(totalListeners(emitter)).toBe(0);

        // The documented TlsOptions.handshakeTimeoutMs threads through
        // connectTls to the same budget.
        const threaded = new FakeTransport("hanging-handshake-threaded");
        threaded.close = async (): Promise<void> => {};
        const viaConnectTls = connectTls({
            transport: threaded,
            crypto: createTestCryptoProvider(),
            serverName: "localhost",
            profile: PROFILE,
            events: provider,
            handshakeTimeoutMs: 120,
        }).then(
            () => "resolved",
            (err: Error) => err.message,
        );
        expect(await viaConnectTls).toMatch(/handshake timed out after 120ms/);
    });

    it("a server close_notify terminals the connection with close_notify and detaches", async () => {
        const server = await startEchoServer();
        try {
            const { provider, emitter } = createBusProvider();
            const conn = await connectClient(server.port, provider);
            const watch = watchTerminal(conn);
            expect(await echoRoundtrip(conn, "graceful")).toBe("echo:graceful;");
            // A read must be pending for the close_notify record to be pulled
            // off the transport; the server's FIN delivers it.
            const settled = conn.read().then(
                () => "resolved",
                (err: Error) => err.message,
            );
            const serverSock = await server.nextAccepted();
            serverSock.end();
            await settled;
            await within(watch.closed, "the terminal close event (server close_notify)");
            expect(watch.closeReasons).toEqual([{ kind: "close_notify" }]);
            expect(conn.state).toEqual({ state: "closed", reason: { kind: "close_notify" } });
            // The connection is terminal but its raw transport still holds the
            // half-open socket (the server FIN half-closes only); the
            // connection's transport-death subscription lives on the
            // transport's own channels and goes when the transport does.
            // transport is public-read on the impl (the handshake driver needs
            // it), not on the interface.
            await (conn as unknown as { transport: { close(): Promise<void> } }).transport.close();
            expect(totalListeners(emitter)).toBe(0);
        } finally {
            await server.close();
        }
    });

    it("a handshake rejected by a fatal server alert leaves no channels attached", async () => {
        // Server demands a client certificate; the client offers none, so the
        // server answers with a fatal alert mid-handshake.
        const sockets = new Set<net.Socket>();
        const server = tls.createServer(
            { ...TLS_SERVER_OPTIONS, requestCert: true, rejectUnauthorized: true },
            (sock) => {
                sockets.add(sock);
                sock.on("error", () => {});
            },
        );
        server.on("tlsClientError", (_err, tlsSock) => {
            sockets.delete(tlsSock);
        });
        await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
        const address = server.address();
        if (!address || typeof address === "string") {
            throw new Error("expected ephemeral port");
        }
        try {
            const { provider, emitter } = createBusProvider();
            const outcome = connectTls({
                transport: await connect({
                    host: "127.0.0.1",
                    port: address.port,
                    ipv6: false,
                    net: nodeNet,
                    dns: nodeDns,
                    events: provider,
                }),
                crypto: createTestCryptoProvider(),
                serverName: "localhost",
                profile: PROFILE,
                events: provider,
                certificateVerification: "none",
            }).then(
                () => "resolved",
                () => "rejected",
            );
            expect(await outcome).toBe("rejected");
            // The handshake-failure terminal path detached the connection's
            // channels: the shared bus holds nothing of this connection.
            expect(totalListeners(emitter)).toBe(0);
        } finally {
            for (const sock of sockets) {
                sock.destroy();
            }
            await new Promise<void>((resolve) => server.close(() => resolve()));
        }
    });

    it("late listener registration after close is a no-op and retains nothing", async () => {
        const server = await startEchoServer();
        try {
            const { provider, emitter } = createBusProvider();
            const conn = await connectClient(server.port, provider);
            expect(await echoRoundtrip(conn, "before-close")).toBe("echo:before-close;");
            await conn.close();
            const baseline = totalListeners(emitter);

            let fired = false;
            const listener = (): void => {
                fired = true;
            };
            conn.on("close", listener);
            conn.once("close", listener);
            expect(conn.listenerCount("close")).toBe(0);
            expect(totalListeners(emitter)).toBe(baseline);

            // off/removeListener after the detach are no-ops, never throws.
            expect(() => conn.off("close", listener)).not.toThrow();
            expect(() => conn.removeListener("close", listener)).not.toThrow();
            expect(() => conn.removeAllListeners()).not.toThrow();
            expect(totalListeners(emitter)).toBe(baseline);
            await new Promise<void>((resolve) => queueMicrotask(resolve));
            expect(fired).toBe(false);
        } finally {
            await server.close();
        }
    });
});
