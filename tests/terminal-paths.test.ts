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
import { TlsAlertError } from "../src/errors.js";
import { pemToDer } from "../src/certificates/pem.js";
import { TLS_1_2, TLS_1_3 } from "../src/types.js";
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
        certificateVerification: "none",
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
    /** `conn.state.state` sampled INSIDE the close callback, at delivery. */
    stateAtClose: string[];
    errorReasons: unknown[];
    closed: Promise<void>;
}

function watchTerminal(conn: TlsConnection): TerminalWatch {
    const watch: TerminalWatch = {
        closeReasons: [],
        stateAtClose: [],
        errorReasons: [],
        closed: undefined as unknown as Promise<void>,
    };
    watch.closed = new Promise<void>((resolve) => {
        conn.on("close", (arg) => {
            // The ordering contract: the terminal state lands BEFORE the
            // "close" emission, so a callback reading `state` sees "closed".
            watch.stateAtClose.push(conn.state.state);
            watch.closeReasons.push(arg as CloseReason);
            resolve();
        });
    });
    conn.on("error", (arg) => {
        watch.errorReasons.push(arg);
    });
    return watch;
}

/** A syntactically valid protected record whose payload fails the peer's AEAD open. */
function corruptedRecord(): Uint8Array {
    const payload = new Uint8Array(64);
    for (let i = 0; i < payload.length; i++) {
        payload[i] = (i * 7 + 3) & 0xff;
    }
    const record = new Uint8Array(5 + payload.length);
    record[0] = 0x17; // application_data
    record[1] = 0x03;
    record[2] = 0x03;
    record[3] = 0;
    record[4] = payload.length;
    record.set(payload, 5);
    return record;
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
            expect(watch.stateAtClose).toEqual(["closed"]);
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
                certificateVerification: "none",
                events: provider,
            },
            createTestCryptoProvider(),
        );
        const watch = watchTerminal(conn);
        await expect(conn.handshake(150)).rejects.toThrow(/handshake timed out after 150ms/);
        expect(conn.state).toEqual({ state: "closed", reason: { kind: "timeout", afterMs: 150 } });
        await within(watch.closed, "the terminal close event (handshake timeout)");
        expect(watch.stateAtClose).toEqual(["closed"]);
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
            certificateVerification: "none",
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
            expect(watch.stateAtClose).toEqual(["closed"]);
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

    it("a handshake rejected by a fatal server alert delivers one error close and detaches", async () => {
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
            const transport = await connect({
                host: "127.0.0.1",
                port: address.port,
                ipv6: false,
                net: nodeNet,
                dns: nodeDns,
                events: provider,
            });
            // The watcher attaches BEFORE the handshake: the terminal path
            // must deliver exactly one "close" (reason kind "error") to it.
            const conn = new TlsConnectionImpl(
                {
                    transport,
                    crypto: createTestCryptoProvider(),
                    serverName: "localhost",
                    profile: PROFILE,
                    events: provider,
                    certificateVerification: "none",
                },
                createTestCryptoProvider(),
            );
            const watch = watchTerminal(conn);
            await expect(conn.handshake()).rejects.toThrow();
            await within(watch.closed, "the terminal close event (handshake fatal alert)");
            expect(watch.stateAtClose).toEqual(["closed"]);
            expect(watch.closeReasons).toHaveLength(1);
            expect(watch.closeReasons[0]?.kind).toBe("error");
            expect(watch.errorReasons.length).toBeGreaterThanOrEqual(1);
            expect(conn.state).toEqual({ state: "closed", reason: watch.closeReasons[0] });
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

    it("a received post-handshake FATAL alert terminals a TLS 1.3 connection (one error close, detached)", async () => {
        const server = await startEchoServer();
        try {
            const { provider, emitter } = createBusProvider();
            const conn = await connectClient(server.port, provider);
            const watch = watchTerminal(conn);
            expect(conn.protocolVersion).toBe(TLS_1_3);
            expect(await echoRoundtrip(conn, "tls13")).toBe("echo:tls13;");
            // A pending read is what pulls the peer's alert record off the
            // transport; a syntactically valid protected record whose payload
            // fails the server's AEAD open makes node:tls answer with a fatal
            // bad_record_mac alert (encrypted, post-handshake).
            const settled = conn.read().then(
                () => "resolved",
                (err: Error) => err.message,
            );
            // transport is public-read on the impl, not on the interface.
            await (conn as unknown as { transport: { write(data: Uint8Array): Promise<void> } }).transport.write(corruptedRecord());
            const outcome = await within(settled, "the pending read settling (TLS 1.3 fatal alert)");
            expect(outcome).not.toBe("resolved");
            await within(watch.closed, "the terminal close event (TLS 1.3 fatal alert)");
            expect(watch.stateAtClose).toEqual(["closed"]);
            expect(watch.closeReasons).toHaveLength(1);
            const reason = watch.closeReasons[0];
            expect(reason?.kind).toBe("error");
            const alert = (reason as { error: { cause?: unknown } }).error.cause;
            expect(alert).toBeInstanceOf(TlsAlertError);
            expect((alert as TlsAlertError).level).toBe("fatal");
            expect(conn.state).toEqual({ state: "closed", reason: reason });
            // The server side of the dead connection goes with it; the
            // baseline reads once the raw transport (and its channels, which
            // carry this connection's transport-death subscription) closed.
            await (conn as unknown as { transport: { close(): Promise<void> } }).transport.close();
            expect(totalListeners(emitter)).toBe(0);
        } finally {
            await server.close();
        }
    });

    it("a received post-handshake FATAL alert terminals a TLS 1.2 connection (one error close, detached)", async () => {
        // TLS 1.2 loopback: node:tls pinned to TLSv1.2, the repo's TLS 1.2
        // RSA profile, trust anchored at the fixture CA.
        const sockets = new Set<net.Socket>();
        const accepted: net.Socket[] = [];
        const server = tls.createServer(
            {
                key: readFileSync(new URL("./fixtures/certs/rsa-pss-sha384/leaf-key.pem", import.meta.url)),
                cert: readFileSync(new URL("./fixtures/certs/rsa-pss-sha384/leaf.pem", import.meta.url)),
                minVersion: "TLSv1.2",
                maxVersion: "TLSv1.2",
                ciphers: "ECDHE-RSA-AES128-GCM-SHA256",
            },
            (sock) => {
                sockets.add(sock);
                sock.on("error", () => {});
                const w = acceptWaiters.shift();
                if (w !== undefined) {
                    w(sock);
                } else {
                    accepted.push(sock);
                }
                sock.on("data", (chunk: Buffer) => {
                    sock.write(chunk);
                });
            },
        );
        const acceptWaiters: Array<(sock: net.Socket) => void> = [];
        await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
        const address = server.address();
        if (!address || typeof address === "string") {
            throw new Error("expected ephemeral port");
        }
        try {
            const { provider, emitter } = createBusProvider();
            const transport = await connect({
                host: "127.0.0.1",
                port: address.port,
                ipv6: false,
                net: nodeNet,
                dns: nodeDns,
                events: provider,
            });
            const conn = new TlsConnectionImpl(
                {
                    transport,
                    crypto: createTestCryptoProvider(),
                    serverName: "example.com",
                    profile: {
                        cipherSuites: ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"],
                        extensionOrder: [0, 10, 11, 13, 16, 18, 23, 35, 43, 51, 5, 65281],
                        keyShareGroups: ["x25519"],
                        supportedGroups: ["x25519", "secp256r1", "secp384r1"],
                        signatureAlgorithms: ["rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384"],
                        supportedVersions: [TLS_1_3],
                        serverName: "example.com",
                        grease: false,
                    },
                    events: provider,
                    trustAnchors: [pemToDer(readFileSync(new URL("./fixtures/certs/rsa-pss-sha384/ca.pem", import.meta.url), "utf8"))],
                },
                createTestCryptoProvider(),
            );
            const watch = watchTerminal(conn);
            await conn.handshake(15_000);
            expect(conn.protocolVersion).toBe(TLS_1_2);

            await conn.write(new TextEncoder().encode("tls12"));
            const echoed = await conn.read();
            expect(new TextDecoder().decode(echoed.payload)).toBe("tls12");
            const settled = conn.read().then(
                () => "resolved",
                (err: Error) => err.message,
            );
            await transport.write(corruptedRecord());
            const outcome = await within(settled, "the pending read settling (TLS 1.2 fatal alert)");
            expect(outcome).not.toBe("resolved");
            await within(watch.closed, "the terminal close event (TLS 1.2 fatal alert)");
            expect(watch.stateAtClose).toEqual(["closed"]);
            expect(watch.closeReasons).toHaveLength(1);
            const reason12 = watch.closeReasons[0];
            expect(reason12?.kind).toBe("error");
            const alert12 = (reason12 as { error: { cause?: unknown } }).error.cause;
            expect(alert12).toBeInstanceOf(TlsAlertError);
            expect((alert12 as TlsAlertError).level).toBe("fatal");
            expect(conn.state).toEqual({ state: "closed", reason: reason12 });
            // Baseline once the raw transport (which carries this
            // connection's transport-death subscription on its own channels)
            // closed too.
            await transport.close();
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
