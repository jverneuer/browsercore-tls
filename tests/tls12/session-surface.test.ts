/**
 * TLS 1.2 session-surface tests: the public connection surface (read, write,
 * close, alerts, lifecycle) with an established TLS 1.2 record session, driven
 * over a scripted transport. These pin the TLS 1.2 branches of the connection
 * class that the loopback tests exercise only on the happy path.
 */

import { describe, expect, it } from "vitest";
import { FakeTransport } from "../fake-transport.js";
import { createTestCryptoProvider, createMockEventProvider } from "../test-helpers.js";
import { connectTls, generateKeyShares, TlsConnectionImpl } from "../../src/tls.js";
import { runHandshake, type HandshakeContext } from "../../src/connection/handshake-driver.js";
import { TlsHandshakeError } from "../../src/errors.js";
import type { CipherSuite } from "../../src/types.js";
import { TLS_1_2, TLS_1_3, type ClientHelloConfig } from "../../src/types.js";
import { handshakeToRecord, Tls12ServerSim } from "./tls12-server-sim.js";

/** Wrap a sealed fragment in the 5-byte TLS 1.2 record header the reader frames. */
function frame(contentType: number, fragment: Uint8Array): Uint8Array {
    const out = new Uint8Array(5 + fragment.length);
    out[0] = contentType;
    out[1] = 0x03;
    out[2] = 0x03;
    out[3] = (fragment.length >> 8) & 0xff;
    out[4] = fragment.length & 0xff;
    out.set(fragment, 5);
    return out;
}
import { createTls12RecordProtection } from "../../src/tls12/record-protection.js";
import type { Tls12SessionState } from "../../src/tls12/driver.js";

const crypto = createTestCryptoProvider();

/** Deterministic AES-128-GCM key material (suite-shaped, not secret). */
const KEYS = {
    client: { key: new Uint8Array(16).fill(0x11), fixedIv: new Uint8Array(4).fill(0x22) },
    server: { key: new Uint8Array(16).fill(0x33), fixedIv: new Uint8Array(4).fill(0x44) },
};

/** A connection with an established (deterministic) TLS 1.2 session. */
function makeOpenConnection(): { connection: TlsConnectionImpl; transport: FakeTransport; session: Tls12SessionState } {
    const transport = new FakeTransport();
    const options = {
        transport,
        serverName: "example.com",
        profile: {
            cipherSuites: ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"],
            extensionOrder: [0, 10, 13, 43, 51],
            keyShareGroups: ["x25519"],
            signatureAlgorithms: ["rsa_pss_rsae_sha256"],
            supportedVersions: [TLS_1_3],
            serverName: "example.com",
            grease: false,
        },
        crypto,
        events: createMockEventProvider(),
    } as unknown as ConstructorParameters<typeof TlsConnectionImpl>[0];
    const connection = new TlsConnectionImpl(options, crypto);
    (connection as { transport: unknown }).transport = transport;
    const session: Tls12SessionState = {
        protection: createTls12RecordProtection({ suite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", keys: KEYS, crypto }),
        clientWriteSeq: 0n,
        serverReadSeq: 0n,
        clientWriteActive: true,
    };
    connection.tls12Session = session;
    connection.cipherSuite = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";
    connection.protocolVersion = TLS_1_2;
    (connection as { state: unknown }).state = { state: "open", sessionId: connection.id, protocolVersion: TLS_1_2, cipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" };
    return { connection, transport, session };
}

describe("TLS 1.2 session surface (read / write / alerts / close)", () => {
    it("read() returns decrypted application data and advances the read sequence", async () => {
        const { connection, transport, session } = makeOpenConnection();
        transport.readQueue.push(frame(23, session.protection.sealServer(0n, 23, new TextEncoder().encode("hello tls12"))));
        const data = await connection.read();
        expect(new TextDecoder().decode(data.payload)).toBe("hello tls12");
        expect(session.serverReadSeq).toBe(1n);
    });

    it("read() handles a post-handshake NewSessionTicket by discarding it", async () => {
        const { connection, transport, session } = makeOpenConnection();
        // NST handshake message (type 4): lifetime + empty ticket.
        const nst = new Uint8Array([4, 0, 0, 6, 0, 0, 0, 30, 0, 2, 0xde, 0xad]);
        transport.readQueue.push(frame(22, session.protection.sealServer(0n, 22, nst)));
        transport.readQueue.push(frame(23, session.protection.sealServer(1n, 23, new TextEncoder().encode("after ticket"))));
        const data = await connection.read();
        expect(new TextDecoder().decode(data.payload)).toBe("after ticket");
        expect(session.serverReadSeq).toBe(2n);
    });

    it("read() surfaces a protected fatal alert through the error event and keeps reading", async () => {
        const { connection, transport, session } = makeOpenConnection();
        const errors: unknown[] = [];
        connection.on("error", (error) => errors.push(error));
        // Fatal internal_error alert, then a real application-data record.
        transport.readQueue.push(frame(21, session.protection.sealServer(0n, 21, new Uint8Array([2, 80]))));
        transport.readQueue.push(frame(23, session.protection.sealServer(1n, 23, new TextEncoder().encode("still here"))));
        const data = await connection.read();
        expect(new TextDecoder().decode(data.payload)).toBe("still here");
        expect(errors.length).toBe(1);
        expect(session.serverReadSeq).toBe(2n);
    });

    it("read() rejects when a protected close_notify closes the session", async () => {
        const { connection, transport, session } = makeOpenConnection();
        transport.readQueue.push(frame(21, session.protection.sealServer(0n, 21, new Uint8Array([1, 0]))));
        await expect(connection.read()).rejects.toThrow(/closed by a TLS alert/);
        expect(connection.state.state).toBe("closed");
    });

    it("read() rejects an unexpected post-handshake record type", async () => {
        const { connection, transport, session } = makeOpenConnection();
        // A protected ChangeCipherSpec record after the handshake is nonsense.
        transport.readQueue.push(frame(20, session.protection.sealServer(0n, 20, new Uint8Array([1]))));
        await expect(connection.read()).rejects.toThrow(/unexpected post-handshake record type/);
    });

    it("read() rejects a protected non-NST handshake message", async () => {
        const { connection, transport, session } = makeOpenConnection();
        const notNst = new Uint8Array([2, 0, 0, 0]); // ServerHello type post-handshake
        transport.readQueue.push(frame(22, session.protection.sealServer(0n, 22, notNst)));
        await expect(connection.read()).rejects.toThrow(/unexpected protected handshake message type/);
    });

    it("read() rejects a truncated protected handshake message", async () => {
        const { connection, transport, session } = makeOpenConnection();
        transport.readQueue.push(frame(22, session.protection.sealServer(0n, 22, new Uint8Array([4, 0, 0]))));
        const error = await connection.read().catch((e: unknown) => e);
        expect(error).toBeInstanceOf(TlsHandshakeError);
        expect((error as TlsHandshakeError).cause?.message).toMatch(/protected handshake record truncated/);
    });

    it("write() seals application data under the client write keys, one record per 2^14 payload", async () => {
        const { connection, transport, session } = makeOpenConnection();
        const payload = new Uint8Array(20_000).fill(0xab);
        await connection.write(payload);
        // Two records: 16384 + 3616 payloads (each sealed fragment = explicit
        // nonce 8 + ciphertext + tag 16).
        expect(transport.written.length).toBe(2);
        expect(session.clientWriteSeq).toBe(2n);
        // The first record opens back to the first payload slice.
        const first = transport.written[0];
        if (first === undefined) {
            throw new Error("no record written");
        }
        const header = first.subarray(0, 5);
        expect(header[0]).toBe(23);
        const opened = session.protection.openClient(0n, 23, first.subarray(5));
        expect(opened.length).toBe(16_384);
        expect(opened[0]).toBe(0xab);
    });

    it("write() rejects without an established TLS 1.2 session in writeTls12", async () => {
        const connection = new TlsConnectionImpl(undefined, crypto);
        (connection as { state: unknown }).state = { state: "open", sessionId: connection.id, protocolVersion: TLS_1_2, cipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" };
        const session = makeOpenConnection().session;
        // Install the session, then wipe it through the surface the guard
        // checks (simulating an inconsistent state the guard must reject).
        connection.tls12Session = session;
        const installed = connection.tls12Session;
        const transport = new FakeTransport();
        (connection as { transport: unknown }).transport = transport;
        connection.tls12Session = undefined;
        void installed;
        await expect(connection.write(new Uint8Array([1]))).rejects.toThrow();
    });

    it("sendAlert() writes a PROTECTED alert once the client write keys are active", async () => {
        const { connection, transport, session } = makeOpenConnection();
        await connection.sendAlert("fatal", 40);
        expect(transport.written.length).toBe(1);
        const recordBytes = transport.written[0];
        if (recordBytes === undefined) {
            throw new Error("no alert record written");
        }
        expect(recordBytes[0]).toBe(21);
        // Openable with the client write keys: the peer sees handshake_failure.
        const plaintext = session.protection.openClient(0n, 21, recordBytes.subarray(5));
        expect(Array.from(plaintext)).toEqual([2, 40]);
        expect(session.clientWriteSeq).toBe(1n);
    });

    it("sendAlert() writes a PLAINTEXT alert before the client ChangeCipherSpec", async () => {
        const { connection, transport, session } = makeOpenConnection();
        session.clientWriteActive = false;
        await connection.sendAlert("fatal", 47);
        expect(transport.written.length).toBe(1);
        const recordBytes = transport.written[0];
        if (recordBytes === undefined) {
            throw new Error("no alert record written");
        }
        expect(Array.from(recordBytes.subarray(0, 7))).toEqual([21, 0x03, 0x03, 0x00, 0x02, 0x02, 47]);
    });

    it("close() sends a protected close_notify and reaches the closed state", async () => {
        const { connection, transport, session } = makeOpenConnection();
        const events = createMockEventProvider();
        void events;
        await connection.close();
        expect(connection.state.state).toBe("closed");
        expect(transport.written.length).toBe(1);
        const recordBytes = transport.written[0];
        if (recordBytes === undefined) {
            throw new Error("no close_notify written");
        }
        expect(recordBytes[0]).toBe(21);
        // The peer opens a warning close_notify.
        const plaintext = session.protection.openClient(0n, 21, recordBytes.subarray(5));
        expect(Array.from(plaintext)).toEqual([1, 0]);
    });

    it("handshake() is idempotent on an already-open connection", async () => {
        const { connection } = makeOpenConnection();
        await expect(connection.handshake()).resolves.toBeUndefined();
    });

    it("write() rejects on a connection whose TLS 1.2 write path lost its session", async () => {
        const { connection, transport } = makeOpenConnection();
        const installed = connection.tls12Session;
        connection.tls12Session = undefined;
        void installed;
        // Without a session the write falls to the TLS 1.3 path, whose
        // application secrets are unset for a TLS 1.2 negotiation — the
        // failure mode is a typed error, never a silent plaintext write.
        await expect(connection.write(new Uint8Array([1]))).rejects.toThrow();
        expect(transport.written.length).toBe(0);
    });
});

describe("runHandshake (the TLS 1.3-only entry point) rejects a TLS 1.2 negotiation", () => {
    it("fails with a typed error when the server selects TLS 1.2", async () => {
        const transport = new FakeTransport();
        let sim: Tls12ServerSim | undefined;
        const serverRandom = new Uint8Array(32).fill(0x5a);
        const body: number[] = [0x03, 0x03, ...serverRandom, 0x00, 0xc0, 0x2f, 0x00];
        const sh = new Uint8Array([2, 0, (body.length >> 8) & 0xff, body.length & 0xff, ...body]);
        transport.write = async (data: Uint8Array): Promise<void> => {
            transport.written.push(data);
            if (sim === undefined) {
                sim = new Tls12ServerSim(data.subarray(5), sh, serverRandom, {});
                transport.readQueue.push(handshakeToRecord(sh));
                for (const recordBytes of sim.initialRecords()) {
                    transport.readQueue.push(recordBytes);
                }
                return;
            }
            for (const recordBytes of sim.onClientWrite(data)) {
                transport.readQueue.push(recordBytes);
            }
        };
        const ctx = {
            transport, crypto, compression: undefined,
            readBuffer: new Uint8Array(0),
            transcript: [],
            cipherSuite: "TLS_AES_128_GCM_SHA256" as CipherSuite,
            aead: "AES-128-GCM" as never,
            hash: "SHA-256" as never,
            serverHello: {} as never,
            clientHsTraffic: { key: new Uint8Array(0), iv: new Uint8Array(0) },
            serverHsTraffic: { key: new Uint8Array(0), iv: new Uint8Array(0) },
            clientHsTrafficSecret: new Uint8Array(0),
            serverHsTrafficSecret: new Uint8Array(0),
            masterSecret: new Uint8Array(0),
            clientAppSecret: new Uint8Array(0),
            serverAppSecret: new Uint8Array(0),
            clientHsSeq: 0,
            serverHsSeq: 0,
            hsTrafficReady: false,
            currentPhase: "init" as never,
            tls12Session: undefined,
            onDebug: undefined,
            sendAlert: async () => {},
        } as unknown as HandshakeContext;
        const profile: ClientHelloConfig = {
            cipherSuites: ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"],
            extensionOrder: [0, 10, 11, 13, 16, 18, 23, 35, 43, 51, 5, 65281],
            keyShareGroups: ["x25519"],
            signatureAlgorithms: ["rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384"],
            supportedVersions: [TLS_1_3],
            serverName: "example.com",
            grease: false,
        };
        await expect(
            runHandshake(ctx, profile, "example.com", [], (groups) => generateKeyShares(groups, crypto), 1_800_000_000),
        ).rejects.toThrow(TlsHandshakeError);
        // The version seam accepted the TLS 1.2 ServerHello (the failure is the
        // entry point's TLS-1.3-only contract, not the negotiation).
        expect(ctx.tls12Session).toBeDefined();
        void connectTls;
    });
});
