/**
 * TLS 1.2 session-surface tests: the public connection surface (read, write,
 * close, alerts, lifecycle) with an established TLS 1.2 record session, driven
 * over a scripted transport. These pin the TLS 1.2 branches of the connection
 * class that the loopback tests exercise only on the happy path.
 */

import { describe, expect, it } from "vitest";
import { FakeTransport } from "../fake-transport.js";
import { createTestCryptoProvider, createMockEventProvider } from "../test-helpers.js";
import { createCipheriv } from "node:crypto";
import { connectTls, generateKeyShares, TlsConnectionImpl } from "../../src/tls.js";
import { runHandshake, type HandshakeContext } from "../../src/connection/handshake-driver.js";
import { Tls12BadRecordMacError, Tls12ProtocolVersionError, Tls12RecordOverflowError, TlsError, TlsHandshakeError, TlsHandshakeFramingError } from "../../src/errors.js";
import type { CipherSuite } from "../../src/types.js";
import { TLS_1_2, TLS_1_3, type ClientHelloConfig } from "../../src/types.js";
import { handshakeToRecord, Tls12ServerSim } from "./tls12-server-sim.js";

/** Wrap a sealed fragment in the 5-byte TLS 1.2 record header the reader frames. */
function concatBytes(...chunks: readonly Uint8Array[]): Uint8Array {
    const total = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) { out.set(chunk, offset); offset += chunk.length; }
    return out;
}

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
import { resolveCertificatePolicy } from "../../src/certificates/certificate-policy.js";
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
        certificateVerification: "none",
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

    it("read() surfaces a protected fatal alert through the error event and terminals the connection", async () => {
        const { connection, transport, session } = makeOpenConnection();
        const errors: unknown[] = [];
        const closes: unknown[] = [];
        connection.on("error", (error) => errors.push(error));
        connection.on("close", (reason) => closes.push(reason));
        // Fatal internal_error alert, then a real application-data record
        // (which stays queued — the connection is terminal).
        transport.readQueue.push(frame(21, session.protection.sealServer(0n, 21, new Uint8Array([2, 80]))));
        transport.readQueue.push(frame(23, session.protection.sealServer(1n, 23, new TextEncoder().encode("still here"))));
        await expect(connection.read()).rejects.toThrow(/closed by a TLS alert/);
        expect(errors.length).toBe(1);
        expect(closes.length).toBe(1);
        expect(connection.state.state).toBe("closed");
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

    it("read() sends fatal bad_record_mac (20) and tears down on a REPLAYED record", async () => {
        // A replayed record is sealed against the OLD sequence: after the
        // counter moved, the tag (whose AAD embeds the sequence) cannot
        // verify. BoringSSL answers every AEAD Open failure with
        // SSL_R_DECRYPTION_FAILED_OR_BAD_RECORD_MAC + bad_record_mac (20) and
        // tears the connection down (ssl/tls_record.cc:188-192).
        const { connection, transport, session } = makeOpenConnection();
        const sealed = frame(23, session.protection.sealServer(0n, 23, new TextEncoder().encode("first")));
        transport.readQueue.push(sealed);
        const data = await connection.read();
        expect(new TextDecoder().decode(data.payload)).toBe("first");
        // The SAME record again — a replay.
        transport.readQueue.push(sealed);
        const error = await connection.read().catch((e: unknown) => e);
        expect(error).toBeInstanceOf(Tls12BadRecordMacError);
        expect(connection.state.state).toBe("closed");
        // The fatal bad_record_mac alert reached the wire as a PROTECTED
        // record (type 21); open it with the client write keys and check the
        // plaintext: fatal (2) / bad_record_mac (20).
        const alert = transport.written[transport.written.length - 1];
        if (alert === undefined) {
            throw new Error("no alert record written");
        }
        expect(alert[0]).toBe(21);
        const alertPlaintext = session.protection.openClient(0n, 21, alert.subarray(5));
        expect(Array.from(alertPlaintext)).toEqual([2, 20]);
        void session;
    });

    it("read() sends fatal bad_record_mac on TAMPERED ciphertext", async () => {
        const { connection, transport, session } = makeOpenConnection();
        const sealed = frame(23, session.protection.sealServer(0n, 23, new TextEncoder().encode("untampered")));
        const tamperOffset = sealed.length - 18;
        if (tamperOffset < 5 || sealed[tamperOffset] === undefined) {
            throw new Error("sealed fragment too short to tamper");
        }
        sealed[tamperOffset] ^= 0xff; // flip one ciphertext byte (inside the tag-covered region)
        transport.readQueue.push(sealed);
        const error = await connection.read().catch((e: unknown) => e);
        expect(error).toBeInstanceOf(Tls12BadRecordMacError);
        expect(connection.state.state).toBe("closed");
        const alert = transport.written[transport.written.length - 1];
        if (alert === undefined) {
            throw new Error("no alert record written");
        }
        expect(alert[0]).toBe(21);
        const alertPlaintext = session.protection.openClient(0n, 21, alert.subarray(5));
        expect(Array.from(alertPlaintext)).toEqual([2, 20]);
    });

    it("read() sends record_overflow (22) for a ciphertext fragment over 2^14+2048", async () => {
        const { connection, transport, session } = makeOpenConnection();
        // A header claiming a ciphertext fragment beyond the RFC 5246 §6.2.1
        // maximum (BoringSSL SSL_R_ENCRYPTED_LENGTH_TOO_LONG →
        // record_overflow, ssl/tls_record.cc:134-136). Checked BEFORE
        // decryption, so no valid ciphertext is needed.
        const header = new Uint8Array([23, 0x03, 0x03, (20000 >> 8) & 0xff, 20000 & 0xff]);
        transport.readQueue.push(header);
        const error = await connection.read().catch((e: unknown) => e);
        // The 16 704 ciphertext limit is enforced at both layers: main's
        // record-layer readHeaderBytes (TlsHandshakeFramingError carrying
        // alert 22) for records read through it, and our
        // assertTls12IncomingRecord (Tls12RecordOverflowError) as
        // defense-in-depth. Either class must map to record_overflow 22.
        const isOverflow = error instanceof Tls12RecordOverflowError
            || (error instanceof TlsHandshakeFramingError && error.alertDescription === 22);
        expect(isOverflow).toBe(true);
        expect((error as Error).message).toMatch(/ENCRYPTED_LENGTH_TOO_LONG|exceeds the 16704|record header declares/);
        const alert = transport.written[transport.written.length - 1];
        if (alert === undefined) {
            throw new Error("no alert record written");
        }
        expect(alert[0]).toBe(21);
        const alertPlaintext = session.protection.openClient(0n, 21, alert.subarray(5));
        expect(Array.from(alertPlaintext)).toEqual([2, 22]);
        expect(connection.state.state).toBe("closed");
    });

    it("read() sends record_overflow (22) for plaintext over 2^14 after opening", async () => {
        // A record that frames within the ciphertext limit but decrypts to
        // plaintext beyond 2^14 (BoringSSL SSL_R_DATA_LENGTH_TOO_LONG →
        // record_overflow, ssl/tls_record.cc:203-208). A compliant server can
        // never send this, so the record is sealed with the node:crypto
        // oracle directly (which has no seal-side cap) — exactly what a
        // hostile peer would do.
        const { connection, transport } = makeOpenConnection();
        const key = KEYS.server.key;
        const fixedIv = KEYS.server.fixedIv;
        const oversized = new Uint8Array(16_385).fill(0x01);
        const explicit = new Uint8Array(8); // seq 0
        const aad = new Uint8Array(13);
        aad[8] = 23;
        aad[9] = 0x03;
        aad[10] = 0x03;
        aad[11] = (oversized.length >> 8) & 0xff;
        aad[12] = oversized.length & 0xff;
        const nonce = new Uint8Array(12);
        nonce.set(fixedIv, 0);
        nonce.set(explicit, 4);
        const cipher = createCipheriv("aes-128-gcm", key, Buffer.from(nonce));
        cipher.setAAD(Buffer.from(aad));
        const sealed = new Uint8Array(concatBytes(explicit, new Uint8Array(Buffer.concat([cipher.update(Buffer.from(oversized)), cipher.final()])), new Uint8Array(cipher.getAuthTag())));
        transport.readQueue.push(frame(23, sealed));
        const error = await connection.read().catch((e: unknown) => e);
        expect(error).toBeInstanceOf(Tls12RecordOverflowError);
        expect((error as Tls12RecordOverflowError).cause?.message).toMatch(/DATA_LENGTH_TOO_LONG/);
    });

    it("read() sends protocol_version (70) for a protected record with a wrong version", async () => {
        // BoringSSL checks the record version ONCE KEYS ARE ACTIVE
        // (ssl/tls_record.cc:108-120): != 0x0303 →
        // SSL_R_WRONG_VERSION_NUMBER + protocol_version. The check fires
        // BEFORE decryption, so the version test uses the session's keys only
        // to build a realistic fragment.
        const { connection, transport, session } = makeOpenConnection();
        const sealed = frame(23, session.protection.sealServer(0n, 23, new TextEncoder().encode("x")));
        sealed[1] = 0x02; // version 0x0203
        transport.readQueue.push(sealed);
        const error = await connection.read().catch((e: unknown) => e);
        expect(error).toBeInstanceOf(Tls12ProtocolVersionError);
        expect((error as Tls12ProtocolVersionError).versionWire).toBe(0x0203);
        const alert = transport.written[transport.written.length - 1];
        if (alert === undefined) {
            throw new Error("no alert record written");
        }
        expect(alert[0]).toBe(21);
        const alertPlaintext = session.protection.openClient(0n, 21, alert.subarray(5));
        expect(Array.from(alertPlaintext)).toEqual([2, 70]);
    });

    it("read() sends protocol_version (70) for a protected record with version 0x0301 (strict branch)", async () => {
        // 0x0301 passes the MAJOR-byte null-cipher branch, so this pins the
        // STRICT exact-0x0303 form the application read loop must apply once
        // keys are active (ssl/tls_record.cc:117-125): a 0x0301 "TLS 1.0"
        // version on a protected record is protocol_version (70), never a
        // silent accept that would fail later as bad_record_mac.
        const { connection, transport, session } = makeOpenConnection();
        const sealed = frame(23, session.protection.sealServer(0n, 23, new TextEncoder().encode("x")));
        sealed[1] = 0x03;
        sealed[2] = 0x01; // version 0x0301
        transport.readQueue.push(sealed);
        const error = await connection.read().catch((e: unknown) => e);
        expect(error).toBeInstanceOf(Tls12ProtocolVersionError);
        expect((error as Tls12ProtocolVersionError).versionWire).toBe(0x0301);
        expect(connection.state.state).toBe("closed");
        const alert = transport.written[transport.written.length - 1];
        if (alert === undefined) {
            throw new Error("no alert record written");
        }
        expect(alert[0]).toBe(21);
        const alertPlaintext = session.protection.openClient(0n, 21, alert.subarray(5));
        expect(Array.from(alertPlaintext)).toEqual([2, 70]);
    });

    it("read() sends internal_error (80) and tears down at the exhausted read sequence", async () => {
        // RFC 5246 §6.1: the 64-bit read sequence MUST NOT wrap. BoringSSL's
        // record layer refuses the record BEFORE decryption with ERR_R_OVERFLOW
        // + SSL_AD_INTERNAL_ERROR (ssl/tls_record.cc:177-181) — a local limit,
        // not a bad_record_mac authentication failure. The record below is
        // genuinely sealed AT seq 2^64-1 (the protector accepts it), so the
        // guard — not the AEAD — must reject it.
        const { connection, transport, session } = makeOpenConnection();
        session.serverReadSeq = 0xffff_ffff_ffff_ffffn;
        transport.readQueue.push(frame(23, session.protection.sealServer(0xffff_ffff_ffff_ffffn, 23, new TextEncoder().encode("doomed"))));
        const error = await connection.read().catch((e: unknown) => e);
        expect(error).toBeInstanceOf(TlsError);
        expect((error as TlsError).message).toContain("ERR_R_OVERFLOW");
        expect(connection.state.state).toBe("closed");
        // The wire alert is fatal internal_error (80) as a protected record.
        const alert = transport.written[transport.written.length - 1];
        if (alert === undefined) {
            throw new Error("no alert record written");
        }
        expect(alert[0]).toBe(21);
        const alertPlaintext = session.protection.openClient(0n, 21, alert.subarray(5));
        expect(Array.from(alertPlaintext)).toEqual([2, 80]);
    });

    it("read() answers a post-handshake HelloRequest with fatal no_renegotiation (100) and tears down", async () => {
        // Renegotiation is not supported: BoringSSL answers a HelloRequest with
        // SSL3_AD_NO_RENEGOTIATION 100 (ssl_lib.cc:773-797). The 4-byte
        // protected handshake message below is exactly hello_request(0) with an
        // empty body.
        const { connection, transport, session } = makeOpenConnection();
        const helloRequest = new Uint8Array([0, 0, 0, 0]);
        transport.readQueue.push(frame(22, session.protection.sealServer(0n, 22, helloRequest)));
        const error = await connection.read().catch((e: unknown) => e);
        expect(error).toBeInstanceOf(TlsHandshakeError);
        expect((error as TlsHandshakeError).cause?.message).toContain("HelloRequest");
        expect(connection.state.state).toBe("closed");
        const alert = transport.written[transport.written.length - 1];
        if (alert === undefined) {
            throw new Error("no alert record written");
        }
        expect(alert[0]).toBe(21);
        const alertPlaintext = session.protection.openClient(0n, 21, alert.subarray(5));
        expect(Array.from(alertPlaintext)).toEqual([2, 100]);
    });

    it("write() refuses to seal at the top of the uint64 sequence range without an alert", async () => {
        // RFC 5246 §6.1 forbids wrapping; BoringSSL refuses to seal with
        // ERR_R_OVERFLOW and NO alert (ssl/tls_record.cc:300-304) — the
        // record is not sent and the connection fails locally.
        const { connection, transport, session } = makeOpenConnection();
        session.clientWriteSeq = 0xffff_ffff_ffff_ffffn;
        const error = await connection.write(new Uint8Array([1])).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(TlsError);
        expect((error as TlsError).message).toContain("ERR_R_OVERFLOW");
        expect(transport.written.length).toBe(0);
    });

    it("read() reassembles application data delivered in odd transport chunks", async () => {
        // Record boundaries vs transport boundaries: one record delivered in
        // three arbitrary chunks (5, 3, rest) — the framing layer buffers.
        const { connection, transport, session } = makeOpenConnection();
        const sealed = frame(23, session.protection.sealServer(0n, 23, new TextEncoder().encode("chunked delivery")));
        transport.readQueue.push(sealed.subarray(0, 5), sealed.subarray(5, 8), sealed.subarray(8));
        const data = await connection.read();
        expect(new TextDecoder().decode(data.payload)).toBe("chunked delivery");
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
            certificatePolicy: resolveCertificatePolicy({ certificateVerification: "none" }),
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
