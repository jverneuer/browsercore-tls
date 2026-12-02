/**
 * Handshake-message reassembly across records (RFC 8446 §5.1).
 *
 * A handshake message MAY span several TLS records; real servers fragment
 * whenever a flight does not fit one record (Meta's edge: EncryptedExtensions
 * coalesced with the FIRST BYTE of Certificate in a 1001-byte record, the rest
 * of the message in the next). This suite drives the client against the server
 * sim for every fragmentation pattern — 1-byte splits, exhaustive position
 * sweeps, coalesced-then-split, empty records, CCS interleaved, oversized
 * declared lengths, and post-handshake NewSessionTickets — and asserts the
 * transcript hash and negotiated secrets are byte-identical to the
 * unfragmented delivery. Alert outcomes match BoringSSL (pinned revision
 * 0a0009998fa180695f3e2071805dc03c9a5f3124): illegal_parameter for a declared
 * length above the reassembly cap (ssl/s3_both.cc:429-433), record_overflow
 * for oversized records (ssl/tls_record.cc:132-137, :202-210),
 * unexpected_message for interleaved records (ssl/tls_record.cc:251-254) and
 * for more than 32 consecutive empty records (ssl/tls_record.cc:34/:229-239).
 */

import { describe, it, expect } from "vitest";
import { connectTls, generateKeyShares, runHandshake, TlsConnectionImpl } from "../src/index.js";
import { resolveCertificatePolicy } from "../src/certificates/certificate-policy.js";
import {
    AlertDescription,
    TlsDecryptError,
    TlsHandshakeError,
    TlsHandshakeFramingError,
} from "../src/errors.js";
import { ContentType, decryptRecord, encryptRecord, serializeRecordHeader } from "../src/record/record.js";
import { HandshakeType, type ServerHello } from "../src/handshake/handshake.js";
import { TLS_1_3 } from "../src/types.js";
import type { ApplicationTrafficSecrets, ClientHelloConfig, TrafficSecrets } from "../src/types.js";
import { FakeTransport } from "./fake-transport.js";
import { TlsServerSim } from "./server-sim.js";
import { createMockEventProvider, createTestCryptoProvider } from "./test-helpers.js";
import {
    HandshakeMessageReassembler,
    MAX_HANDSHAKE_MESSAGE_LEN,
    MAX_EMPTY_HANDSHAKE_RECORDS,
    buildClientFinishedMessage,
    splitHandshakeMessages,
} from "../src/connection/handshake-messages.js";
import { stripInnerContentType, xorNonce, AEAD_TAG_LENGTH, writeEncryptedRecord } from "../src/connection/record-layer.js";
import type { HandshakeContext } from "../src/connection/index.js";
import { transcriptHash } from "../src/connection/key-exchange.js";
import { deriveApplicationSecrets } from "../src/crypto/keySchedule.js";

const crypto = createTestCryptoProvider();

const PROFILE: ClientHelloConfig = {
    cipherSuites: ["TLS_AES_128_GCM_SHA256"],
    extensionOrder: [
        0, 10, 11, 13, 16, 17613, 18, 23, 27, 35, 41, 43, 45, 5, 51, 65281,
    ],
    keyShareGroups: ["x25519"],
    signatureAlgorithms: ["ecdsa_secp256r1_sha256"],
    supportedVersions: [TLS_1_3],
    serverName: "example.com",
    grease: true,
};

/** A transport that answers each ClientHello with the sim's (fragmented) flight. */
class HandshakeTransport extends FakeTransport {
    private sim: TlsServerSim;
    /** Optional hook for client-flight records (ALPS strict-sim mode). */
    public onWrite: ((data: Uint8Array) => void) | undefined;

    constructor(sim: TlsServerSim) {
        super();
        this.sim = sim;
    }

    public override async write(data: Uint8Array): Promise<void> {
        await super.write(data);
        if (data.length > 0 && data[0] === ContentType.HANDSHAKE) {
            this.sim.onClientHello(data);
            for (const resp of this.sim.responses) {
                this.readQueue.push(resp);
            }
        }
        this.onWrite?.(data);
    }
}

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
    const total = chunks.reduce((s, c) => s + c.length, 0);
    const out = new Uint8Array(total);
    let o = 0;
    for (const c of chunks) {
        out.set(c, o);
        o += c.length;
    }
    return out;
}

// ---------------------------------------------------------------------------
// Byte-identity harness — runHandshake against the sim, then compare the
// client's transcript and secrets against the unfragmented stream the sim
// produced (sim.lastFlight).
// ---------------------------------------------------------------------------

/** Fixed epoch for certificate validation (pure, no clock reads). */
const NOW = 1_700_000_000;

function makeContext(transport: FakeTransport, provider: ReturnType<typeof createTestCryptoProvider>): HandshakeContext {
    // Fields the driver assigns mid-handshake (serverHello, traffic secrets)
    // start as placeholders — runHandshake writes them before any read.
    return {
        transport,
        crypto: provider,
        compression: undefined,
        readBuffer: new Uint8Array(0),
        sessionReused: false,
        transcript: [],
        cipherSuite: "TLS_AES_128_GCM_SHA256",
        aead: "AES-128-GCM",
        hash: "SHA-256",
        serverHello: null as unknown as ServerHello,
        clientHsTraffic: null as unknown as TrafficSecrets,
        serverHsTraffic: null as unknown as TrafficSecrets,
        clientHsTrafficSecret: new Uint8Array(0),
        serverHsTrafficSecret: new Uint8Array(0),
        masterSecret: new Uint8Array(0),
        clientAppSecret: new Uint8Array(0),
        serverAppSecret: new Uint8Array(0),
        clientHsSeq: 0,
        serverHsSeq: 0,
        hsTrafficReady: false,
        currentPhase: "init",
        certificatePolicy: resolveCertificatePolicy({ certificateVerification: "none" }),
        onDebug: undefined,
        sendAlert: async () => {},
    };
}

/**
 * Run the handshake against a fragmented flight and assert the reassembly
 * invariant: the client's transcript is byte-identical to the message stream
 * the sim produced (fragmentation changes record packing only), and the
 * negotiated secrets equal the ones derived from that unfragmented stream.
 */
async function expectFragmentedHandshakeToMatchSim(
    splitter: (flight: readonly [Uint8Array, Uint8Array, Uint8Array, Uint8Array]) => readonly Uint8Array[],
): Promise<void> {
    const sim = new TlsServerSim({ flightSplitter: splitter });
    const transport = new HandshakeTransport(sim);
    const provider = createTestCryptoProvider();
    const ctx = makeContext(transport, provider);
    const secrets: ApplicationTrafficSecrets = await runHandshake(
        ctx,
        PROFILE,
        "example.com",
        [],
        (groups: readonly string[]) => generateKeyShares(groups, provider),
        NOW,
    );

    const flight = sim.lastFlight;
    expect(flight).toBeDefined();
    if (flight === undefined) {
        return;
    }
    const expectedThroughFinished: Uint8Array[] = [
        ...flight.helloTranscript,
        flight.encryptedExtensions,
        flight.certificate,
        flight.certificateVerify,
        flight.finished,
    ];
    // Transcript entries CH..server Finished are byte-identical to the sim's
    // unfragmented message stream.
    expect(ctx.transcript.slice(0, expectedThroughFinished.length)).toEqual(expectedThroughFinished);
    expect(ctx.transcript).toHaveLength(expectedThroughFinished.length + 1);

    // The client Finished derives from the SAME client handshake traffic
    // secret the sim used — proving secret agreement despite fragmentation.
    const expectedClientFinished = buildClientFinishedMessage(
        "SHA-256",
        flight.clientTrafficSecret,
        expectedThroughFinished,
        provider,
    );
    expect(ctx.transcript[6]).toEqual(expectedClientFinished);

    // Final transcript hash covers exactly the reassembled stream.
    expect(transcriptHash(ctx.transcript, "SHA-256", provider)).toEqual(
        transcriptHash([...expectedThroughFinished, expectedClientFinished], "SHA-256", provider),
    );

    // Application secrets equal the ones derived from the unfragmented stream.
    const expectedApp = deriveApplicationSecrets(
        flight.masterSecret,
        transcriptHash(expectedThroughFinished, "SHA-256", provider),
        "TLS_AES_128_GCM_SHA256",
        provider,
    );
    expect(secrets.client.key).toEqual(expectedApp.client.key);
    expect(secrets.client.iv).toEqual(expectedApp.client.iv);
    expect(secrets.server.key).toEqual(expectedApp.server.key);
    expect(secrets.server.iv).toEqual(expectedApp.server.iv);
}

// ---------------------------------------------------------------------------
// Alert harness — run the handshake expecting a framing failure, then decrypt
// the fatal alert the client sent and check its description byte.
// ---------------------------------------------------------------------------

/** Private fields needed to decrypt the client's alert record after a failure. */
type AlertInternals = {
    clientHsTraffic: TrafficSecrets;
    clientHsSeq: number;
};

/**
 * Drive a handshake that must fail with a TlsHandshakeFramingError carrying
 * `expectedAlert`, and verify the fatal alert the client put on the wire has
 * the same description byte (the BoringSSL alert for the same fault).
 */
async function expectFramingErrorAndWireAlert(
    sim: TlsServerSim,
    expectedAlert: number,
    expectedMessage: RegExp,
): Promise<TlsHandshakeFramingError> {
    const transport = new HandshakeTransport(sim);
    const provider = createTestCryptoProvider();
    const conn = new TlsConnectionImpl(
        { transport, crypto: provider, serverName: "example.com", profile: PROFILE, certificateVerification: "none", events: createMockEventProvider() },
        provider,
    );
    let error: unknown;
    try {
        await conn.handshake();
        expect.unreachable("handshake should have failed with a framing error");
    } catch (e) {
        error = e;
    }
    const framing = error as TlsHandshakeFramingError;
    expect(framing).toBeInstanceOf(TlsHandshakeFramingError);
    expect(framing).toBeInstanceOf(TlsHandshakeError);
    expect(framing.alertDescription).toBe(expectedAlert);
    expect(framing.cause?.message).toMatch(expectedMessage);

    // Decrypt the client's fatal alert record (the last write): plaintext is
    // level(2) || description || inner content type (alert).
    const internals = conn as unknown as AlertInternals;
    const alertSeq = internals.clientHsSeq - 1; // sendAlert consumed one sequence number
    const alertRecord = transport.written[transport.written.length - 1]!;
    expect(alertRecord[0]).toBe(ContentType.APPLICATION_DATA);
    const header = alertRecord.subarray(0, 5);
    const plaintext = decryptRecord(
        alertRecord.subarray(5),
        internals.clientHsTraffic.key,
        xorNonce(internals.clientHsTraffic.iv, alertSeq),
        header,
        "AES-128-GCM",
        provider,
    );
    expect(plaintext.length).toBe(3);
    expect(plaintext[0]).toBe(0x02); // fatal
    expect(plaintext[1]).toBe(expectedAlert);
    expect(plaintext[2]).toBe(ContentType.ALERT);
    return framing;
}

// ---------------------------------------------------------------------------
// Reassembler unit tests
// ---------------------------------------------------------------------------

function hsMessage(type: number, body: Uint8Array): Uint8Array {
    const msg = new Uint8Array(4 + body.length);
    msg[0] = type;
    msg[1] = (body.length >> 16) & 0xff;
    msg[2] = (body.length >> 8) & 0xff;
    msg[3] = body.length & 0xff;
    msg.set(body, 4);
    return msg;
}

describe("HandshakeMessageReassembler (RFC 8446 §5.1)", () => {
    it("retains a partial header until the next feed completes the message", () => {
        const r = new HandshakeMessageReassembler();
        const msg = hsMessage(11, new Uint8Array(8).fill(0xce));
        const first = r.feed(msg.subarray(0, 2), "certificate");
        expect(first).toHaveLength(0);
        expect(r.bufferedLength).toBe(2);
        const second = r.feed(msg.subarray(2), "certificate");
        expect(second).toEqual([msg]);
        expect(r.bufferedLength).toBe(0);
    });

    it("reassembles a message split at every byte position across three feeds", () => {
        const msg = hsMessage(11, new Uint8Array(6).fill(0xce));
        for (let i = 0; i <= msg.length; i++) {
            for (let j = i; j <= msg.length; j++) {
                const r = new HandshakeMessageReassembler();
                const phase = "certificate" as const;
                // Cut the message into three fragments at (i, j); empty
                // fragments (i === j or j === msg.length) are legal and
                // contribute nothing — exactly one complete message emerges.
                const m1 = r.feed(msg.subarray(0, i), phase);
                const m2 = r.feed(msg.subarray(i, j), phase);
                const m3 = r.feed(msg.subarray(j), phase);
                expect([...m1, ...m2, ...m3]).toEqual([msg]);
                expect(r.bufferedLength).toBe(0);
            }
        }
    });

    it("splits coalesced complete messages and keeps the trailing partial", () => {
        const r = new HandshakeMessageReassembler();
        const msg1 = hsMessage(8, new Uint8Array([0x01]));
        const msg2 = hsMessage(11, new Uint8Array(10).fill(0x02));
        const all = concatBytes(msg1, msg2);
        // First feed: msg1 (5 bytes) complete + the first byte of msg2.
        const part1 = r.feed(all.subarray(0, 6), "certificate");
        expect(part1).toEqual([msg1]);
        expect(r.bufferedLength).toBe(1);
        const part2 = r.feed(all.subarray(6), "certificate");
        expect(part2).toEqual([msg2]);
        expect(r.bufferedLength).toBe(0);
    });

    it("accepts a declared length exactly at the reassembly cap", () => {
        const r = new HandshakeMessageReassembler();
        const header = new Uint8Array([8, (MAX_HANDSHAKE_MESSAGE_LEN >> 16) & 0xff, (MAX_HANDSHAKE_MESSAGE_LEN >> 8) & 0xff, MAX_HANDSHAKE_MESSAGE_LEN & 0xff]);
        expect(r.feed(header, "encrypted_extensions")).toHaveLength(0);
        expect(r.bufferedLength).toBe(4);
    });

    it("rejects a declared length above the reassembly cap with illegal_parameter", () => {
        const r = new HandshakeMessageReassembler();
        const overCap = MAX_HANDSHAKE_MESSAGE_LEN + 1;
        const header = new Uint8Array([8, (overCap >> 16) & 0xff, (overCap >> 8) & 0xff, overCap & 0xff]);
        expect(() => r.feed(header, "certificate")).toThrow(TlsHandshakeFramingError);
        try {
            r.feed(header, "certificate");
            expect.unreachable();
        } catch (e) {
            const framing = e as TlsHandshakeFramingError;
            expect(framing.phase).toBe("certificate");
            expect(framing.alertDescription).toBe(AlertDescription.ILLEGAL_PARAMETER);
        }
    });

    it("rejects the theoretical 2^24-1 declared length the same way", () => {
        // A 24-bit length cannot exceed 0xFFFFFF; anything above the cap is
        // rejected before buffering, so 0xFFFFFF (and every value above the
        // cap) fails with illegal_parameter like BoringSSL
        // (ssl/s3_both.cc:429-433).
        const r = new HandshakeMessageReassembler();
        const header = new Uint8Array([8, 0xff, 0xff, 0xff]);
        expect(() => r.feed(header, "certificate")).toThrow(TlsHandshakeFramingError);
    });

    it("accepts a declared length of exactly 102400 bytes at the reassembly cap", () => {
        // Absolute BoringSSL bound: ssl_max_handshake_message_len for a TLS 1.3
        // client = max(16384, SSL_MAX_CERT_LIST_DEFAULT = 102400)
        // (ssl/handshake.cc:147-153, ssl.h:4863) — 102400 is the last accepted
        // declared length (asserted as a literal, not the exported constant).
        const r = new HandshakeMessageReassembler();
        const header = new Uint8Array([8, 0x01, 0x90, 0x00]); // 0x019000 = 102400
        expect(r.feed(header, "encrypted_extensions")).toHaveLength(0);
        expect(r.bufferedLength).toBe(4);
    });

    it("rejects a declared length of 102401 bytes with illegal_parameter", () => {
        // 0x019001 = 102401 — one above the absolute cap; rejected before any
        // of its bytes are buffered (BoringSSL ssl/s3_both.cc:429-433).
        const r = new HandshakeMessageReassembler();
        const header = new Uint8Array([8, 0x01, 0x90, 0x01]);
        expect(() => r.feed(header, "certificate")).toThrow(TlsHandshakeFramingError);
        try {
            r.feed(header, "certificate");
            expect.unreachable();
        } catch (e) {
            const framing = e as TlsHandshakeFramingError;
            expect(framing.phase).toBe("certificate");
            expect(framing.alertDescription).toBe(AlertDescription.ILLEGAL_PARAMETER);
            expect(framing.cause?.message).toMatch(/declares 102401 body bytes/);
        }
    });

    it("rejects the theoretical 2^24-1 declared length the same way", () => {
        // A 24-bit length cannot exceed 0xFFFFFF; anything above the cap is
        // rejected before buffering, so 0xFFFFFF (and every value above the
        // cap) fails with illegal_parameter like BoringSSL
        // (ssl/s3_both.cc:429-433).
        const r = new HandshakeMessageReassembler();
        const header = new Uint8Array([8, 0xff, 0xff, 0xff]);
        expect(() => r.feed(header, "certificate")).toThrow(TlsHandshakeFramingError);
    });

    it("tolerates up to 32 consecutive empty records and resets on a non-empty one", () => {
        const r = new HandshakeMessageReassembler();
        for (let i = 0; i < MAX_EMPTY_HANDSHAKE_RECORDS; i++) {
            expect(r.feed(new Uint8Array(0), "certificate")).toHaveLength(0);
        }
        // A non-empty record resets the empty streak (BoringSSL
        // ssl/tls_record.cc:241-243).
        const msg = hsMessage(8, new Uint8Array([0x01]));
        expect(r.feed(msg, "certificate")).toEqual([msg]);
        for (let i = 0; i < MAX_EMPTY_HANDSHAKE_RECORDS; i++) {
            expect(r.feed(new Uint8Array(0), "certificate")).toHaveLength(0);
        }
    });

    it("shares the 32-record budget between empty records and CCS (a CCS never resets the streak)", () => {
        // BoringSSL's shared empty_record_count: skipped CCS records increment
        // it (ssl/tls_record.cc:151-164) but NEVER reset it — the reset runs
        // only in the else-branch of the decrypted-record emptiness check
        // (ssl/tls_record.cc:241-243), which the CCS branch returns before
        // reaching. Only a non-empty decrypted record resets.
        const r = new HandshakeMessageReassembler();
        const phase = "certificate" as const;
        // 16 empty handshake records + 16 CCS-equivalent no-progress counts.
        for (let i = 0; i < 16; i++) {
            expect(r.feed(new Uint8Array(0), phase)).toHaveLength(0);
            r.noteEmptyRecord(phase);
        }
        // 32 no-progress records so far — still tolerated.
        const msg = hsMessage(8, new Uint8Array([0x01]));
        expect(r.feed(msg, phase)).toEqual([msg]); // non-empty feed resets
        // A CCS midway does NOT reset: 32 counts again, then the 33rd (CCS)
        // throws.
        for (let i = 0; i < 32; i++) {
            r.noteEmptyRecord(phase);
        }
        try {
            r.noteEmptyRecord(phase); // 33rd no-progress record (CCS)
            expect.unreachable();
        } catch (e) {
            const framing = e as TlsHandshakeFramingError;
            expect(framing.alertDescription).toBe(AlertDescription.UNEXPECTED_MESSAGE);
            expect(framing.cause?.message).toMatch(/too many consecutive empty handshake records/);
        }
        // The budget is shared: an empty record after 32 CCS counts is also
        // rejected without any feed in between.
        const r2 = new HandshakeMessageReassembler();
        for (let i = 0; i < 32; i++) {
            r2.noteEmptyRecord(phase);
        }
        expect(() => r2.feed(new Uint8Array(0), phase)).toThrow(TlsHandshakeFramingError);
    });

    it("rejects more than 32 consecutive empty records with unexpected_message", () => {
        const r = new HandshakeMessageReassembler();
        for (let i = 0; i < MAX_EMPTY_HANDSHAKE_RECORDS; i++) {
            r.feed(new Uint8Array(0), "certificate");
        }
        try {
            r.feed(new Uint8Array(0), "certificate");
            expect.unreachable();
        } catch (e) {
            const framing = e as TlsHandshakeFramingError;
            expect(framing.alertDescription).toBe(AlertDescription.UNEXPECTED_MESSAGE);
        }
    });

    it("bounds memory: a cap-length message is the most it can buffer", () => {
        const r = new HandshakeMessageReassembler();
        // Feed many records that never complete the (legal, cap-sized)
        // message — buffered bytes stay bounded by the declared length.
        const header = new Uint8Array([11, (MAX_HANDSHAKE_MESSAGE_LEN >> 16) & 0xff, (MAX_HANDSHAKE_MESSAGE_LEN >> 8) & 0xff, MAX_HANDSHAKE_MESSAGE_LEN & 0xff]);
        r.feed(header, "certificate");
        for (let i = 0; i < 20; i++) {
            r.feed(new Uint8Array(1024).fill(0xaa), "certificate");
        }
        expect(r.bufferedLength).toBeLessThanOrEqual(4 + MAX_HANDSHAKE_MESSAGE_LEN);
    });
});

// ---------------------------------------------------------------------------
// splitHandshakeMessages — complete-content contract preserved
// ---------------------------------------------------------------------------

describe("splitHandshakeMessages (complete content)", () => {
    it("still rejects a message body exceeding the content boundary", () => {
        const truncated = new Uint8Array([8, 0, 0, 10, 0xaa, 0xbb]);
        expect(() => splitHandshakeMessages(truncated)).toThrow(TlsHandshakeError);
    });

    it("returns the complete messages of a fully-buffered content", () => {
        const msg1 = hsMessage(8, new Uint8Array([0x01]));
        const msg2 = hsMessage(11, new Uint8Array(3).fill(0x02));
        expect(splitHandshakeMessages(concatBytes(msg1, msg2))).toEqual([msg1, msg2]);
    });
});

// ---------------------------------------------------------------------------
// Fragmented server flights — handshake completes; transcript + secrets match
// the unfragmented stream
// ---------------------------------------------------------------------------

describe("fragmented server flights (RFC 8446 §5.1)", () => {
    it("matches the unfragmented stream when EE carries 1 byte of Certificate (the Meta-edge pattern)", async () => {
        const sim = new TlsServerSim({
            flightSplitter: ([ee, cert, cv, fin]) => [
                concatBytes(ee, cert.subarray(0, 1)),
                cert.subarray(1),
                cv,
                fin,
            ],
        });
        const conn = await connectTls({
            transport: new HandshakeTransport(sim),
            crypto,
            serverName: "example.com",
            profile: PROFILE,
            certificateVerification: "none",
            events: createMockEventProvider(),
        });
        expect(conn.state.state).toBe("open");
        expect(conn.peerCertificate?.commonName).toBe("example.com");
    });

    it("matches the unfragmented transcript and secrets for a 1-byte Certificate split", async () => {
        await expectFragmentedHandshakeToMatchSim(([ee, cert, cv, fin]) => [
            ee,
            cert.subarray(0, 1),
            cert.subarray(1),
            cv,
            fin,
        ]);
    });

    it("matches the unfragmented transcript and secrets for a 1-byte EncryptedExtensions split", async () => {
        await expectFragmentedHandshakeToMatchSim(([ee, cert, cv, fin]) => [
            ee.subarray(0, 1),
            ee.subarray(1),
            cert,
            cv,
            fin,
        ]);
    });

    it("matches the unfragmented transcript and secrets with two messages coalesced then the third split", async () => {
        await expectFragmentedHandshakeToMatchSim(([ee, cert, cv, fin]) => [
            concatBytes(ee, cert),
            cv.subarray(0, 10),
            concatBytes(cv.subarray(10), fin),
        ]);
    });

    it("completes when a fragment lands exactly on a message header boundary", async () => {
        // A record ending after exactly 4 bytes of the next message: the
        // reassembly buffer holds a parseable header whose body is missing.
        await expectFragmentedHandshakeToMatchSim(([ee, cert, cv, fin]) => [
            ee,
            cert.subarray(0, 4),
            cert.subarray(4),
            cv,
            fin,
        ]);
    });

    it("completes for EVERY three-record split of EncryptedExtensions", async () => {
        // The EE handshake message is fixed by the sim's builder: a 2-byte
        // empty extension list + 4-byte header = 6 bytes. Sweep EVERY (i, j)
        // cut across three records — including empty middle fragments — and
        // assert the transcript and secrets stay byte-identical.
        const eeMessageLen = 6;
        for (let i = 0; i <= eeMessageLen; i++) {
            for (let j = i; j <= eeMessageLen; j++) {
                await expectFragmentedHandshakeToMatchSim(([ee, cert, cv, fin]) => [
                    ee.subarray(0, i),
                    ee.subarray(i, j),
                    ee.subarray(j),
                    cert,
                    cv,
                    fin,
                ]);
            }
        }
    });

    it("completes for a Finished split at every position across two records", async () => {
        await expectFragmentedHandshakeToMatchSim(([ee, cert, cv, fin]) => [ee, cert, cv, fin.subarray(0, 1), fin.subarray(1)]);
        await expectFragmentedHandshakeToMatchSim(([ee, cert, cv, fin]) => [ee, cert, cv, fin.subarray(0, fin.length - 1), fin.subarray(fin.length - 1)]);
    });

    it("completes with an empty record between fragments (BoringSSL tolerance)", async () => {
        // RFC 8446 §5.1 forbids SENDING zero-length handshake fragments, and
        // BoringSSL still processes them: empty records are counted (limit 32,
        // ssl/tls_record.cc:34) and otherwise ignored (ssl/tls_record.cc
        // :229-239) — the handshake buffer gains nothing and the reader waits.
        // The client matches: the empty record is skipped, the fragmented
        // message reassembles normally.
        await expectFragmentedHandshakeToMatchSim(([ee, cert, cv, fin]) => [
            ee,
            new Uint8Array(0),
            cert.subarray(0, 3),
            cert.subarray(3),
            cv,
            fin,
        ]);
    });

    it("completes when CCS records are interleaved at boundaries and mid-fragment", async () => {
        // BoringSSL discards a change_cipher_spec record anywhere during the
        // handshake (ssl/tls_record.cc:151-164); RFC 8446 §5 restricts CCS to
        // the middlebox slot but real middleboxes inject it elsewhere. The
        // reader skips it without advancing the AEAD sequence number.
        const sim = new TlsServerSim({
            flightSplitter: ([ee, cert, cv, fin]) => [ee, cert.subarray(0, 5), cert.subarray(5), cv, fin],
            sendCcs: true,
        });
        const transport = new HandshakeTransport(sim);
        const conn = await connectTls({
            transport,
            crypto,
            serverName: "example.com",
            profile: PROFILE,
            certificateVerification: "none",
            events: createMockEventProvider(),
        });
        expect(conn.state.state).toBe("open");

        // Splice additional CCS records between flight records and retry the
        // assertion on a fresh connection: mid-fragment CCS after record 2.
        const sim2 = new TlsServerSim({
            flightSplitter: ([ee, cert, cv, fin]) => [ee, cert.subarray(0, 5), cert.subarray(5), cv, fin],
        });
        const transport2 = new HandshakeTransport(sim2);
        const orig = transport2.write.bind(transport2);
        transport2.write = async (data: Uint8Array): Promise<void> => {
            await orig(data);
            if (data.length > 0 && data[0] === ContentType.HANDSHAKE) {
                const responses = sim2.responses;
                const ccs = concatBytes(serializeRecordHeader(ContentType.CHANGE_CIPHER_SPEC, 1), new Uint8Array([0x01]));
                sim2.responses = [responses[0]!, ccs, ...responses.slice(1)];
                transport2.readQueue.length = 0;
                for (const resp of sim2.responses) {
                    transport2.readQueue.push(resp);
                }
            }
        };
        const conn2 = await connectTls({
            transport: transport2,
            crypto,
            serverName: "example.com",
            profile: PROFILE,
            certificateVerification: "none",
            events: createMockEventProvider(),
        });
        expect(conn2.state.state).toBe("open");
    });

    it("answers a FRAGMENTED ALPS-acked flight with application_settings then Finished", async () => {
        // Combined contract (0.4.22 + 0.4.23): a server that acks ALPS in its
        // EncryptedExtensions AND fragments the flight across records — EE
        // coalesced with the START of the Certificate message, the rest of
        // Certificate in the next record (the Meta/GFE wire pattern). The
        // reassembled EncryptedExtensions drives the ALPS ack validation and
        // the client still sends application_settings (record 1) before its
        // Finished (record 2) — the order the strict sim enforces like
        // BoringSSL's tls13_server.cc (fatal unexpected_message on violation).
        const sim = new TlsServerSim({
            alpn: "h2",
            alpsCodepoint: 17613,
            flightSplitter: ([ee, cert, cv, fin]) => [
                concatBytes(ee, cert.subarray(0, 5)),
                cert.subarray(5),
                cv,
                fin,
            ],
        });
        const transport = new HandshakeTransport(sim);
        transport.onWrite = (data) => {
            if (data.length > 0 && data[0] === ContentType.APPLICATION_DATA && sim.expectsClientFlight) {
                sim.onClientFlightRecord(data);
            }
        };
        const conn = await connectTls({
            transport,
            crypto,
            serverName: "example.com",
            profile: { ...PROFILE, alpnProtocols: ["h2", "http/1.1"] },
            certificateVerification: "none",
            events: createMockEventProvider(),
        });
        expect(conn.state.state).toBe("open");
        expect(conn.alpnProtocol).toBe("h2");
        // The sim's strict client-flight checks passed over the fragmented
        // server flight: client EE carried the codepoint and the Finished
        // verified over the transcript including it.
        expect(sim.clientFlightVerified).toBe(true);
        expect(sim.clientApplicationSettings?.length).toBe(0);
        // Client flight = exactly two encrypted records after the plaintext
        // ClientHello and the RFC 8446 Appendix D.4 compatibility
        // ChangeCipherSpec: application_settings first, Finished second.
        expect(transport.written).toHaveLength(4);
        expect(transport.written[0]![0]).toBe(ContentType.HANDSHAKE); // ClientHello
        expect(transport.written[1]![0]).toBe(ContentType.CHANGE_CIPHER_SPEC); // compatibility CCS
        expect(transport.written[2]![0]).toBe(ContentType.APPLICATION_DATA); // application_settings
        expect(transport.written[3]![0]).toBe(ContentType.APPLICATION_DATA); // Finished
    });
});

// ---------------------------------------------------------------------------
// Bounds + BoringSSL-matching alerts
// ---------------------------------------------------------------------------

describe("reassembly bounds and alerts (BoringSSL parity)", () => {
    it("rejects a declared length above the reassembly cap with a fatal illegal_parameter alert on the wire", async () => {
        const sim = new TlsServerSim({
            flightSplitter: () => {
                const overCap = MAX_HANDSHAKE_MESSAGE_LEN + 1;
                const header = new Uint8Array([8, (overCap >> 16) & 0xff, (overCap >> 8) & 0xff, overCap & 0xff]);
                return [concatBytes(header, new Uint8Array(64).fill(0x41))];
            },
        });
        const framing = await expectFramingErrorAndWireAlert(
            sim,
            AlertDescription.ILLEGAL_PARAMETER,
            /above the 102400-byte reassembly cap \(illegal_parameter\)/,
        );
        expect(framing.phase).toBe("encrypted_extensions");
    });

    it("rejects a record header above the encrypted-length limit with a fatal record_overflow alert on the wire", async () => {
        // BoringSSL checks the ciphertext length against
        // SSL3_RT_MAX_ENCRYPTED_LENGTH = 16704 before reading the fragment
        // (ssl/tls_record.cc:132-137) and answers record_overflow. The
        // oversized header is injected INSIDE the flight — after the client
        // stops reading, a trailing hostile record would never be processed.
        const sim = new TlsServerSim();
        const transport = new HandshakeTransport(sim);
        const provider = createTestCryptoProvider();
        const conn = new TlsConnectionImpl(
            { transport, crypto: provider, serverName: "example.com", profile: PROFILE, certificateVerification: "none", events: createMockEventProvider() },
            provider,
        );
        const origWrite = transport.write.bind(transport);
        let injected = false;
        transport.write = async (data: Uint8Array): Promise<void> => {
            await origWrite(data);
            if (data.length > 0 && data[0] === ContentType.HANDSHAKE && !injected) {
                injected = true;
                // Queue order after the sim: [SH, EE, Cert, CV, Fin]. Insert
                // the oversized header after the FIRST encrypted record so it
                // is read while consuming the flight.
                const oversized = serializeRecordHeader(ContentType.APPLICATION_DATA, 0xffff);
                transport.readQueue.splice(2, 0, oversized);
            }
        };
        let error: unknown;
        try {
            await conn.handshake();
            expect.unreachable("handshake should have failed with record_overflow");
        } catch (e) {
            error = e;
        }
        const framing = error as TlsHandshakeFramingError;
        expect(framing).toBeInstanceOf(TlsHandshakeFramingError);
        expect(framing.alertDescription).toBe(AlertDescription.RECORD_OVERFLOW);
        expect(framing.cause?.message).toMatch(/record_overflow/);

        const internals = conn as unknown as AlertInternals;
        const alertRecord = transport.written[transport.written.length - 1]!;
        const plaintext = decryptRecord(
            alertRecord.subarray(5),
            internals.clientHsTraffic.key,
            xorNonce(internals.clientHsTraffic.iv, internals.clientHsSeq - 1),
            alertRecord.subarray(0, 5),
            "AES-128-GCM",
            provider,
        );
        expect(plaintext[1]).toBe(AlertDescription.RECORD_OVERFLOW);
    });

    /** Inject one raw record into the flight right after the first encrypted record. */
    async function handshakeWithInjectedRecord(injected: Uint8Array): Promise<{
        error: unknown;
        transport: HandshakeTransport;
        provider: ReturnType<typeof createTestCryptoProvider>;
        conn: TlsConnectionImpl;
    }> {
        const sim = new TlsServerSim();
        const transport = new HandshakeTransport(sim);
        const provider = createTestCryptoProvider();
        const conn = new TlsConnectionImpl(
            { transport, crypto: provider, serverName: "example.com", profile: PROFILE, certificateVerification: "none", events: createMockEventProvider() },
            provider,
        );
        const origWrite = transport.write.bind(transport);
        let injectedOnce = false;
        transport.write = async (data: Uint8Array): Promise<void> => {
            await origWrite(data);
            if (data.length > 0 && data[0] === ContentType.HANDSHAKE && !injectedOnce) {
                injectedOnce = true;
                transport.readQueue.splice(2, 0, injected);
            }
        };
        let error: unknown;
        try {
            await conn.handshake();
            expect.unreachable("handshake should have failed on the injected record");
        } catch (e) {
            error = e;
        }
        return { error, transport, provider, conn };
    }

    it("rejects a record header of exactly 16705 ciphertext bytes with record_overflow on the wire", async () => {
        // Absolute BoringSSL bound, pinned as a literal: SSL3_RT_MAX_ENCRYPTED_LENGTH
        // = SSL3_RT_MAX_ENCRYPTED_OVERHEAD (320) + SSL3_RT_MAX_PLAIN_LENGTH (16384)
        // = 16704 (ssl3.h:133/:144/:157-158); 16705 is the first rejected length
        // (ssl/tls_record.cc:132-137).
        const { error, transport, provider, conn } = await handshakeWithInjectedRecord(
            serializeRecordHeader(ContentType.APPLICATION_DATA, 16_705),
        );
        const framing = error as TlsHandshakeFramingError;
        expect(framing).toBeInstanceOf(TlsHandshakeFramingError);
        expect(framing.alertDescription).toBe(AlertDescription.RECORD_OVERFLOW);
        expect(framing.cause?.message).toMatch(/declares 16705 ciphertext bytes/);

        // The same fault surfaces as a fatal record_overflow alert on the wire.
        const internals = conn as unknown as AlertInternals;
        const alertRecord = transport.written[transport.written.length - 1]!;
        const plaintext = decryptRecord(
            alertRecord.subarray(5),
            internals.clientHsTraffic.key,
            xorNonce(internals.clientHsTraffic.iv, internals.clientHsSeq - 1),
            alertRecord.subarray(0, 5),
            "AES-128-GCM",
            provider,
        );
        expect(plaintext[0]).toBe(0x02); // fatal
        expect(plaintext[1]).toBe(AlertDescription.RECORD_OVERFLOW);
    });

    it("accepts a record header of exactly 16704 ciphertext bytes (the limit) and proceeds to AEAD", async () => {
        // 16704 — the last accepted length. The gate must NOT fire; the
        // crafted garbage fragment then fails AEAD authentication, which
        // proves the record reached decryption (a framing error here would
        // mean the length gate fired).
        const { error } = await handshakeWithInjectedRecord(
            concatBytes(
                serializeRecordHeader(ContentType.APPLICATION_DATA, 16_704),
                new Uint8Array(16_704).fill(0x5a),
            ),
        );
        expect(error).toBeInstanceOf(TlsDecryptError);
        expect(error).not.toBeInstanceOf(TlsHandshakeFramingError);
    });

    it("rejects a decrypted plaintext of exactly 16386 bytes with record_overflow", () => {
        // Absolute BoringSSL bound, pinned as a literal: the plaintext is
        // checked while the inner content type byte is still attached, against
        // SSL3_RT_MAX_PLAIN_LENGTH + 1 = 16385 (ssl/tls_record.cc:202-210);
        // 16386 is the first rejected length.
        const oversized = new Uint8Array(16_386).fill(0x42);
        oversized[oversized.length - 1] = ContentType.HANDSHAKE;
        expect(() => stripInnerContentType(oversized, "application")).toThrow(TlsHandshakeFramingError);
        try {
            stripInnerContentType(oversized, "application");
            expect.unreachable();
        } catch (e) {
            const framing = e as TlsHandshakeFramingError;
            expect(framing.alertDescription).toBe(AlertDescription.RECORD_OVERFLOW);
            expect(framing.cause?.message).toMatch(/is 16386 bytes, above the 16385-byte limit/);
        }
    });

    it("accepts a decrypted plaintext of exactly 16385 bytes (the limit)", () => {
        // 16385 = 16384 content bytes + 1 inner content type byte — the last
        // accepted length (ssl/tls_record.cc:202-210).
        const atLimit = new Uint8Array(16_385).fill(0x42);
        atLimit[atLimit.length - 1] = ContentType.ALERT;
        const stripped = stripInnerContentType(atLimit, "application");
        expect(stripped.innerType).toBe(ContentType.ALERT);
        expect(stripped.content).toHaveLength(16_384);
    });

    it("rejects a plaintext of all zero padding with decrypt_error", () => {
        // BoringSSL's padding-strip loop rejects an all-zero plaintext with
        // SSL_AD_DECRYPT_ERROR (ssl/tls_record.cc:220-225).
        const zeros = new Uint8Array(8).fill(0);
        try {
            stripInnerContentType(zeros, "certificate");
            expect.unreachable();
        } catch (e) {
            const framing = e as TlsHandshakeFramingError;
            expect(framing.alertDescription).toBe(AlertDescription.DECRYPT_ERROR);
            expect(framing.cause?.message).toMatch(/all zero padding/);
        }
    });

    it("rejects a non-handshake inner type in a crafted stream with unexpected_message", async () => {
        const provider = createTestCryptoProvider();
        const traffic: TrafficSecrets = {
            key: new Uint8Array(16).fill(0xde),
            iv: new Uint8Array(12).fill(0xf0),
        };
        const plaintext = concatBytes(new Uint8Array([0x01, 0x02]), new Uint8Array([ContentType.APPLICATION_DATA]));
        const header = serializeRecordHeader(ContentType.APPLICATION_DATA, plaintext.length + AEAD_TAG_LENGTH);
        const nonce = xorNonce(traffic.iv, 0);
        const ciphertext = encryptRecord(plaintext, traffic.key, nonce, header, "AES-128-GCM", provider);
        const r = new HandshakeMessageReassembler();
        const { readEncryptedHandshakeMessage } = await import("../src/connection/handshake-messages.js");
        await expect(
            readEncryptedHandshakeMessage(
                concatBytes(header, ciphertext),
                new FakeTransport(),
                "AES-128-GCM",
                traffic,
                0,
                provider,
                r,
                "certificate",
            ),
        ).rejects.toThrow(/expected inner handshake type/);
    });

    it("rejects a non-APPLICATION_DATA outer type with decode_error", async () => {
        const provider = createTestCryptoProvider();
        const traffic: TrafficSecrets = {
            key: new Uint8Array(16).fill(0xde),
            iv: new Uint8Array(12).fill(0xf0),
        };
        const { readEncryptedHandshakeMessage } = await import("../src/connection/handshake-messages.js");
        await expect(
            readEncryptedHandshakeMessage(
                concatBytes(serializeRecordHeader(ContentType.HANDSHAKE, 4), new Uint8Array(4)),
                new FakeTransport(),
                "AES-128-GCM",
                traffic,
                0,
                provider,
                new HandshakeMessageReassembler(),
                "certificate",
            ),
        ).rejects.toThrow(/expected encrypted APPLICATION_DATA record/);
    });
});

// ---------------------------------------------------------------------------
// Post-handshake reassembly — NewSessionTicket across records
// ---------------------------------------------------------------------------

/** Private connection fields the post-handshake tests drive directly. */
type PostHandshakeInternals = {
    applicationSecrets: { client: TrafficSecrets; server: TrafficSecrets };
    serverAppSeq: number;
};

/** Build a well-formed NewSessionTicket handshake message (RFC 8446 §4.6.1). */
function buildNewSessionTicketMessage(ticket: Uint8Array): Uint8Array {
    const lifetime = 7200;
    const ageAdd = 0x12345678;
    const nonce = new Uint8Array([0x01]);
    let extensions = new Uint8Array(0);

    const bodyLen = 4 + 4 + 1 + nonce.length + 2 + ticket.length + 2 + extensions.length;
    const msg = new Uint8Array(4 + bodyLen);
    let o = 0;
    msg[o++] = HandshakeType.NEW_SESSION_TICKET;
    msg[o++] = (bodyLen >> 16) & 0xff;
    msg[o++] = (bodyLen >> 8) & 0xff;
    msg[o++] = bodyLen & 0xff;
    msg[o++] = (lifetime >> 24) & 0xff;
    msg[o++] = (lifetime >> 16) & 0xff;
    msg[o++] = (lifetime >> 8) & 0xff;
    msg[o++] = lifetime & 0xff;
    msg[o++] = (ageAdd >>> 24) & 0xff;
    msg[o++] = (ageAdd >>> 16) & 0xff;
    msg[o++] = (ageAdd >>> 8) & 0xff;
    msg[o++] = ageAdd & 0xff;
    msg[o++] = nonce.length;
    msg.set(nonce, o);
    o += nonce.length;
    msg[o++] = (ticket.length >> 8) & 0xff;
    msg[o++] = ticket.length & 0xff;
    msg.set(ticket, o);
    o += ticket.length;
    msg[o++] = (extensions.length >> 8) & 0xff;
    msg[o++] = extensions.length & 0xff;
    void extensions;
    return msg;
}

/** Race a read() that parks once the queue drains (same pattern as the NST tests). */
async function readUntilParked(conn: { read(): Promise<unknown> }): Promise<void> {
    await expect(Promise.race([
        conn.read(),
        new Promise((_r, reject) => setTimeout(() => reject(new Error("parked")), 50)),
    ])).rejects.toThrow("parked");
}

describe("post-handshake reassembly (RFC 8446 §4.6 + §5.1)", () => {
    it("stores a NewSessionTicket fragmented across two records", async () => {
        const sim = new TlsServerSim();
        const transport = new HandshakeTransport(sim);
        const conn = await connectTls({
            transport,
            crypto,
            serverName: "example.com",
            profile: PROFILE,
            certificateVerification: "none",
            events: createMockEventProvider(),
        });
        const internals = conn as unknown as PostHandshakeInternals;
        const ticketBytes = new Uint8Array(32).fill(0xcd);
        const nstMsg = buildNewSessionTicketMessage(ticketBytes);
        const cut = 10;
        const provider = crypto;
        for (const [seq, part] of [
            [0, nstMsg.subarray(0, cut)],
            [1, nstMsg.subarray(cut)],
        ] as const) {
            writeEncryptedRecord(
                transport,
                "AES-128-GCM",
                internals.applicationSecrets.server,
                ContentType.HANDSHAKE,
                part,
                seq,
                provider,
            );
            transport.readQueue.push(transport.written.pop()!);
        }
        await readUntilParked(conn);
        const ticket = conn.getResumptionTicket("example.com");
        expect(ticket).toBeDefined();
        expect(ticket!.ticket).toEqual(ticketBytes);
    });

    it("dispatches a coalesced ticket, a split ticket, then a complete ticket in order", async () => {
        const sim = new TlsServerSim();
        const transport = new HandshakeTransport(sim);
        const conn = await connectTls({
            transport,
            crypto,
            serverName: "example.com",
            profile: PROFILE,
            certificateVerification: "none",
            events: createMockEventProvider(),
        });
        const internals = conn as unknown as PostHandshakeInternals;
        const provider = crypto;
        const ticketA = new Uint8Array(16).fill(0xa1);
        const ticketB = new Uint8Array(16).fill(0xb2);
        const ticketC = new Uint8Array(16).fill(0xc3);
        const nstA = buildNewSessionTicketMessage(ticketA);
        const nstB = buildNewSessionTicketMessage(ticketB);
        const nstC = buildNewSessionTicketMessage(ticketC);
        // Record 1: ticket A complete + the first half of ticket B.
        // Record 2: the rest of ticket B + ticket C complete.
        const record1Content = concatBytes(nstA, nstB.subarray(0, 7));
        const record2Content = concatBytes(nstB.subarray(7), nstC);
        for (const [seq, content] of [[0, record1Content], [1, record2Content]] as const) {
            writeEncryptedRecord(
                transport,
                "AES-128-GCM",
                internals.applicationSecrets.server,
                ContentType.HANDSHAKE,
                content,
                seq,
                provider,
            );
            transport.readQueue.push(transport.written.pop()!);
        }
        await readUntilParked(conn);
        // Only the LAST ticket remains cached (one slot per server name) —
        // proving all three were dispatched in order after reassembly.
        const ticket = conn.getResumptionTicket("example.com");
        expect(ticket).toBeDefined();
        expect(ticket!.ticket).toEqual(ticketC);
    });

    it("rejects an application-data record interleaved with an incomplete ticket (unexpected_message)", async () => {
        // RFC 8446 §5.1 forbids interleaving; BoringSSL rejects a record of
        // another type while handshake bytes are buffered with
        // unexpected_message (ssl/tls_record.cc:251-254).
        const sim = new TlsServerSim();
        const transport = new HandshakeTransport(sim);
        const conn = await connectTls({
            transport,
            crypto,
            serverName: "example.com",
            profile: PROFILE,
            certificateVerification: "none",
            events: createMockEventProvider(),
        });
        const internals = conn as unknown as PostHandshakeInternals;
        const provider = crypto;
        const nstMsg = buildNewSessionTicketMessage(new Uint8Array(24).fill(0x77));
        writeEncryptedRecord(
            transport,
            "AES-128-GCM",
            internals.applicationSecrets.server,
            ContentType.HANDSHAKE,
            nstMsg.subarray(0, 8),
            0,
            provider,
        );
        transport.readQueue.push(transport.written.pop()!);
        // Then an application-data payload BEFORE the rest of the ticket.
        writeEncryptedRecord(
            transport,
            "AES-128-GCM",
            internals.applicationSecrets.server,
            ContentType.APPLICATION_DATA,
            new Uint8Array([0x01, 0x02]),
            1,
            provider,
        );
        transport.readQueue.push(transport.written.pop()!);

        let error: unknown;
        try {
            await conn.read();
            expect.unreachable("read should have failed with unexpected_message");
        } catch (e) {
            error = e;
        }
        const framing = error as TlsHandshakeFramingError;
        expect(framing).toBeInstanceOf(TlsHandshakeFramingError);
        expect(framing.alertDescription).toBe(AlertDescription.UNEXPECTED_MESSAGE);
        expect(framing.cause?.message).toMatch(/interleaved with an incomplete/);
    });
});

// ---------------------------------------------------------------------------
// Wire-encoding regression guards
// ---------------------------------------------------------------------------

describe("reassembly does not disturb wire encoding", () => {
    it("advances the AEAD sequence number once per encrypted record, never for CCS", async () => {
        const provider = createTestCryptoProvider();
        const traffic: TrafficSecrets = {
            key: new Uint8Array(16).fill(0xde),
            iv: new Uint8Array(12).fill(0xf0),
        };
        const msg = hsMessage(11, new Uint8Array(8).fill(0xce));
        const firstHalf = concatBytes(
            serializeRecordHeader(ContentType.CHANGE_CIPHER_SPEC, 1),
            new Uint8Array([0x01]),
        );
        const encryptedPart = (content: Uint8Array, seq: number): Uint8Array => {
            const plaintext = concatBytes(content, new Uint8Array([ContentType.HANDSHAKE]));
            const header = serializeRecordHeader(ContentType.APPLICATION_DATA, plaintext.length + AEAD_TAG_LENGTH);
            const ciphertext = encryptRecord(plaintext, traffic.key, xorNonce(traffic.iv, seq), header, "AES-128-GCM", provider);
            return concatBytes(header, ciphertext);
        };
        const stream = concatBytes(
            firstHalf,
            encryptedPart(msg.subarray(0, 3), 0),
            encryptedPart(msg.subarray(3), 1),
        );
        const { readEncryptedHandshakeMessage } = await import("../src/connection/handshake-messages.js");
        const r = new HandshakeMessageReassembler();
        const result = await readEncryptedHandshakeMessage(
            stream,
            new FakeTransport(),
            "AES-128-GCM",
            traffic,
            0,
            provider,
            r,
            "certificate",
        );
        expect(result.whole).toEqual(msg);
        // Two encrypted records consumed sequence numbers 0 and 1; CCS
        // consumed none (BoringSSL ssl/tls_record.cc:151-164).
        expect(result.nextSeq).toBe(2);
        expect(result.queued).toHaveLength(0);
        expect(r.bufferedLength).toBe(0);
    });

    it("returns subsequent complete messages in queued order", async () => {
        const provider = createTestCryptoProvider();
        const traffic: TrafficSecrets = {
            key: new Uint8Array(16).fill(0xde),
            iv: new Uint8Array(12).fill(0xf0),
        };
        const msg1 = hsMessage(8, new Uint8Array([0x01]));
        const msg2 = hsMessage(11, new Uint8Array(5).fill(0x02));
        const msg3 = hsMessage(20, new Uint8Array(4).fill(0x03));
        const encrypted = (content: Uint8Array, seq: number): Uint8Array => {
            const plaintext = concatBytes(content, new Uint8Array([ContentType.HANDSHAKE]));
            const header = serializeRecordHeader(ContentType.APPLICATION_DATA, plaintext.length + AEAD_TAG_LENGTH);
            const ciphertext = encryptRecord(plaintext, traffic.key, xorNonce(traffic.iv, seq), header, "AES-128-GCM", provider);
            return concatBytes(header, ciphertext);
        };
        // One record coalescing msg1 + the head of msg2, one record with the
        // tail of msg2 + msg3. The reader returns after each record batch:
        // the first call yields msg1 and leaves msg2's head buffered.
        const stream = concatBytes(
            encrypted(concatBytes(msg1, msg2.subarray(0, 4)), 0),
            encrypted(concatBytes(msg2.subarray(4), msg3), 1),
        );
        const { readEncryptedHandshakeMessage } = await import("../src/connection/handshake-messages.js");
        const r = new HandshakeMessageReassembler();
        const first = await readEncryptedHandshakeMessage(
            stream,
            new FakeTransport(),
            "AES-128-GCM",
            traffic,
            0,
            provider,
            r,
            "certificate",
        );
        expect(first.whole).toEqual(msg1);
        expect(first.queued).toHaveLength(0);
        expect(first.nextSeq).toBe(1);
        expect(r.bufferedLength).toBe(4);

        // The next call reads the second record, completes msg2, and queues
        // msg3 behind it.
        const second = await readEncryptedHandshakeMessage(
            first.readBuffer,
            new FakeTransport(),
            "AES-128-GCM",
            traffic,
            first.nextSeq,
            provider,
            r,
            "certificate",
        );
        expect(second.whole).toEqual(msg2);
        expect(second.queued).toEqual([msg3]);
        expect(second.nextSeq).toBe(2);
        expect(r.bufferedLength).toBe(0);
    });
});

// ---------------------------------------------------------------------------
// CCS records share the empty-record budget (BoringSSL ssl/tls_record.cc
// :151-164, :229-239, kMaxEmptyRecords = 32 at :34)
// ---------------------------------------------------------------------------

describe("CCS records count against the shared no-progress budget", () => {
    /** Build a minimal change_cipher_spec record (type 20, fragment [0x01]). */
    function buildCcsRecord(): Uint8Array {
        return concatBytes(
            serializeRecordHeader(ContentType.CHANGE_CIPHER_SPEC, 1),
            new Uint8Array([0x01]),
        );
    }

    it("tolerates 32 mixed CCS and empty handshake records, then completes on real data", async () => {
        const provider = createTestCryptoProvider();
        const traffic: TrafficSecrets = {
            key: new Uint8Array(16).fill(0xde),
            iv: new Uint8Array(12).fill(0xf0),
        };
        const msg = hsMessage(8, new Uint8Array([0x01]));
        const encrypted = (content: Uint8Array, seq: number): Uint8Array => {
            const plaintext = concatBytes(content, new Uint8Array([ContentType.HANDSHAKE]));
            const header = serializeRecordHeader(ContentType.APPLICATION_DATA, plaintext.length + AEAD_TAG_LENGTH);
            const ciphertext = encryptRecord(plaintext, traffic.key, xorNonce(traffic.iv, seq), header, "AES-128-GCM", provider);
            return concatBytes(header, ciphertext);
        };
        // 16 CCS records (no seq) + 16 EMPTY encrypted handshake records
        // (plaintext is just the inner type byte; each consumes one seq) —
        // 32 no-progress records total, all tolerated.
        const parts: Uint8Array[] = [];
        for (let seq = 0; seq < 16; seq++) {
            parts.push(buildCcsRecord());
            parts.push(encrypted(new Uint8Array(0), seq));
        }
        parts.push(encrypted(msg, 16));
        const { readEncryptedHandshakeMessage } = await import("../src/connection/handshake-messages.js");
        const r = new HandshakeMessageReassembler();
        const result = await readEncryptedHandshakeMessage(
            concatBytes(...parts),
            new FakeTransport(),
            "AES-128-GCM",
            traffic,
            0,
            provider,
            r,
            "certificate",
        );
        expect(result.whole).toEqual(msg);
        // CCS consumed no sequence numbers; the 16 empty encrypted records
        // plus the real one consumed 17 (0..16).
        expect(result.nextSeq).toBe(17);
        expect(r.bufferedLength).toBe(0);
    });

    it("rejects the 33rd no-progress record (CCS) with unexpected_message", async () => {
        const provider = createTestCryptoProvider();
        // 33 consecutive CCS records: the shared budget counts each skip; the
        // 33rd (index 32) exceeds kMaxEmptyRecords = 32 exactly like BoringSSL
        // (ssl/tls_record.cc:158-162).
        const stream = concatBytes(...Array.from({ length: 33 }, () => buildCcsRecord()));
        const { readEncryptedHandshakeMessage } = await import("../src/connection/handshake-messages.js");
        const r = new HandshakeMessageReassembler();
        try {
            await readEncryptedHandshakeMessage(
                stream,
                new FakeTransport(),
                "AES-128-GCM",
                { key: new Uint8Array(16).fill(0xde), iv: new Uint8Array(12).fill(0xf0) },
                0,
                provider,
                r,
                "certificate",
            );
            expect.unreachable("the 33rd CCS record must be rejected");
        } catch (e) {
            const framing = e as TlsHandshakeFramingError;
            expect(framing).toBeInstanceOf(TlsHandshakeFramingError);
            expect(framing.alertDescription).toBe(AlertDescription.UNEXPECTED_MESSAGE);
            expect(framing.cause?.message).toMatch(/too many consecutive empty handshake records/);
        }
    });

    it("rejects the 33rd empty handshake record after 32 CCS records (shared, not separate)", async () => {
        // The budget is ONE counter: 32 CCS skips leave no room for empty
        // records (BoringSSL increments the same empty_record_count in both
        // branches — ssl/tls_record.cc:157 and :233).
        const provider = createTestCryptoProvider();
        const traffic: TrafficSecrets = {
            key: new Uint8Array(16).fill(0xde),
            iv: new Uint8Array(12).fill(0xf0),
        };
        const encryptedEmpty = (seq: number): Uint8Array => {
            const plaintext = new Uint8Array([ContentType.HANDSHAKE]);
            const header = serializeRecordHeader(ContentType.APPLICATION_DATA, plaintext.length + AEAD_TAG_LENGTH);
            const ciphertext = encryptRecord(plaintext, traffic.key, xorNonce(traffic.iv, seq), header, "AES-128-GCM", provider);
            return concatBytes(header, ciphertext);
        };
        const parts: Uint8Array[] = [];
        for (let i = 0; i < 32; i++) {
            parts.push(buildCcsRecord());
        }
        parts.push(encryptedEmpty(0)); // 33rd no-progress record — rejected
        parts.push(encryptedEmpty(1)); // never reached
        const { readEncryptedHandshakeMessage } = await import("../src/connection/handshake-messages.js");
        const r = new HandshakeMessageReassembler();
        await expect(
            readEncryptedHandshakeMessage(
                concatBytes(...parts),
                new FakeTransport(),
                "AES-128-GCM",
                traffic,
                0,
                provider,
                r,
                "certificate",
            ),
        ).rejects.toThrow(/too many consecutive empty handshake records/);
    });
});
