/**
 * TLS 1.2 handshake-driver tests against an INDEPENDENT server implementation
 * (tests/tls12/tls12-server-sim.ts — node:crypto + the reference PRF, sharing
 * no TLS code with src/). The harness drives the same entry point
 * connectTls uses (runClientHandshake) over a scripted transport, so the
 * version seam, the flight order and every negative path are exercised
 * without a network.
 *
 * The positive tests carry the strongest oracle: the sim independently
 * derives the key schedule and verifies the CLIENT's Finished — a driver-side
 * transcript or derivation bug fails the handshake at the sim.
 */

import { describe, expect, it } from "vitest";
import { handshakeToRecord, Tls12ServerSim, type Tls12SimOptions } from "./tls12-server-sim.js";
import { tls12ClientHelloRandom, tls12ClientHelloSessionId } from "../../src/tls12/driver.js";
import { record as tls12Record } from "./tls12-server-sim.js";
import { FakeTransport } from "../fake-transport.js";
import { createTestCryptoProvider } from "../test-helpers.js";
import { runClientHandshake, type HandshakeContext, type HandshakeOutcome } from "../../src/connection/handshake-driver.js";
import { generateKeyShares } from "../../src/tls.js";
import { Tls12BadRecordMacError, Tls12BadSignatureError, Tls12IllegalParameterError, Tls12ProtocolVersionError, Tls12RecordOverflowError, Tls12UnexpectedMessageError, TlsError, TlsHandshakeError, TlsHandshakeFramingError } from "../../src/errors.js";
import type { AeadAlgorithm, CipherSuite, ClientHelloConfig, TrafficSecrets } from "../../src/types.js";
import type { ServerHello } from "../../src/handshake/handshake-types.js";
import { TLS_1_3 } from "../../src/types.js";
import { pemToDer } from "../../src/certificates/pem.js";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

/** The sim's certificate authority (rsa-pss-sha384) — the anchor the default verification mode validates its leaf against. */
const SIM_ANCHORS: readonly Uint8Array[] = [
    pemToDer(readFileSync(fileURLToPath(new URL("../fixtures/certs/rsa-pss-sha384/ca.pem", import.meta.url)), "utf8")),
];
import type { CryptoProvider, HashId } from "@browsercore/contracts";

const crypto = createTestCryptoProvider();

/** A minimal TLS 1.2-capable profile (the ClientHello is the golden builder's). */
const PROFILE: ClientHelloConfig = {
    cipherSuites: ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"],
    extensionOrder: [0, 10, 11, 13, 16, 18, 23, 35, 43, 51, 5, 65281],
    keyShareGroups: ["x25519"],
    signatureAlgorithms: ["rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384"],
    supportedVersions: [TLS_1_3],
    serverName: "example.com",
    grease: false,
};

/** A typed-enough HandshakeContext for the TLS 1.2 dispatch (1.3 fields unused). */
function makeContext(transport: FakeTransport): HandshakeContext {
    const traffic: TrafficSecrets = { key: new Uint8Array(0), iv: new Uint8Array(0) };
    return {
        transport,
        crypto,
        compression: undefined,
        readBuffer: new Uint8Array(0),
        transcript: [],
        cipherSuite: "TLS_AES_128_GCM_SHA256" as CipherSuite,
        aead: "AES-128-GCM" as AeadAlgorithm,
        hash: "SHA-256" as HashId,
        serverHello: {
            protocolVersion: 0x0303,
            random: new Uint8Array(32),
            sessionId: new Uint8Array(0),
            cipherSuite: "TLS_AES_128_GCM_SHA256",
            compressionMethod: 0,
            selectedVersion: TLS_1_3,
            extensions: new Uint8Array(0),
        } as ServerHello,
        clientHsTraffic: traffic,
        serverHsTraffic: traffic,
        clientHsTrafficSecret: new Uint8Array(0),
        serverHsTrafficSecret: new Uint8Array(0),
        masterSecret: new Uint8Array(0),
        clientAppSecret: new Uint8Array(0),
        serverAppSecret: new Uint8Array(0),
        clientHsSeq: 0,
        serverHsSeq: 0,
        hsTrafficReady: false,
        alpnProtocol: undefined,
        peerCertificate: undefined,
        currentPhase: "init",
        tls12Session: undefined,
        onDebug: undefined,
        sendAlert: async () => {},
    } as unknown as HandshakeContext;
}

/** Build a ServerHello MESSAGE (header + body) the policy module will accept. */
function serverHelloMessage(
    serverRandom: Uint8Array,
    options: { readonly extensions?: readonly { readonly type: number; readonly data: Uint8Array }[]; readonly cipherSuite?: readonly [number, number] } = {},
): Uint8Array {
    const body: number[] = [
        0x03, 0x03, // legacy_version
        ...serverRandom,
        0x00, // empty session_id
        ...(options.cipherSuite ?? [0xc0, 0x2f]), // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 unless a test says otherwise
        0x00, // compression null
    ];
    if (options.extensions !== undefined) {
        let entriesLength = 0;
        for (const extension of options.extensions) {
            entriesLength += 4 + extension.data.length;
        }
        const block: number[] = [(entriesLength >> 8) & 0xff, entriesLength & 0xff];
        for (const extension of options.extensions) {
            block.push((extension.type >> 8) & 0xff, extension.type & 0xff, (extension.data.length >> 8) & 0xff, extension.data.length & 0xff);
            block.push(...extension.data);
        }
        body.push(...block);
    }
    const message = new Uint8Array(4 + body.length);
    message[0] = 2; // ServerHello
    message[1] = 0;
    message[2] = (body.length >> 8) & 0xff;
    message[3] = body.length & 0xff;
    message.set(new Uint8Array(body), 4);
    return message;
}

/** A driver run against the sim: wires writes to sim responses. */
interface DriveResult {
    readonly outcome: HandshakeOutcome;
    readonly sim: Tls12ServerSim;
    readonly context: HandshakeContext;
}

/** Optional hooks for a {@link drive} run (used by the guard tests). */
interface DriveHooks {
    /**
     * Called on every client write made AFTER the client write keys became
     * active (context.tls12Session defined — the ChangeCipherSpec write and
     * every write after it), BEFORE the sim consumes the bytes. Lets a test
     * mutate the session state (e.g. exhaust the read sequence) between the
     * client flight and the server tail.
     */
    readonly afterSessionReady?: (context: HandshakeContext) => void;
}

/** Optional per-run overrides for {@link drive} (the static-RSA tests select the negotiated suite). */
interface DriveOverrides {
    /** The ServerHello cipher-suite wire code (default: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256). */
    readonly cipherSuite?: readonly [number, number];
    /** The profile (must advertise `cipherSuite` for the ServerHello policy to accept it). */
    readonly profile?: ClientHelloConfig;
    /** Trust anchors (default: the sim's RSA-PSS CA). */
    readonly anchors?: readonly Uint8Array[];
}

async function drive(simOptions: Tls12SimOptions, serverRandom = new Uint8Array(32).fill(0x5a), extensions?: Parameters<typeof serverHelloMessage>[1], hooks?: DriveHooks, overrides: DriveOverrides = {}): Promise<DriveResult> {
    const transport = new FakeTransport();
    let sim: Tls12ServerSim | undefined;
    // The context is constructed after this closure is defined; the holder
    // lets the write hook reach it once runClientHandshake starts driving.
    const contextHolder: { context: HandshakeContext | undefined } = { context: undefined };
    transport.write = async (data: Uint8Array): Promise<void> => {
        transport.written.push(data);
        if (sim === undefined) {
            // First write = the ClientHello record (header + message).
            const hello = overrides.cipherSuite === undefined
                ? serverHelloMessage(serverRandom, extensions)
                : serverHelloMessage(serverRandom, { ...extensions, cipherSuite: overrides.cipherSuite });
            sim = new Tls12ServerSim(data.subarray(5), hello, serverRandom, simOptions);
            // The ServerHello record (the version seam reads it first), then
            // the sim's flight.
            transport.readQueue.push(handshakeToRecord(hello));
            for (const recordBytes of sim.initialRecords()) {
                transport.readQueue.push(recordBytes);
            }
            return;
        }
        const driving = contextHolder.context;
        if (hooks?.afterSessionReady !== undefined && driving !== undefined && driving.tls12Session !== undefined) {
            hooks.afterSessionReady(driving);
        }
        for (const recordBytes of sim.onClientWrite(data)) {
            transport.readQueue.push(recordBytes);
        }
    };
    const context = makeContext(transport);
    contextHolder.context = context;
    const outcome = await runClientHandshake(
        context,
        overrides.profile ?? PROFILE,
        "example.com",
        overrides.anchors ?? SIM_ANCHORS,
        (groups) => generateKeyShares(groups, crypto),
        1_800_000_000,
    );
    return { outcome, sim: sim as Tls12ServerSim, context };
}

/**
 * Like {@link drive} but resolves with the error AND the sim, so a rejection
 * test can assert what the server observed (e.g. that no ClientKeyExchange
 * reached it).
 */
async function driveAllowingError(
    simOptions: Tls12SimOptions,
    overrides: DriveOverrides,
): Promise<{ error: unknown; sim: Tls12ServerSim }> {
    const transport = new FakeTransport();
    let sim: Tls12ServerSim | undefined;
    transport.write = async (data: Uint8Array): Promise<void> => {
        transport.written.push(data);
        if (sim === undefined) {
            const serverRandom = new Uint8Array(32).fill(0x5a);
            const hello = overrides.cipherSuite === undefined
                ? serverHelloMessage(serverRandom)
                : serverHelloMessage(serverRandom, { cipherSuite: overrides.cipherSuite });
            sim = new Tls12ServerSim(data.subarray(5), hello, serverRandom, simOptions);
            transport.readQueue.push(handshakeToRecord(hello));
            for (const recordBytes of sim.initialRecords()) {
                transport.readQueue.push(recordBytes);
            }
            return;
        }
        for (const recordBytes of sim.onClientWrite(data)) {
            transport.readQueue.push(recordBytes);
        }
    };
    const context = makeContext(transport);
    const error = await runClientHandshake(
        context,
        overrides.profile ?? PROFILE,
        "example.com",
        overrides.anchors ?? SIM_ANCHORS,
        (groups) => generateKeyShares(groups, crypto),
        1_800_000_000,
    ).catch((e: unknown) => e);
    return { error, sim: sim as Tls12ServerSim };
}

describe("TLS 1.2 handshake driver against the independent sim", () => {
    it("drives the full flight; the sim independently verifies the client Finished", async () => {
        const { outcome, sim, context } = await drive({});
        expect(outcome.kind).toBe("tls12");
        if (outcome.kind !== "tls12") {
            return;
        }
        expect(outcome.cipherSuite).toBe("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");
        expect(outcome.alpn).toBeUndefined();
        expect(outcome.peerCertificate.subjectPublicKeyInfo.length).toBeGreaterThan(0);
        expect(outcome.session.clientWriteActive).toBe(true);
        expect(outcome.session.clientWriteSeq).toBe(1n); // the client Finished consumed seq 0
        expect(outcome.session.serverReadSeq).toBe(1n); // the server Finished consumed seq 0
        // The strongest check: the sim's OWN key schedule verified the client's
        // Finished — a driver-side transcript or derivation bug fails here.
        expect(sim.result().clientFinishedVerified).toBe(true);
        // No client Certificate without a CertificateRequest (BoringSSL skips
        // the message entirely when nothing was requested).
        expect(sim.result().clientMessages.some((message) => message.type === 11)).toBe(false);
        // The whole flight was consumed: nothing left in the read buffer.
        expect(context.readBuffer.length).toBe(0);
    });

    it("answers a CertificateRequest with an EMPTY Certificate and no CertificateVerify", async () => {
        const { outcome, sim } = await drive({ certificateRequest: true });
        expect(outcome.kind).toBe("tls12");
        const certificate = sim.result().clientMessages.find((message) => message.type === 11);
        expect(certificate).toBeDefined();
        // The empty certificate_list: u24 length 0 (BoringSSL
        // ssl_send_tls12_certificate with no credential).
        expect(Array.from(certificate?.whole.subarray(4) ?? [])).toEqual([0, 0, 0]);
        expect(sim.result().clientMessages.some((message) => message.type === 15)).toBe(false);
        expect(sim.result().clientFinishedVerified).toBe(true);
    });

    it("consumes a CertificateStatus into the transcript when the server echoes status_request", async () => {
        const { outcome, sim } = await drive(
            { certificateStatus: true },
            new Uint8Array(32).fill(0x5a),
            { extensions: [{ type: 5, data: new Uint8Array(0) }] }, // status_request echo
        );
        expect(outcome.kind).toBe("tls12");
        expect(sim.result().clientFinishedVerified).toBe(true);
    });

    it("consumes a NewSessionTicket before the server ChangeCipherSpec when the ticket echo set the flag", async () => {
        const { outcome, sim } = await drive(
            { newSessionTicket: true },
            new Uint8Array(32).fill(0x5a),
            { extensions: [{ type: 35, data: new Uint8Array(0) }] }, // session_ticket echo
        );
        expect(outcome.kind).toBe("tls12");
        expect(sim.result().clientFinishedVerified).toBe(true);
    });

    it("reassembles a Certificate fragmented across two handshake records", async () => {
        const { outcome, sim } = await drive({ fragmentCertificate: true });
        expect(outcome.kind).toBe("tls12");
        expect(sim.result().clientFinishedVerified).toBe(true);
    });

    it("a provider without the CBC primitives rejects a CBC ServerHello at once: nothing else is read, nothing else is sent", async () => {
        const providerWithoutCbc: CryptoProvider = { ...createTestCryptoProvider() };
        delete providerWithoutCbc.aesCbcEncrypt;
        delete providerWithoutCbc.aesCbcDecrypt;
        delete providerWithoutCbc.hmacSha1;
        const transport = new FakeTransport();
        // Only the ServerHello is ever queued: the flight stops there.
        transport.write = async (data: Uint8Array): Promise<void> => {
            transport.written.push(data);
            transport.readQueue.push(handshakeToRecord(serverHelloMessage(new Uint8Array(32).fill(0x5a), { cipherSuite: [0xc0, 0x14] })));
        };
        const context = makeContext(transport);
        context.crypto = providerWithoutCbc;
        const error = await runClientHandshake(
            context,
            { ...PROFILE, cipherSuites: ["TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"] },
            "example.com",
            SIM_ANCHORS,
            (groups) => generateKeyShares(groups, providerWithoutCbc),
            1_800_000_000,
        ).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(TlsHandshakeError);
        expect((error as TlsHandshakeError).phase).toBe("server_hello");
        expect((error as TlsHandshakeError).message).toContain("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA needs the crypto provider's aesCbcEncrypt, aesCbcDecrypt and hmacSha1");
        // The ClientHello is the only client write: no ClientKeyExchange went out.
        expect(transport.written).toHaveLength(1);
    });

    it("rejects a ServerKeyExchange signed with the wrong key (decrypt_error class)", async () => {
        await expect(drive({ wrongSkeKey: true })).rejects.toThrow(Tls12BadSignatureError);
    });

    it("rejects a flight that skips the required ServerKeyExchange (unexpected_message)", async () => {
        const error = await drive({ omitServerKeyExchange: true }).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(Tls12UnexpectedMessageError);
        const unexpected = error as Tls12UnexpectedMessageError;
        expect(unexpected.phase).toBe("server_key_exchange");
        expect(unexpected.receivedTypeWire).toBe(14); // the ServerHelloDone arrived instead
    });

    it("rejects a wrong-type message where Certificate is expected (unexpected_message)", async () => {
        const error = await drive({ wrongFirstMessage: true }).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(Tls12UnexpectedMessageError);
        expect((error as Tls12UnexpectedMessageError).phase).toBe("certificate");
        expect((error as Tls12UnexpectedMessageError).receivedTypeWire).toBe(14);
    });

    it("rejects excess handshake data after ServerHelloDone (unexpected_message)", async () => {
        const error = await drive({ excessAfterHelloDone: true }).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(Tls12UnexpectedMessageError);
        expect((error as Tls12UnexpectedMessageError).phase).toBe("server_hello_done");
        expect((error as Tls12UnexpectedMessageError).cause?.message).toContain("EXCESS_HANDSHAKE_DATA");
    });

    it("rejects a corrupted server Finished (decrypt_error phase routing)", async () => {
        const error = await drive({ corruptServerFinished: true }).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(TlsHandshakeError);
        expect((error as TlsHandshakeError).phase).toBe("finished");
        expect((error as TlsHandshakeError).cause?.message).toContain("DIGEST_CHECK_FAILED");
    });

    it("rejects a server record that is not ChangeCipherSpec at the CCS position", async () => {
        const error = await drive({ omitServerChangeCipherSpec: true }).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(Tls12UnexpectedMessageError);
        expect((error as Tls12UnexpectedMessageError).phase).toBe("finished");
    });

    it("aborts a downgrade-sentinel ServerHello with the illegal_parameter class", async () => {
        // DOWNGRD\x01 in the last 8 bytes of ServerHello.random (RFC 8446
        // §4.1.3): the server signalled it could have negotiated TLS 1.3.
        const sentinelRandom = new Uint8Array(32).fill(0x5a);
        sentinelRandom.set([0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01], 24);
        await expect(drive({}, sentinelRandom)).rejects.toThrow(Tls12IllegalParameterError);
    });

    it("rejects an unknown-description fatal alert record at a flight position", async () => {
        const error = await drive({ flightOverride: [tls12Record(21, new Uint8Array([2, 99]))] }).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(TlsHandshakeError);
        expect((error as TlsHandshakeError).cause?.message).toContain("unknown(99)");
        // Structured surface: 99 is outside RFC 8446 Appendix B.2, so name is
        // undefined while level and description are exact.
        expect((error as TlsHandshakeError).receivedAlert).toEqual({ level: "fatal", description: 99, name: undefined });
    });

    it.each([
        ["1-byte", new Uint8Array([2])],
        ["3-byte", new Uint8Array([2, 10, 99])],
        ["0-byte", new Uint8Array(0)],
    ] as const)("rejects a %s alert fragment with decode_error (BoringSSL SSL_R_BAD_ALERT)", async (_name, fragment) => {
        // An alert record carries EXACTLY one alert (2 bytes): ssl_process_alert
        // answers any other length with SSL_R_BAD_ALERT + SSL_AD_DECODE_ERROR
        // (ssl/tls_record.cc:446-450).
        const error = await drive({ flightOverride: [tls12Record(21, new Uint8Array(fragment))] }).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(TlsHandshakeFramingError);
        expect((error as TlsHandshakeFramingError).alertDescription).toBe(50);
        expect((error as TlsHandshakeFramingError).cause?.message).toContain("BAD_ALERT");
    });

    it("rejects a mid-flight close_notify with the close diagnostic", async () => {
        const error = await drive({ flightOverride: [tls12Record(21, new Uint8Array([1, 0]))] }).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(TlsHandshakeError);
        expect((error as TlsHandshakeError).cause?.message).toContain("close_notify");
    });

    it("rejects an application-data record at a handshake position (unexpected_message)", async () => {
        const error = await drive({ flightOverride: [tls12Record(23, new Uint8Array([1, 2]))] }).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(Tls12UnexpectedMessageError);
        expect((error as Tls12UnexpectedMessageError).receivedTypeWire).toBe(23);
    });

    it.each([
        ["wrongType", /status_type must be ocsp/],
        ["shortLength", /does not match the 1 bytes present/],
        ["emptyResponse", /length 0 does not match|declares 0/],
    ] as const)("rejects a malformed CertificateStatus (%s)", async (knob, pattern) => {
        const error = await drive(
            { certificateStatus: true, certificateStatusMalformed: knob },
            new Uint8Array(32).fill(0x5a),
            { extensions: [{ type: 5, data: new Uint8Array(0) }] },
        ).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(TlsHandshakeError);
        expect((error as TlsHandshakeError).phase).toBe("certificate");
        expect((error as TlsHandshakeError).cause?.message).toMatch(pattern);
    });

    it("proceeds without a CertificateStatus when the server changes its mind (message unread)", async () => {
        // The ServerHello echoes status_request (so the driver expects a
        // CertificateStatus) but the flight omits it — BoringSSL's
        // do_read_certificate_status tolerates exactly that.
        const { outcome, sim } = await drive(
            {},
            new Uint8Array(32).fill(0x5a),
            { extensions: [{ type: 5, data: new Uint8Array(0) }] },
        );
        expect(outcome.kind).toBe("tls12");
        expect(sim.result().clientFinishedVerified).toBe(true);
    });

    it("rejects a server ChangeCipherSpec payload other than the single 0x01 byte with illegal_parameter (ssl/s3_pkt.cc:305-309)", async () => {
        const error = await drive({ changeCipherSpecByte: 0x02 }).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(Tls12IllegalParameterError);
        expect((error as Tls12IllegalParameterError).cause?.message).toContain("BAD_CHANGE_CIPHER_SPEC");
        expect((error as Tls12IllegalParameterError).cause?.message).toContain("0x01");
    });

    it("rejects a plaintext alert record where the server ChangeCipherSpec was expected", async () => {
        const error = await drive({ postClientFlight: "alertRecord" }).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(Tls12UnexpectedMessageError);
        expect((error as Tls12UnexpectedMessageError).receivedTypeWire).toBe(21);
    });

    it("rejects an application-data record where the server ChangeCipherSpec was expected", async () => {
        const error = await drive({ postClientFlight: "applicationDataAtCcs" }).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(Tls12UnexpectedMessageError);
        expect((error as Tls12UnexpectedMessageError).receivedTypeWire).toBe(23);
    });

    it("rejects a protected fatal alert instead of the server Finished", async () => {
        const error = await drive({ postClientFlight: "protectedAlert" }).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(TlsHandshakeError);
        expect((error as TlsHandshakeError).phase).toBe("finished");
        expect((error as TlsHandshakeError).cause?.message).toContain("internal_error (80)");
    });

    it("rejects a protected close_notify instead of the server Finished", async () => {
        const error = await drive({ postClientFlight: "closeNotifyProtected" }).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(TlsHandshakeError);
        expect((error as TlsHandshakeError).cause?.message).toContain("close_notify");
    });

    it("rejects a protected non-Finished handshake message (wrong type after the CCS)", async () => {
        const error = await drive({ postClientFlight: "wrongProtectedHandshakeType" }).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(Tls12UnexpectedMessageError);
        expect((error as Tls12UnexpectedMessageError).receivedTypeWire).toBe(14);
    });

    it("reassembles a protected server Finished fragmented across two records", async () => {
        const { outcome, sim } = await drive({ postClientFlight: "fragmentServerFinished" });
        expect(outcome.kind).toBe("tls12");
        expect(sim.result().clientFinishedVerified).toBe(true);
    });

    // ------------------------------------------------------------------
    // Record-guard budgets and boundaries (BoringSSL ssl/tls_record.cc).
    // ------------------------------------------------------------------

    it("tolerates 32 consecutive empty handshake records and completes (kMaxEmptyRecords)", async () => {
        // BoringSSL counts consecutive empty records and resets on any
        // non-empty one (ssl/tls_record.cc:30-40); 32 stay tolerated.
        const { outcome, sim } = await drive({ emptyHandshakeRecords: 32 });
        expect(outcome.kind).toBe("tls12");
        expect(sim.result().clientFinishedVerified).toBe(true);
    });

    it("rejects the 33rd consecutive empty handshake record with unexpected_message", async () => {
        const error = await drive({ emptyHandshakeRecords: 33 }).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(Tls12UnexpectedMessageError);
        expect((error as Tls12UnexpectedMessageError).cause?.message).toContain("kMaxEmptyRecords");
    });

    it("tolerates 4 consecutive warning alerts and completes the handshake (kMaxWarningAlerts)", async () => {
        // Warning alerts OTHER than close_notify (here unrecognized_name 112)
        // are tolerated up to 4 and the handshake continues
        // (ssl/tls_record.cc:43-45, :475-481).
        const { outcome, sim } = await drive({ warningAlertRecords: 4 });
        expect(outcome.kind).toBe("tls12");
        expect(sim.result().clientFinishedVerified).toBe(true);
    });

    it("rejects the 5th consecutive warning alert with unexpected_message", async () => {
        const error = await drive({ warningAlertRecords: 5 }).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(Tls12UnexpectedMessageError);
        expect((error as Tls12UnexpectedMessageError).cause?.message).toContain("kMaxWarningAlerts");
    });

    it("accepts a handshake message declaring exactly the 102 400-byte reassembly budget", async () => {
        // CertificateStatus with a body of exactly 102 400 bytes (total message
        // 102 404) — AT the cap, not above it. The handshake completes and the
        // sim verifies the client Finished: both sides hashed the same
        // 102 400-byte message.
        const { outcome, sim } = await drive(
            { certificateStatusMessageBytes: 102_404 },
            new Uint8Array(32).fill(0x5a),
            { extensions: [{ type: 5, data: new Uint8Array(0) }] },
        );
        expect(outcome.kind).toBe("tls12");
        expect(sim.result().clientFinishedVerified).toBe(true);
    });

    it("rejects a handshake message above the 102 400-byte reassembly budget with illegal_parameter", async () => {
        // Body 102 401 > the cap: rejected BEFORE buffering, the same fail
        // shape as main's TLS 1.3 reassembler (BoringSSL
        // tls_can_accept_handshake_data, ssl/s3_both.cc:418-436).
        const error = await drive(
            { certificateStatusMessageBytes: 102_405 },
            new Uint8Array(32).fill(0x5a),
            { extensions: [{ type: 5, data: new Uint8Array(0) }] },
        ).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(TlsHandshakeFramingError);
        expect((error as TlsHandshakeFramingError).alertDescription).toBe(47);
        expect((error as TlsHandshakeFramingError).cause?.message).toContain("102 400-byte reassembly budget");
    });

    it("accepts a plaintext flight record of exactly 16 384 bytes", async () => {
        // The OPEN-side plaintext limit (SSL3_RT_MAX_PLAIN_LENGTH,
        // ssl/tls_record.cc:203-209) applies to the plaintext flight too:
        // exactly 2^14 stays legal.
        const { outcome, sim } = await drive(
            { certificateStatusMessageBytes: 16_384 },
            new Uint8Array(32).fill(0x5a),
            { extensions: [{ type: 5, data: new Uint8Array(0) }] },
        );
        expect(outcome.kind).toBe("tls12");
        expect(sim.result().clientFinishedVerified).toBe(true);
    });

    it("rejects a plaintext flight record of 16 385 bytes with record_overflow", async () => {
        // Between 2^14 + 1 and the 16 704 ciphertext envelope: the header
        // check passes, the opened-plaintext check (ssl/tls_record.cc:203-209)
        // rejects with SSL_R_DATA_LENGTH_TOO_LONG → record_overflow.
        const error = await drive(
            { certificateStatusMessageBytes: 16_385 },
            new Uint8Array(32).fill(0x5a),
            { extensions: [{ type: 5, data: new Uint8Array(0) }] },
        ).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(Tls12RecordOverflowError);
        expect((error as Tls12RecordOverflowError).cause?.message).toContain("DATA_LENGTH_TOO_LONG");
    });

    it("rejects a duplicate ChangeCipherSpec at the Finished position with unexpected_message", async () => {
        // A CCS is NEVER a protected record (RFC 5246 §7.1): where the
        // protected Finished belongs, a second CCS is a sequence violation —
        // BoringSSL's record openers answer a wrong record TYPE with
        // SSL_R_UNEXPECTED_RECORD + unexpected_message (ssl/s3_both.cc:490-495)
        // — NOT a bad_record_mac authentication failure.
        const error = await drive({ duplicateCcsAtFinished: true }).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(Tls12UnexpectedMessageError);
        expect((error as Tls12UnexpectedMessageError).phase).toBe("finished");
        expect((error as Tls12UnexpectedMessageError).receivedTypeWire).toBe(20);
    });

    it("rejects a protected record with version 0x0301 during the handshake with protocol_version", async () => {
        // 0x0301 passes the major-byte-only null-cipher branch, so this drives
        // the STRICT exact-0x0303 branch readProtectedRecord installs once keys
        // are active (ssl/tls_record.cc:117-125) → protocol_version (70).
        const error = await drive({ finishedRecordVersion: 0x0301 }).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(Tls12ProtocolVersionError);
        expect((error as Tls12ProtocolVersionError).versionWire).toBe(0x0301);
    });

    it("routes read-sequence exhaustion to internal_error, not bad_record_mac (ERR_R_OVERFLOW)", async () => {
        // The session state is exhausted between the client flight and the
        // server tail: BoringSSL's record layer refuses the record with
        // ERR_R_OVERFLOW + SSL_AD_INTERNAL_ERROR BEFORE decryption
        // (ssl/tls_record.cc:177-181) — a local limit, not an authentication
        // failure.
        const error = await drive({}, new Uint8Array(32).fill(0x5a), undefined, {
            afterSessionReady: (context) => {
                const session = context.tls12Session;
                if (session !== undefined) {
                    session.serverReadSeq = 0xffff_ffff_ffff_ffffn;
                }
            },
        }).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(TlsError);
        expect((error as TlsError).message).toContain("ERR_R_OVERFLOW");
        expect(error).not.toBeInstanceOf(Tls12BadRecordMacError);
    });

    it("guards the ClientHello slice helpers against truncated messages", () => {
        const short = new Uint8Array([1, 0, 0, 4, 0x03, 0x03, 0x01]);
        expect(() => tls12ClientHelloRandom(short)).toThrow(/too short for legacy_version/);
        expect(() => tls12ClientHelloSessionId(short)).toThrow(/truncated before legacy_session_id/);
        // A session-id length that overruns the message.
        const badId = new Uint8Array(4 + 2 + 32 + 1);
        badId[4 + 2 + 32] = 200;
        expect(() => tls12ClientHelloSessionId(badId)).toThrow(/exceeds the message/);
    });
});

// ---------------------------------------------------------------------------
// The four static-RSA suites (tls #54 step 2): the independent sim serves each
// suite with NO ServerKeyExchange and decrypts the ClientKeyExchange's
// RSA-encrypted pre-master secret with node:crypto, then derives its own key
// schedule and verifies the client's Finished.
// ---------------------------------------------------------------------------

describe("TLS 1.2 static-RSA suites against the independent sim", () => {
    /** A profile that offers exactly one static-RSA suite. */
    const rsaSuiteProfile = (suite: ClientHelloConfig["cipherSuites"][number]): ClientHelloConfig => ({
        ...PROFILE,
        cipherSuites: [suite],
    });

    const RSA_SUITE_MATRIX = [
        { suite: "TLS_RSA_WITH_AES_128_GCM_SHA256", code: [0x00, 0x9c] },
        { suite: "TLS_RSA_WITH_AES_256_GCM_SHA384", code: [0x00, 0x9d] },
        { suite: "TLS_RSA_WITH_AES_128_CBC_SHA", code: [0x00, 0x2f] },
        { suite: "TLS_RSA_WITH_AES_256_CBC_SHA", code: [0x00, 0x35] },
    ] as const;

    it.each(RSA_SUITE_MATRIX)("drives the full flight for $suite; no ServerKeyExchange; the sim verifies the client Finished", async (entry) => {
        const { outcome, sim } = await drive({}, new Uint8Array(32).fill(0x5a), undefined, undefined, {
            cipherSuite: entry.code,
            profile: rsaSuiteProfile(entry.suite),
        });
        expect(outcome.kind).toBe("tls12");
        if (outcome.kind !== "tls12") {
            return;
        }
        expect(outcome.cipherSuite).toBe(entry.suite);
        // The strongest check: the sim's OWN key schedule (independent PRF,
        // node:crypto RSA decrypt) verified the client's Finished.
        expect(sim.result().clientFinishedVerified).toBe(true);
        // RFC 5246 §7.4.7.1: the decrypted pre-master secret is 48 bytes and
        // starts with client_version 0x0303.
        expect(sim.result().rsaPreMasterSecretLength).toBe(48);
        expect(Array.from(sim.result().rsaPreMasterSecretPrefix)).toEqual([0x03, 0x03]);
        // RFC 5246 §7.4.3: the server flight carries no ServerKeyExchange.
        expect(sim.result().serverFlightHandshakeTypes).not.toContain(12);
        expect(sim.result().serverFlightHandshakeTypes).toContain(11); // Certificate
        expect(sim.result().serverFlightHandshakeTypes).toContain(14); // ServerHelloDone
    });

    it("rejects a ServerKeyExchange in a static-RSA flight with unexpected_message", async () => {
        const error = await drive({ forceServerKeyExchange: true }, new Uint8Array(32).fill(0x5a), undefined, undefined, {
            cipherSuite: [0x00, 0x9c],
            profile: rsaSuiteProfile("TLS_RSA_WITH_AES_128_GCM_SHA256"),
        }).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(Tls12UnexpectedMessageError);
        const unexpected = error as Tls12UnexpectedMessageError;
        expect(unexpected.phase).toBe("server_key_exchange");
        expect(unexpected.receivedTypeWire).toBe(12);
    });

    it("a provider without rsaEncryptPkcs1 rejects an RSA ServerHello at once: nothing else is read, nothing else is sent", async () => {
        const providerWithoutRsa: CryptoProvider = { ...createTestCryptoProvider() };
        delete providerWithoutRsa.rsaEncryptPkcs1;
        const transport = new FakeTransport();
        // Only the ServerHello is ever queued: the flight stops there.
        transport.write = async (data: Uint8Array): Promise<void> => {
            transport.written.push(data);
            transport.readQueue.push(handshakeToRecord(serverHelloMessage(new Uint8Array(32).fill(0x5a), { cipherSuite: [0x00, 0x9c] })));
        };
        const context = makeContext(transport);
        context.crypto = providerWithoutRsa;
        const error = await runClientHandshake(
            context,
            rsaSuiteProfile("TLS_RSA_WITH_AES_128_GCM_SHA256"),
            "example.com",
            SIM_ANCHORS,
            (groups) => generateKeyShares(groups, providerWithoutRsa),
            1_800_000_000,
        ).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(TlsHandshakeError);
        expect((error as TlsHandshakeError).phase).toBe("server_hello");
        expect((error as TlsHandshakeError).message).toContain("rsaEncryptPkcs1");
        // The ClientHello is the only client write: no ClientKeyExchange went out.
        expect(transport.written).toHaveLength(1);
    });

    it("rejects an ECDSA certificate with a static-RSA suite", async () => {
        const ecdsaAnchors: readonly Uint8Array[] = [
            pemToDer(readFileSync(fileURLToPath(new URL("../fixtures/certs/ecdsa-p256/ca.pem", import.meta.url)), "utf8")),
        ];
        const error = await drive({ pair: "ecdsa-p256" }, new Uint8Array(32).fill(0x5a), undefined, undefined, {
            cipherSuite: [0x00, 0x9c],
            profile: rsaSuiteProfile("TLS_RSA_WITH_AES_128_GCM_SHA256"),
            anchors: ecdsaAnchors,
        }).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(TlsHandshakeError);
        expect((error as TlsHandshakeError).phase).toBe("client_key_exchange");
        expect((error as TlsHandshakeError).message).toContain("RSA certificate");
    });

    // RFC 5246 §7.4.2: the RSA key exchange needs a certificate that allows
    // encryption — "the keyEncipherment bit MUST be set if the key usage
    // extension is present"; a certificate with NO keyUsage is unrestricted.
    const rsaKeyUsageAnchor = (pair: string): readonly Uint8Array[] => [
        pemToDer(readFileSync(fileURLToPath(new URL(`../fixtures/certs/${pair}/ca.pem`, import.meta.url)), "utf8")),
    ];

    it("rejects a leaf whose keyUsage lacks keyEncipherment before anything is encrypted", async () => {
        const { error, sim } = await driveAllowingError({ pair: "rsa-keyusage-digital-signature-only" }, {
            cipherSuite: [0x00, 0x9c],
            profile: rsaSuiteProfile("TLS_RSA_WITH_AES_128_GCM_SHA256"),
            anchors: rsaKeyUsageAnchor("rsa-keyusage-digital-signature-only"),
        });
        expect(error).toBeInstanceOf(TlsHandshakeError);
        const handshakeError = error as TlsHandshakeError;
        expect(handshakeError.phase).toBe("client_key_exchange");
        expect(handshakeError.message).toContain("keyEncipherment");
        // Nothing was encrypted: the client never sent a ClientKeyExchange.
        expect(sim.result().clientMessages.some((message) => message.type === 16)).toBe(false);
    });

    it("completes with a leaf whose keyUsage asserts keyEncipherment", async () => {
        const { outcome, sim } = await drive({ pair: "rsa-keyusage-key-encipherment" }, new Uint8Array(32).fill(0x5a), undefined, undefined, {
            cipherSuite: [0x00, 0x9c],
            profile: rsaSuiteProfile("TLS_RSA_WITH_AES_128_GCM_SHA256"),
            anchors: rsaKeyUsageAnchor("rsa-keyusage-key-encipherment"),
        });
        expect(outcome.kind).toBe("tls12");
        expect(sim.result().clientFinishedVerified).toBe(true);
        expect(sim.result().rsaPreMasterSecretLength).toBe(48);
    });

    it("completes with a leaf that carries no keyUsage extension (unrestricted)", async () => {
        const { outcome, sim } = await drive({ pair: "rsa-keyusage-absent" }, new Uint8Array(32).fill(0x5a), undefined, undefined, {
            cipherSuite: [0x00, 0x9c],
            profile: rsaSuiteProfile("TLS_RSA_WITH_AES_128_GCM_SHA256"),
            anchors: rsaKeyUsageAnchor("rsa-keyusage-absent"),
        });
        expect(outcome.kind).toBe("tls12");
        expect(sim.result().clientFinishedVerified).toBe(true);
        expect(sim.result().rsaPreMasterSecretLength).toBe(48);
    });
});
