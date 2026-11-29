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
import { Tls12BadSignatureError, Tls12IllegalParameterError, Tls12UnexpectedMessageError, TlsHandshakeError } from "../../src/errors.js";
import type { AeadAlgorithm, CipherSuite, ClientHelloConfig, TrafficSecrets } from "../../src/types.js";
import type { ServerHello } from "../../src/handshake/handshake-types.js";
import { TLS_1_3 } from "../../src/types.js";
import type { HashId } from "@browsercore/contracts";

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
function serverHelloMessage(serverRandom: Uint8Array, options: { readonly extensions?: readonly { readonly type: number; readonly data: Uint8Array }[] } = {}): Uint8Array {
    const body: number[] = [
        0x03, 0x03, // legacy_version
        ...serverRandom,
        0x00, // empty session_id
        0xc0, 0x2f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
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

async function drive(simOptions: Tls12SimOptions, serverRandom = new Uint8Array(32).fill(0x5a), extensions?: Parameters<typeof serverHelloMessage>[1]): Promise<DriveResult> {
    const transport = new FakeTransport();
    let sim: Tls12ServerSim | undefined;
    transport.write = async (data: Uint8Array): Promise<void> => {
        transport.written.push(data);
        if (sim === undefined) {
            // First write = the ClientHello record (header + message).
            const hello = serverHelloMessage(serverRandom, extensions);
            sim = new Tls12ServerSim(data.subarray(5), hello, serverRandom, simOptions);
            // The ServerHello record (the version seam reads it first), then
            // the sim's flight.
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
    const outcome = await runClientHandshake(
        context,
        PROFILE,
        "example.com",
        [],
        (groups) => generateKeyShares(groups, crypto),
        1_800_000_000,
    );
    return { outcome, sim: sim as Tls12ServerSim, context };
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
    });

    it("rejects a truncated alert record with the level=? diagnostic", async () => {
        const error = await drive({ flightOverride: [tls12Record(21, new Uint8Array([2]))] }).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(TlsHandshakeError);
        expect((error as TlsHandshakeError).cause?.message).toContain("fatal unknown");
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
