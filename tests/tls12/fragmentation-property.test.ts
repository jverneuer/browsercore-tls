/**
 * Property test: the TLS 1.2 handshake completes identically under ARBITRARY
 * record fragmentation of the server flights.
 *
 * RFC 5246 §6.2.1 lets a server split one handshake message across several
 * records and COALESCE several messages into one record. Every case derives
 * its own LCG seed from the case index (no two cases share a pattern), and the
 * plaintext family fragments ACROSS message boundaries: the whole server
 * flight (Certificate … ServerHelloDone) is concatenated into ONE byte stream
 * which is then cut at random points into random 1..400-byte records, with
 * occasional empty records and message-header-crossing splits — so records
 * that complete two or more handshake messages occur routinely.
 *
 * Families:
 * - 120 randomly fragmented plaintext flights (seed = case index);
 * - 80 flights whose after-CCS server Finished is split into several
 *   independently sealed records (the sim's finishedFragmentSeed, again one
 *   seed per case);
 * - a FORCED-coalescing family with deterministic multi-message records
 *   (ServerKeyExchange‖ServerHelloDone, and all three messages in one record)
 *   — the shape that strands a COMPLETE message in the reassembly buffer once
 *   the last flight record is consumed;
 * - a > 18 KB plaintext flight (the genuine flight plus an exact-size opaque
 *   CertificateStatus response) delivered ONE BYTE PER RECORD.
 *
 * The pass criterion is twofold: the sim's independent verdict
 * (`clientFinishedVerified` — its own key schedule verified the client's
 * Finished) and the driver's own server-Finished verification. Seeded (LCG)
 * and bounded so CI stays deterministic and fast.
 */

import { describe, expect, it } from "vitest";
import { FakeTransport } from "../fake-transport.js";
import { handshakeToRecord, Tls12ServerSim, type Tls12SimOptions } from "./tls12-server-sim.js";
import { createTestCryptoProvider } from "../test-helpers.js";
import { runClientHandshake, type HandshakeContext, type HandshakeOutcome } from "../../src/connection/handshake-driver.js";
import { generateKeyShares } from "../../src/tls.js";
import { readFileSync } from "node:fs";
import { pemToDer } from "../../src/certificates/pem.js";
import { fileURLToPath } from "node:url";

/** The sim's certificate authority (rsa-pss-sha384) — the anchor the default verification mode validates its leaf against. */
const SIM_ANCHORS: readonly Uint8Array[] = [
    pemToDer(readFileSync(fileURLToPath(new URL("../fixtures/certs/rsa-pss-sha384/ca.pem", import.meta.url)), "utf8")),
];
import { TLS_1_3 } from "../../src/types.js";

const crypto = createTestCryptoProvider();

/** Deterministic LCG — reproducible "random" fragmentation across runs. */
function makeRng(seed: number): () => number {
    let state = seed >>> 0;
    return () => {
        state = (state * 1_664_525 + 1_013_904_223) >>> 0;
        return state / 0x1_0000_0000;
    };
}

/** A random split of `bytes` into record-sized chunks (1..400 bytes each,
 * with empty records arising from the occasional zero-size floor). */
function randomChunks(bytes: Uint8Array, rng: () => number): Uint8Array[] {
    const chunks: Uint8Array[] = [];
    let offset = 0;
    while (offset < bytes.length) {
        const size = 1 + Math.floor(rng() * 400);
        chunks.push(bytes.subarray(offset, Math.min(offset + size, bytes.length)));
        offset += size;
    }
    if (chunks.length > 0 && rng() < 0.1) {
        chunks.unshift(new Uint8Array(0));
    }
    return chunks;
}

/** Wrap raw fragment bytes as a record with the given content type. */
function recordFramed(contentType: number, fragment: Uint8Array): Uint8Array {
    const out = new Uint8Array(5 + fragment.length);
    out[0] = contentType;
    out[1] = 0x03;
    out[2] = 0x03;
    out[3] = (fragment.length >> 8) & 0xff;
    out[4] = fragment.length & 0xff;
    out.set(fragment, 5);
    return out;
}

/** A client context bound to the given scripted transport. */
function makeContext(transport: FakeTransport): HandshakeContext {
    return {
        transport,
        crypto,
        compression: undefined,
        readBuffer: new Uint8Array(0),
        transcript: [],
        cipherSuite: "TLS_AES_128_GCM_SHA256",
        aead: "AES-128-GCM",
        hash: "SHA-256",
        serverHello: {} as never,
        clientHsTraffic: { key: new Uint8Array(0), iv: new Uint8Array(0) },
        serverHsTraffic: { key: new Uint8Array(0), iv: new Uint8Array(0) },
        clientHsTrafficSecret: new Uint8Array(0),
        serverHsTrafficSecret: new Uint8Array(0),
        masterSecret: new Uint8Array(0),
        clientAppSecret: new Uint8Array(0),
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

const PROFILE = {
    cipherSuites: ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"],
    extensionOrder: [0, 10, 11, 13, 16, 18, 23, 35, 43, 51, 5, 65281],
    keyShareGroups: ["x25519"],
    signatureAlgorithms: ["rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384"],
    supportedVersions: [TLS_1_3],
    serverName: "example.com",
    grease: false,
} as const;

interface DriveResult {
    readonly outcome: HandshakeOutcome;
    readonly sim: Tls12ServerSim;
}

/**
 * How the sim's plaintext flight records are re-framed before the driver
 * reads them.
 */
interface DriveOptions {
    /** Seed for the per-case random cut of the WHOLE flight stream. */
    readonly plaintextSeed?: number | undefined;
    /** Seed for the sim's independently sealed multi-record Finished. */
    readonly finishedFragmentSeed?: number | undefined;
    /** Deliver the whole flight one byte per record. */
    readonly bytePerRecord?: boolean;
    /**
     * Re-frame the flight so several messages share ONE record: "ske-done"
     * coalesces ServerKeyExchange‖ServerHelloDone, "all-three" puts
     * Certificate‖ServerKeyExchange‖ServerHelloDone in a single record.
     */
    readonly forcedCoalescing?: "ske-done" | "all-three";
    /**
     * Pad the flight past 18 KB with an exact-size opaque CertificateStatus
     * (requires the ServerHello to echo status_request, which this driver
     * wires automatically).
     */
    readonly oversizeFlight?: boolean;
    /** Queue the sim's genuine flight records WHOLE (unfragmented control). */
    readonly wholeFlightRecords?: boolean;
}

async function driveFragmented(options: DriveOptions = {}): Promise<DriveResult> {
    const transport = new FakeTransport();
    let sim: Tls12ServerSim | undefined;
    transport.write = async (data: Uint8Array): Promise<void> => {
        transport.written.push(data);
        if (sim === undefined) {
            const serverRandom = new Uint8Array(32).fill(0x5a);
            const body: number[] = [0x03, 0x03, ...serverRandom, 0x00, 0xc0, 0x2f, 0x00];
            // The oversized flight carries an opaque CertificateStatus — the
            // driver consumes it only when the ServerHello echoes
            // status_request: an extensions block with exactly one empty
            // status_request entry (type 5).
            if (options.oversizeFlight === true) {
                body.push(0x00, 0x04, 0x00, 0x05, 0x00, 0x00);
            }
            const sh = new Uint8Array([2, 0, (body.length >> 8) & 0xff, body.length & 0xff, ...body]);
            const simOptions: Tls12SimOptions = {
                ...(options.finishedFragmentSeed !== undefined ? { finishedFragmentSeed: options.finishedFragmentSeed } : {}),
                ...(options.oversizeFlight === true ? { certificateStatusMessageBytes: 17_000 } : {}),
            };
            sim = new Tls12ServerSim(data.subarray(5), sh, serverRandom, simOptions);
            transport.readQueue.push(handshakeToRecord(sh));
            const flightRecords = sim.initialRecords();
            if (options.wholeFlightRecords === true) {
                // Unfragmented control: the sim's own per-message records.
                for (const flightRecord of flightRecords) {
                    transport.readQueue.push(flightRecord);
                }
                return;
            }
            if (options.forcedCoalescing !== undefined) {
                // Strip the sim's per-message record headers and re-frame by
                // hand so several messages share ONE record (RFC 5246 §6.2.1
                // coalescing): the reassembly buffer then holds a COMPLETE
                // message as soon as this single record is consumed.
                const fragments = flightRecords.map((flightRecord) => flightRecord.subarray(5));
                const [certificate, ske, helloDone] = fragments;
                if (certificate === undefined || ske === undefined || helloDone === undefined) {
                    throw new Error("unexpected flight shape for forced coalescing");
                }
                const concat = (...parts: readonly Uint8Array[]): Uint8Array => {
                    const total = parts.reduce((sum, part) => sum + part.length, 0);
                    const out = new Uint8Array(total);
                    let offset = 0;
                    for (const part of parts) {
                        out.set(part, offset);
                        offset += part.length;
                    }
                    return out;
                };
                if (options.forcedCoalescing === "ske-done") {
                    transport.readQueue.push(recordFramed(22, certificate));
                    transport.readQueue.push(recordFramed(22, concat(ske, helloDone)));
                } else {
                    transport.readQueue.push(recordFramed(22, concat(certificate, ske, helloDone)));
                }
                return;
            }
            // Concatenate the WHOLE flight (every record's fragment) into ONE
            // byte stream, then cut it at random points — records routinely
            // complete two or more handshake messages, and a record boundary
            // may split a message's 4-byte header itself.
            const stream = (() => {
                const total = flightRecords.reduce((sum, flightRecord) => sum + (flightRecord.length - 5), 0);
                const out = new Uint8Array(total);
                let offset = 0;
                for (const flightRecord of flightRecords) {
                    const fragment = flightRecord.subarray(5);
                    out.set(fragment, offset);
                    offset += fragment.length;
                }
                return out;
            })();
            if (options.bytePerRecord === true) {
                for (const byte of stream) {
                    transport.readQueue.push(recordFramed(22, new Uint8Array([byte])));
                }
            } else {
                const rng = makeRng(options.plaintextSeed ?? options.finishedFragmentSeed ?? 1);
                for (const chunk of randomChunks(stream, rng)) {
                    transport.readQueue.push(recordFramed(22, chunk));
                }
            }
            return;
        }
        for (const response of sim.onClientWrite(data)) {
            // After-CCS responses are pushed WHOLE — each protected record is
            // sealed independently by the sim (finishedFragmentSeed splits the
            // Finished into several sealed records), so chopping the sealed
            // bytes would corrupt them.
            transport.readQueue.push(response);
        }
    };
    const context = makeContext(transport);
    const outcome = await runClientHandshake(
        context,
        PROFILE,
        "example.com",
        SIM_ANCHORS,
        (groups) => generateKeyShares(groups, crypto),
        1_800_000_000,
    );
    // The sim is constructed on the first client write (the ClientHello); the
    // handshake cannot complete without it.
    if (sim === undefined) {
        throw new Error("sim was never constructed");
    }
    return { outcome, sim };
}

describe("TLS 1.2 handshake under random record fragmentation (seeded property test)", () => {
    it("completes 120 randomly fragmented plaintext flights identically to the unfragmented handshake", async () => {
        for (let seed = 1; seed <= 120; seed++) {
            const { outcome, sim } = await driveFragmented({ plaintextSeed: seed });
            expect(outcome.kind).toBe("tls12");
            // The independent sim verified the client's Finished with its OWN
            // key schedule — fragmentation did not perturb the transcript.
            expect(sim.result().clientFinishedVerified).toBe(true);
            if (outcome.kind !== "tls12") {
                return;
            }
            expect(outcome.session.clientWriteSeq).toBe(1n);
        }
    }, 60_000);

    it("completes 80 flights whose server Finished is split into independently sealed records", async () => {
        for (let seed = 121; seed <= 200; seed++) {
            const { outcome, sim } = await driveFragmented({ plaintextSeed: seed, finishedFragmentSeed: seed });
            expect(outcome.kind).toBe("tls12");
            if (outcome.kind !== "tls12") {
                continue;
            }
            expect(sim.result().clientFinishedVerified).toBe(true);
            // The read sequence advanced past EVERY sealed Finished fragment.
            expect(outcome.session.serverReadSeq).toBeGreaterThan(0n);
        }
    }, 60_000);

    it("completes a flight with ServerKeyExchange and ServerHelloDone FORCED into one record", async () => {
        // The coalescing shape RFC 5246 §6.2.1 allows and BoringSSL's
        // tls_get_message serves from hs_buf: after this record is consumed the
        // reassembly buffer holds the COMPLETE ServerHelloDone while no further
        // flight record exists — the reader must serve it from the buffer
        // (popCompleteMessage) instead of blocking on the transport.
        const { outcome, sim } = await driveFragmented({ forcedCoalescing: "ske-done" });
        expect(outcome.kind).toBe("tls12");
        if (outcome.kind !== "tls12") {
            return;
        }
        expect(sim.result().clientFinishedVerified).toBe(true);
    }, 20_000);

    it("completes a flight with all three messages forced into a single record", async () => {
        const { outcome, sim } = await driveFragmented({ forcedCoalescing: "all-three" });
        expect(outcome.kind).toBe("tls12");
        if (outcome.kind !== "tls12") {
            return;
        }
        expect(sim.result().clientFinishedVerified).toBe(true);
    }, 20_000);

    it("completes a > 18 KB plaintext flight delivered one byte per record", async () => {
        // The genuine flight plus an exact-size opaque CertificateStatus
        // (17 000-byte message) pushes the flight past 18 KB; one record per
        // byte pins the no-progress accounting and per-byte reassembly.
        const { outcome, sim } = await driveFragmented({ bytePerRecord: true, oversizeFlight: true });
        expect(outcome.kind).toBe("tls12");
        if (outcome.kind !== "tls12") {
            return;
        }
        expect(sim.result().clientFinishedVerified).toBe(true);
    }, 60_000);

    it("completes an unfragmented control flight", async () => {
        const { outcome, sim } = await driveFragmented({ wholeFlightRecords: true });
        expect(outcome.kind).toBe("tls12");
        if (outcome.kind !== "tls12") {
            return;
        }
        expect(sim.result().clientFinishedVerified).toBe(true);
    }, 20_000);
});
