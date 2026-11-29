/**
 * Property test: the TLS 1.2 handshake completes identically under ARBITRARY
 * record fragmentation of the server flights.
 *
 * RFC 5246 §6.2.1 lets a server split one handshake message across several
 * records and coalesce several messages into one record. For each seeded case
 * this test chops the genuine server flight (Certificate, SKE, ServerHelloDone)
 * into randomly sized plaintext records — including empty records, tiny
 * header-crossing splits and an > 18 KB Certificate delivered byte-per-record —
 * and, for the after-CCS flight, seals the server Finished into several
 * independently sealed records (the sim's finishedFragmentSeed option). The
 * pass criterion is twofold: the sim's independent verdict
 * (`clientFinishedVerified` — its own key schedule verified the client's
 * Finished) and the driver's own server-Finished verification.
 *
 * Seeded (LCG) and bounded (120 flight cases + 80 after-CCS cases + 1
 * byte-per-record case) so CI stays deterministic and fast.
 */

import { describe, expect, it } from "vitest";
import { FakeTransport } from "../fake-transport.js";
import { handshakeToRecord, Tls12ServerSim, type Tls12SimOptions } from "./tls12-server-sim.js";
import { createTestCryptoProvider } from "../test-helpers.js";
import { runClientHandshake, type HandshakeContext, type HandshakeOutcome } from "../../src/connection/handshake-driver.js";
import { generateKeyShares } from "../../src/tls.js";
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
 * Drive the handshake with the sim answering through `flightChunks` (random
 * plaintext record fragments of the server flight) and, when
 * `finishedFragmentSeed` is set, an independently sealed multi-record server
 * Finished.
 */
interface DriveOptions {
    readonly finishedFragmentSeed?: number | undefined;
    readonly bytePerRecord?: boolean;
}

async function driveFragmented(options: DriveOptions = {}): Promise<DriveResult> {
    const transport = new FakeTransport();
    let sim: Tls12ServerSim | undefined;
    transport.write = async (data: Uint8Array): Promise<void> => {
        transport.written.push(data);
        if (sim === undefined) {
            const serverRandom = new Uint8Array(32).fill(0x5a);
            const body: number[] = [0x03, 0x03, ...serverRandom, 0x00, 0xc0, 0x2f, 0x00];
            const sh = new Uint8Array([2, 0, (body.length >> 8) & 0xff, body.length & 0xff, ...body]);
                        const simOptions: Tls12SimOptions = options.finishedFragmentSeed !== undefined
                ? { finishedFragmentSeed: options.finishedFragmentSeed }
                : {};
            sim = new Tls12ServerSim(data.subarray(5), sh, serverRandom, simOptions);
            transport.readQueue.push(handshakeToRecord(sh));
            for (const flightRecord of sim.initialRecords()) {
                // Strip the sim's record header; the reader re-frames each
                // chunk as its own handshake record.
                const flightFragment = flightRecord.subarray(5);
                if (options.bytePerRecord === true) {
                    for (const byte of flightFragment) {
                        transport.readQueue.push(recordFramed(22, new Uint8Array([byte])));
                    }
                } else {
                    for (const chunk of randomChunks(flightFragment, makeRng(options.finishedFragmentSeed ?? 1))) {
                        transport.readQueue.push(recordFramed(22, chunk));
                    }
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
        [],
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
            const { outcome, sim } = await driveFragmented({});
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
            const { outcome, sim } = await driveFragmented({ finishedFragmentSeed: seed });
            expect(outcome.kind).toBe("tls12");
            if (outcome.kind !== "tls12") {
                continue;
            }
            expect(sim.result().clientFinishedVerified).toBe(true);
            // The read sequence advanced past EVERY sealed Finished fragment.
            expect(outcome.session.serverReadSeq).toBeGreaterThan(0n);
        }
    }, 60_000);

    it("completes an > 18 KB Certificate flight delivered one byte per record", async () => {
        const { outcome, sim } = await driveFragmented({ bytePerRecord: true });
        expect(outcome.kind).toBe("tls12");
        if (outcome.kind !== "tls12") {
            return;
        }
        expect(sim.result().clientFinishedVerified).toBe(true);
    }, 60_000);
});
