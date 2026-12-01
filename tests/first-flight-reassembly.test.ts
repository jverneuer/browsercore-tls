/**
 * Plaintext FIRST-flight reassembly (RFC 8446 §5.1 / RFC 5246 §6.2.1).
 *
 * A handshake message MAY span several TLS records and several messages MAY
 * share one record. The encrypted server flight and post-handshake messages
 * already go through {@link HandshakeMessageReassembler}; this suite pins the
 * OTHER reader — the plaintext ServerHello (or HelloRetryRequest) and, on the
 * TLS 1.2 path, the rest of the server flight that follows it:
 *
 * - TLS 1.3: a ServerHello split across two records is reassembled before
 *   parsing, and a HelloRetryRequest split across records (the driver's second
 *   read path) still completes with the transcript hashed byte-identically to
 *   the un-fragmented delivery.
 * - TLS 1.2: the movein.mk shape — one record carrying ServerHello +
 *   Certificate + ServerKeyExchange + ServerHelloDone — completes, with the
 *   coalesced siblings served to their consumers instead of being dropped or
 *   treated as trailing bytes; a ServerHello alone per record keeps working;
 *   a ServerHello fragmented across two records is reassembled.
 *
 * Both transports drive the REAL server simulators (tests/server-sim.ts and
 * tests/tls12/tls12-server-sim.ts); the shaping transport only re-frames the
 * records the sim already produced, so the crypto and transcript oracle stay
 * independent of the packing under test.
 */

import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { FakeTransport } from "./fake-transport.js";
import { TlsServerSim, type ServerOptions } from "./server-sim.js";
import { createTestCryptoProvider } from "./test-helpers.js";
import { ContentType } from "../src/record/record.js";
import { runClientHandshake, runHandshake, type HandshakeContext } from "../src/connection/handshake-driver.js";
import { generateKeyShares } from "../src/tls.js";
import { deriveApplicationSecrets } from "../src/crypto/keySchedule.js";
import { transcriptHash } from "../src/connection/key-exchange.js";
import { resolveCertificatePolicy } from "../src/certificates/certificate-policy.js";
import { pemToDer } from "../src/certificates/pem.js";
import { TLS_1_3 } from "../src/types.js";
import type {
    AeadAlgorithm,
    ApplicationTrafficSecrets,
    CipherSuite,
    ClientHelloConfig,
    TrafficSecrets,
} from "../src/types.js";
import type { HashId } from "@browsercore/contracts";
import type { ServerHello } from "../src/handshake/handshake-types.js";
import { handshakeToRecord, Tls12ServerSim, type Tls12SimOptions } from "./tls12/tls12-server-sim.js";

const crypto = createTestCryptoProvider();

/** Fixed epoch for certificate validity (pure, no clock reads). */
const NOW = 1_800_000_000;

const SIM_ANCHORS: readonly Uint8Array[] = [
    pemToDer(readFileSync(fileURLToPath(new URL("./fixtures/certs/rsa-pss-sha384/ca.pem", import.meta.url)), "utf8")),
];

const TLS13_PROFILE: ClientHelloConfig = {
    cipherSuites: ["TLS_AES_128_GCM_SHA256"],
    extensionOrder: [0, 10, 11, 13, 16, 17613, 18, 23, 27, 35, 41, 43, 45, 5, 51, 65281],
    keyShareGroups: ["x25519"],
    signatureAlgorithms: ["ecdsa_secp256r1_sha256"],
    supportedVersions: [TLS_1_3],
    serverName: "example.com",
    grease: true,
};

const TLS12_PROFILE: ClientHelloConfig = {
    cipherSuites: ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"],
    extensionOrder: [0, 10, 11, 13, 16, 18, 23, 35, 43, 51, 5, 65281],
    keyShareGroups: ["x25519"],
    signatureAlgorithms: ["rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384"],
    supportedVersions: [TLS_1_3],
    serverName: "example.com",
    grease: false,
};

// ---------------------------------------------------------------------------
// Byte helpers.
// ---------------------------------------------------------------------------

function concatBytes(...chunks: readonly Uint8Array[]): Uint8Array {
    const total = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
        out.set(chunk, offset);
        offset += chunk.length;
    }
    return out;
}

/** Wrap raw fragment bytes as a record with the given content type. */
function frameRecord(contentType: number, fragment: Uint8Array): Uint8Array {
    const out = new Uint8Array(5 + fragment.length);
    out[0] = contentType;
    out[1] = 0x03;
    out[2] = 0x03;
    out[3] = (fragment.length >> 8) & 0xff;
    out[4] = fragment.length & 0xff;
    out.set(fragment, 5);
    return out;
}

/** Split one record's fragment across two records at `cut` bytes. */
function splitRecordFragment(record: Uint8Array, cut: number): readonly Uint8Array[] {
    const type = record[0] ?? ContentType.HANDSHAKE;
    const fragment = record.subarray(5);
    const at = Math.max(0, Math.min(cut, fragment.length));
    return [
        frameRecord(type, fragment.subarray(0, at)),
        frameRecord(type, fragment.subarray(at)),
    ];
}

// ---------------------------------------------------------------------------
// Handshake contexts (the driver's fields start as placeholders; it assigns
// them mid-handshake).
// ---------------------------------------------------------------------------

function tls13Context(transport: FakeTransport): HandshakeContext {
    return {
        transport,
        crypto,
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

function tls12Context(transport: FakeTransport): HandshakeContext {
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
        serverHello: {} as never,
        clientHsTraffic: traffic,
        serverHsTraffic: traffic,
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

// ---------------------------------------------------------------------------
// TLS 1.3: shape the sim's response records, then compare the transcript and
// application secrets against the un-fragmented stream the sim produced.
// ---------------------------------------------------------------------------

type RecordShaper = (records: readonly Uint8Array[]) => readonly Uint8Array[];

/** Split the FIRST response record of every sim batch (ServerHello / HRR). */
function splitFirstRecordAt(cut: (fragmentLength: number) => number): RecordShaper {
    return (records) => {
        const [first, ...rest] = records;
        if (first === undefined) {
            return rest;
        }
        return [...splitRecordFragment(first, cut(first.length - 5)), ...rest];
    };
}

class ShapingTransport extends FakeTransport {
    private readonly sim: TlsServerSim;
    private readonly shape: RecordShaper;

    constructor(sim: TlsServerSim, shape: RecordShaper) {
        super();
        this.sim = sim;
        this.shape = shape;
    }

    public override async write(data: Uint8Array): Promise<void> {
        await super.write(data);
        if (data.length > 0 && data[0] === ContentType.HANDSHAKE) {
            this.sim.onClientHello(data);
            for (const record of this.shape(this.sim.responses)) {
                this.readQueue.push(record);
            }
        }
    }
}

interface Tls13Run {
    readonly context: HandshakeContext;
    readonly secrets: ApplicationTrafficSecrets;
    readonly sim: TlsServerSim;
}

async function runTls13Shaped(simOptions: ServerOptions, shape: RecordShaper): Promise<Tls13Run> {
    const sim = new TlsServerSim(simOptions);
    const transport = new ShapingTransport(sim, shape);
    const context = tls13Context(transport);
    const secrets = await runHandshake(
        context,
        TLS13_PROFILE,
        "example.com",
        [],
        (groups) => generateKeyShares(groups, crypto),
        NOW,
    );
    return { context, secrets, sim };
}

/**
 * Assert the transcript hashes exactly the un-fragmented message stream the
 * sim produced (hello transcript + encrypted flight) and the application
 * secrets equal the ones derived from that stream — the invariant that record
 * packing must never change.
 */
function expectTranscriptAndSecretsToMatchSim(run: Tls13Run): void {
    const flight = run.sim.lastFlight;
    expect(flight).toBeDefined();
    if (flight === undefined) {
        return;
    }
    const expectedThroughServerFinished: Uint8Array[] = [
        ...flight.helloTranscript,
        flight.encryptedExtensions,
        flight.certificate,
        flight.certificateVerify,
        flight.finished,
    ];
    expect(run.context.transcript.slice(0, expectedThroughServerFinished.length)).toEqual(expectedThroughServerFinished);
    // The client Finished is the only further transcript entry.
    expect(run.context.transcript).toHaveLength(expectedThroughServerFinished.length + 1);

    const expectedApp = deriveApplicationSecrets(
        flight.masterSecret,
        transcriptHash(expectedThroughServerFinished, "SHA-256", crypto),
        "TLS_AES_128_GCM_SHA256",
        crypto,
    );
    expect(run.secrets.client.key).toEqual(expectedApp.client.key);
    expect(run.secrets.client.iv).toEqual(expectedApp.client.iv);
    expect(run.secrets.server.key).toEqual(expectedApp.server.key);
    expect(run.secrets.server.iv).toEqual(expectedApp.server.iv);
}

describe("plaintext first flight reassembly — TLS 1.3 (RFC 8446 §5.1)", () => {
    it("reassembles a ServerHello split across two records at several positions", async () => {
        for (const cut of [
            () => 1,
            () => 4,
            (length: number) => Math.floor(length / 2),
            (length: number) => length - 1,
        ] as const) {
            const run = await runTls13Shaped({}, splitFirstRecordAt(cut));
            expectTranscriptAndSecretsToMatchSim(run);
        }
    });

    it("hashes the un-fragmented ServerHello byte-identically (control)", async () => {
        const identity: RecordShaper = (records) => records;
        const run = await runTls13Shaped({}, identity);
        expectTranscriptAndSecretsToMatchSim(run);
    });

    it("reassembles a HelloRetryRequest and the real ServerHello when each spans two records", async () => {
        // The shaping transport splits the first record of EVERY sim batch, so
        // the HRR (first ClientHello) and the real ServerHello (second
        // ClientHello — the driver's second read path) are both fragmented.
        const run = await runTls13Shaped(
            { helloRetryRequest: { selectedGroup: "x25519" } },
            splitFirstRecordAt((length) => Math.floor(length / 2)),
        );
        expectTranscriptAndSecretsToMatchSim(run);
    });
});

// ---------------------------------------------------------------------------
// TLS 1.2: shape the ServerHello record and the sim's flight records.
// ---------------------------------------------------------------------------

type Tls12Shape = (
    serverHelloRecord: Uint8Array,
    flightRecords: readonly Uint8Array[],
) => readonly Uint8Array[];

/** Build a ServerHello MESSAGE with an empty renegotiation_info extension. */
function buildTls12ServerHello(serverRandom: Uint8Array): Uint8Array {
    const extension = [0xff, 0x01, 0x00, 0x01, 0x00]; // renegotiation_info, empty payload
    const extensionsBlock = [0x00, extension.length, ...extension];
    const body: number[] = [
        0x03, 0x03, // legacy_version
        ...serverRandom,
        0x00, // empty session_id
        0xc0, 0x2f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        0x00, // compression null
        ...extensionsBlock,
    ];
    const message = new Uint8Array(4 + body.length);
    message[0] = 2; // ServerHello
    message[1] = 0;
    message[2] = (body.length >> 8) & 0xff;
    message[3] = body.length & 0xff;
    message.set(new Uint8Array(body), 4);
    return message;
}

interface Tls12Run {
    readonly outcome: Awaited<ReturnType<typeof runClientHandshake>>;
    readonly sim: Tls12ServerSim;
    readonly context: HandshakeContext;
}

async function driveTls12(simOptions: Tls12SimOptions, shape?: Tls12Shape): Promise<Tls12Run> {
    const transport = new FakeTransport();
    let sim: Tls12ServerSim | undefined;
    transport.write = async (data: Uint8Array): Promise<void> => {
        transport.written.push(data);
        if (sim === undefined) {
            const serverRandom = new Uint8Array(32).fill(0x5a);
            const hello = buildTls12ServerHello(serverRandom);
            sim = new Tls12ServerSim(data.subarray(5), hello, serverRandom, simOptions);
            const serverHelloRecord = handshakeToRecord(hello);
            const flight = sim.initialRecords();
            const initial = shape === undefined ? [serverHelloRecord, ...flight] : shape(serverHelloRecord, flight);
            for (const record of initial) {
                transport.readQueue.push(record);
            }
            return;
        }
        for (const record of sim.onClientWrite(data)) {
            transport.readQueue.push(record);
        }
    };
    const context = tls12Context(transport);
    const outcome = await runClientHandshake(
        context,
        TLS12_PROFILE,
        "example.com",
        SIM_ANCHORS,
        (groups) => generateKeyShares(groups, crypto),
        NOW,
    );
    if (sim === undefined) {
        throw new Error("the server sim was never constructed");
    }
    return { outcome, sim, context };
}

/** Coalesce the ServerHello and every plaintext handshake flight record into ONE record. */
const coalesceFirstFlight: Tls12Shape = (serverHelloRecord, flightRecords) => {
    const fragments: Uint8Array[] = [];
    const tail: Uint8Array[] = [];
    for (const record of [serverHelloRecord, ...flightRecords]) {
        if ((record[0] ?? 0) === ContentType.HANDSHAKE) {
            fragments.push(record.subarray(5));
        } else {
            tail.push(record);
        }
    }
    return [frameRecord(ContentType.HANDSHAKE, concatBytes(...fragments)), ...tail];
};

/** Split the ServerHello across two records; leave the rest of the flight untouched. */
function splitServerHelloAcrossTwoRecords(cut: (length: number) => number): Tls12Shape {
    return (serverHelloRecord, flightRecords) => [
        ...splitRecordFragment(serverHelloRecord, cut(serverHelloRecord.length - 5)),
        ...flightRecords,
    ];
}

describe("plaintext first flight reassembly — TLS 1.2 (RFC 5246 §6.2.1)", () => {
    it("completes when ServerHello, Certificate, ServerKeyExchange and ServerHelloDone share one record (the movein.mk shape)", async () => {
        const { outcome, sim } = await driveTls12({}, coalesceFirstFlight);
        expect(outcome.kind).toBe("tls12");
        // The independent sim's OWN key schedule verified the client Finished:
        // a dropped or mis-framed sibling would desynchronize the transcript.
        expect(sim.result().clientFinishedVerified).toBe(true);
    }, 20_000);

    it("still completes when ServerHello occupies its own record (control)", async () => {
        const { outcome, sim } = await driveTls12({});
        expect(outcome.kind).toBe("tls12");
        expect(sim.result().clientFinishedVerified).toBe(true);
    }, 20_000);

    it("reassembles a ServerHello fragmented across two records", async () => {
        for (const cut of [
            () => 1,
            () => 4,
            (length: number) => Math.floor(length / 2),
            (length: number) => length - 1,
        ] as const) {
            const { outcome, sim } = await driveTls12({}, splitServerHelloAcrossTwoRecords(cut));
            expect(outcome.kind).toBe("tls12");
            expect(sim.result().clientFinishedVerified).toBe(true);
        }
    }, 20_000);

    it("completes when the whole first flight is fragmented across random records", async () => {
        // Concatenate ServerHello + flight into one byte stream and cut it into
        // 1..300-byte records with a deterministic LCG, so record boundaries
        // land mid-header and several messages complete in one record.
        const rng = (() => {
            let state = 0x1234_5678 >>> 0;
            return () => {
                state = (state * 1_664_525 + 1_013_904_223) >>> 0;
                return state / 0x1_0000_0000;
            };
        })();
        const shape: Tls12Shape = (serverHelloRecord, flightRecords) => {
            const stream = concatBytes(serverHelloRecord.subarray(5), ...flightRecords.map((record) => record.subarray(5)));
            const records: Uint8Array[] = [];
            let offset = 0;
            while (offset < stream.length) {
                const size = 1 + Math.floor(rng() * 300);
                const end = Math.min(offset + size, stream.length);
                records.push(frameRecord(ContentType.HANDSHAKE, stream.subarray(offset, end)));
                offset = end;
            }
            return records;
        };
        const { outcome, sim } = await driveTls12({}, shape);
        expect(outcome.kind).toBe("tls12");
        expect(sim.result().clientFinishedVerified).toBe(true);
    }, 20_000);
});
