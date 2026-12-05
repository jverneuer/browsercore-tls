/**
 * The server's middlebox-compatibility ChangeCipherSpec (tls#143, RFC 8446 §5
 * third paragraph / Appendix D.4).
 *
 * bing.com answers the ClientHello with `HelloRetryRequest + ChangeCipherSpec`
 * in ONE flight (`22.303(…)` then `20.303(1)`). RFC 8446 §5 requires an
 * unencrypted CCS whose body is exactly the single byte `0x01` to be dropped
 * "without further processing" — detected BEFORE deprotection when it appears
 * among protected records — and any other CCS value or length to abort with
 * fatal `unexpected_message` (10), not `handshake_failure` (40).
 *
 * Every handshake test drives the real `connectTls` entry point over a
 * scripted transport backed by the repo's TlsServerSim (real crypto), so the
 * asserted bytes are what would go on the wire. The first three tests are the
 * mutation pin: restoring the old "throw on every non-handshake record"
 * behaviour turns them red.
 */

import { describe, expect, it } from "vitest";
import type { CryptoProvider } from "@browsercore/contracts";
import { connectTls } from "../src/tls.js";
import { ContentType, encryptRecord, serializeRecordHeader } from "../src/record/record.js";
import { AlertDescription, TlsHandshakeFramingError } from "../src/errors.js";
import { TLS_1_3, type ClientHelloConfig } from "../src/types.js";
import { dropCompatibilityChangeCipherSpec, readEncryptedRecord, xorNonce } from "../src/connection/record-layer.js";
import { FakeTransport } from "./fake-transport.js";
import { TlsServerSim } from "./server-sim.js";
import { createMockEventProvider, createTestCryptoProvider } from "./test-helpers.js";

const crypto = createTestCryptoProvider();

const PROFILE: ClientHelloConfig = {
    cipherSuites: ["TLS_AES_128_GCM_SHA256"],
    extensionOrder: [0, 10, 11, 13, 16, 18, 23, 35, 43, 51, 5, 65281],
    keyShareGroups: ["x25519"],
    signatureAlgorithms: ["ecdsa_secp256r1_sha256"],
    supportedVersions: [TLS_1_3],
    serverName: "example.com",
    grease: false,
};

/** The fatal alert record this client must send for a malformed CCS. */
const UNEXPECTED_MESSAGE_ALERT = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x0a];

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
    const total = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
        out.set(chunk, offset);
        offset += chunk.length;
    }
    return out;
}

/** Build a raw ChangeCipherSpec record: `14 03 03 00 <len> <body…>` (RFC 8446 §5). */
function ccsRecord(body: readonly number[]): Uint8Array {
    return concatBytes(
        serializeRecordHeader(ContentType.CHANGE_CIPHER_SPEC, body.length),
        new Uint8Array(body),
    );
}

/** A transport that drives the sim on every HANDSHAKE write and records the server flights. */
class HandshakeTransport extends FakeTransport {
    private readonly sim: TlsServerSim;
    /** Every record the sim sent, in wire order across both ClientHellos. */
    public readonly serverRecords: Uint8Array[] = [];

    constructor(sim: TlsServerSim) {
        super();
        this.sim = sim;
    }

    public override async write(data: Uint8Array): Promise<void> {
        await super.write(data);
        if (data.length > 0 && data[0] === ContentType.HANDSHAKE) {
            this.sim.onClientHello(data);
            for (const response of this.sim.responses) {
                this.serverRecords.push(response);
                this.readQueue.push(response);
            }
        }
    }
}

async function connectWith(
    transport: FakeTransport,
    profile: ClientHelloConfig = PROFILE,
    provider: CryptoProvider = crypto,
): Promise<Awaited<ReturnType<typeof connectTls>>> {
    return connectTls({
        transport,
        crypto: provider,
        serverName: "example.com",
        profile,
        certificateVerification: "none",
        events: createMockEventProvider(),
    });
}

describe("the server's compatibility ChangeCipherSpec (tls#143)", () => {
    it("(a) tolerates HelloRetryRequest + CCS in ONE flight (the bing.com shape) and connects", async () => {
        // Wire shape asserted from the issue: `22.303(88)` (HRR) then
        // `20.303(1)` (dummy CCS) in the same server flight.
        const sim = new TlsServerSim({
            helloRetryRequest: { selectedGroup: "x25519" },
            extraRecordsAfterHelloRetryRequest: [ccsRecord([0x01])],
        });
        const transport = new HandshakeTransport(sim);
        const conn = await connectWith(transport);
        expect(conn.state.state).toBe("open");
        expect(conn.protocolVersion).toBe(TLS_1_3);
        // The sim's HRR flight is exactly HRR record then CCS record.
        expect(transport.serverRecords[0]?.[0]).toBe(ContentType.HANDSHAKE);
        expect(transport.serverRecords[1]).toEqual(ccsRecord([0x01]));
        // Client wrote: ClientHello_1, its own compatibility CCS, ClientHello_2,
        // then the encrypted Finished — the buffered CCS never aborted it.
        expect(transport.written.map((write) => write[0])).toEqual([
            ContentType.HANDSHAKE,
            ContentType.CHANGE_CIPHER_SPEC,
            ContentType.HANDSHAKE,
            ContentType.APPLICATION_DATA,
        ]);
    });

    it("(b) drops a CCS that arrives alone before the ServerHello (first plaintext read) and connects", async () => {
        const sim = new TlsServerSim({ recordsBeforeServerHello: [ccsRecord([0x01])] });
        const transport = new HandshakeTransport(sim);
        const conn = await connectWith(transport);
        expect(conn.state.state).toBe("open");
        expect(conn.protocolVersion).toBe(TLS_1_3);
        expect(transport.serverRecords[0]).toEqual(ccsRecord([0x01]));
        expect(transport.serverRecords[1]?.[0]).toBe(ContentType.HANDSHAKE);
    });

    it("(c) drops a CCS between the two ClientHellos ahead of the real ServerHello and connects", async () => {
        // Stateless-server shape (RFC 8446 §4.1.3): HRR first, then the CCS
        // lands before the real ServerHello — the drop happens on the SECOND
        // plaintext read, after ClientHello_2 has been sent.
        const sim = new TlsServerSim({
            helloRetryRequest: { selectedGroup: "x25519" },
            recordsBeforeServerHello: [ccsRecord([0x01])],
        });
        const transport = new HandshakeTransport(sim);
        const conn = await connectWith(transport);
        expect(conn.state.state).toBe("open");
        expect(conn.protocolVersion).toBe(TLS_1_3);
        expect(transport.serverRecords[0]?.[0]).toBe(ContentType.HANDSHAKE); // HRR
        expect(transport.serverRecords[1]).toEqual(ccsRecord([0x01]));
        expect(transport.serverRecords[2]?.[0]).toBe(ContentType.HANDSHAKE); // real ServerHello
    });

    it("(d) drops a valid CCS arriving where PROTECTED records are expected (after the keys exist)", async () => {
        // The CCS sits between the ServerHello and the encrypted flight, i.e.
        // after the handshake traffic secrets were derived. It must be detected
        // by outer content type BEFORE deprotection and consume no AEAD seq.
        const sim = new TlsServerSim({ sendCcs: true });
        const transport = new HandshakeTransport(sim);
        const conn = await connectWith(transport);
        expect(conn.state.state).toBe("open");
        expect(conn.protocolVersion).toBe(TLS_1_3);
        expect(transport.serverRecords[0]?.[0]).toBe(ContentType.HANDSHAKE);
        expect(transport.serverRecords[1]).toEqual(ccsRecord([0x01]));
        expect(transport.serverRecords[2]?.[0]).toBe(ContentType.APPLICATION_DATA);
    });

    it.each([
        { label: "body 0x02", body: [0x02] },
        { label: "two-byte body", body: [0x01, 0x00] },
    ])("(e) aborts with unexpected_message (10) for a malformed CCS ($label) and derives no key material", async ({ body }) => {
        // The malformed CCS follows a VALID HelloRetryRequest, so the client
        // has parsed the HRR but has NOT derived any key material yet.
        const sim = new TlsServerSim({
            helloRetryRequest: { selectedGroup: "x25519" },
            extraRecordsAfterHelloRetryRequest: [ccsRecord(body)],
        });
        const transport = new HandshakeTransport(sim);
        const error: unknown = await connectWith(transport).catch((caught: unknown) => caught);
        expect(error).toBeInstanceOf(TlsHandshakeFramingError);
        expect((error as TlsHandshakeFramingError).alertDescription).toBe(AlertDescription.UNEXPECTED_MESSAGE);
        expect(AlertDescription.UNEXPECTED_MESSAGE).toBe(10);
        // The fatal alert goes out in clear before the handshake keys exist:
        // 15 03 03 00 02 02 0a (fatal unexpected_message).
        const last = transport.written[transport.written.length - 1];
        expect(last).toBeDefined();
        expect(Array.from(last ?? new Uint8Array(0))).toEqual(UNEXPECTED_MESSAGE_ALERT);
        // No APPLICATION_DATA record was ever written: nothing was encrypted,
        // hence no key material was derived before the abort.
        expect(transport.written.some((write) => write[0] === ContentType.APPLICATION_DATA)).toBe(false);
    });

    it("(f) aborts unexpected_message (10) for a malformed CCS in the protected phase", async () => {
        // After the ServerHello the handshake traffic keys exist, so the CCS
        // arrives where protected records are expected; the body check still
        // runs before deprotection and aborts with 10 rather than decrypt_error.
        const sim = new TlsServerSim({ sendCcs: true, sendCcsBody: [0x02] });
        const transport = new HandshakeTransport(sim);
        const error: unknown = await connectWith(transport).catch((caught: unknown) => caught);
        expect(error).toBeInstanceOf(TlsHandshakeFramingError);
        expect((error as TlsHandshakeFramingError).alertDescription).toBe(AlertDescription.UNEXPECTED_MESSAGE);
    });
});

// ---------------------------------------------------------------------------
// readEncryptedRecord (post-handshake reader): the CCS check precedes AEAD.
// ---------------------------------------------------------------------------

const APP_TRAFFIC = {
    key: new Uint8Array(16).fill(0xde),
    iv: new Uint8Array(12).fill(0xf0),
};

function encryptApplicationRecord(content: Uint8Array, seq: number): Uint8Array {
    const plaintext = concatBytes(content, new Uint8Array([ContentType.APPLICATION_DATA]));
    const header = serializeRecordHeader(ContentType.APPLICATION_DATA, plaintext.length + 16);
    const ciphertext = encryptRecord(plaintext, APP_TRAFFIC.key, xorNonce(APP_TRAFFIC.iv, seq), header, "AES-128-GCM", crypto);
    return concatBytes(header, ciphertext);
}

describe("readEncryptedRecord — compatibility CCS before deprotection", () => {
    it("drops a leading CCS and decrypts the following record at the caller's sequence number", async () => {
        const payload = new TextEncoder().encode("application bytes");
        // Encrypted with seq=0: if the CCS wrongly consumed a sequence number,
        // the nonce would be wrong and AEAD authentication would fail.
        const stream = concatBytes(ccsRecord([0x01]), encryptApplicationRecord(payload, 0));
        const result = await readEncryptedRecord(stream, new FakeTransport(), "AES-128-GCM", APP_TRAFFIC, 0, crypto);
        expect(result.innerType).toBe(ContentType.APPLICATION_DATA);
        expect(result.content).toEqual(payload);
        expect(result.readBuffer.length).toBe(0);
    });

    it("aborts unexpected_message (10) for a malformed CCS instead of attempting decryption", async () => {
        const payload = new TextEncoder().encode("application bytes");
        const stream = concatBytes(ccsRecord([0x02]), encryptApplicationRecord(payload, 0));
        const error: unknown = await readEncryptedRecord(stream, new FakeTransport(), "AES-128-GCM", APP_TRAFFIC, 0, crypto).catch(
            (caught: unknown) => caught,
        );
        expect(error).toBeInstanceOf(TlsHandshakeFramingError);
        expect((error as TlsHandshakeFramingError).alertDescription).toBe(AlertDescription.UNEXPECTED_MESSAGE);
    });
});

// ---------------------------------------------------------------------------
// Mutation pin: the helper itself accepts exactly the single byte 0x01.
// ---------------------------------------------------------------------------

describe("dropCompatibilityChangeCipherSpec", () => {
    it("accepts only the exact single byte 0x01 and passes non-CCS records through", () => {
        expect(dropCompatibilityChangeCipherSpec(ContentType.CHANGE_CIPHER_SPEC, new Uint8Array([0x01]), "application")).toBe(true);
        expect(dropCompatibilityChangeCipherSpec(ContentType.APPLICATION_DATA, new Uint8Array([0x01]), "application")).toBe(false);
        expect(dropCompatibilityChangeCipherSpec(ContentType.HANDSHAKE, new Uint8Array([0x01]), "application")).toBe(false);
    });

    it.each([
        { label: "wrong value 0x02", body: [0x02] },
        { label: "two-byte body", body: [0x01, 0x00] },
        { label: "zero value", body: [0x00] },
        { label: "empty body", body: [] },
    ])("rejects a malformed CCS ($label) with unexpected_message (10)", ({ body }) => {
        let caught: unknown;
        try {
            dropCompatibilityChangeCipherSpec(ContentType.CHANGE_CIPHER_SPEC, new Uint8Array(body), "application");
        } catch (error) {
            caught = error;
        }
        expect(caught).toBeInstanceOf(TlsHandshakeFramingError);
        expect((caught as TlsHandshakeFramingError).alertDescription).toBe(AlertDescription.UNEXPECTED_MESSAGE);
        expect((caught as TlsHandshakeFramingError).phase).toBe("application");
    });
});
