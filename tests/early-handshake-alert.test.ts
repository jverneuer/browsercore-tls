/**
 * Early-handshake fatal alerts (tls#130).
 *
 * Before record protection is active on the client's write side — TLS 1.3
 * before the client handshake traffic keys are derived, TLS 1.2 before the
 * client ChangeCipherSpec is sent — `TlsConnectionImpl.sendAlert` writes a
 * FATAL alert as ONE plaintext record `15 03 <version> 00 02 02 <description>`.
 * `<version>` is 0x0301 until the ServerHello's version seam has selected a
 * version and 0x0303 after (tls#139): BoringSSL's `tls_record_version`
 * (ssl/tls_record.cc:78-88) returns TLS 1.0 while `ssl->s3->version` is unset
 * and freezes TLS 1.3 at TLS 1.2, and Chrome 158 sends `15 03 01 …` for a
 * truncated ServerHello or an unoffered version but `15 03 03 …` for a
 * rejection after the seam. The write cipher state is still the null cipher at
 * every ServerHello rejection (the seal key is installed only at
 * `tls13_set_traffic_key(..., evp_aead_seal, ...)`, ssl/tls13_client.cc:644,
 * AFTER every ServerHello rejection path).
 *
 * Every test drives the real `connectTls` entry point over a scripted
 * in-memory transport that records every write, so the asserted bytes are what
 * would go on the wire. After protection is active the alert is sealed and no
 * plaintext `15 03 0X 00 02` record may appear.
 */

import { describe, expect, it, vi } from "vitest";
import type { CryptoProvider } from "@browsercore/contracts";
import { connectTls } from "../src/tls.js";
import { TlsConnectionImpl } from "../src/tls.js";
import { ContentType } from "../src/record/record.js";
import {
    Tls12IllegalParameterError,
    Tls12ProtocolVersionError,
    TlsHandshakeError,
    TlsPskSelectionError,
} from "../src/errors.js";
import { TLS_1_3, type ClientHelloConfig } from "../src/types.js";
import { FakeTransport } from "./fake-transport.js";
import { createMockEventProvider, createTestCryptoProvider } from "./test-helpers.js";
import { handshakeToRecord, record, Tls12ServerSim, type Tls12SimOptions } from "./tls12/tls12-server-sim.js";
import { TlsServerSim } from "./server-sim.js";

const crypto = createTestCryptoProvider();

/** A profile that offers one TLS 1.2 suite and the TLS 1.3 suites. */
const PROFILE: ClientHelloConfig = {
    cipherSuites: [
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_AES_128_GCM_SHA256",
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256",
    ],
    extensionOrder: [0, 10, 11, 13, 16, 18, 23, 35, 43, 51, 5, 65281],
    keyShareGroups: ["x25519"],
    signatureAlgorithms: ["rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384"],
    supportedVersions: [TLS_1_3],
    serverName: "example.com",
    grease: false,
};

const SERVER_RANDOM = new Uint8Array(32).fill(0x5a);

/**
 * The plaintext fatal alert record AFTER the ServerHello's version seam has
 * selected a version (TLS 1.2's own version, TLS 1.3's frozen TLS 1.2 value).
 */
const PLAINTEXT_ALERT_PREFIX = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02];

/**
 * The plaintext fatal alert record BEFORE the version seam selected a version
 * (BoringSSL `tls_record_version`, ssl/tls_record.cc:78-88; Chrome 158's
 * `15 03 01 …` for a truncated ServerHello or an unoffered version).
 */
const SEAM_ALERT_PREFIX = [0x15, 0x03, 0x01, 0x00, 0x02, 0x02];

/** Build a handshake message (4-byte header + body). */
function handshakeMessage(type: number, body: readonly number[]): Uint8Array {
    const message = new Uint8Array(4 + body.length);
    message[0] = type;
    message[1] = 0;
    message[2] = (body.length >> 8) & 0xff;
    message[3] = body.length & 0xff;
    message.set(new Uint8Array(body), 4);
    return message;
}

/** A TLS 1.2 ServerHello message (legacy_version 0x0303, no extensions). */
function tls12ServerHelloMessage(
    serverRandom: Uint8Array,
    options: {
        readonly cipherSuite?: readonly [number, number];
        readonly legacyVersion?: readonly [number, number];
    } = {},
): Uint8Array {
    const body: number[] = [
        ...(options.legacyVersion ?? [0x03, 0x03]),
        ...serverRandom,
        0x00, // empty session_id
        ...(options.cipherSuite ?? [0xc0, 0x2f]),
        0x00, // null compression
    ];
    return handshakeMessage(2, body);
}

/** A TLS 1.3 ServerHello message (supported_versions 0x0304). */
function tls13ServerHelloMessage(
    serverRandom: Uint8Array,
    options: {
        readonly cipherSuite: readonly [number, number];
        readonly extensions: readonly { readonly type: number; readonly data: readonly number[] }[];
    },
): Uint8Array {
    const entries: number[] = [];
    for (const extension of options.extensions) {
        entries.push(
            (extension.type >> 8) & 0xff,
            extension.type & 0xff,
            (extension.data.length >> 8) & 0xff,
            extension.data.length & 0xff,
            ...extension.data,
        );
    }
    const body: number[] = [
        0x03,
        0x03,
        ...serverRandom,
        0x00, // empty session_id
        ...options.cipherSuite,
        0x00, // null compression
        (entries.length >> 8) & 0xff,
        entries.length & 0xff,
        ...entries,
    ];
    return handshakeMessage(2, body);
}

/** The transport write at `index`, with a clear failure when it is missing. */
function writeAt(transport: FakeTransport, index: number): Uint8Array {
    const write = transport.written[index];
    if (write === undefined) {
        throw new Error(`expected write #${index}, got ${transport.written.length} write(s)`);
    }
    return write;
}

/** Every write that is a plaintext fatal alert record (`15 03 0X 00 02 02 …`, either record version). */
function plaintextAlertWrites(transport: FakeTransport): Uint8Array[] {
    return transport.written.filter(
        (write) =>
            write.length >= PLAINTEXT_ALERT_PREFIX.length &&
            write[0] === 0x15 &&
            write[1] === 0x03 &&
            (write[2] === 0x03 || write[2] === 0x01) &&
            write[3] === 0x00 &&
            write[4] === 0x02 &&
            write[5] === 0x02,
    );
}

/** A transport that answers the first client write with queued records. */
class ServerHelloTransport extends FakeTransport {
    private responded = false;

    constructor(private readonly respond: () => readonly Uint8Array[]) {
        super();
    }

    public override async write(data: Uint8Array): Promise<void> {
        await super.write(data);
        if (!this.responded) {
            this.responded = true;
            for (const bytes of this.respond()) {
                this.readQueue.push(bytes);
            }
        }
    }
}

/** Drive `connectTls` and return the rejection (the test asserts on it). */
async function connectWith(
    transport: FakeTransport,
    profile: ClientHelloConfig = PROFILE,
    provider: CryptoProvider = crypto,
): Promise<unknown> {
    return connectTls({
        transport,
        crypto: provider,
        serverName: "example.com",
        profile,
        certificateVerification: "none",
        events: createMockEventProvider(),
    }).catch((error: unknown) => error);
}

/** TLS 1.2 sim transport: answers the ClientHello with the scripted ServerHello + flight. */
class Tls12SimTransport extends FakeTransport {
    private sim: Tls12ServerSim | undefined;

    constructor(
        private readonly simOptions: Tls12SimOptions,
        private readonly hello: Uint8Array,
        private readonly serverRandom: Uint8Array,
    ) {
        super();
    }

    public override async write(data: Uint8Array): Promise<void> {
        await super.write(data);
        if (this.sim === undefined) {
            this.sim = new Tls12ServerSim(data.subarray(5), this.hello, this.serverRandom, this.simOptions);
            this.readQueue.push(handshakeToRecord(this.hello));
            for (const bytes of this.sim.initialRecords()) {
                this.readQueue.push(bytes);
            }
            return;
        }
        for (const bytes of this.sim.onClientWrite(data)) {
            this.readQueue.push(bytes);
        }
    }
}

/** TLS 1.3 sim transport: answers each ClientHello with the simulator's flight. */
class Tls13SimTransport extends FakeTransport {
    private replayed = 0;

    constructor(private readonly sim: TlsServerSim) {
        super();
    }

    public override async write(data: Uint8Array): Promise<void> {
        await super.write(data);
        if (data.length > 0 && data[0] === ContentType.HANDSHAKE) {
            this.sim.onClientHello(data);
            const pending = this.sim.responses.slice(this.replayed);
            this.replayed = this.sim.responses.length;
            for (const bytes of pending) {
                this.readQueue.push(bytes);
            }
        }
    }
}

describe("early handshake fatal alerts (tls#130)", () => {
    it("1. unoffered TLS 1.2 cipher suite → exactly one more record, 15 03 03 00 02 02 2f", async () => {
        const transport = new ServerHelloTransport(() => [
            record(ContentType.HANDSHAKE, tls12ServerHelloMessage(SERVER_RANDOM, { cipherSuite: [0x00, 0xff] })),
        ]);
        const error = await connectWith(transport);
        expect(error).toBeInstanceOf(Tls12IllegalParameterError);
        expect((error as Tls12IllegalParameterError).message).toContain("0x00ff");
        // The ClientHello plus exactly one more record: the plaintext alert.
        // The ServerHello's legacy_version 0x0303 selected TLS 1.2 at the seam
        // BEFORE the cipher gate, so the alert carries the negotiated record
        // version 0x0303 (Chrome 158 captured the same bytes).
        expect(transport.written).toHaveLength(2);
        expect(Array.from(writeAt(transport, 1))).toEqual([...PLAINTEXT_ALERT_PREFIX, 0x2f]);
    });

    it("2. TLS 1.2 ServerHello version outside the client's set → 15 03 01 00 02 02 46", async () => {
        const transport = new ServerHelloTransport(() => [
            record(ContentType.HANDSHAKE, tls12ServerHelloMessage(SERVER_RANDOM, { legacyVersion: [0x03, 0x05] })),
        ]);
        const error = await connectWith(transport);
        expect(error).toBeInstanceOf(Tls12ProtocolVersionError);
        expect((error as Tls12ProtocolVersionError).versionWire).toBe(0x0305);
        // Rejected AT the version seam: no version was selected, so the alert
        // carries 0x0301 (Chrome 158's `15 03 01 00 02 02 46`).
        expect(transport.written).toHaveLength(2);
        expect(Array.from(writeAt(transport, 1))).toEqual([...SEAM_ALERT_PREFIX, 0x46]);
    });

    it("3. CBC provider check → 15 03 03 00 02 02 28 and the original error propagates", async () => {
        const providerWithoutCbc: CryptoProvider = { ...createTestCryptoProvider() };
        delete providerWithoutCbc.aesCbcEncrypt;
        delete providerWithoutCbc.aesCbcDecrypt;
        delete providerWithoutCbc.hmacSha1;
        const transport = new ServerHelloTransport(() => [
            record(ContentType.HANDSHAKE, tls12ServerHelloMessage(SERVER_RANDOM, { cipherSuite: [0xc0, 0x14] })),
        ]);
        const error = await connectWith(
            transport,
            { ...PROFILE, cipherSuites: ["TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"] },
            providerWithoutCbc,
        );
        expect(error).toBeInstanceOf(TlsHandshakeError);
        expect((error as TlsHandshakeError).phase).toBe("server_hello");
        expect((error as TlsHandshakeError).message).toContain(
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA needs the crypto provider's aesCbcEncrypt, aesCbcDecrypt and hmacSha1",
        );
        // The version seam accepted TLS 1.2 before the provider check ran, so
        // the alert carries the negotiated record version 0x0303.
        expect(transport.written).toHaveLength(2);
        expect(Array.from(writeAt(transport, 1))).toEqual([...PLAINTEXT_ALERT_PREFIX, 0x28]);
    });

    it("4. TLS 1.3 ServerHello rejection before any client flight → plaintext alert (Chrome capture: 15 03 03 00 02 02 2f)", async () => {
        // The capture sink answered with supported_versions 0x0304 and a cipher
        // suite the client did not offer; Chrome 158 replied with the compatibility
        // ChangeCipherSpec `14 03 03 00 01 01` then the plaintext record
        // `15 03 03 00 02 02 2f` (fatal illegal_parameter). tls#134 typed the
        // TLS 1.3 ServerHello policy errors, so the description now matches the
        // capture (0x2f) instead of handshake_failure (0x28), and tls#134's
        // ChangeCipherSpec precedes the alert.
        const transport = new ServerHelloTransport(() => [
            record(
                ContentType.HANDSHAKE,
                tls13ServerHelloMessage(SERVER_RANDOM, {
                    cipherSuite: [0x13, 0x04], // TLS_AES_128_CCM_SHA256 — not offered
                    extensions: [{ type: 43, data: [0x03, 0x04] }],
                }),
            ),
        ]);
        const error = await connectWith(transport);
        expect(error).toBeInstanceOf(TlsHandshakeError);
        expect((error as TlsHandshakeError).phase).toBe("server_hello");
        expect(transport.written).toHaveLength(3);
        // The compatibility ChangeCipherSpec is queued before the ServerHello is
        // parsed, so it precedes the alert (RFC 8446 Appendix D.4).
        expect(Array.from(writeAt(transport, 1))).toEqual([0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        expect(Array.from(writeAt(transport, 2))).toEqual([...PLAINTEXT_ALERT_PREFIX, 0x2f]);
    });

    it("4b. unsolicited TLS 1.3 pre_shared_key → plaintext fatal unsupported_extension (110)", async () => {
        // Backs the README resumption sentence: a ServerHello rejection before
        // any handshake traffic key exists still writes the alert in clear.
        const transport = new ServerHelloTransport(() => [
            record(
                ContentType.HANDSHAKE,
                tls13ServerHelloMessage(SERVER_RANDOM, {
                    cipherSuite: [0x13, 0x01],
                    extensions: [
                        { type: 43, data: [0x03, 0x04] },
                        { type: 41, data: [0x00, 0x00] },
                    ],
                }),
            ),
        ]);
        const error = await connectWith(transport);
        expect(error).toBeInstanceOf(TlsPskSelectionError);
        expect((error as TlsPskSelectionError).alert).toBe(110);
        // ClientHello, compatibility ChangeCipherSpec (tls#134), plaintext alert.
        expect(transport.written).toHaveLength(3);
        expect(Array.from(writeAt(transport, 1))).toEqual([0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        expect(Array.from(writeAt(transport, 2))).toEqual([...PLAINTEXT_ALERT_PREFIX, 0x6e]);
    });

    it("5a. TLS 1.2 failure AFTER the client ChangeCipherSpec → no plaintext alert", async () => {
        const hello = tls12ServerHelloMessage(SERVER_RANDOM);
        const transport = new Tls12SimTransport({ corruptServerFinished: true }, hello, SERVER_RANDOM);
        const error = await connectWith(transport);
        expect(error).toBeInstanceOf(TlsHandshakeError);
        expect((error as TlsHandshakeError).phase).toBe("finished");
        expect(plaintextAlertWrites(transport)).toHaveLength(0);
    });

    it("5b. TLS 1.3 failure AFTER the client handshake keys are ready → no plaintext alert", async () => {
        const transport = new Tls13SimTransport(new TlsServerSim({ tamperCertificateVerify: true }));
        const error = await connectWith(transport);
        expect(error).toBeInstanceOf(TlsHandshakeError);
        expect((error as TlsHandshakeError).phase).toBe("certificate_verify");
        expect(plaintextAlertWrites(transport)).toHaveLength(0);
    });

    it("6. closing before the handshake completes writes nothing; no plaintext warning alert", async () => {
        const transport = new FakeTransport();
        const conn = new TlsConnectionImpl(
            {
                transport,
                crypto,
                serverName: "example.com",
                profile: PROFILE,
                certificateVerification: "none",
                events: createMockEventProvider(),
            },
            crypto,
        );
        await conn.sendAlert("warning", 0);
        await conn.close();
        expect(transport.written).toHaveLength(0);
        expect(transport.closed).toBe(true);
    });

    it("7. a transport write failure does not mask the original handshake error", async () => {
        const transport = new FakeTransport();
        let first = true;
        transport.write = async (data: Uint8Array): Promise<void> => {
            transport.written.push(data);
            if (first) {
                first = false;
                transport.readQueue.push(
                    record(ContentType.HANDSHAKE, tls12ServerHelloMessage(SERVER_RANDOM, { cipherSuite: [0x00, 0xff] })),
                );
                return;
            }
            throw new Error("transport write failed");
        };
        const error = await connectWith(transport);
        expect(error).toBeInstanceOf(Tls12IllegalParameterError);
        expect((error as Tls12IllegalParameterError).message).toContain("0x00ff");
        expect((error as Tls12IllegalParameterError).message).not.toContain("transport write failed");
    });

    it("6b. no plaintext warning alert once the ClientHello was sent (clientHelloSent = true)", async () => {
        // Drives a REAL connection PAST the ClientHello with the test-1 sink, so
        // the plaintext branch is reached with `clientHelloSent = true`; a
        // WARNING there must still be dropped (never a plaintext close_notify).
        // This pins the `level === "fatal"` guard: deleting it writes a record.
        const transport = new ServerHelloTransport(() => [
            record(ContentType.HANDSHAKE, tls12ServerHelloMessage(SERVER_RANDOM, { cipherSuite: [0x00, 0xff] })),
        ]);
        const conn = new TlsConnectionImpl(
            {
                transport,
                crypto,
                serverName: "example.com",
                profile: PROFILE,
                certificateVerification: "none",
                events: createMockEventProvider(),
            },
            crypto,
        );
        const failure = await conn.handshake(5_000).catch((error: unknown) => error);
        expect(failure).toBeInstanceOf(Tls12IllegalParameterError);
        expect(conn.clientHelloSent).toBe(true);
        const writesAfterFailure = transport.written.length;
        await conn.sendAlert("warning", 0);
        expect(transport.written.length).toBe(writesAfterFailure);
    });

    it("2a. the bounded plaintext alert write leaves no timer armed (success)", async () => {
        vi.useFakeTimers();
        try {
            const transport = new ServerHelloTransport(() => [
                record(ContentType.HANDSHAKE, tls12ServerHelloMessage(SERVER_RANDOM, { cipherSuite: [0x00, 0xff] })),
            ]);
            const error = await connectWith(transport);
            expect(error).toBeInstanceOf(Tls12IllegalParameterError);
            // Both the 1 s alert timer and the 10 s handshake timer are cleared
            // once their wrapped promises settle.
            expect(vi.getTimerCount()).toBe(0);
        } finally {
            vi.useRealTimers();
        }
    });

    it("2b. the bounded plaintext alert write leaves no timer armed (rejecting write)", async () => {
        vi.useFakeTimers();
        try {
            const transport = new FakeTransport();
            let first = true;
            transport.write = async (data: Uint8Array): Promise<void> => {
                transport.written.push(data);
                if (first) {
                    first = false;
                    transport.readQueue.push(
                        record(ContentType.HANDSHAKE, tls12ServerHelloMessage(SERVER_RANDOM, { cipherSuite: [0x00, 0xff] })),
                    );
                    return;
                }
                throw new Error("transport write failed");
            };
            const error = await connectWith(transport);
            expect(error).toBeInstanceOf(Tls12IllegalParameterError);
            expect(vi.getTimerCount()).toBe(0);
        } finally {
            vi.useRealTimers();
        }
    });

    it("8. the 1 s bound: a never-resolving alert write rejects with the original error at 1000 ms, not before", async () => {
        vi.useFakeTimers();
        try {
            const transport = new FakeTransport();
            let first = true;
            transport.write = async (data: Uint8Array): Promise<void> => {
                transport.written.push(data);
                if (first) {
                    first = false;
                    transport.readQueue.push(
                        record(ContentType.HANDSHAKE, tls12ServerHelloMessage(SERVER_RANDOM, { cipherSuite: [0x00, 0xff] })),
                    );
                    return;
                }
                // The alert record write never settles.
                await new Promise<void>(() => {});
            };
            const pending = connectWith(transport);
            let settled = false;
            let outcome: unknown;
            void pending.then(
                (error: unknown) => {
                    settled = true;
                    outcome = error;
                },
                (error: unknown) => {
                    settled = true;
                    outcome = error;
                },
            );
            // Flush the ClientHello write / ServerHello read / alert-write
            // attempt; the 1 s timer is then the only thing pending.
            await vi.advanceTimersByTimeAsync(0);
            await vi.advanceTimersByTimeAsync(999);
            expect(settled).toBe(false);
            await vi.advanceTimersByTimeAsync(1);
            expect(settled).toBe(true);
            expect(outcome).toBeInstanceOf(Tls12IllegalParameterError);
        } finally {
            vi.useRealTimers();
        }
    });
});
