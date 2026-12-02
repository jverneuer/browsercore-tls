/**
 * Resumed-handshake tests (RFC 8446 §2.2, §4.2.11, §7.1).
 *
 * Two independent oracles pin the new logic:
 *
 *  - The KEY SCHEDULE with a PSK is cross-checked against a self-contained
 *    node:crypto transcription of RFC 8446 §7.1 (the same oracle pattern the
 *    binder tests use — no src/ code shared). A drift in the PSK's extract
 *    role (IKM vs salt), in the DHE fold-in, or in any label flips these.
 *  - The resumed FLIGHT runs end-to-end against TlsServerSim in its
 *    resumption mode: the sim verifies the binder cryptographically, answers
 *    `pre_shared_key` identity 0, mixes the PSK into its own key schedule, and
 *    sends the EncryptedExtensions → Finished flight. A client-side deviation
 *    in the transcript, the binder patch, or the schedule fails the server's
 *    Finished HMAC.
 *
 * The ServerHello acceptance rules each carry their BoringSSL citation
 * (pinned 0a0009998fa180695f3e2071805dc03c9a5f3124) at the point of failure.
 */

import { describe, it, expect } from "vitest";
import { createHash, createHmac } from "node:crypto";
import { connectTls } from "../src/tls.js";
import { parseServerHello, advanceHandshake, recordServerHello, HandshakeType } from "../src/handshake/handshake.js";
import { acceptServerHelloPsk } from "../src/session/psk-accept.js";
import { deriveHandshakeTrafficSecrets } from "../src/crypto/keySchedule.js";
import {
    TlsHandshakeError,
    TlsPskSelectionError,
    TlsUnexpectedMessageError,
    AlertDescription,
} from "../src/errors.js";
import { ExtensionType, type TlsExtension } from "../src/extensions/extensions.js";
import { TLS_1_3 } from "../src/types.js";
import type { CipherSuite, ClientHelloConfig, TlsOptions } from "../src/types.js";
import type { TlsResumptionTicket } from "@browsercore/contracts";
import { FakeTransport } from "./fake-transport.js";
import { TlsServerSim } from "./server-sim.js";
import { createMockEventProvider, createTestCryptoProvider } from "./test-helpers.js";

const crypto = createTestCryptoProvider();

const PROFILE: ClientHelloConfig = {
    cipherSuites: ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"],
    extensionOrder: [
        0, 10, 11, 13, 16, 17613, 18, 23, 27, 35, 41, 43, 45, 5, 51, 65281,
    ],
    keyShareGroups: ["x25519"],
    signatureAlgorithms: ["ecdsa_secp256r1_sha256"],
    supportedVersions: [TLS_1_3],
    serverName: "example.com",
    grease: true,
};

/** A caller-supplied ticket whose bytes match what the sim's `resumption` option accepts. */
function resumptionTicket(overrides?: Partial<TlsResumptionTicket>): TlsResumptionTicket {
    return {
        ticket: new Uint8Array([0x61, 0x62, 0x63, 0x64]), // "abcd"
        psk: new Uint8Array(32).fill(0x33),
        ticketAgeAdd: 0x11223344,
        cipherSuite: "TLS_AES_128_GCM_SHA256",
        receivedAt: 1_000_000,
        maxEarlyDataSize: 0,
        ...overrides,
    };
}

/** Options for a resuming connection against a sim configured with the same ticket. */
function resumingConnectOptions(sim: TlsServerSim, ticket: TlsResumptionTicket): TlsOptions {
    return {
        transport: new HandshakeTransport(sim),
        crypto,
        serverName: "example.com",
        profile: PROFILE,
        certificateVerification: "none",
        events: createMockEventProvider(),
        resumptionTicket: ticket,
    };
}

/**
 * A transport that drives the server simulator: the sim answers every
 * plaintext HANDSHAKE write (ClientHello) with its prepared flight.
 */
class HandshakeTransport extends FakeTransport {
    private readonly sim: TlsServerSim;

    constructor(sim: TlsServerSim) {
        super();
        this.sim = sim;
    }

    public override async write(data: Uint8Array): Promise<void> {
        await super.write(data);
        if (data.length > 0 && data[0] === ContentTypeHandshake) {
            this.sim.onClientHello(data);
            for (const resp of this.sim.responses) {
                this.readQueue.push(resp);
            }
        } else if (data.length > 0 && data[0] === 23 && this.sim.expectsClientFlight) {
            // ALPS client flight: application_settings (seq 0) then Finished
            // (seq 1), verified strictly by the sim (BoringSSL server rules).
            this.sim.onClientFlightRecord(data);
        } else if (data.length > 0 && data[0] === 23 && this.sim.expectsClientFinished) {
            // Post-handshake: the client's Finished completes the resumed
            // transcript, after which the sim issues the fragmented
            // NewSessionTicket + closing application-data record.
            this.sim.onClientApplicationRecord(data);
            for (const resp of this.sim.postHandshakeRecords) {
                this.readQueue.push(resp);
            }
        }
    }
}

/** Concatenate byte arrays (test-local helper for the flight splitters). */
function concatBytes(...chunks: Uint8Array[]): Uint8Array {
    const total = chunks.reduce((sum, c) => sum + c.length, 0);
    const out = new Uint8Array(total);
    let o = 0;
    for (const c of chunks) {
        out.set(c, o);
        o += c.length;
    }
    return out;
}

const ContentTypeHandshake = 22; // ContentType.HANDSHAKE
const ContentTypeChangeCipherSpec = 20; // ContentType.CHANGE_CIPHER_SPEC

// ---------------------------------------------------------------------------
// Independent RFC 8446 §7.1 oracle — node:crypto only, no src/ code.
// ---------------------------------------------------------------------------

type HashName = "sha256" | "sha384";

function oracleHmac(hashName: HashName, key: Uint8Array, data: Uint8Array): Uint8Array {
    return new Uint8Array(createHmac(hashName, key).update(data).digest());
}

function oracleHash(hashName: HashName, data: Uint8Array): Uint8Array {
    return new Uint8Array(createHash(hashName).update(data).digest());
}

function oracleHkdfExpandLabel(
    hashName: HashName, secret: Uint8Array, label: string, context: Uint8Array, length: number,
): Uint8Array {
    const labelBytes = new TextEncoder().encode(`tls13 ${label}`);
    const hkdfLabel = new Uint8Array(2 + 1 + labelBytes.length + 1 + context.length);
    let o = 0;
    hkdfLabel[o++] = (length >> 8) & 0xff;
    hkdfLabel[o++] = length & 0xff;
    hkdfLabel[o++] = labelBytes.length;
    hkdfLabel.set(labelBytes, o);
    o += labelBytes.length;
    hkdfLabel[o++] = context.length;
    hkdfLabel.set(context, o);
    // HKDF-Expand.
    const hashLen = hashName === "sha384" ? 48 : 32;
    const blocks = Math.ceil(length / hashLen);
    let t: Uint8Array = new Uint8Array(0);
    const okm = new Uint8Array(blocks * hashLen);
    for (let i = 1; i <= blocks; i++) {
        const block = new Uint8Array(t.length + hkdfLabel.length + 1);
        block.set(t, 0);
        block.set(hkdfLabel, t.length);
        block[block.length - 1] = i;
        t = oracleHmac(hashName, secret, block);
        okm.set(t, (i - 1) * hashLen);
    }
    return okm.subarray(0, length);
}

/**
 * The full §7.1 schedule down to the handshake traffic secrets + master
 * secret. `psk` is the early secret's IKM when resuming; the (EC)DHE shared
 * secret always enters the HANDSHAKE secret via HKDF-Extract(derived, dhe).
 */
function oracleHandshakeTrafficSecrets(
    hashName: HashName, psk: Uint8Array | undefined, dhe: Uint8Array, helloTranscriptHash: Uint8Array,
): { client: Uint8Array; server: Uint8Array; master: Uint8Array } {
    const hashLen = hashName === "sha384" ? 48 : 32;
    const zeros = new Uint8Array(hashLen);
    const earlySecret = oracleHmac(hashName, zeros, psk ?? zeros);
    const emptyHash = oracleHash(hashName, new Uint8Array(0));
    const derived = oracleHkdfExpandLabel(hashName, earlySecret, "derived", emptyHash, hashLen);
    const handshakeSecret = oracleHmac(hashName, derived, dhe);
    const client = oracleHkdfExpandLabel(hashName, handshakeSecret, "c hs traffic", helloTranscriptHash, hashLen);
    const server = oracleHkdfExpandLabel(hashName, handshakeSecret, "s hs traffic", helloTranscriptHash, hashLen);
    const masterDerived = oracleHkdfExpandLabel(hashName, handshakeSecret, "derived", emptyHash, hashLen);
    const master = oracleHmac(hashName, masterDerived, zeros);
    return { client, server, master };
}

function hex(bytes: Uint8Array): string {
    return Buffer.from(bytes).toString("hex");
}

// ---------------------------------------------------------------------------
// Key schedule with PSK vs the independent oracle.
// ---------------------------------------------------------------------------

describe("key schedule with PSK (RFC 8446 §7.1)", () => {
    const dhe = new Uint8Array(32).fill(0x42);
    const helloHash = new Uint8Array(32).fill(0x77);
    const psk = new Uint8Array(32).fill(0x33);

    it("reproduces the oracle when a PSK is mixed in (SHA-256)", () => {
        const { masterSecret, clientTrafficSecret, serverTrafficSecret } =
            deriveHandshakeTrafficSecrets(dhe, helloHash, "TLS_AES_128_GCM_SHA256", crypto, psk);
        const expected = oracleHandshakeTrafficSecrets("sha256", psk, dhe, helloHash);
        expect(hex(masterSecret)).toBe(hex(expected.master));
        expect(hex(clientTrafficSecret)).toBe(hex(expected.client));
        expect(hex(serverTrafficSecret)).toBe(hex(expected.server));
    });

    it("reproduces the oracle when a PSK is mixed in (SHA-384)", () => {
        const dhe384 = new Uint8Array(48).fill(0x42);
        const helloHash384 = new Uint8Array(48).fill(0x77);
        const psk384 = new Uint8Array(48).fill(0x33);
        const { masterSecret, clientTrafficSecret, serverTrafficSecret } =
            deriveHandshakeTrafficSecrets(dhe384, helloHash384, "TLS_AES_256_GCM_SHA384", crypto, psk384);
        const expected = oracleHandshakeTrafficSecrets("sha384", psk384, dhe384, helloHash384);
        expect(hex(masterSecret)).toBe(hex(expected.master));
        expect(hex(clientTrafficSecret)).toBe(hex(expected.client));
        expect(hex(serverTrafficSecret)).toBe(hex(expected.server));
    });

    it("without a psk the output equals the zero-psk run (full-handshake regression)", () => {
        const noPsk = deriveHandshakeTrafficSecrets(dhe, helloHash, "TLS_AES_128_GCM_SHA256", crypto);
        const zeroPsk = deriveHandshakeTrafficSecrets(dhe, helloHash, "TLS_AES_128_GCM_SHA256", crypto, new Uint8Array(32));
        expect(hex(noPsk.masterSecret)).toBe(hex(zeroPsk.masterSecret));
        expect(hex(noPsk.clientTrafficSecret)).toBe(hex(zeroPsk.clientTrafficSecret));
        // And both match the oracle's zero-PSK schedule.
        const expected = oracleHandshakeTrafficSecrets("sha256", undefined, dhe, helloHash);
        expect(hex(noPsk.masterSecret)).toBe(hex(expected.master));
        expect(hex(noPsk.clientTrafficSecret)).toBe(hex(expected.client));
    });

    it("the PSK changes every secret (a silent drop is observable)", () => {
        const withPsk = deriveHandshakeTrafficSecrets(dhe, helloHash, "TLS_AES_128_GCM_SHA256", crypto, psk);
        const withoutPsk = deriveHandshakeTrafficSecrets(dhe, helloHash, "TLS_AES_128_GCM_SHA256", crypto);
        expect(withPsk.clientTrafficSecret).not.toEqual(withoutPsk.clientTrafficSecret);
        expect(withPsk.serverTrafficSecret).not.toEqual(withoutPsk.serverTrafficSecret);
        expect(withPsk.masterSecret).not.toEqual(withoutPsk.masterSecret);
    });

    it("the DHE input still feeds the handshake secret (psk_dhe_ke keeps forward secrecy)", () => {
        const withPskA = deriveHandshakeTrafficSecrets(dhe, helloHash, "TLS_AES_128_GCM_SHA256", crypto, psk);
        const withPskB = deriveHandshakeTrafficSecrets(new Uint8Array(32).fill(0x43), helloHash, "TLS_AES_128_GCM_SHA256", crypto, psk);
        expect(withPskA.clientTrafficSecret).not.toEqual(withPskB.clientTrafficSecret);
        // The oracle agrees: same psk, different DHE → different secrets.
        const expectedB = oracleHandshakeTrafficSecrets("sha256", psk, new Uint8Array(32).fill(0x43), helloHash);
        expect(hex(withPskB.clientTrafficSecret)).toBe(hex(expectedB.client));
    });
});

// ---------------------------------------------------------------------------
// parseServerHello: selected_identity extraction.
// ---------------------------------------------------------------------------

/** Assemble a minimal ServerHello body from an extension list. */
function serverHelloBody(extensions: TlsExtension[]): Uint8Array {
    const extBytes = ((): Uint8Array => {
        const parts: Uint8Array[] = [];
        for (const ext of extensions) {
            const wrapped = new Uint8Array(4 + ext.data.length);
            wrapped[0] = (ext.type >> 8) & 0xff;
            wrapped[1] = ext.type & 0xff;
            wrapped[2] = (ext.data.length >> 8) & 0xff;
            wrapped[3] = ext.data.length & 0xff;
            wrapped.set(ext.data, 4);
            parts.push(wrapped);
        }
        let total = 2;
        for (const p of parts) total += p.length;
        const out = new Uint8Array(total);
        out[0] = ((total - 2) >> 8) & 0xff;
        out[1] = (total - 2) & 0xff;
        let o = 2;
        for (const p of parts) { out.set(p, o); o += p.length; }
        return out;
    })();
    const body = new Uint8Array(2 + 32 + 1 + 2 + 1 + 2 + extBytes.length);
    let o = 0;
    body[o++] = 0x03; body[o++] = 0x03;
    body.set(new Uint8Array(32).fill(0x55), o); o += 32;
    body[o++] = 0;
    body[o++] = 0x13; body[o++] = 0x01;
    body[o++] = 0;
    // extBytes already carries its own 2-byte extensions<16> length prefix
    // (counting the entries, per RFC 8446 §4.2 vector syntax) — copy it
    // verbatim as the trailing extensions block.
    body.set(extBytes, o);
    return body;
}

const KEY_SHARE_BODY = new Uint8Array([0x00, 0x1d, 0x00, 0x20, ...Array<number>(32).fill(0x11)]);

function baseExtensions(): TlsExtension[] {
    return [
        { type: ExtensionType.SUPPORTED_VERSIONS, data: new Uint8Array([0x03, 0x04]) },
        { type: ExtensionType.KEY_SHARE, data: KEY_SHARE_BODY },
    ];
}

function parseSh(extensions: TlsExtension[]): ReturnType<typeof parseServerHello> {
    return parseServerHello(serverHelloBody(extensions), {
        cipherSuites: ["TLS_AES_128_GCM_SHA256"],
        supportedVersions: [TLS_1_3],
    });
}

describe("parseServerHello — selected_identity extraction", () => {
    it("returns 0 when the server selects identity 0", () => {
        const sh = parseSh([...baseExtensions(), { type: ExtensionType.PRE_SHARED_KEY, data: new Uint8Array([0x00, 0x00]) }]);
        expect(sh.selectedIdentity).toBe(0);
    });

    it("returns the raw index for any other identity", () => {
        const sh = parseSh([...baseExtensions(), { type: ExtensionType.PRE_SHARED_KEY, data: new Uint8Array([0x00, 0x01]) }]);
        expect(sh.selectedIdentity).toBe(1);
    });

    it("leaves selectedIdentity unset when the extension is absent (declined offer)", () => {
        const sh = parseSh(baseExtensions());
        expect(sh.selectedIdentity).toBeUndefined();
        expect("selectedIdentity" in sh).toBe(false);
    });

    it("throws the malformed selection error when the body is not exactly one u16", () => {
        try {
            parseSh([...baseExtensions(), { type: ExtensionType.PRE_SHARED_KEY, data: new Uint8Array([0x00, 0x00, 0x00]) }]);
            expect.unreachable("expected a malformed pre_shared_key rejection");
        } catch (e) {
            expect(e).toBeInstanceOf(TlsPskSelectionError);
            const err = e as TlsPskSelectionError;
            expect(err.reason).toBe("malformed");
            expect(err.alert).toBe(AlertDescription.DECODE_ERROR);
        }
    });
});

// ---------------------------------------------------------------------------
// acceptServerHelloPsk: the acceptance rules, in BoringSSL's order.
// ---------------------------------------------------------------------------

const RESUMED_SH_WITH_PSK = parseSh([
    ...baseExtensions(),
    { type: ExtensionType.PRE_SHARED_KEY, data: new Uint8Array([0x00, 0x00]) },
]);
const FULL_SH = parseSh(baseExtensions());

function acceptance(overrides?: Partial<{ sh: typeof RESUMED_SH_WITH_PSK; offered: boolean; ticketSuite: CipherSuite }>) {
    return acceptServerHelloPsk({
        serverHello: overrides?.sh ?? RESUMED_SH_WITH_PSK,
        pskOffered: overrides?.offered ?? true,
        ticketCipherSuite: overrides?.ticketSuite ?? "TLS_AES_128_GCM_SHA256",
    });
}

describe("acceptServerHelloPsk — the ServerHello acceptance rules", () => {
    it("declines (resumed: false) when the server sent no pre_shared_key", () => {
        expect(acceptance({ sh: FULL_SH })).toEqual({ resumed: false });
    });

    it("accepts identity 0 with a key_share and matching PRF hash", () => {
        expect(acceptance()).toEqual({ resumed: true });
    });

    it("rejects an unsolicited pre_shared_key (unsupported_extension)", () => {
        // bssl:handshake.cc:196-214 — SSL_R_UNEXPECTED_EXTENSION.
        try {
            acceptance({ offered: false });
            expect.unreachable();
        } catch (e) {
            const err = e as TlsPskSelectionError;
            expect(err.reason).toBe("unsolicited");
            expect(err.alert).toBe(AlertDescription.UNSUPPORTED_EXTENSION);
        }
    });

    it("rejects a duplicate pre_shared_key (illegal_parameter)", () => {
        // bssl:handshake.cc:216-221 — SSL_R_DUPLICATE_EXTENSION.
        const dup = parseSh([
            { type: ExtensionType.PRE_SHARED_KEY, data: new Uint8Array([0x00, 0x00]) },
            ...baseExtensions(),
            { type: ExtensionType.PRE_SHARED_KEY, data: new Uint8Array([0x00, 0x00]) },
        ]);
        try {
            acceptance({ sh: dup });
            expect.unreachable();
        } catch (e) {
            const err = e as TlsPskSelectionError;
            expect(err.reason).toBe("duplicate");
            expect(err.alert).toBe(AlertDescription.ILLEGAL_PARAMETER);
        }
    });

    it("accepts a pre_shared_key placed BEFORE other extensions (RFC 8446 §4.2 permits any ServerHello position)", () => {
        // RFC 8446 §4.2: must-be-last binds the ClientHello only; BoringSSL's
        // client reads only the body (extensions.cc:1940-1962) and its
        // SSL_R_PRE_SHARED_KEY_MUST_BE_LAST guard exists solely in the
        // ClientHello parse direction. A leading selection is accepted.
        const leading = parseSh([
            { type: ExtensionType.PRE_SHARED_KEY, data: new Uint8Array([0x00, 0x00]) },
            ...baseExtensions(),
        ]);
        expect(acceptance({ sh: leading })).toEqual({ resumed: true });
    });

    it("rejects a selected_identity other than 0 (unknown_psk_identity)", () => {
        // bssl:extensions.cc:1950-1956 — "the only legal index is zero".
        const other = parseSh([
            ...baseExtensions(),
            { type: ExtensionType.PRE_SHARED_KEY, data: new Uint8Array([0x00, 0x05]) },
        ]);
        try {
            acceptance({ sh: other });
            expect.unreachable();
        } catch (e) {
            const err = e as TlsPskSelectionError;
            expect(err.reason).toBe("unknown-identity");
            expect(err.alert).toBe(AlertDescription.UNKNOWN_PSK_IDENTITY);
        }
    });

    it("rejects a PSK selection without key_share (missing_extension)", () => {
        // bssl:tls13_client.cc:466-472 — psk_dhe_ke requires forward secrecy.
        const noKeyShare = parseSh([
            { type: ExtensionType.SUPPORTED_VERSIONS, data: new Uint8Array([0x03, 0x04]) },
            { type: ExtensionType.PRE_SHARED_KEY, data: new Uint8Array([0x00, 0x00]) },
        ]);
        try {
            acceptance({ sh: noKeyShare });
            expect.unreachable();
        } catch (e) {
            const err = e as TlsPskSelectionError;
            expect(err.reason).toBe("missing-key-share");
            expect(err.alert).toBe(AlertDescription.MISSING_EXTENSION);
        }
    });

    it("rejects a ticket whose PRF hash differs from the selected cipher (illegal_parameter)", () => {
        // bssl:tls13_client.cc:499-505 — SSL_R_OLD_SESSION_PRF_HASH_MISMATCH.
        // TLS_AES_256_GCM_SHA384 is SHA-384; the ticket's suite is SHA-256.
        const sha384Sh = parseServerHello(
            (() => {
                const body = serverHelloBody([...baseExtensions(), { type: ExtensionType.PRE_SHARED_KEY, data: new Uint8Array([0x00, 0x00]) }]);
                body[2 + 32 + 1] = 0x13; // cipher suite high byte
                body[2 + 32 + 2] = 0x02; // cipher suite low byte → 0x1302
                return body;
            })(),
            {
                cipherSuites: ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"],
                supportedVersions: [TLS_1_3],
            },
        );
        expect(sha384Sh.cipherSuite).toBe("TLS_AES_256_GCM_SHA384");
        try {
            acceptance({ sh: sha384Sh });
            expect.unreachable();
        } catch (e) {
            const err = e as TlsPskSelectionError;
            expect(err.reason).toBe("prf-hash-mismatch");
            expect(err.alert).toBe(AlertDescription.ILLEGAL_PARAMETER);
        }
    });

    it("accepts a different SHA-256 suite than the ticket's (BoringSSL compares PRF hash, not the suite)", () => {
        // TLS_CHACHA20_POLY1305_SHA256 shares the SHA-256 PRF with the ticket.
        const chachaSh = parseServerHello(
            (() => {
                const body = serverHelloBody([...baseExtensions(), { type: ExtensionType.PRE_SHARED_KEY, data: new Uint8Array([0x00, 0x00]) }]);
                body[2 + 32 + 1] = 0x13;
                body[2 + 32 + 2] = 0x03;
                return body;
            })(),
            {
                cipherSuites: ["TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"],
                supportedVersions: [TLS_1_3],
            },
        );
        expect(acceptance({ sh: chachaSh, ticketSuite: "TLS_AES_128_GCM_SHA256" })).toEqual({ resumed: true });
    });
});

// ---------------------------------------------------------------------------
// State machine: the resumed flight shape.
// ---------------------------------------------------------------------------

describe("advanceHandshake — resumed flight shape (RFC 8446 §2.2)", () => {
    const sh = FULL_SH;
    const resumed = recordServerHello({ phase: "client_hello_sent" }, sh, true);
    const full = recordServerHello({ phase: "client_hello_sent" }, sh, false);

    it("server_hello_received carries the resumption decision", () => {
        expect(resumed.phase).toBe("server_hello_received");
        if (resumed.phase === "server_hello_received") {
            expect(resumed.resumed).toBe(true);
        }
        if (full.phase === "server_hello_received") {
            expect(full.resumed).toBe(false);
        }
    });

    it("accepts FINISHED directly after EncryptedExtensions when resumed", () => {
        const afterEe = advanceHandshake(resumed, HandshakeType.ENCRYPTED_EXTENSIONS);
        expect(afterEe).toEqual({ phase: "encrypted_extensions_received", resumed: true });
        const afterFin = advanceHandshake(afterEe, HandshakeType.FINISHED);
        expect(afterFin.phase).toBe("finished_received");
    });

    it("rejects CERTIFICATE after EncryptedExtensions when resumed (unexpected_message)", () => {
        const afterEe = advanceHandshake(resumed, HandshakeType.ENCRYPTED_EXTENSIONS);
        try {
            advanceHandshake(afterEe, HandshakeType.CERTIFICATE);
            expect.unreachable();
        } catch (e) {
            expect(e).toBeInstanceOf(TlsUnexpectedMessageError);
            const err = e as TlsUnexpectedMessageError;
            expect(err.resumed).toBe(true);
            expect(err.alert).toBe(AlertDescription.UNEXPECTED_MESSAGE);
            expect(err.received).toBe("Certificate");
        }
    });

    it("rejects CERTIFICATE_VERIFY after EncryptedExtensions when resumed", () => {
        const afterEe = advanceHandshake(resumed, HandshakeType.ENCRYPTED_EXTENSIONS);
        try {
            advanceHandshake(afterEe, HandshakeType.CERTIFICATE_VERIFY);
            expect.unreachable();
        } catch (e) {
            expect(e).toBeInstanceOf(TlsUnexpectedMessageError);
        }
    });

    it("keeps the full handshake shape when not resumed", () => {
        const afterEe = advanceHandshake(full, HandshakeType.ENCRYPTED_EXTENSIONS);
        expect(afterEe).toEqual({ phase: "encrypted_extensions_received", resumed: false });
        expect(advanceHandshake(afterEe, HandshakeType.CERTIFICATE).phase).toBe("certificate_received");
    });
});

// ---------------------------------------------------------------------------
// End-to-end resumed handshakes against the server simulator.
// ---------------------------------------------------------------------------

describe("resumed handshake end-to-end (TlsServerSim resumption mode)", () => {
    it("completes a resumed handshake: sessionReused, no peer certificate, ALPN preserved", async () => {
        const ticket = resumptionTicket();
        const sim = new TlsServerSim({ resumption: { ticket: ticket.ticket, psk: ticket.psk }, alpn: "h2" });
        const transport = new HandshakeTransport(sim);
        const conn = await connectTls({
            transport,
            crypto,
            serverName: "example.com",
            profile: PROFILE,
            certificateVerification: "none",
            events: createMockEventProvider(),
            resumptionTicket: ticket,
        });
        expect(conn.state.state).toBe("open");
        expect(conn.sessionReused).toBe(true);
        expect(conn.cipherSuite).toBe("TLS_AES_128_GCM_SHA256");
        // Only authentication information carries over — no Certificate in a
        // resumed flight, so no peer certificate exists.
        expect(conn.peerCertificate).toBeUndefined();
        expect(conn.alpnProtocol).toBe("h2");
        // The client still sends its Finished under the PSK-derived handshake
        // keys, after the RFC 8446 Appendix D.4 compatibility ChangeCipherSpec.
        expect(transport.written.length).toBe(3);
        expect(transport.written[1]![0]).toBe(ContentTypeChangeCipherSpec);
        expect(transport.written[2]![0]).toBe(23);
    });

    it("rejects an unsolicited pre_shared_key inside the HelloRetryRequest", async () => {
        // An HRR may carry only key_share and cookie (RFC 8446 §4.1.4);
        // BoringSSL's HRR parse runs with ignore_unknown=false
        // (bssl:tls13_client.cc:243-250) → unsupported_extension.
        const ticket = resumptionTicket();
        const sim = new TlsServerSim({
            resumption: { ticket: ticket.ticket, psk: ticket.psk },
            helloRetryRequest: { selectedGroup: "x25519" },
            serverHelloExtensions: (exts) => [
                ...exts,
                { type: ExtensionType.PRE_SHARED_KEY, data: new Uint8Array([0x00, 0x00]) },
            ],
        });
        try {
            await connectTls(resumingConnectOptions(sim, ticket));
            expect.unreachable("expected the HRR pre_shared_key to abort the handshake");
        } catch (e) {
            expect(e).toBeInstanceOf(TlsPskSelectionError);
            const err = e as TlsPskSelectionError;
            expect(err.reason).toBe("unsolicited");
            expect(err.alert).toBe(AlertDescription.UNSUPPORTED_EXTENSION);
            expect(err.cause?.message).toMatch(/HelloRetryRequest/);
        }
    });

    it("re-offers the PSK after an HRR and resumes (binder over the message_hash transcript)", async () => {
        const ticket = resumptionTicket();
        const sim = new TlsServerSim({
            resumption: { ticket: ticket.ticket, psk: ticket.psk },
            helloRetryRequest: { selectedGroup: "x25519" },
        });
        const conn = await connectTls(resumingConnectOptions(sim, ticket));
        expect(conn.state.state).toBe("open");
        expect(conn.sessionReused).toBe(true);
        expect(conn.peerCertificate).toBeUndefined();
    });

    it("drops the PSK offer when an HRR selects a different PRF hash (continues full)", async () => {
        // The HRR carries the SHA-384 suite (0x1302) while the ticket is a
        // SHA-256 ticket — BoringSSL skips the re-offer ("skip offering the
        // session if the selected cipher in HelloRetryRequest does not match"),
        // so ClientHello_2 carries no PSK and the handshake completes full.
        const ticket = resumptionTicket();
        const sim = new TlsServerSim({
            resumption: { ticket: ticket.ticket, psk: ticket.psk },
            helloRetryRequest: { selectedGroup: "x25519", hrrCipherWire: 0x1302 },
        });
        const conn = await connectTls(resumingConnectOptions(sim, ticket));
        expect(conn.state.state).toBe("open");
        expect(conn.sessionReused).toBe(false);
        expect(conn.cipherSuite).toBe("TLS_AES_128_GCM_SHA256");
        expect(conn.peerCertificate).toBeDefined();
    });

    it("proceeds with a FULL handshake when the server declines (no pre_shared_key)", async () => {
        const ticket = resumptionTicket();
        // The sim holds NO ticket: it ignores the offer and answers a full
        // handshake — the decline path must be error-free.
        const sim = new TlsServerSim({});
        const options = resumingConnectOptions(sim, ticket);
        const conn = await connectTls(options);
        expect(conn.state.state).toBe("open");
        expect(conn.sessionReused).toBe(false);
        expect(conn.peerCertificate).toBeDefined();
    });

    it("does not offer a ticket whose suite is outside the offered cipher list", async () => {
        // The ticket's suite (AES-256-GCM-SHA384) is NOT in the offered list,
        // so the driver spends no identity on it: the sim — which would
        // happily resume — never sees an offer and the handshake runs full.
        const ticketUnoffered = resumptionTicket({ cipherSuite: "TLS_AES_256_GCM_SHA384" });
        const sim = new TlsServerSim({
            resumption: { ticket: ticketUnoffered.ticket, psk: ticketUnoffered.psk },
        });
        const options: TlsOptions = {
            transport: new HandshakeTransport(sim),
            crypto,
            serverName: "example.com",
            profile: { ...PROFILE, cipherSuites: ["TLS_AES_128_GCM_SHA256"] },
            certificateVerification: "none",
            events: createMockEventProvider(),
            resumptionTicket: ticketUnoffered,
        };
        const conn = await connectTls(options);
        expect(conn.sessionReused).toBe(false);
        expect(conn.peerCertificate).toBeDefined();
    });

    it("surfaces the server's decrypt_error alert when the binder is tampered", async () => {
        // The client signs its offer with psk X; the sim only honors psk Y —
        // the binder check fails and the server aborts with fatal
        // decrypt_error (RFC 8446 §4.2.11.2), which the client surfaces typed.
        const ticket = resumptionTicket();
        const sim = new TlsServerSim({
            resumption: { ticket: ticket.ticket, psk: new Uint8Array(32).fill(0x99) },
        });
        try {
            await connectTls(resumingConnectOptions(sim, ticket));
            expect.unreachable("expected the tampered binder to abort the handshake");
        } catch (e) {
            expect(e).toBeInstanceOf(TlsHandshakeError);
            const err = e as TlsHandshakeError;
            expect(err.phase).toBe("server_hello");
            expect(err.cause?.message).toMatch(/decrypt_error/);
        }
    });

    it("rejects an illegal Certificate in the resumed flight (unexpected_message)", async () => {
        const ticket = resumptionTicket();
        const sim = new TlsServerSim({
            resumption: { ticket: ticket.ticket, psk: ticket.psk },
            resumedFlight: "certificate",
        });
        try {
            await connectTls(resumingConnectOptions(sim, ticket));
            expect.unreachable();
        } catch (e) {
            expect(e).toBeInstanceOf(TlsUnexpectedMessageError);
            const err = e as TlsUnexpectedMessageError;
            expect(err.resumed).toBe(true);
            expect(err.received).toBe("Certificate");
            expect(err.alert).toBe(AlertDescription.UNEXPECTED_MESSAGE);
        }
    });

    it("rejects a wrong server Finished in the resumed flight", async () => {
        const ticket = resumptionTicket();
        const sim = new TlsServerSim({
            resumption: { ticket: ticket.ticket, psk: ticket.psk },
            resumedFlight: "tampered-finished",
        });
        try {
            await connectTls(resumingConnectOptions(sim, ticket));
            expect.unreachable();
        } catch (e) {
            expect(e).toBeInstanceOf(TlsHandshakeError);
            expect((e as TlsHandshakeError).phase).toBe("finished");
            expect((e as TlsHandshakeError).cause?.message).toMatch(/Finished verify_data mismatch/);
        }
    });

    // -----------------------------------------------------------------------
    // ServerHello acceptance violations, produced by a pure mutator over the
    // sim's ServerHello extensions — the flight stays cryptographically
    // consistent with the mutated hello, and the client validates BEFORE any
    // key material is derived (BoringSSL's order).
    // -----------------------------------------------------------------------

    async function expectSelectionError(
        mutator: (extensions: TlsExtension[]) => TlsExtension[],
        reason: string,
        alert: number,
    ): Promise<void> {
        const ticket = resumptionTicket();
        const sim = new TlsServerSim({
            resumption: { ticket: ticket.ticket, psk: ticket.psk },
            serverHelloExtensions: mutator,
        });
        try {
            await connectTls(resumingConnectOptions(sim, ticket));
            expect.unreachable(`expected the ${reason} violation to abort the handshake`);
        } catch (e) {
            expect(e).toBeInstanceOf(TlsPskSelectionError);
            const err = e as TlsPskSelectionError;
            expect(err.reason).toBe(reason);
            expect(err.alert).toBe(alert);
        }
    }

    it("resumes with pre_shared_key placed BEFORE other extensions (RFC 8446 §4.2)", async () => {
        // The sim's ServerHello mutator moves ext 41 to the front; the
        // handshake must complete RESUMED — position is not an acceptance
        // rule for the ServerHello direction.
        const ticket = resumptionTicket();
        const sim = new TlsServerSim({
            resumption: { ticket: ticket.ticket, psk: ticket.psk },
            serverHelloExtensions: (exts) => {
                const psk = exts.find((e) => e.type === ExtensionType.PRE_SHARED_KEY);
                const rest = exts.filter((e) => e.type !== ExtensionType.PRE_SHARED_KEY);
                return psk === undefined ? exts : [psk, ...rest];
            },
        });
        const conn = await connectTls(resumingConnectOptions(sim, ticket));
        expect(conn.state.state).toBe("open");
        expect(conn.sessionReused).toBe(true);
        expect(conn.peerCertificate).toBeUndefined();
    });

    it("rejects a ServerHello with a duplicate pre_shared_key", async () => {
        await expectSelectionError(
            (exts) => {
                const psk = exts.find((e) => e.type === ExtensionType.PRE_SHARED_KEY);
                return psk === undefined ? exts : [psk, ...exts];
            },
            "duplicate",
            AlertDescription.ILLEGAL_PARAMETER,
        );
    });

    it("rejects selected_identity 1 (unknown_psk_identity)", async () => {
        await expectSelectionError(
            (exts) => exts.map((e) => (e.type === ExtensionType.PRE_SHARED_KEY ? { ...e, data: new Uint8Array([0x00, 0x01]) } : e)),
            "unknown-identity",
            AlertDescription.UNKNOWN_PSK_IDENTITY,
        );
    });

    it("rejects a PSK selection without key_share (missing_extension)", async () => {
        await expectSelectionError(
            (exts) => exts.filter((e) => e.type !== ExtensionType.KEY_SHARE),
            "missing-key-share",
            AlertDescription.MISSING_EXTENSION,
        );
    });

    // -----------------------------------------------------------------------
    // SEMANTIC COMBINATIONS — only exist with main's 0.4.22/0.4.23 merged:
    // reassembly/ALPS machinery × the resumed flight.
    // -----------------------------------------------------------------------

    it("COMBO (a): resumes a flight FRAGMENTED across records (EE + start of Finished in one record)", async () => {
        const ticket = resumptionTicket();
        const sim = new TlsServerSim({
            resumption: { ticket: ticket.ticket, psk: ticket.psk },
            flightSplitter: ([ee, , , fin]) => [
                // EE complete + only the first 8 bytes of the Finished in one
                // record; the reassembler must hold the partial message until
                // the second record completes it (RFC 8446 §5.1).
                concatBytes(ee, fin.subarray(0, 8)),
                fin.subarray(8),
            ],
        });
        const conn = await connectTls(resumingConnectOptions(sim, ticket));
        expect(conn.state.state).toBe("open");
        expect(conn.sessionReused).toBe(true);
        expect(conn.cipherSuite).toBe("TLS_AES_128_GCM_SHA256");
        expect(conn.peerCertificate).toBeUndefined();
    });

    it("COMBO (b): resumes with ALPS — client sends application_settings (seq 0) then Finished (seq 1)", async () => {
        // BoringSSL (pinned 0a0009998fa180695f3e2071805dc03c9a5f3124),
        // ssl/tls13_client.cc `do_send_client_encrypted_extensions` (state
        // handler wired at :1068, reached on resumed handshakes too —
        // `do_read_certificate_request` routes session_reused straight to the
        // server Finished and then the same client-flight states):
        //
        //   if (hs->new_session->has_application_settings &&
        //       !ssl->s3->early_data_accepted) { ... SSL3_MT_ENCRYPTED_EXTENSIONS
        //       with the client's own application_settings ... }
        //
        // There is NO session_reused guard, and `has_application_settings`
        // carries across the resume (SSL_SESSION_DUP_AUTH_ONLY,
        // tls13_client.cc:517) — so on a resumed handshake with ALPS the
        // client sends its application_settings message as the FIRST message
        // of its flight, before its Finished. The sim enforces exactly that
        // order and verifies the client Finished over the transcript INCLUDING
        // the application_settings message.
        const ticket = resumptionTicket();
        const sim = new TlsServerSim({
            resumption: { ticket: ticket.ticket, psk: ticket.psk },
            alpn: "h2",
            alpsCodepoint: 17613,
        });
        const conn = await connectTls({
            transport: new HandshakeTransport(sim),
            crypto,
            serverName: "example.com",
            profile: { ...PROFILE, alpnProtocols: ["h2"] },
            certificateVerification: "none",
            events: createMockEventProvider(),
            resumptionTicket: ticket,
        });
        expect(conn.state.state).toBe("open");
        expect(conn.sessionReused).toBe(true);
        expect(conn.alpnProtocol).toBe("h2");
        expect(conn.peerCertificate).toBeUndefined();
        // The sim's strict server-side verification: first flight message was
        // the application_settings EncryptedExtensions, and the client
        // Finished covered it in the transcript.
        expect(sim.clientFlightVerified).toBe(true);
        expect(sim.clientApplicationSettings).toBeDefined();
    });

    it("COMBO (c): HelloRetryRequest then resumption with a FRAGMENTED flight (reassembler reader)", async () => {
        const ticket = resumptionTicket();
        const sim = new TlsServerSim({
            resumption: { ticket: ticket.ticket, psk: ticket.psk },
            helloRetryRequest: { selectedGroup: "x25519" },
            // Fragment the resumed EE across three records after the HRR: the
            // post-HRR reassembly invariant (fragmentation changes only record
            // packing, never the transcript stream).
            flightSplitter: ([ee, , , fin]) => [
                ee.subarray(0, 10),
                concatBytes(ee.subarray(10), fin.subarray(0, 12)),
                fin.subarray(12),
            ],
        });
        const conn = await connectTls(resumingConnectOptions(sim, ticket));
        expect(conn.state.state).toBe("open");
        expect(conn.sessionReused).toBe(true);
        expect(conn.peerCertificate).toBeUndefined();
    });

    it("COMBO (d): a FRAGMENTED post-handshake NewSessionTicket on a resumed connection resumes a third connection", async () => {
        const ticket = resumptionTicket();
        const sim = new TlsServerSim({
            resumption: { ticket: ticket.ticket, psk: ticket.psk },
            fragmentedPostHandshakeTicket: true,
        });
        const conn1 = await connectTls(resumingConnectOptions(sim, ticket));
        expect(conn1.sessionReused).toBe(true);

        // The client's Finished (already sent by the driver) triggers the
        // sim's ticket issuance via the transport routing; read() processes
        // the fragmented NST through the persistent post-handshake
        // reassembler and returns the closing application-data record.
        const { payload } = await conn1.read();
        expect(new TextDecoder().decode(payload)).toBe("post-handshake");

        const issued = conn1.getResumptionTicket("example.com");
        expect(issued).toBeDefined();
        expect(issued!.lifetimeSeconds).toBe(7200);
        expect(issued!.psk.length).toBeGreaterThan(0);

        // The THIRD connection offers the sim-issued ticket — and resumes.
        const conn2 = await connectTls(resumingConnectOptions(sim, issued!));
        expect(conn2.state.state).toBe("open");
        expect(conn2.sessionReused).toBe(true);
        expect(conn2.peerCertificate).toBeUndefined();
    });

    it("rejects an unsolicited pre_shared_key on a full handshake (unsupported_extension)", async () => {
        // The client offers NO ticket; the mutator injects ext 41 into the
        // full-handshake ServerHello anyway.
        const sim = new TlsServerSim({
            serverHelloExtensions: (exts) => [
                ...exts,
                { type: ExtensionType.PRE_SHARED_KEY, data: new Uint8Array([0x00, 0x00]) },
            ],
        });
        try {
            await connectTls({
                transport: new HandshakeTransport(sim),
                crypto,
                serverName: "example.com",
                profile: PROFILE,
                certificateVerification: "none",
                events: createMockEventProvider(),
            });
            expect.unreachable();
        } catch (e) {
            expect(e).toBeInstanceOf(TlsPskSelectionError);
            const err = e as TlsPskSelectionError;
            expect(err.reason).toBe("unsolicited");
            expect(err.alert).toBe(AlertDescription.UNSUPPORTED_EXTENSION);
        }
    });
});
