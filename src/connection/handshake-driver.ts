/**
 * TLS 1.3 handshake driver (RFC 8446).
 *
 * The connection class owns its mutable state (read buffer, transcript, traffic
 * secrets, sequence counters); this module owns the *sequence* of the handshake
 * — what to send, what to read next, when to derive which secret, when to verify
 * the Finished. It operates through a {@link HandshakeContext} the connection
 * implements, so it can read and write that state without the connection class
 * having to carry the handshake choreography inline.
 *
 * Splitting the driver out of `tls.ts` keeps the public class focused on its API
 * surface (read/write/close/on) and the lifecycle of its fields, while every
 * byte-level handshake step lives here and stays independently readable.
 */

import type { Transport } from "@browsercore/transport";
import type {
    AeadAlgorithm,
    ApplicationTrafficSecrets,
    Certificate,
    CipherSuite,
    CryptoProvider,
    HashId,
    TlsResumptionTicket,
    TrafficSecrets,
} from "@browsercore/contracts";
import {
    ALERT_DESCRIPTION_NAMES,
    TlsHandshakeError,
    TlsUnexpectedMessageError,
    alertDescriptionLabel,
    type AlertLevel,
    type HandshakePhase as TimeoutPhase,
    type ReceivedAlert,
} from "../errors.js";
// The package's OWN ClientHelloConfig / SignatureScheme (src/types.ts) — the
// driver builds the ClientHello with them and its scheme vocabulary is a
// superset of @browsercore/contracts' duplicate (which lacks the mldsa* schemes).
import type { ClientHelloConfig, KeyPair, PskIdentity, SignatureScheme } from "../types.js";

import {
    advanceHandshake,
    buildClientHello,
    deriveClientHelloAfterHelloRetryRequest,
    parseServerHello,
    recordServerHello,
    HandshakeType,
    handshakeTypeName,
    isHelloRetryRequest,
    parseHelloRetryRequestExtensions,
    buildMessageHashMessage,
    type HandshakePhase,
    type ServerHello,
} from "../handshake/handshake.js";
import {
    deriveApplicationSecrets,
    deriveHandshakeTrafficSecrets,
    deriveTrafficSecrets,
    hashFor,
} from "../crypto/keySchedule.js";
// The resolved certificate-verification policy rides the context (NOT the
// runHandshake parameter list — that list is pinned by contracts'
// TlsHandshakeEngine.runHandshake); consumers that do not set it get the
// DEFAULT policy resolved from runHandshake's trustAnchors argument
// (Chrome-style verification; empty anchors throw TlsOptionsError).
import { resolveCertificatePolicy, type ResolvedCertificatePolicy } from "../certificates/certificate-policy.js";
import {
    acceptServerHelloPsk,
    buildOfferedClientHello,
    buildPskIdentity,
    computePskBinder,
    mayOfferTicket,
    patchPskBinder,
    truncateClientHelloForBinder,
} from "../session/index.js";

// Import from the individual submodules (not the ./index.js barrel) to avoid a
// dependency cycle: index.ts re-exports this module, so reaching back through
// it would close the loop. The submodules are the real owners of these helpers.
import { computeSharedSecret, transcriptHash, verifyServerFinished } from "./key-exchange.js";
import {
    buildClientFinishedMessage,
    buildClientApplicationSettingsMessage,
    offeredApplicationSettingsCodepoint,
    parseAlpnFromEncryptedExtensions,
    parseApplicationSettingsAckFromEncryptedExtensions,
    readEncryptedHandshakeMessage,
    HandshakeMessageReassembler,
    validateApplicationSettingsAck,
    validateCertificateChainForPolicy,
    verifyCertificateVerify,
    expandCompressedCertificate,
    parseCertCompressionFromEncryptedExtensions,
    type AlpsCodepoint,
    type BrotliDecompressor,
} from "./handshake-messages.js";
import {
    concat,
    dropCompatibilityChangeCipherSpec,
    readHeaderBytes,
    readRawRecord,
    writeEncryptedRecord,
    writeRecord,
    cipherSuiteToAead,
    CLIENT_HELLO_RECORD_VERSION,
    ContentType,
} from "./record-layer.js";
import { isTls12SupportedCipherSuite, parseTls12ServerHello, runTls12Handshake, tls12ClientHelloSessionId, type Tls12SessionState, type Tls12SupportedCipherSuite } from "../tls12/driver.js";

/**
 * The slice of connection state the handshake driver reads and mutates.
 * The connection implements this; the driver never reaches past these fields.
 */
export interface HandshakeContext {
    readonly transport: Transport;
    /** Cryptographic provider, injected by the owning connection (no default). */
    crypto: CryptoProvider;
    /**
     * Compression provider for RFC 8879 CompressedCertificate (type 25).
     * Undefined when the connection did not advertise compress_certificate —
     * the server must then never send a compressed certificate.
     */
    compression: BrotliDecompressor | undefined;
    /** Mutable: buffered bytes not yet consumed by the record framer. */
    readBuffer: Uint8Array;
    /** Mutable: running transcript of full handshake messages. */
    readonly transcript: Uint8Array[];
    /** Mutable: negotiated cipher suite + derived AEAD/hash/transcript params. */
    cipherSuite: CipherSuite;
    aead: AeadAlgorithm;
    hash: HashId;
    serverHello: ServerHello;
    /** Mutable: handshake traffic secrets (per direction) and the raw secrets. */
    clientHsTraffic: TrafficSecrets;
    serverHsTraffic: TrafficSecrets;
    clientHsTrafficSecret: Uint8Array;
    serverHsTrafficSecret: Uint8Array;
    masterSecret: Uint8Array;
    /**
     * Mutable: raw application traffic secrets, set when the driver derives
     * application secrets (step 7). Retained so the connection can rotate keys
     * via {@link updateTrafficSecrets} on KeyUpdate (RFC 8446 §4.6.3).
     */
    clientAppSecret: Uint8Array;
    serverAppSecret: Uint8Array;
    /** Mutable: handshake-direction sequence counters. */
    clientHsSeq: number;
    serverHsSeq: number;
    /** True once the handshake traffic secrets have been derived (sendAlert gate). */
    hsTrafficReady: boolean;
    /**
     * True once the ClientHello record has been written — a peer exists that
     * could receive an alert. Set by the driver right after the ClientHello
     * (and ClientHello_2 after an HRR). {@link sendAlert} writes a fatal alert
     * in clear only past this point (and only while no record protection is
     * active on the write side). Optional so the contracts
     * {@link TlsHandshakeContext} (which does not carry it) stays assignable.
     */
    clientHelloSent?: boolean | undefined;
    /**
     * True once the ServerHello's version seam has selected a supported
     * version (TLS 1.2 or TLS 1.3). BoringSSL assigns `ssl->s3->version` at
     * that point (ssl/handshake_client.cc:608), BEFORE the TLS 1.2 policy
     * gates, and the plaintext alert record version reads it
     * (`tls_record_version`, ssl/tls_record.cc:78-88): while it is unset
     * outgoing records use TLS 1.0 (0x0301). Optional so the contracts
     * {@link TlsHandshakeContext} (which does not carry it) stays assignable.
     */
    versionNegotiated?: boolean | undefined;
    /** Set when the server negotiates ALPN in EncryptedExtensions. */
    alpnProtocol?: string | undefined;
    /**
     * Mutable: the application_settings codepoint the CLIENT must send (its own
     * OFFERED codepoint, 17613 new / 17513 old), set during the server-flight
     * consumption once the server's ALPS ack passes the BoringSSL validation
     * gates (an unsolicited or double ack aborts with unsupported_extension
     * (110), an ack without a matching h2 ALPN with illegal_parameter (47) —
     * handshake-messages.ts validateApplicationSettingsAck). Undefined → ALPS
     * not negotiated → the client sends NO application_settings message. Set →
     * the driver MUST emit the client's application_settings message as the
     * first message of the client's second flight (before the client
     * Finished): strict ALPS servers — Google Front Ends for google.com /
     * youtube.com / http2.golang.org — abort the connection with a fatal
     * unexpected_message (10) alert otherwise.
     */
    applicationSettingsCodepoint?: AlpsCodepoint | undefined;
    /**
     * Set to the validated leaf once the Certificate message is consumed.
     * Typed as THE canonical contract `Certificate` (contracts 0.2.8 carries
     * the signatureAlgorithm/selfSigned fields, so tls re-exports that single
     * definition instead of maintaining a local mirror — code-standards §22).
     * Stays undefined on a resumed connection: no Certificate message exists
     * in a resumed flight (RFC 8446 §2.2) and only authentication information
     * carries over a PSK (bssl:tls13_client.cc `SSL_SESSION_DUP_AUTH_ONLY`).
     */
    peerCertificate?: Certificate | undefined;
    /**
     * The resolved certificate-verification policy (mode + sub-policy with
     * every default applied), set by the connection at option resolution so
     * option conflicts fail BEFORE any I/O. Absent (a consumer that does not
     * set it) → the DEFAULT policy is resolved from runHandshake's
     * trustAnchors argument at the start of the handshake, before any byte is
     * written: Chrome-style verification, and empty anchors reject with
     * `TlsOptionsError` there.
     */
    readonly certificatePolicy?: ResolvedCertificatePolicy | undefined;
    /**
     * Mutable: whether the server accepted the ClientHello's PSK offer — the
     * present-fact handshake outcome (RFC 8446 §2.2 resumption). False after a
     * full handshake, including the server-declined case. Optional so the
     * exported engine-surface interface stays additive for external
     * implementers; the in-repo connection always assigns it (the driver
     * writes it before the flight is consumed).
     */
    sessionReused?: boolean;
    /**
     * Mutable: the handshake phase currently in progress. Updated by the driver
     * before each step so {@link withTimeout} can report the true stall location
     * in its error message instead of a hardcoded guess.
     */
    currentPhase: TimeoutPhase;
    /**
     * Mutable TLS 1.2 session state — set as soon as the TLS 1.2 handshake
     * activates the client write keys (client ChangeCipherSpec sent), so the
     * connection can protect alerts and records with them; undefined until
     * then and for the whole TLS 1.3 flow.
     */
    tls12Session?: Tls12SessionState | undefined;
    /**
     * Optional debug trace callback. When set, the driver and record layer emit
     * a line before/after each I/O and crypto step. This is the primary
     * diagnostic tool for pinpointing handshake stalls.
     */
    onDebug: ((msg: string) => void) | undefined;
    /**
     * Send a TLS alert (RFC 8446 §6) to the peer. Best-effort: a failing or
     * slow transport write never masks the original error. While no record
     * protection is active on the write side (TLS 1.3 before the client
     * handshake traffic keys; TLS 1.2 before the client ChangeCipherSpec) a
     * FATAL alert is written as ONE plaintext record (RFC 8446 §5.2
     * legacy_record_version 0x0303) — but only once {@link clientHelloSent} is
     * true; warnings are dropped. Once protection is active the alert is
     * sealed under the client write/handshake/application traffic key. The
     * connection's error-cleanup path (transport close) is the fallback.
     */
    sendAlert(level: AlertLevel, description: number): Promise<void>;
}

/** Apply the result of {@link parseServerHello} to the context's fields. */
function applyNegotiation(ctx: HandshakeContext): void {
    ctx.aead = cipherSuiteToAead(ctx.cipherSuite);
    ctx.hash = hashFor(ctx.cipherSuite);
}

/**
 * Write the TLS 1.3 middlebox-compatibility ChangeCipherSpec (RFC 8446
 * Appendix D.4).
 *
 * In compatibility mode the ClientHello carries a non-empty
 * `legacy_session_id` (RFC 8446 §4.1.2: "In compatibility mode (see
 * Appendix D.4), this field MUST be non-empty"), and Appendix D.4 says: "If
 * not offering early data, the client sends a dummy change_cipher_spec record
 * (see the third paragraph of Section 5) immediately before its second flight.
 * This may either be before its second ClientHello or before its encrypted
 * handshake flight." This client offers no early data, so the record belongs
 * here — after the first ServerHello/HelloRetryRequest has been READ and before
 * it is parsed, so it precedes whatever the client sends next: the second
 * ClientHello after a HelloRetryRequest, the encrypted second flight, or the
 * fatal alert answering a TLS 1.3 rejection after the seam.
 *
 * BoringSSL queues exactly one record at this position. The TLS 1.3 state
 * machine's first state is `state_read_hello_retry_request` (state 0), so the
 * first ServerHello read runs `do_read_hello_retry_request`
 * (ssl/tls13_client.cc:184), which calls
 * `ssl->method->add_change_cipher_spec(ssl)` at :192-198 — "Queue up a
 * ChangeCipherSpec for whenever we next send something. This will be before
 * the second ClientHello. If we offered early data, this was already done." —
 * BEFORE `parse_server_hello_tls13` (:202-203). A normal ServerHello then
 * transitions to `state_read_server_hello` (:245-248), whose
 * `do_read_server_hello` (:431) does NOT queue again; the real ServerHello
 * after an HRR is read by that same function. So the record is sent ONCE, and
 * the Chrome capture of the normal path confirms it precedes the encrypted
 * second flight.
 *
 * This client's version seam (`parseTls12ServerHello`, src/tls12/server-hello.ts)
 * plays the role of BoringSSL's `parse_server_version`: it decides TLS 1.3 from
 * supported_versions. The record is written only once that seam has selected
 * TLS 1.3, so a TLS 1.2 negotiation gets no TLS 1.3 CCS — the TLS 1.2 driver
 * sends its own RFC 5246 §7.1 CCS later (src/tls12/driver.ts:1081). The seam
 * runs BEFORE this write, so a ServerHello rejected at the seam sends the alert
 * alone; that matches real Chrome 158.0.8127.91, which answers a truncated
 * ServerHello with just `15 03 01 00 02 02 32` (fatal decode_error) and an
 * unoffered version with just `15 03 01 00 02 02 46` (fatal protocol_version).
 * Only a rejection AFTER the seam draws the CCS first, e.g. an unoffered cipher
 * suite: `14 03 03 00 01 01` then `15 03 03 00 02 02 2f`.
 *
 * The record is `14 03 03 00 01 01` (RFC 8446 §5, third paragraph: "an
 * unencrypted record of type change_cipher_spec consisting of the single byte
 * value 0x01"). It is not encrypted, so it consumes no AEAD sequence number and
 * leaves `clientHsSeq` unchanged.
 */
async function writeCompatibilityChangeCipherSpec(ctx: HandshakeContext, clientHello: Uint8Array): Promise<void> {
    // RFC 8446 §4.1.2: the compatibility-mode condition is a non-empty
    // legacy_session_id. buildClientHello always emits 32 bytes, but the check
    // is kept so the RFC rule is explicit (a future empty-session-id build
    // would skip the record, as Appendix D.4 requires).
    if (tls12ClientHelloSessionId(clientHello).length === 0) {
        return;
    }
    await writeRecord(ctx.transport, ContentType.CHANGE_CIPHER_SPEC, new Uint8Array([0x01]));
    ctx.onDebug?.("phase: server_hello — compatibility ChangeCipherSpec sent (RFC 8446 Appendix D.4)");
}

/**
 * What a completed client handshake produced: the TLS 1.3 application secrets
 * (the TLS 1.3 flow), or the established TLS 1.2 record session with its
 * negotiated parameters.
 */
export type HandshakeOutcome =
    | { readonly kind: "tls13"; readonly applicationSecrets: ApplicationTrafficSecrets }
    | {
          readonly kind: "tls12";
          readonly session: Tls12SessionState;
          readonly peerCertificate: Certificate;
          readonly alpn: string | undefined;
          readonly cipherSuite: Tls12SupportedCipherSuite;
      };

/**
 * Drive the TLS 1.3 handshake to completion against `ctx` — the TLS 1.3-only
 * entry point. A server that negotiates TLS 1.2 fails here with a typed error;
 * use {@link runClientHandshake} (the connectTls path) to accept both versions.
 * A caller-supplied resumption offer for one connection: the ticket (wire
 * identity + PSK + issuing suite, THE canonical contracts record) plus the
 * clock reading for its obfuscated age. The caller owns ticket selection and
 * lifetime — this driver only turns a supplied ticket into the ClientHello
 * offer (RFC 8446 §4.2.11) and consumes the ServerHello's answer.
 */
export interface ResumptionOffer {
    /** The ticket to offer as the single PSK identity (never consumed here). */
    readonly ticket: TlsResumptionTicket;
    /** Epoch milliseconds at ClientHello build time (caller's clock). */
    readonly nowMs: number;
}

/**
 * Drive the TLS 1.3 handshake to completion against `ctx`.

 *
 * `now` (epoch seconds) is injected by the caller — the orchestrator reads the
 * clock once so this driver (and the certificate validation it invokes) stays
 * pure and testable.
 *
 * `resumption` carries a caller-supplied ticket to offer as the single PSK
 * identity (RFC 8446 §4.2.11). When the ServerHello declines the offer the
 * full handshake proceeds unchanged; when it accepts (identity 0 + key_share
 * + matching PRF hash), the resumed flight is EncryptedExtensions → Finished
 * (RFC 8446 §2.2) under the PSK-mixed key schedule (§7.1).
 */
export async function runHandshake(
    ctx: HandshakeContext,
    profile: ClientHelloConfig,
    serverName: string,
    trustAnchors: readonly Uint8Array[],
    generateKeyShares: (groups: readonly string[]) => Promise<KeyPair[]>,
    now: number,
    resumption?: ResumptionOffer,
): Promise<ApplicationTrafficSecrets> {
    const outcome = await runClientHandshake(ctx, profile, serverName, trustAnchors, generateKeyShares, now, resumption);
    if (outcome.kind !== "tls13") {
        throw new TlsHandshakeError("server_hello", {
            cause: new Error(
                `server negotiated TLS 1.2 (${outcome.cipherSuite}) — this entry point speaks TLS 1.3 only; use connectTls, which accepts both versions`,
            ),
        });
    }
    return outcome.applicationSecrets;
}

/** A complete plaintext handshake message plus the rest of its record stream. */
interface PlaintextHandshakeMessage {
    /** Exactly one handshake message: 4-byte header + body. */
    readonly whole: Uint8Array;
    /** Complete sibling messages coalesced after it, in wire order (RFC 8446 §5.1 / RFC 5246 §6.2.1). */
    readonly queued: readonly Uint8Array[];
    /** Trailing bytes of a sibling message that was still incomplete. */
    readonly buffered: Uint8Array;
    /** Transport bytes left after the last record read. */
    readonly readBuffer: Uint8Array;
}

/**
 * The typed error for a record that is not a handshake message where the
 * ServerHello belongs. A compatibility ChangeCipherSpec never reaches this
 * helper — {@link readPlaintextHandshakeMessage} drops (or rejects) it first.
 * A 2-byte ALERT fragment is decoded so the server's rejection reason is
 * actionable (RFC 8446 §6): the error carries it both rendered and as
 * structured {@link ReceivedAlert} data, so a consumer can branch on e.g.
 * `no_application_protocol` without parsing messages. Any other content type
 * (or a short fragment) is the generic framing fault.
 */
function nonHandshakeRecordError(type: ContentType, fragment: Uint8Array): TlsHandshakeError {
    if (type !== ContentType.ALERT) {
        return new TlsHandshakeError("server_hello", {
            cause: new Error(`expected handshake record, got content type ${type}`),
        });
    }
    const alertLevel = fragment[0]; // 1=warning, 2=fatal
    const alertDesc = fragment[1]; // RFC 8446 §6
    if (alertLevel === undefined || alertDesc === undefined) {
        // An alert is exactly level(1) || description(1); anything shorter is a
        // malformed record, not an unknown alert value.
        return new TlsHandshakeError("server_hello", {
            cause: new Error(`expected handshake record, got content type ${type}`),
        });
    }
    const receivedAlert: ReceivedAlert = {
        level: alertLevel === 2 ? "fatal" : "warning",
        description: alertDesc,
        name: ALERT_DESCRIPTION_NAMES[alertDesc],
    };
    const levelStr = alertLevel === 2 ? "fatal" : alertLevel === 1 ? "warning" : `level=${alertLevel}`;
    return new TlsHandshakeError("server_hello", {
        cause: new Error(
            `server sent TLS Alert: ${levelStr} ${alertDescriptionLabel(alertDesc)} (${alertDesc}). ` +
            `The server rejected our ClientHello.`,
        ),
        receivedAlert,
    });
}

/**
 * Read ONE complete plaintext handshake message, reassembling it across
 * records (RFC 8446 §5.1 / RFC 5246 §6.2.1).
 *
 * The first flight is a record stream like any other: a record may carry only
 * part of the ServerHello (or HelloRetryRequest), several messages at once, or
 * end in the middle of the next one. Each record is fed to
 * {@link HandshakeMessageReassembler}; when a complete message emerges, the
 * remaining complete siblings and any trailing partial message are returned
 * too, so the caller hands them to their next consumer instead of losing them
 * with the consumed record.
 *
 * A server's middlebox-compatibility ChangeCipherSpec (RFC 8446 §5 third
 * paragraph / Appendix D.4 — bing.com sends `HelloRetryRequest + CCS` in one
 * flight) is dropped here before the handshake-record check, and the read loop
 * continues: the record is never fed to the reassembler and consumes no state.
 * A malformed CCS aborts with `unexpected_message` (10).
 */
async function readPlaintextHandshakeMessage(
    ctx: HandshakeContext,
    reassembly: HandshakeMessageReassembler,
): Promise<PlaintextHandshakeMessage> {
    let buffer = ctx.readBuffer;
    for (;;) {
        // eslint-disable-next-line no-await-in-loop
        const header = await readHeaderBytes(buffer, ctx.transport, ctx.onDebug);
        buffer = header.readBuffer;
        // eslint-disable-next-line no-await-in-loop
        const record = await readRawRecord(buffer, ctx.transport, header, ctx.onDebug);
        buffer = record.readBuffer;
        if (dropCompatibilityChangeCipherSpec(record.type, record.fragment, ctx.currentPhase)) {
            ctx.onDebug?.("phase: server_hello — dropping the server's compatibility ChangeCipherSpec (RFC 8446 §5 / D.4)");
            continue;
        }
        if (record.type !== ContentType.HANDSHAKE) {
            throw nonHandshakeRecordError(record.type, record.fragment);
        }
        const messages = reassembly.feed(record.fragment, ctx.currentPhase);
        if (messages.length > 0) {
            const first = messages[0];
            /* v8 ignore next 6 -- messages.length > 0 above guarantees the element exists; the guard only satisfies noUncheckedIndexedAccess */
            if (first === undefined) {
                // Length was just checked; satisfies noUncheckedIndexedAccess.
                throw new TlsHandshakeError(ctx.currentPhase, {
                    cause: new Error("reassembly returned an empty message list"),
                });
            }
            return {
                whole: first,
                queued: messages.slice(1),
                buffered: reassembly.bufferedBytes(),
                readBuffer: buffer,
            };
        }
    }
}

/**
 * Drive the client handshake against `ctx`, accepting BOTH protocol versions:
 * the ServerHello policy module (src/tls12/server-hello.ts) is BoringSSL's
 * version seam, so a ServerHello selecting 0x0304 continues into the TLS 1.3
 * flow while one selecting TLS 1.2 is driven by the TLS 1.2 handshake driver
 * (src/tls12/driver.ts).
 *
 * `now` (epoch seconds) is injected by the caller — the orchestrator reads the
 * clock once so this driver (and the certificate validation it invokes) stays
 * pure and testable.
 */
export async function runClientHandshake(
    ctx: HandshakeContext,
    profile: ClientHelloConfig,
    serverName: string,
    trustAnchors: readonly Uint8Array[],
    generateKeyShares: (groups: readonly string[]) => Promise<KeyPair[]>,
    now: number,
    resumption?: ResumptionOffer,
): Promise<HandshakeOutcome> {
    ctx.sessionReused = false;

    ctx.currentPhase = "init";

    // The certificate policy resolves FIRST — before the ClientHello is
    // built or any byte is written. Consumers that do not set it on the
    // context get the DEFAULT policy over the trustAnchors argument
    // (Chrome-style verification; empty anchors reject with the typed
    // TlsOptionsError here, before any I/O).
    const certificatePolicy = ctx.certificatePolicy ?? resolveCertificatePolicy({ trustAnchors });

    // TLS 1.3 only: reject a profile that cannot negotiate TLS 1.3.
    if (!profile.supportedVersions.some((v) => v.name === "TLS 1.3")) {
        throw new TlsHandshakeError("client_hello", {
            cause: new Error("TLS 1.2-only handshakes are not supported by this client"),
        });
    }

    // 1. Generate key shares for ALL groups the profile offers — including
    // post-quantum hybrids (X25519MLKEM768). The crypto backend generates an
    // X25519 key tagged with the hybrid name so the key_share extension emits
    // the correct group ID. Multiple key shares are mandatory for matching real
    // browser fingerprints (Chrome offers x25519, secp256r1, secp384r1, and
    // X25519MLKEM768 simultaneously).
    ctx.currentPhase = "client_hello";
    ctx.onDebug?.("phase: client_hello — generating key shares");
    const keyPairs = await generateKeyShares(profile.keyShareGroups);
    if (keyPairs.length === 0) {
        throw new TlsHandshakeError("client_hello", {
            cause: new Error("no supported key share groups in the selected profile"),
        });
    }

    // 2. Build and send the ClientHello as a plaintext handshake record.
    ctx.onDebug?.("phase: client_hello — building and sending ClientHello");
    const greaseRandom = (): number => {
        const byte = ctx.crypto.randomBytes(1)[0];
        return byte === undefined ? 0 : byte / 256;
    };
    // The resumption offer (RFC 8446 §4.2.11): the caller-supplied ticket is
    // offered only while its issuing suite is among the offered suites — a
    // ticket whose suite the server cannot pick would spend a single-use
    // identity for nothing (`mayOfferTicket`, the client-side analogue of
    // BoringSSL keeping the offer on the session and matching the cipher at
    // ServerHello time). The identity is built fresh per ClientHello (its
    // obfuscated age reads the caller's clock reading).
    let offering: { readonly identity: PskIdentity; readonly psk: Uint8Array; readonly cipherSuite: CipherSuite } | undefined;
    if (resumption !== undefined && mayOfferTicket(resumption.ticket, profile.cipherSuites)) {
        offering = {
            identity: buildPskIdentity(resumption.ticket, resumption.nowMs),
            psk: resumption.ticket.psk,
            cipherSuite: resumption.ticket.cipherSuite,
        };
    }
    const clientHello = offering === undefined
        ? buildClientHello(profile, keyPairs, greaseRandom, ctx.crypto)
        : buildOfferedClientHello(ctx.crypto, profile, keyPairs, greaseRandom, offering.identity, offering.psk, undefined, []);
    ctx.transcript.push(clientHello);
    // The INITIAL ClientHello record carries legacy version 0x0301 — real
    // Chrome bytes `16 03 01` (golden chrome-131). Every subsequent record
    // (including ClientHello_2 after an HRR) stays at the 0x0303 default per
    // RFC 8446 §5.1.
    await writeRecord(ctx.transport, ContentType.HANDSHAKE, clientHello, CLIENT_HELLO_RECORD_VERSION);
    // The ClientHello reached the transport: a peer exists, so a later fatal
    // alert may be written in clear while no record protection is active.
    ctx.clientHelloSent = true;
    ctx.onDebug?.(`phase: client_hello — ClientHello sent (${clientHello.length} bytes)`);

    // 3. Read the ServerHello (still plaintext) and validate the negotiation.
    // The first flight is a message stream like any other: the ServerHello may
    // span several records and share a record with following messages (RFC
    // 8446 §5.1 / RFC 5246 §6.2.1), so it is consumed message-by-message through
    // the reassembler. The SAME buffer then serves the post-HRR read below.
    ctx.currentPhase = "server_hello";
    ctx.onDebug?.("phase: server_hello — waiting for ServerHello record");
    const plaintextReassembly = new HandshakeMessageReassembler();
    const shMessage = await readPlaintextHandshakeMessage(ctx, plaintextReassembly);
    ctx.readBuffer = shMessage.readBuffer;
    // The version seam (the ServerHello policy module, ssl/handshake_client.cc
    // parse_server_version): a legacy_version 0x0303 ServerHello whose
    // supported_versions selects TLS 1.2 — or that has no supported_versions at
    // all — is a TLS 1.2 negotiation; anything selecting 0x0304 continues into
    // the TLS 1.3 flow below.
    const negotiated = parseTls12ServerHello(shMessage.whole.subarray(4), {
        cipherSuites: profile.cipherSuites.filter(isTls12SupportedCipherSuite),
        alpnProtocols: profile.alpnProtocols ?? [],
        clientHelloSessionId: tls12ClientHelloSessionId(clientHello),
        sessionOffered: false,
    }, () => {
        // BoringSSL assigns ssl->s3->version the moment the seam accepts a
        // supported version (ssl/handshake_client.cc:608), before the TLS 1.2
        // policy gates — record it there so a later policy rejection (an
        // unoffered TLS 1.2 cipher suite) still writes its plaintext alert
        // with the negotiated record version.
        ctx.versionNegotiated = true;
    });
    if (negotiated.kind === "tls12") {
        ctx.onDebug?.(`phase: server_hello — server negotiated TLS 1.2 (${negotiated.cipherSuite}), driving the TLS 1.2 handshake`);
        const outcome = await runTls12Handshake({
            transport: ctx.transport,
            readBuffer: ctx.readBuffer,
            crypto: ctx.crypto,
            onDebug: ctx.onDebug,
            accepted: negotiated,
            clientHelloMessage: clientHello,
            serverHelloMessage: shMessage.whole,
            // The coalesced siblings (and any partial trailing message) after
            // the ServerHello stay queued for the TLS 1.2 flight reader.
            pendingHandshakeBytes: concat(...shMessage.queued, shMessage.buffered),
            serverName,
            trustAnchors,
            // The resolved policy applies to the TLS 1.2 handshake too
            // (version-scoped rules excluded — see validateParsedCertificate
            // ChainForPolicy); consumers that do not set it get the DEFAULT
            // policy over runHandshake's trustAnchors argument.
            certificatePolicy,
            now,
            offeredSchemes: profile.signatureAlgorithms,
            onSessionReady: (session) => {
                ctx.tls12Session = session;
            },
            setPhase: (phase) => {
                ctx.currentPhase = phase;
            },
        });
        ctx.readBuffer = outcome.readBuffer;
        ctx.alpnProtocol = outcome.alpn;
        ctx.peerCertificate = outcome.peerCertificate;
        ctx.cipherSuite = outcome.cipherSuite;
        return { kind: "tls12", session: outcome.session, peerCertificate: outcome.peerCertificate, alpn: outcome.alpn, cipherSuite: outcome.cipherSuite };
    }
    // Compatibility ChangeCipherSpec (RFC 8446 Appendix D.4). Written once the
    // first ServerHello/HelloRetryRequest has been read and the version seam
    // has selected TLS 1.3, BEFORE parseServerHello validates it — mirroring
    // BoringSSL's queue in do_read_hello_retry_request (ssl/tls13_client.cc
    // :192-198) — so it precedes the second ClientHello, the encrypted second
    // flight, or the fatal alert answering a TLS 1.3 rejection after the seam.
    // A ServerHello rejected at the seam itself sends the alert alone, which is
    // what Chrome does too. See writeCompatibilityChangeCipherSpec.
    await writeCompatibilityChangeCipherSpec(ctx, clientHello);
    ctx.transcript.push(shMessage.whole);
    const firstHello = parseServerHello(shMessage.whole.subarray(4), {
        cipherSuites: profile.cipherSuites,
        supportedVersions: profile.supportedVersions,
    });

    // Set cipher suite + hash early — the HRR carries the same cipher suite as
    // the real ServerHello will, and we need ctx.hash to compute the synthetic
    // message_hash transcript prefix during HRR handling.
    ctx.cipherSuite = firstHello.cipherSuite;
    applyNegotiation(ctx);

    // HelloRetryRequest detection (RFC 8446 §4.1.3). The server sends an HRR
    // (a special ServerHello with the sentinel random) when the client's initial
    // key-share group is unacceptable. The client must rewrite the transcript,
    // generate a fresh key share, resend the ClientHello, and read the *real*
    // ServerHello that follows.
    let effectiveKeyPairs = keyPairs;
    let serverHello = firstHello;

    if (isHelloRetryRequest(firstHello.random)) {
        ctx.onDebug?.("phase: server_hello — HelloRetryRequest detected");

        // Transcript rewrite (RFC 8446 §4.4.1): replace ClientHello_1 + HRR
        // with message_hash(Hash(ClientHello_1)) + HRR.
        ctx.transcript.pop(); // remove HRR
        ctx.transcript.pop(); // remove ClientHello_1
        const ch1Hash = transcriptHash([clientHello], ctx.hash, ctx.crypto);
        const ch1MessageHash = buildMessageHashMessage(ch1Hash);
        ctx.transcript.push(ch1MessageHash, shMessage.whole);

        // Parse HRR extensions: selected_group + optional cookie.
        const hrr = parseHelloRetryRequestExtensions(firstHello.extensions);
        ctx.onDebug?.(`phase: server_hello — HRR requests group ${hrr.selectedGroup}${hrr.cookie === undefined ? "" : " with cookie"}`);

        // Generate a fresh key share for the server's selected group.
        effectiveKeyPairs = await generateKeyShares([hrr.selectedGroup]);

        // Re-offer the PSK in ClientHello_2 only while the HRR-selected
        // cipher's PRF hash still matches the ticket's (`identity.hash` IS the
        // ticket suite's hash) — a mismatched binder hash would make the offer
        // unusable, so the PSK is DROPPED and the handshake continues full
        // (bssl:extensions.cc `should_offer_psk`, "skip offering the session
        // if the selected cipher in HelloRetryRequest does not match").
        const rewrittenTranscript = [ch1MessageHash, shMessage.whole];
        const offeredPsk = offering !== undefined;
        if (offering !== undefined && offering.identity.hash !== ctx.hash) {
            ctx.onDebug?.("phase: server_hello — dropping the PSK offer: HRR selected a different PRF hash");
            offering = undefined;
        }
        // RFC 8446 §4.1.2: ClientHello_2 MUST be ClientHello_1 "without
        // modification" except key_share (a single entry for the indicated
        // group), the echoed cookie, and the removed early_data. Deriving from
        // the bytes actually sent keeps the legacy_session_id, every GREASE
        // value, the ECH GREASE payload, extension order/lengths, ALPS/SCT/EMS
        // and the opaque profile extensions byte-identical — Chrome 158's CH2
        // is identical to its CH1 except the key_share body (tls#145).
        let clientHello2 = deriveClientHelloAfterHelloRetryRequest(
            clientHello,
            hrr.selectedGroup,
            effectiveKeyPairs,
            hrr.cookie,
            offeredPsk && offering === undefined,
        );
        if (offering !== undefined) {
            // The retained PSK identity rides along unchanged; only its binder
            // moves, because it commits to the (now different) truncated
            // ClientHello_2 over the message_hash-rewritten transcript.
            const truncated = truncateClientHelloForBinder(clientHello2, offering.identity.hash);
            const binder = computePskBinder(offering.psk, offering.identity.hash, ctx.crypto, rewrittenTranscript, truncated);
            clientHello2 = patchPskBinder(clientHello2, binder);
        }
        ctx.transcript.push(clientHello2);
        await writeRecord(ctx.transport, ContentType.HANDSHAKE, clientHello2);
        ctx.clientHelloSent = true;
        ctx.onDebug?.(`phase: server_hello — ClientHello_2 sent after HRR (${clientHello2.length} bytes)`);

        // Read the *real* ServerHello. The same reassembly buffer continues the
        // plaintext stream, so a fragmented or coalesced real ServerHello is
        // consumed message-by-message exactly like the HRR was.
        ctx.onDebug?.("phase: server_hello — waiting for real ServerHello after HRR");
        const realShMessage = await readPlaintextHandshakeMessage(ctx, plaintextReassembly);
        ctx.readBuffer = realShMessage.readBuffer;
        ctx.transcript.push(realShMessage.whole);
        serverHello = parseServerHello(realShMessage.whole.subarray(4), {
            cipherSuites: profile.cipherSuites,
            supportedVersions: profile.supportedVersions,
        });
        // The real ServerHello is authoritative for the cipher suite (though it
        // must match the HRR — the server cannot change suites mid-handshake).
        ctx.cipherSuite = serverHello.cipherSuite;
        applyNegotiation(ctx);
    }

    ctx.onDebug?.(`phase: server_hello — parsed ServerHello (cipher=${serverHello.cipherSuite}, version=${serverHello.selectedVersion.name})`);
    ctx.serverHello = serverHello;

    // 3b. PSK acceptance (RFC 8446 §2.2, §4.2.11; the BoringSSL rule order).
    // Runs BEFORE any key material is derived, exactly where BoringSSL parses
    // the ServerHello extensions (ssl/tls13_client.cc `do_read_server_hello`):
    // every rule violation aborts with the rule's alert, and a declined offer
    // (no pre_shared_key) falls through to the unchanged full handshake.
    const acceptance = acceptServerHelloPsk({
        serverHello,
        pskOffered: offering !== undefined,
        ticketCipherSuite: offering?.cipherSuite,
    });
    const resumed = acceptance.resumed;
    ctx.sessionReused = resumed;
    ctx.onDebug?.(`phase: server_hello — PSK acceptance: ${resumed ? "RESUMED (identity 0 selected)" : "declined — full handshake"}`);

    // 4. (EC)DHE key exchange.
    ctx.currentPhase = "key_exchange";
    ctx.onDebug?.("phase: key_exchange — computing shared secret");
    const sharedSecret = computeSharedSecret(serverHello, effectiveKeyPairs, ctx.crypto)
    ctx.onDebug?.("phase: key_exchange — shared secret computed");

    // 5. Derive handshake traffic secrets from the ClientHello..ServerHello transcript.
    // On a resumed handshake the ticket PSK is the early secret's IKM
    // (RFC 8446 §7.1; bssl:tls13_client.cc `tls13_init_key_schedule` passes the
    // session secret); the (EC)DHE shared secret is still folded into the
    // handshake secret — psk_dhe_ke keeps forward secrecy.
    ctx.onDebug?.("phase: key_exchange — deriving handshake traffic secrets");
    const helloTranscript = transcriptHash(ctx.transcript, ctx.hash, ctx.crypto)
    const { masterSecret, clientTrafficSecret, serverTrafficSecret } = deriveHandshakeTrafficSecrets(
        sharedSecret,
        helloTranscript,
        ctx.cipherSuite,
        ctx.crypto,
        resumed ? offering?.psk : undefined,
    );
    ctx.onDebug?.("phase: key_exchange — handshake traffic secrets derived");
    ctx.masterSecret = masterSecret;
    ctx.clientHsTrafficSecret = clientTrafficSecret;
    ctx.serverHsTrafficSecret = serverTrafficSecret;
    ctx.clientHsTraffic = deriveTrafficSecrets(clientTrafficSecret, ctx.cipherSuite, ctx.hash, ctx.crypto)
    ctx.serverHsTraffic = deriveTrafficSecrets(serverTrafficSecret, ctx.cipherSuite, ctx.hash, ctx.crypto)
    ctx.hsTrafficReady = true;

    // 6. Consume the server's encrypted flight — the resumed shape
    // (EncryptedExtensions → Finished) or the full shape (…→ Certificate →
    // CertificateVerify → Finished). The certificate policy was resolved at
    // the top of the handshake (context value, else the DEFAULT policy over
    // the trustAnchors argument). `profile` carries the offered
    // application_settings codepoint the ALPS-ack validation needs;
    // `resumed` selects the flight shape (resumption — no Certificate message
    // exists there); `offeredSchemes` feeds the TLS 1.2 CertificateVerify
    // scheme gate.
    await consumeServerFlight(
        ctx,
        profile,
        serverName,
        certificatePolicy,
        now,
        profile.signatureAlgorithms,
        resumed,
    );

    // 7. Derive application traffic secrets from the full transcript.
    ctx.currentPhase = "client_finished";
    ctx.onDebug?.("phase: client_finished — deriving application traffic secrets");
    const handshakeTranscript = transcriptHash(ctx.transcript, ctx.hash, ctx.crypto)
    const applicationSecrets = deriveApplicationSecrets(ctx.masterSecret, handshakeTranscript, ctx.cipherSuite, ctx.crypto)
    ctx.clientAppSecret = applicationSecrets.clientSecret;
    ctx.serverAppSecret = applicationSecrets.serverSecret;
    ctx.onDebug?.("phase: client_finished — application traffic secrets derived");

    // 7.5. ALPS (draft-ietf-tls-alps): when the server acked the
    // application_settings extension in its EncryptedExtensions, the client
    // MUST send its application_settings message as the FIRST message of the
    // second flight — before the client Finished, under the same client
    // handshake traffic key. The message reuses the EncryptedExtensions
    // handshake type on the wire and carries the client's OWN OFFERED codepoint
    // (the codepoint the ClientHello sent — BoringSSL reads
    // hs->config->alps_use_new_codepoint here, ssl/tls13_client.cc:873-876, not
    // the acked one) with the protocol's settings; Chromium enables ALPS for h2
    // with EMPTY settings (net/http/http_network_session.cc
    // application_settings_[kProtoHTTP2] = {}), and BoringSSL servers
    // (tls13_server.cc do_read_client_encrypted_extensions) require only the
    // extension's presence — its absence makes strict servers (Google Front
    // Ends) abort with fatal unexpected_message (10).
    // The message is part of the handshake transcript: the client Finished
    // verify_data below covers it (and so does the server's verification).
    if (ctx.applicationSettingsCodepoint !== undefined) {
        ctx.onDebug?.(
            `phase: client_application_settings — sending application_settings (codepoint ${ctx.applicationSettingsCodepoint}) before Finished`,
        );
        const applicationSettingsMessage = buildClientApplicationSettingsMessage(
            ctx.applicationSettingsCodepoint,
            new Uint8Array(0),
        );
        ctx.transcript.push(applicationSettingsMessage);
        await writeEncryptedRecord(
            ctx.transport,
            ctx.aead,
            ctx.clientHsTraffic,
            ContentType.HANDSHAKE,
            applicationSettingsMessage,
            ctx.clientHsSeq,
            ctx.crypto,
            ctx.onDebug,
        );
        ctx.clientHsSeq++;
    }

    // 8. Send the client Finished under the client handshake traffic key.
    ctx.onDebug?.("phase: client_finished — building and sending client Finished");
    const finishedMessage = buildClientFinishedMessage(ctx.hash, ctx.clientHsTrafficSecret, ctx.transcript, ctx.crypto)
    await writeEncryptedRecord(
        ctx.transport,
        ctx.aead,
        ctx.clientHsTraffic,
        ContentType.HANDSHAKE,
        finishedMessage,
        ctx.clientHsSeq,
        ctx.crypto,
        ctx.onDebug,
    );
    ctx.clientHsSeq++;
    // Record the client Finished in the transcript. The resumption_master_secret
    // (RFC 8446 §7.5) is Derive-Secret(master_secret, "res master",
    // Transcript-Hash(ClientHello..client Finished)) — so the transcript MUST
    // include it for post-handshake NewSessionTicket processing.
    ctx.transcript.push(finishedMessage);
    ctx.onDebug?.("phase: client_finished — client Finished sent");

    ctx.currentPhase = "application";
    return { kind: "tls13", applicationSecrets };
}

/**
 * Read the server's encrypted second flight message-by-message, advancing the
 * handshake state machine and updating the transcript. Server Finished is
 * verified against the transcript as it stood *before* the Finished message.
 *
 * `resumed` selects the flight shape (RFC 8446 §2.2): a resumed handshake is
 * EncryptedExtensions → Finished ONLY — Certificate / CertificateRequest /
 * CertificateVerify do not exist there (BoringSSL routes a session_reused
 * handshake straight from EncryptedExtensions to the server Finished,
 * ssl/tls13_client.cc `do_read_certificate_request`, and `ssl_check_message_type`
 * answers any wrong type with unexpected_message, ssl/handshake.cc:113-121).
 *
 * RFC 8446 §5.1 permits a server to coalesce multiple handshake messages into a
 * single encrypted record AND to fragment one message across several records
 * (the pattern real servers like Meta's edge produce whenever the flight does
 * not fit the peer's record budget). The reassembly buffer retains the trailing
 * partial message between records and only hands the driver complete messages,
 * so the flight is consumed identically regardless of how the server packed it.
 */
async function consumeServerFlight(
    ctx: HandshakeContext,
    profile: ClientHelloConfig,
    serverName: string,
    certificatePolicy: ResolvedCertificatePolicy,
    now: number,
    /** The profile's signature_algorithms offer — feeds the CertificateVerify scheme gate. */
    offeredSchemes: readonly SignatureScheme[],
    resumed: boolean,

): Promise<void> {
    let phase: HandshakePhase = recordServerHello({ phase: "client_hello_sent" }, ctx.serverHello, resumed);

    // Reassembly state for this flight: trailing partial messages spanning a
    // record boundary (RFC 8446 §5.1) plus messages already split off a record
    // but not yet consumed. The AEAD sequence number advances once per RECORD
    // (not per message), because all messages in a coalesced record share the
    // same nonce — the reader returns the next sequence number after each read.
    const reassembly = new HandshakeMessageReassembler();
    let pendingMessages: Uint8Array[] = [];

    /**
     * Return the next handshake message from the server, reading and decrypting
     * further records only when no buffered messages remain and the reassembly
     * buffer holds an incomplete message. This decouples "give me the next
     * handshake message" (what the driver needs) from "read the next record"
     * (the record-layer operation).
     */
    async function nextHandshakeMessage(): Promise<{ whole: Uint8Array; body: Uint8Array }> {
        if (pendingMessages.length > 0) {
            const msg = pendingMessages.shift();
            if (msg === undefined) {
                // Length was just checked; this is unreachable but satisfies
                // noUncheckedIndexedAccess without a non-null assertion.
                throw new TlsHandshakeError("encrypted_extensions", {
                    cause: new Error("pending message queue emptied between check and shift"),
                });
            }
            return { whole: msg, body: msg.subarray(4) };
        }
        ctx.onDebug?.(`consumeServerFlight: reading encrypted record(s), seq=${ctx.serverHsSeq}`);
        const result = await readEncryptedHandshakeMessage(
            ctx.readBuffer, ctx.transport, ctx.aead, ctx.serverHsTraffic, ctx.serverHsSeq,
            ctx.crypto, reassembly, ctx.currentPhase, ctx.onDebug,
        );
        ctx.readBuffer = result.readBuffer;
        ctx.serverHsSeq = result.nextSeq;
        pendingMessages = result.queued;
        ctx.onDebug?.(`consumeServerFlight: got message (+${result.queued.length} queued, ` +
            `${reassembly.bufferedLength} buffered bytes of the next message)`);
        return { whole: result.whole, body: result.whole.subarray(4) };
    }

    // EncryptedExtensions.
    ctx.currentPhase = "encrypted_extensions";
    ctx.onDebug?.("consumeServerFlight: expecting EncryptedExtensions");
    let message = await nextHandshakeMessage();
    phase = advanceHandshake(phase, HandshakeType.ENCRYPTED_EXTENSIONS);
    ctx.transcript.push(message.whole);
    const alpn = parseAlpnFromEncryptedExtensions(message.body);
    if (alpn !== undefined) {
        ctx.alpnProtocol = alpn;
    }
    const certCompression = parseCertCompressionFromEncryptedExtensions(message.body);
    // ALPS ack (draft-ietf-tls-alps): when the server echoes an
    // application_settings extension here, it obligates the client to send its
    // own application_settings message in the second flight (runHandshake step
    // 7.5). The ack is validated with BoringSSL's serverhello gates FIRST
    // (ssl/extensions.cc, pin 0a0009998fa180695f3e2071805dc03c9a5f3124):
    //
    // - an ack with no ClientHello offer, or an ack in BOTH codepoints (one of
    //   the two was never sent by a BoringSSL client, so it is always
    //   unsolicited) is fatal unsupported_extension (110) — the
    //   `hs->extensions.sent` check in ssl_scan_serverhello_tlsext
    //   (ssl/extensions.cc:4153-4158, bits set only when bytes were written,
    //   ssl/extensions.cc:3920-3923);
    // - an ack with no ALPN, or with a protocol outside the ClientHello's
    //   application_settings list ("h2"), is fatal illegal_parameter (47) —
    //   ssl_check_serverhello_tlsext (ssl/extensions.cc:4219-4234,
    //   SSL_R_NEGOTIATED_ALPS_WITHOUT_ALPN / SSL_R_INVALID_ALPN_PROTOCOL);
    // - a single ack in EITHER codepoint is accepted (a 17513 ack works on a
    //   17613-offering client), but the client SENDS its own offered codepoint,
    //   never the acked one (ssl/tls13_client.cc:873-876,
    //   do_send_client_encrypted_extensions reads alps_use_new_codepoint).
    //
    // On any violation the typed error names the alert, so the connection's
    // teardown sends the matching fatal alert (errors.ts AlertDescription).
    const ackedAlpsCodepoints = parseApplicationSettingsAckFromEncryptedExtensions(message.body);
    if (ackedAlpsCodepoints.length > 0) {
        ctx.applicationSettingsCodepoint = validateApplicationSettingsAck({
            ackedCodepoints: ackedAlpsCodepoints,
            offeredCodepoint: offeredApplicationSettingsCodepoint(profile.extensionOrder, profile.alpnProtocols),
            negotiatedAlpn: alpn,
        });
    }
    ctx.onDebug?.(
        `consumeServerFlight: EncryptedExtensions consumed (alpn=${alpn ?? "none"}, ` +
            `alps=${ctx.applicationSettingsCodepoint ?? "none"}, ` +
            `certCompression=${certCompression === undefined ? "none" : `0x${certCompression.toString(16)}`})`,
    );

    // Resumed flight: EncryptedExtensions → Finished, with NO certificate
    // authentication — a Certificate-family message here is illegal
    // (unexpected_message; RFC 8446 §2.2, bssl:tls13_client.cc
    // `do_read_certificate_request` routes a session_reused handshake straight
    // to the server Finished). `peerCertificate` stays undefined: only
    // authentication information carries over a PSK
    // (bssl:tls13_client.cc `SSL_SESSION_DUP_AUTH_ONLY`).
    if (resumed) {
        ctx.currentPhase = "finished";
        ctx.onDebug?.("consumeServerFlight: resumed flight — expecting Finished directly");
        const resumedFinishedTranscript = transcriptHash(ctx.transcript, ctx.hash, ctx.crypto);
        message = await nextHandshakeMessage();
        const resumedMessageType = message.whole[0];
        if (resumedMessageType !== HandshakeType.FINISHED) {
            throw new TlsUnexpectedMessageError("Finished", handshakeTypeName(resumedMessageType ?? -1), true);
        }
        phase = advanceHandshake(phase, HandshakeType.FINISHED);
        ctx.onDebug?.("consumeServerFlight: verifying resumed server Finished verify_data");
        verifyServerFinished(message.body, resumedFinishedTranscript, ctx.hash, ctx.serverHsTrafficSecret, ctx.crypto);
        ctx.transcript.push(message.whole);
        ctx.onDebug?.("consumeServerFlight: server Finished verified OK (resumed)");
        return;
    }

    // Certificate.
    ctx.currentPhase = "certificate";
    ctx.onDebug?.("consumeServerFlight: expecting Certificate");
    message = await nextHandshakeMessage();
    let certificateBody = message.body;
    if (message.whole[0] === HandshakeType.COMPRESSED_CERTIFICATE) {
        // RFC 8879: expand the compressed certificate_list before chain
        // validation. The TRANSCRIPT keeps the original compressed wire bytes —
        // CertificateVerify signs the message as sent, not as decompressed.
        if (ctx.compression === undefined) {
            throw new TlsHandshakeError("certificate", {
                cause: new Error(
                    "server sent a CompressedCertificate (RFC 8879, type 25) but no compression provider was " +
                        "injected, so the ClientHello did not advertise compress_certificate (ext 27). " +
                        "The server is non-conformant or a middlebox injected the extension.",
                ),
            });
        }
        phase = advanceHandshake(phase, HandshakeType.CERTIFICATE);
        ctx.transcript.push(message.whole);
        certificateBody = expandCompressedCertificate(message.body, ctx.compression);
        ctx.onDebug?.("consumeServerFlight: CompressedCertificate expanded (brotli)");
    } else {
        if (message.whole[0] !== HandshakeType.CERTIFICATE) {
            throw new TlsHandshakeError("certificate", {
                cause: new Error(
                    `expected Certificate (type ${HandshakeType.CERTIFICATE}), got handshake type ${message.whole[0]}`,
                ),
            });
        }
        phase = advanceHandshake(phase, HandshakeType.CERTIFICATE);
        ctx.transcript.push(message.whole);
        void certCompression;
    }
    const chain = await validateCertificateChainForPolicy(certificateBody, serverName, certificatePolicy, now, ctx.crypto);
    ctx.peerCertificate = chain.leaf;
    ctx.onDebug?.(`consumeServerFlight: Certificate validated (${chain.intermediates.length} intermediates)`);

    // CertificateVerify.
    ctx.currentPhase = "certificate_verify";
    ctx.onDebug?.("consumeServerFlight: expecting CertificateVerify");
    message = await nextHandshakeMessage();
    phase = advanceHandshake(phase, HandshakeType.CERTIFICATE_VERIFY);

    // Verify the signature BEFORE pushing CertificateVerify to the transcript.
    // The signed content covers Transcript-Hash(ClientHello..Certificate) — the
    // transcript at this point still ends at Certificate, which is exactly the
    // content the server signed (RFC 8446 §4.4.3). Pushing afterward would
    // pollute the hash for the Finished verification, which covers
    // ClientHello..CertificateVerify.
    if (ctx.peerCertificate === undefined) {
        throw new TlsHandshakeError("certificate_verify", {
            cause: new Error("CertificateVerify received before a Certificate message was consumed"),
        });
    }
    ctx.onDebug?.("consumeServerFlight: verifying CertificateVerify signature against leaf cert SPKI");
    verifyCertificateVerify(
        message.body,
        ctx.peerCertificate.subjectPublicKeyInfo,
        ctx.transcript,
        ctx.hash,
        ctx.crypto,
        offeredSchemes,
    );
    ctx.transcript.push(message.whole);
    ctx.onDebug?.("consumeServerFlight: CertificateVerify signature verified OK");

    // Finished — verify against the transcript *before* appending the Finished.
    ctx.currentPhase = "finished";
    ctx.onDebug?.("consumeServerFlight: expecting Finished, computing transcript hash");
    const finishedTranscript = transcriptHash(ctx.transcript, ctx.hash, ctx.crypto);
    message = await nextHandshakeMessage();
    ctx.onDebug?.("consumeServerFlight: verifying server Finished verify_data");
    verifyServerFinished(message.body, finishedTranscript, ctx.hash, ctx.serverHsTrafficSecret, ctx.crypto);
    advanceHandshake(phase, HandshakeType.FINISHED);
    ctx.transcript.push(message.whole);
    ctx.onDebug?.("consumeServerFlight: server Finished verified OK");
}
