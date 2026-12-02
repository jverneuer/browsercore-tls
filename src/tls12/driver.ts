/**
 * TLS 1.2 handshake driver: drives the server's second flight and the client's
 * reply over an established transport, turning the src/tls12 building blocks
 * (ServerHello policy, message parsers, ECDHE key agreement, PRF key
 * derivation, record protection) into a completed handshake.
 *
 * The flight order is BoringSSL's client state machine
 * (ssl/handshake_client.cc), replayed message by message:
 *
 * - server flight: Certificate → [CertificateStatus — only while
 *   certificate_status_expected, and even then the server may "change its
 *   mind", do_read_certificate_status] → ServerKeyExchange (REQUIRED for the
 *   ECDHE suites — `ssl_cipher_requires_server_key_exchange` is true exactly
 *   for SSL_kECDHE, ssl/ssl_cipher.cc:1341-1345, so a flight that moves on
 *   without one aborts unexpected_message, ssl/handshake_client.cc:961-967;
 *   FORBIDDEN for the static-RSA suites — RFC 5246 §7.4.3: "It is not legal
 *   to send the ServerKeyExchange message for the following key exchange
 *   methods: RSA …", so one arriving anyway aborts unexpected_message)
 *   → [CertificateRequest] → ServerHelloDone, which must END the flight —
 *   buffered excess data aborts unexpected_message (SSL_R_EXCESS_HANDSHAKE_DATA,
 *   ssl/handshake_client.cc:1220-1225).
 * - client flight: Certificate (ALWAYS when a CertificateRequest arrived —
 *   `ssl_send_tls12_certificate` with no credential writes exactly the
 *   u24-list-length-0 message, ssl/handshake.cc:463-486; omitted entirely
 *   when none was requested, do_send_client_certificate:1247-1253) →
 *   ClientKeyExchange (ECDHE: the u8-length-prefixed ephemeral point; RSA:
 *   the u16-length-prefixed RSA-encrypted 48-byte pre-master secret of
 *   RFC 5246 §7.4.7.1) → ChangeCipherSpec → Finished. No CertificateVerify
 *   without a client certificate (do_send_client_certificate_verify:1508-1512).
 * - server tail: [NewSessionTicket, only while ticket_expected] → server
 *   ChangeCipherSpec → server Finished, whose verify_data must equal
 *   PRF(master_secret, "server finished", Hash(ClientHello..client Finished)) —
 *   a mismatch aborts decrypt_error (ssl_get_finished,
 *   ssl/handshake.cc:371-401: SSL_R_DIGEST_CHECK_FAILED + SSL_AD_DECRYPT_ERROR).
 *
 * Every handshake message feeds the transcript hash — including
 * CertificateStatus (ssl_hash_message in do_read_certificate_status) and
 * NewSessionTicket (do_read_session_ticket); the ChangeCipherSpec records are
 * not handshake messages (RFC 5246 §7.4) and do not. The hash is the suite's
 * PRF hash ("the Hash MUST be the Hash used as the basis for the PRF",
 * RFC 5246 §7.4.9). The master secret is derived right after the
 * ClientKeyExchange is sent (do_send_client_key_exchange tail →
 * tls1_generate_master_secret) — exactly where the RFC 7627 §4 session hash /
 * RFC 5246 §8.1 hello-random seed cover the transcript through
 * ClientKeyExchange.
 *
 * Alerts follow the record state: before the client ChangeCipherSpec a fatal
 * abort goes out in plaintext (BoringSSL has no write keys before its own
 * ChangeCipherSpec either); afterwards alerts are protected records.
 *
 * Errors are the package's typed handshake errors; the caller maps them to
 * alerts by class and phase. Record I/O goes through the shared record-frame
 * helpers (../connection/record-layer.js) and the injected CryptoProvider —
 * never node:crypto, never the transport's internals.
 */

import type { CryptoProvider, HashId } from "@browsercore/contracts";
// The package's OWN SignatureScheme union (src/types.ts) — see the note in
// connection/handshake-messages.ts.
import type { SignatureScheme } from "../types.js";
import {
    ALERT_DESCRIPTION_NAMES,
    AlertDescription,
    Tls12BadRecordMacError,
    Tls12IllegalParameterError,
    Tls12UnexpectedMessageError,
    TlsError,
    TlsHandshakeError,
    TlsHandshakeFramingError,
    alertDescriptionLabel,
    type HandshakePhase,
    type ReceivedAlert,
} from "../errors.js";
import { validateParsedCertificateChainForPolicy, type Certificate, type ParsedCertificate } from "../connection/handshake-messages.js";
import { resolveCertificatePolicy, type ResolvedCertificatePolicy } from "../certificates/certificate-policy.js";
import { ContentType, readHeaderBytes, readRawRecord, serializeRecordHeader } from "../connection/record-layer.js";
import { constantTimeEqual, HandshakeType, parseCertificateRequest, parseServerHelloDone, parseServerKeyExchange, parseTls12Certificate, parseTls12Finished, parseTls12NewSessionTicket, buildClientKeyExchangeMessage, buildEmptyCertificateMessage, buildRsaClientKeyExchangeMessage, buildTls12FinishedMessage, type Tls12ParsedServerKeyExchange } from "./messages.js";
import { assertTls12IncomingRecord, assertTls12OpenedPlaintext, createTls12RecordProtection, providerSupportsTls12Cbc, providerSupportsTls12Rsa, type Tls12RecordProtection } from "./record-protection.js";
import { parseSubjectPublicKeyInfo } from "../certificates/key-algorithms.js";
import { TLS12_SUPPORTED_CIPHER_SUITES, type Tls12AeadCipherSuite, type Tls12CbcCipherSuite, type Tls12SupportedCipherSuite } from "./suites.js";
import { verifyServerKeyExchange, type Tls12ServerHelloAccepted } from "./server-key-exchange.js";

// Re-exports: the version seam + suite vocabulary the connection layer
// consumes alongside this driver, routed through ONE tls12 import.
export { parseTls12ServerHello } from "./server-hello.js";
export { isTls12AeadCipherSuite, isTls12CbcCipherSuite, isTls12SupportedCipherSuite } from "./record-types.js";
export { assertTls12IncomingRecord, assertTls12OpenedPlaintext } from "./record-protection.js";
export type { Tls12AeadCipherSuite, Tls12CbcCipherSuite, Tls12SupportedCipherSuite };
import { deriveTls12KeyBlock, deriveTls12MasterSecret, tls12FinishedVerifyData } from "./key-derivation.js";
import { generateTls12KeyShare, tls12PreMasterSecret } from "./key-agreement.js";

/**
 * The transport surface the driver uses — a structural slice of the canonical
 * contracts Transport (declared locally so this module gains no new
 * dependency; the connection passes its transport directly).
 */
interface ByteStream {
    read(): Promise<Uint8Array>;
    write(data: Uint8Array): Promise<void>;
}

/** One complete handshake message: the 4-byte header plus the body. */
export interface Tls12HandshakeMessage {
    /** Handshake message type byte (RFC 5246 §7.4 HandshakeType). */
    readonly type: number;
    /** The message body, without the 4-byte header. */
    readonly body: Uint8Array;
    /** Header || body — the exact bytes the transcript hash covers. */
    readonly whole: Uint8Array;
}

/**
 * Post-handshake TLS 1.2 record state: the record protector for both
 * directions plus each direction's 64-bit record sequence counter (RFC 5246
 * §6.1 — `bigint`, see record-types.ts). Counters start at zero at the
 * ChangeCipherSpec state change; ChangeCipherSpec records themselves are
 * unprotected and do not consume sequence numbers.
 */
export interface Tls12SessionState {
    readonly protection: Tls12RecordProtection;
    /** Client→server record sequence number (this endpoint's write counter). */
    clientWriteSeq: bigint;
    /** Server→client record sequence number (this endpoint's read counter). */
    serverReadSeq: bigint;
    /**
     * True once the client ChangeCipherSpec has been sent — from that point
     * the client writes protected records and protected alerts, while before
     * it alerts in plaintext as BoringSSL does before its own
     * ChangeCipherSpec.
     */
    clientWriteActive: boolean;
}

/** Inputs for {@link runTls12Handshake}. */
export interface Tls12HandshakeInput {
    /** The connected transport (plaintext bytes in and out). */
    readonly transport: ByteStream;
    /** Bytes received but not yet consumed by the record framer. */
    readonly readBuffer: Uint8Array;
    /** The injected cryptographic provider (never node:crypto). */
    readonly crypto: CryptoProvider;
    /** Optional debug trace callback. */
    readonly onDebug: ((msg: string) => void) | undefined;
    /** The accepted TLS 1.2 ServerHello (the policy module's outcome). */
    readonly accepted: Tls12ServerHelloAccepted;
    /** The client's full ClientHello handshake message (transcript message 1). */
    readonly clientHelloMessage: Uint8Array;
    /** The server's full ServerHello handshake message (transcript message 2). */
    readonly serverHelloMessage: Uint8Array;
    /**
     * Plaintext handshake bytes that followed the ServerHello in the same
     * record stream and were already reassembled by the caller (RFC 5246
     * §6.2.1 lets one record carry several messages or end mid-message):
     * complete sibling messages first, then any trailing partial message.
     * Empty when the ServerHello filled its record exactly. Seeded into the
     * flight reader as if those bytes had arrived in later records, so
     * coalesced siblings reach their consumers instead of being dropped with
     * the consumed record.
     */
    readonly pendingHandshakeBytes: Uint8Array;
    /** Certificate validation hostname. */
    readonly serverName: string;
    /**
     * Raw DER trust anchors — the ANCHOR FALLBACK for the certificate-verification
     * policy (used when `certificatePolicy` is not supplied: the DEFAULT
     * policy is resolved over these, so empty anchors reject with a typed
     * `TlsOptionsError`).
     */
    readonly trustAnchors: readonly Uint8Array[];
    /**
     * The resolved certificate-verification policy (mode + sub-policy with
     * every default applied), threaded from the connection so the modes apply
     * to the TLS 1.2 handshake exactly as to TLS 1.3 — version-scoped rules
     * excluded (the leaf digitalSignature requirement is TLS 1.3-only).
     * Absent → the DEFAULT policy resolved over `trustAnchors`.
     */
    readonly certificatePolicy?: ResolvedCertificatePolicy | undefined;
    /** Current time (epoch seconds) for certificate validity. */
    readonly now: number;
    /** The signature schemes this client offered (ServerKeyExchange gate). */
    readonly offeredSchemes: readonly SignatureScheme[];
    /**
     * Called once the client write keys become active (ChangeCipherSpec sent)
     * so the connection can protect alerts and later records with them.
     */
    readonly onSessionReady: (session: Tls12SessionState) => void;
    /** Called at each flight step for timeout attribution. */
    readonly setPhase: (phase: HandshakePhase) => void;
}

/** Outcome of a completed TLS 1.2 handshake. */
export interface Tls12HandshakeOutcome {
    /** Unconsumed transport bytes. */
    readonly readBuffer: Uint8Array;
    /** The established record session (sequence counters continue past the handshake). */
    readonly session: Tls12SessionState;
    /** The validated server leaf certificate. */
    readonly peerCertificate: Certificate;
    /** The negotiated ALPN protocol, echoed from the ServerHello policy. */
    readonly alpn: string | undefined;
    /** The negotiated suite (one of the twelve supported TLS 1.2 suites). */
    readonly cipherSuite: Tls12SupportedCipherSuite;
}

/**
 * Extract the ClientHello.random (32 bytes) from a ClientHello handshake
 * message: the random starts right after the 4-byte handshake header and the
 * 2-byte legacy_version (RFC 5246 §7.4.2 ClientHello.random).
 */
export function tls12ClientHelloRandom(clientHelloMessage: Uint8Array): Uint8Array {
    if (clientHelloMessage.length < 4 + 2 + 32) {
        throw new TlsHandshakeError("client_hello", {
            cause: new Error(`ClientHello message too short for legacy_version + random: ${clientHelloMessage.length} bytes`),
        });
    }
    return clientHelloMessage.subarray(4 + 2, 4 + 2 + 32);
}

/**
 * Extract the ClientHello legacy_session_id from a ClientHello handshake
 * message (RFC 5246 §7.4.2): it follows legacy_version + random as
 * session_id<0..32> (1-byte length). The ServerHello policy compares the
 * server's echo against it, so the two sides must slice the same bytes.
 */
export function tls12ClientHelloSessionId(clientHelloMessage: Uint8Array): Uint8Array {
    const headerLength = 4 + 2 + 32;
    const idLength = clientHelloMessage[headerLength];
    if (clientHelloMessage.length < headerLength + 1 || idLength === undefined) {
        throw new TlsHandshakeError("client_hello", {
            cause: new Error(`ClientHello message truncated before legacy_session_id (${clientHelloMessage.length} bytes)`),
        });
    }
    if (clientHelloMessage.length < headerLength + 1 + idLength) {
        throw new TlsHandshakeError("client_hello", {
            cause: new Error(`ClientHello legacy_session_id length ${idLength} exceeds the message`),
        });
    }
    return clientHelloMessage.subarray(headerLength + 1, headerLength + 1 + idLength);
}

/** Concatenate byte arrays (driver-local, same semantics as the record layer's). */
function concatBytes(...chunks: readonly Uint8Array[]): Uint8Array {
    let total = 0;
    for (const chunk of chunks) {
        total += chunk.length;
    }
    const out = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
        out.set(chunk, offset);
        offset += chunk.length;
    }
    return out;
}

/**
 * Hash the transcript (every handshake message so far, headers included) with
 * the suite's PRF hash — RFC 5246 §7.4.9 "handshake_messages ... all of the
 * data from all messages in this handshake up to but not including this
 * message".
 */
function transcriptHash(transcript: readonly Uint8Array[], hash: HashId, provider: CryptoProvider): Uint8Array {
    const blob = transcript.reduce((acc, message) => concatBytes(acc, message), new Uint8Array(0));
    return hash === "SHA-384" ? provider.sha384(blob) : provider.sha256(blob);
}

/** The three dispositions of a parsed alert fragment. */
type ParsedAlert =
    | { readonly close: true }
    | { readonly close: false; readonly warning: true }
    | { readonly close: false; readonly warning: false; readonly error: TlsHandshakeError };

/** Parse a two-byte plaintext alert fragment into the close/warning/fatal shape. */
function parseAlertFragment(phase: HandshakePhase, fragment: Uint8Array): ParsedAlert {
    // An alert record carries EXACTLY one alert: level (1) + description (1).
    // "Alerts records may not contain fragmented or multiple alerts" —
    // ssl_process_alert answers any other length with SSL_R_BAD_ALERT +
    // SSL_AD_DECODE_ERROR (ssl/tls_record.cc:446-450); a truncated or
    // over-long fragment is a framing fault, not an unknown alert value.
    if (fragment.length !== 2) {
        throw new TlsHandshakeFramingError(
            phase,
            AlertDescription.DECODE_ERROR,
            `TLS 1.2 alert record must be exactly 2 bytes (level || description), got ${fragment.length} (BoringSSL SSL_R_BAD_ALERT, ssl/tls_record.cc:446-450)`,
        );
    }
    const level = fragment[0];
    const description = fragment[1];
    if (level === 1 && description === 0) {
        return { close: true };
    }
    if (level === 1) {
        // A warning other than close_notify: BoringSSL tolerates up to 4
        // consecutive ones and continues (ssl/tls_record.cc:43-45, :475-481).
        return { close: false, warning: true };
    }
    // Structured alert surface: a consumer can branch on the description code
    // (e.g. an ALPN rejection) without parsing the rendered message.
    const receivedAlert: ReceivedAlert = {
        level: "fatal",
        description: description ?? 0,
        name: description === undefined ? undefined : ALERT_DESCRIPTION_NAMES[description],
    };
    return {
        close: false,
        warning: false,
        error: new TlsHandshakeError(phase, {
            cause: new Error(
                `server sent TLS Alert: fatal ${alertDescriptionLabel(description ?? 0)} (${description ?? "?"})`,
            ),
            receivedAlert,
        }),
    };
}

/**
 * Reassembles handshake messages from plaintext records: RFC 5246 §6.2.1 lets
 * a server coalesce several handshake messages into one record and split one
 * message across records; the reader buffers record fragments and yields
 * complete messages in order. A plaintext server alert aborts the handshake
 * with a typed error naming the alert; a ChangeCipherSpec or
 * application-data record at a handshake position is unexpected_message.
 */
class PlaintextFlightReader {
    private buffered: Uint8Array = new Uint8Array(0);
    private pending: Tls12HandshakeMessage | undefined;
    private readBuffer: Uint8Array;
    /** The flight position the reader is at (names errors and alerts). */
    private phase: HandshakePhase = "server_hello";
    /**
     * Consecutive no-progress records seen (empty handshake fragments, below
     * 4 bytes of message): BoringSSL tolerates 32 and then answers
     * unexpected_message — "we're reading only empty records" guard
     * (ssl/tls_record.cc:30-40 kMaxEmptyRecords).
     */
    private emptyRecords = 0;
    /**
     * Consecutive warning alerts OTHER than close_notify: BoringSSL
     * tolerates 4 (kMaxWarningAlerts, ssl/tls_record.cc:43-45) and answers
     * the 5th with unexpected_message (:475-481).
     */
    private warningAlerts = 0;

    constructor(
        private readonly transport: ByteStream,
        readBuffer: Uint8Array,
        private readonly onDebug: ((msg: string) => void) | undefined,
        /** Already-reassembled handshake bytes that follow the ServerHello. */
        pendingHandshakeBytes: Uint8Array,
    ) {
        this.readBuffer = readBuffer;
        this.buffered = pendingHandshakeBytes;
    }

    currentBuffer(): Uint8Array {
        return this.readBuffer;
    }

    /** Read one record with the BoringSSL open-side guards at the reader's phase. */
    private async readTls12Record(): Promise<{ type: ContentType; fragment: Uint8Array; readBuffer: Uint8Array }> {
        const header = await readHeaderBytes(this.readBuffer, this.transport, this.onDebug);
        // ssl/tls_record.cc: the version check applies once keys are active,
        // the ciphertext limit always — both before any decryption
        // (assertTls12IncomingRecord holds the citations).
        // Null cipher is still installed: major-byte version check only
        // (ssl/tls_record.cc:117-125 null-cipher branch — strict enforcement
        // here would make version-negotiation failure alerts undecodable).
        assertTls12IncomingRecord(this.phase, header.raw);
        const record = await readRawRecord(header.readBuffer, this.transport, header, this.onDebug);
        // The OPEN-side plaintext limit applies to the plaintext flight too:
        // a fragment between 2^14 + 1 and the 16 704 ciphertext envelope is
        // record_overflow (SSL_R_DATA_LENGTH_TOO_LONG, ssl/tls_record.cc:203-209
        // — the same guard the protected path applies in readProtectedRecord
        // and src/tls.ts applies to TLS 1.2 application records).
        assertTls12OpenedPlaintext(this.phase, record.fragment.length);
        return record;
    }

    setPhase(phase: HandshakePhase): void {
        this.phase = phase;
    }

    /** Handshake bytes received but not yet yielded as messages. */
    bufferedBytes(): Uint8Array {
        return this.buffered;
    }

    /** Put one message back (the optional-message lookahead). */
    unread(message: Tls12HandshakeMessage): void {
        this.pending = message;
    }

    /** Replace the unconsumed transport buffer after a caller-consumed record. */
    advance(readBuffer: Uint8Array): void {
        this.readBuffer = readBuffer;
    }

    async next(): Promise<Tls12HandshakeMessage> {
        if (this.pending !== undefined) {
            const message = this.pending;
            this.pending = undefined;
            return message;
        }
        // Serve any COMPLETE message already sitting in the reassembly buffer
        // before reading another record — one record may carry several
        // handshake messages (RFC 5246 §6.2.1 allows coalescing; BoringSSL's
        // tls_get_message serves hs->s3->hs_buf the same way,
        // ssl/handshake.cc / s3_both.cc). Reading first would leave the
        // buffered second message stranded forever and stall the handshake.
        const bufferedMessage = this.popCompleteMessage();
        if (bufferedMessage !== undefined) {
            return bufferedMessage;
        }
        for (;;) {
            // Sequential by necessity: each record read consumes a prefix of
            // readBuffer and the loop decides on the record type just read,
            // so the reads cannot be parallelized.
            // eslint-disable-next-line no-await-in-loop
            const record = await this.readTls12Record();
            this.readBuffer = record.readBuffer;
            if (record.type === ContentType.HANDSHAKE) {
                if (record.fragment.length === 0) {
                    // An empty handshake record makes no progress; 32 in a row
                    // is a hostile peer (ssl/tls_record.cc:30-40).
                    this.emptyRecords += 1;
                    if (this.emptyRecords > 32) {
                        throw new Tls12UnexpectedMessageError(
                            this.phase,
                            `${this.emptyRecords} consecutive empty handshake records (BoringSSL kMaxEmptyRecords, ssl/tls_record.cc:30-40)`,
                        );
                    }
                    continue;
                }
                this.emptyRecords = 0;
                this.buffered = concatBytes(this.buffered, record.fragment);
                // A single handshake message must not exceed the 102 400-byte
                // reassembly budget main's TLS 1.3 reassembler applies
                // (declared length above the budget → illegal_parameter BEFORE
                // buffering, the same fail shape).
                const declaredLength = this.peekMessageLength();
                if (declaredLength !== undefined && declaredLength > 102_400) {
                    // The same fail shape as main's TLS 1.3 reassembler
                    // (HandshakeMessageReassembler.feed): illegal_parameter
                    // BEFORE buffering, mirroring BoringSSL's
                    // tls_can_accept_handshake_data (ssl/s3_both.cc:418-436).
                    throw new TlsHandshakeFramingError(
                        this.phase,
                        AlertDescription.ILLEGAL_PARAMETER,
                        `handshake message declares ${declaredLength} bytes, above the 102 400-byte reassembly budget (illegal_parameter)`,
                    );
                }
                const message = this.popCompleteMessage();
                if (message !== undefined) {
                    return message;
                }
                continue;
            }
            if (record.type === ContentType.ALERT) {
                const parsed = parseAlertFragment(this.phase, record.fragment);
                if (parsed.close) {
                    throw new TlsHandshakeError(this.phase, {
                        cause: new Error("server sent close_notify during the TLS 1.2 handshake"),
                    });
                }
                if (parsed.warning) {
                    // BoringSSL tolerates up to 4 consecutive warning alerts
                    // other than close_notify and continues
                    // (ssl/tls_record.cc:43-45, :475-481); the 5th answers
                    // unexpected_message.
                    this.warningAlerts += 1;
                    if (this.warningAlerts > 4) {
                        throw new Tls12UnexpectedMessageError(
                            this.phase,
                            `${this.warningAlerts} consecutive warning alerts (BoringSSL kMaxWarningAlerts, ssl/tls_record.cc:43-45)`,
                        );
                    }
                    continue;
                }
                this.warningAlerts = 0;
                throw parsed.error;
            }
            throw new Tls12UnexpectedMessageError(
                this.phase,
                `expected a TLS 1.2 handshake record, got content type ${record.type}`,
                record.type,
            );
        }
    }

    /** The declared length of the next buffered message, if its header is present. */
    private peekMessageLength(): number | undefined {
        if (this.buffered.length < 4) {
            return undefined;
        }
        const b1 = this.buffered[1];
        const b2 = this.buffered[2];
        const b3 = this.buffered[3];
        if (b1 === undefined || b2 === undefined || b3 === undefined) {
            return undefined;
        }
        return (b1 << 16) | (b2 << 8) | b3;
    }

    /** Pop one complete message off the buffered fragments, if a full one is present. */
    private popCompleteMessage(): Tls12HandshakeMessage | undefined {
        if (this.buffered.length < 4) {
            return undefined;
        }
        const b1 = this.buffered[1];
        const b2 = this.buffered[2];
        const b3 = this.buffered[3];
        if (b1 === undefined || b2 === undefined || b3 === undefined) {
            // Unreachable: buffered.length >= 4 guarantees indices 1..3; the
            // guard satisfies noUncheckedIndexedAccess.
            throw new TlsHandshakeError(this.phase, {
                cause: new Error("TLS 1.2 handshake reassembly indexed past the buffer"),
            });
        }
        const bodyLength = (b1 << 16) | (b2 << 8) | b3;
        if (this.buffered.length < 4 + bodyLength) {
            return undefined;
        }
        const whole = this.buffered.subarray(0, 4 + bodyLength);
        const typeByte = this.buffered[0] ?? 0;
        this.buffered = this.buffered.subarray(4 + bodyLength);
        return { type: typeByte, body: whole.subarray(4), whole };
    }
}

/** Read one expected handshake message type, or fail unexpected_message (ssl_check_message_type). */
async function expectMessage(
    reader: PlaintextFlightReader,
    expectedType: number,
    phase: HandshakePhase,
    expectedName: string,
): Promise<Tls12HandshakeMessage> {
    reader.setPhase(phase);
    const message = await reader.next();
    if (message.type !== expectedType) {
        throw new Tls12UnexpectedMessageError(
            phase,
            `expected ${expectedName} (handshake type ${expectedType}) in the TLS 1.2 server flight, got handshake type ${message.type}`,
            message.type,
        );
    }
    return message;
}

/**
 * Shallow CertificateStatus validation (RFC 5246 §7.4.2): status_type must be
 * the OCSP value (1), the OCSPResponse must be present, and nothing may trail
 * — every deviation is decode_error in BoringSSL's reader
 * (do_read_certificate_status: SSL_R_DECODE_ERROR + SSL_AD_DECODE_ERROR).
 * The response bytes are discarded: this client does not verify stapled OCSP.
 */
function parseCertificateStatusBody(body: Uint8Array): void {
    if (body.length < 4 || body[0] !== 1) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error(`CertificateStatus status_type must be ocsp (1), got ${body.length < 4 ? "a truncated message" : `type ${body[0]}`}`),
        });
    }
    const b1 = body[1];
    const b2 = body[2];
    const b3 = body[3];
    if (b1 === undefined || b2 === undefined || b3 === undefined) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error("CertificateStatus response length truncated"),
        });
    }
    const responseLength = (b1 << 16) | (b2 << 8) | b3;
    if (4 + responseLength !== body.length || responseLength === 0) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error(`CertificateStatus OCSPResponse length ${responseLength} does not match the ${body.length - 4} bytes present`),
        });
    }
}

/** Write one plaintext record (used before the client ChangeCipherSpec). */
async function writePlaintextRecord(
    transport: ByteStream,
    contentType: ContentType,
    fragment: Uint8Array,
): Promise<void> {
    await transport.write(concatBytes(serializeRecordHeader(contentType, fragment.length, 0x0303), fragment));
}

/** Write one protected record under the client write keys, advancing the write sequence. */
export async function writeProtectedRecord(
    transport: ByteStream,
    session: Tls12SessionState,
    contentType: ContentType,
    plaintext: Uint8Array,
): Promise<void> {
    if (plaintext.length > 16_384) {
        // RFC 5246 §6.2.1 caps TLSCompressed.fragment at 2^14 (the protector
        // enforces it too; the guard here keeps the header length field
        // honest for handshake messages, which are always small).
        throw new TlsHandshakeError("application", {
            cause: new Error(`TLS 1.2 record plaintext too large: ${plaintext.length} bytes`),
        });
    }
    // RFC 5246 §6.1: sequence numbers are uint64 and MUST NOT wrap. BoringSSL
    // refuses to seal at the top of the range with ERR_R_OVERFLOW — the record
    // is NOT sent and the connection fails locally, WITHOUT an alert
    // (ssl/tls_record.cc:300-304).
    if (session.clientWriteSeq === 0xffff_ffff_ffff_ffffn) {
        throw new TlsError("TLS 1.2 write sequence number exhausted (2^64-1) — BoringSSL ERR_R_OVERFLOW, ssl/tls_record.cc:300-304", {
            contentType,
        });
    }
    const sealed = session.protection.sealClient(session.clientWriteSeq, contentType, plaintext);
    const header = serializeRecordHeader(contentType, sealed.length, 0x0303);
    await transport.write(concatBytes(header, sealed));
    session.clientWriteSeq += 1n;
}

/**
 * Read and open one protected record with the server write keys, advancing
 * the read sequence. Returns the record's content type and plaintext.
 */
async function readProtectedRecord(
    transport: ByteStream,
    session: Tls12SessionState,
    readBuffer: Uint8Array,
    onDebug: ((msg: string) => void) | undefined,
): Promise<{ type: ContentType; plaintext: Uint8Array; readBuffer: Uint8Array }> {
    const header = await readHeaderBytes(readBuffer, transport, onDebug);
    // Keys are active: the strict 0x0303 check applies (ssl/tls_record.cc:117-125).
    assertTls12IncomingRecord("finished", header.raw, { strictVersion: true });
    const record = await readRawRecord(header.readBuffer, transport, header, onDebug);
    // TYPE CHECK BEFORE OPENING: a ChangeCipherSpec record is NEVER protected
    // (RFC 5246 §7.1 — the CCS state change precedes the key change), so a CCS
    // arriving where the protected Finished is expected is a sequence
    // violation, not an authentication failure. BoringSSL's record openers
    // answer a wrong record TYPE with SSL_R_UNEXPECTED_RECORD +
    // SSL_AD_UNEXPECTED_MESSAGE before any content interpretation
    // (tls_open_change_cipher_spec, ssl/s3_pkt.cc:302-305; tls_open_handshake,
    // ssl/s3_both.cc:490-495). Opening first would mis-classify the always
    // unauthenticated 1-byte body as bad_record_mac.
    if (record.type === ContentType.CHANGE_CIPHER_SPEC) {
        throw new Tls12UnexpectedMessageError(
            "finished",
            `expected the protected server Finished record, got a ChangeCipherSpec record (duplicate CCS — BoringSSL SSL_R_UNEXPECTED_RECORD, ssl/s3_both.cc:490-495)`,
            record.type,
        );
    }
    // Read-sequence exhaustion: BoringSSL refuses the record with
    // ERR_R_OVERFLOW + internal_error (ssl/tls_record.cc:177-181) — a local
    // configuration limit, NOT a peer authentication failure, hence the
    // general TlsError (the connection maps it to internal_error 80) rather
    // than bad_record_mac.
    if (session.serverReadSeq === 0xffff_ffff_ffff_ffffn) {
        throw new TlsError(
            "TLS 1.2 read sequence number exhausted (2^64-1) — BoringSSL ERR_R_OVERFLOW + SSL_AD_INTERNAL_ERROR, ssl/tls_record.cc:177-181",
            { contentType: record.type },
        );
    }
    let plaintext: Uint8Array;
    try {
        plaintext = session.protection.openServer(session.serverReadSeq, record.type, record.fragment);
    } catch (cause) {
        // BoringSSL answers EVERY record Open failure — an AEAD tag mismatch
        // (tampering), a CBC padding or MAC failure, or a replayed/out-of-order
        // sequence (the sequence feeds the nonce/AAD) — with bad_record_mac and
        // tears the connection down (ssl/tls_record.cc:188-192); decrypt_error
        // is reserved for handshake-cryptographic failures.
        throw new Tls12BadRecordMacError(
            "finished",
            "TLS 1.2 record authentication failed (tampered ciphertext, replayed or out-of-order record — BoringSSL SSL_R_DECRYPTION_FAILED_OR_BAD_RECORD_MAC, ssl/tls_record.cc:188-192)",
            cause instanceof Error ? { cause } : undefined,
        );
    }
    session.serverReadSeq += 1n;
    assertTls12OpenedPlaintext("finished", plaintext.length);
    return { type: record.type, plaintext, readBuffer: record.readBuffer };
}

/** A protected handshake message: the reassembled message plus its verify_data slice. */
interface Tls12ServerFinished {
    readonly whole: Uint8Array;
    readonly verifyData: Uint8Array;
}

/**
 * Read the server's protected Finished: protected records are opened with the
 * server write keys and their handshake fragments reassembled until one
 * complete FINISHED message is available. The outer record type is the
 * content type (TLS 1.2 AEAD records carry no inner type byte) — an alert or
 * any other content type here is a typed error.
 */
async function readServerFinished(
    transport: ByteStream,
    session: Tls12SessionState,
    readBuffer: Uint8Array,
    onDebug: ((msg: string) => void) | undefined,
): Promise<{ finished: Tls12ServerFinished; readBuffer: Uint8Array }> {
    let buffer = readBuffer;
    let bufferedHandshake: Uint8Array = new Uint8Array(0);
    for (;;) {
        // Sequential by necessity: each protected record consumes a prefix of
        // readBuffer and advances the read sequence number.
        // eslint-disable-next-line no-await-in-loop
        const record = await readProtectedRecord(transport, session, buffer, onDebug);
        buffer = record.readBuffer;
        if (record.type === ContentType.ALERT) {
            const parsed = parseAlertFragment("finished", record.plaintext);
            if (parsed.close) {
                throw new TlsHandshakeError("finished", {
                    cause: new Error("server sent close_notify instead of its Finished"),
                });
            }
            if (parsed.warning) {
                // Protected warning alerts do not terminate the handshake
                // (BoringSSL tolerates them, ssl/tls_record.cc:475-481);
                // keep reading for the Finished.
                continue;
            }
            throw parsed.error;
        }
        if (record.type !== ContentType.HANDSHAKE) {
            throw new Tls12UnexpectedMessageError(
                "finished",
                `expected the protected server Finished record, got content type ${record.type}`,
                record.type,
            );
        }
        bufferedHandshake = concatBytes(bufferedHandshake, record.plaintext);
        if (bufferedHandshake.length < 4) {
            continue;
        }
        const b1 = bufferedHandshake[1];
        const b2 = bufferedHandshake[2];
        const b3 = bufferedHandshake[3];
        if (b1 === undefined || b2 === undefined || b3 === undefined) {
            throw new TlsHandshakeError("finished", {
                cause: new Error("protected handshake reassembly indexed past the buffer"),
            });
        }
        const bodyLength = (b1 << 16) | (b2 << 8) | b3;
        if (bufferedHandshake.length < 4 + bodyLength) {
            continue;
        }
        const whole = bufferedHandshake.subarray(0, 4 + bodyLength);
        const typeByte = bufferedHandshake[0] ?? 0;
        if (typeByte !== HandshakeType.FINISHED) {
            throw new Tls12UnexpectedMessageError(
                "finished",
                `expected the server Finished handshake message, got handshake type ${typeByte}`,
                typeByte,
            );
        }
        return {
            finished: { whole, verifyData: parseTls12Finished(whole.subarray(4)) },
            readBuffer: buffer,
        };
    }
}

/**
 * The static-RSA pre-master secret length: RFC 5246 §7.4.7.1 fixes
 * `PreMasterSecret` at `ProtocolVersion client_version || opaque random[46]`
 * — exactly 48 bytes. BoringSSL uses the same constant
 * (`SSL_MAX_MASTER_KEY_LENGTH`, include/openssl/ssl.h:2151-2152) in
 * `do_send_client_key_exchange` (ssl/handshake_client.cc:1424-1429).
 */
const TLS12_RSA_PRE_MASTER_SECRET_LENGTH = 48;

/**
 * The static-RSA suites encrypt the pre-master secret under the server
 * certificate's RSA public key (RFC 5246 §7.4.7.1), so the leaf key must be an
 * RSA key. BoringSSL reaches the same requirement in
 * `do_send_client_key_exchange` through
 * `EVP_PKEY_get0_RSA(hs->peer_pubkey.get())` returning null for a non-RSA key
 * (ssl/handshake_client.cc:1417-1422), reported as `ERR_R_INTERNAL_ERROR`.
 * An EC (or Ed25519) certificate is rejected here with a typed
 * client_key_exchange error before any ciphertext is built. Both
 * `rsaEncryption` and `id-RSASSA-PSS` SPKI carry an RSA public key (RFC 4055
 * §3.1), the same key-type rule the ServerKeyExchange path applies.
 */
function assertRsaCertificateKey(suiteName: Tls12SupportedCipherSuite, leaf: ParsedCertificate): void {
    const peerKey = parseSubjectPublicKeyInfo(leaf.subjectPublicKeyInfo);
    if (peerKey.kind !== "rsa" && peerKey.kind !== "rsa-pss") {
        throw new TlsHandshakeError("client_key_exchange", {
            cause: new Error(
                `suite ${suiteName} requires an RSA certificate to encrypt the pre-master secret (RFC 5246 §7.4.2, §7.4.7.1), but the server certificate key is ${peerKey.kind}`,
            ),
        });
    }
}

/**
 * The static-RSA suites also require the certificate's key to be USABLE for
 * encryption: RFC 5246 §7.4.2 — "RSA public key; the certificate MUST allow
 * the key to be used for encryption (the keyEncipherment bit MUST be set if
 * the key usage extension is present)". A certificate WITHOUT a keyUsage
 * extension is unrestricted (RFC 5280 §4.2.1.3 makes the extension optional).
 *
 * BoringSSL enforces exactly this on the same client path:
 * `do_send_client_key_exchange` computes
 * `intended_use = (alg_k & SSL_kRSA) ? key_usage_encipherment :
 * key_usage_digital_signature` and calls
 * `ssl_cert_check_key_usage(&leaf_cbs, intended_use)`
 * (ssl/handshake_client.cc:1372-1377), which returns true when the leaf carries
 * NO keyUsage extension ("No KeyUsage extension found. return true.",
 * ssl/ssl_cert.cc:421-422) and false when the extension is present without the
 * requested bit (`SSL_R_KEY_USAGE_BIT_INCORRECT`, ssl/ssl_cert.cc:413-416).
 * A failure there is `return ssl_hs_error` — no alert, like the other
 * cryptographic failures of that function — so this package throws the typed
 * `TlsHandshakeError` at the same phase (`client_key_exchange`), before
 * `rsaEncryptPkcs1` is called.
 */
function assertRsaCertificateKeyUsage(suiteName: Tls12SupportedCipherSuite, leaf: ParsedCertificate): void {
    if (leaf.keyUsagePresent && !leaf.keyUsageKeyEncipherment) {
        throw new TlsHandshakeError("client_key_exchange", {
            cause: new Error(
                `suite ${suiteName} encrypts the pre-master secret under the certificate key (RFC 5246 §7.4.2, §7.4.7.1), but the leaf certificate carries a keyUsage extension without the keyEncipherment bit (BoringSSL ssl_cert_check_key_usage, ssl/ssl_cert.cc:349/413-416, SSL_R_KEY_USAGE_BIT_INCORRECT)`,
            ),
        });
    }
}

/**
 * Drive the TLS 1.2 handshake from the accepted ServerHello to the verified
 * server Finished. See the module header for the flight order and its
 * BoringSSL citations.
 */
export async function runTls12Handshake(input: Tls12HandshakeInput): Promise<Tls12HandshakeOutcome> {
    const { transport, crypto, onDebug, accepted, clientHelloMessage, serverHelloMessage, serverName, trustAnchors, now, offeredSchemes } = input;
    const certificatePolicy = input.certificatePolicy ?? resolveCertificatePolicy({ trustAnchors });

    // The policy module already negotiated this suite through the table
    // (resolveCipherSuite); the lookup here fetches the same row's derivation
    // parameters and fails closed if the suite ever loses its row.
    const suite = TLS12_SUPPORTED_CIPHER_SUITES.find((candidate) => candidate.name === accepted.cipherSuite);
    if (suite === undefined) {
        throw new Tls12UnexpectedMessageError(
            "server_hello",
            `negotiated TLS 1.2 suite ${accepted.cipherSuite} has no derivation parameters`,
        );
    }
    // The CBC fallbacks need the provider's optional AES-CBC / HMAC-SHA1
    // methods (contracts 0.2.12). A provider without them fails HERE, at the
    // ServerHello and before another byte is read or sent — where the
    // unsupported-suite rejection happened before those suites existed — not
    // at record-protection time, after the server's whole flight and our own
    // ClientKeyExchange.
    if (suite.kind === "CBC" && !providerSupportsTls12Cbc(crypto)) {
        throw new TlsHandshakeError("server_hello", {
            cause: new Error(`${suite.name} needs the crypto provider's aesCbcEncrypt, aesCbcDecrypt and hmacSha1, and this provider does not carry them`),
        });
    }
    // The static-RSA suites need the provider's optional RSA PKCS#1 v1.5
    // encryption method (contracts 0.2.12) for the ClientKeyExchange
    // (RFC 5246 §7.4.7.1). Same place and same shape as the CBC check above:
    // fail at the ServerHello, before the flight is read or the reply is sent.
    if (suite.keyExchange === "RSA" && !providerSupportsTls12Rsa(crypto)) {
        throw new TlsHandshakeError("server_hello", {
            cause: new Error(`${suite.name} needs the crypto provider's rsaEncryptPkcs1, and this provider does not carry it`),
        });
    }
    const prfHash = suite.prfHash;
    const clientRandom = tls12ClientHelloRandom(clientHelloMessage);
    const serverRandom = accepted.random;

    // The transcript hash covers every handshake message (headers included)
    // from the ClientHello onward (RFC 5246 §7.4.9 handshake_messages).
    const transcript: Uint8Array[] = [clientHelloMessage, serverHelloMessage];

    const reader = new PlaintextFlightReader(
        transport,
        input.readBuffer,
        onDebug,
        input.pendingHandshakeBytes,
    );

    // ---- Certificate (always present for the certificate-authenticated suites). ----
    input.setPhase("certificate");
    onDebug?.("TLS 1.2 flight: expecting Certificate");
    const certificateMessage = await expectMessage(reader, HandshakeType.CERTIFICATE, "certificate", "Certificate");
    transcript.push(certificateMessage.whole);
    const certificates = parseTls12Certificate(certificateMessage.body);
    const leaf = certificates[0];
    if (leaf === undefined) {
        // parseTls12Certificate already rejects an empty list; the guard keeps
        // noUncheckedIndexedAccess honest for the leaf reads below.
        throw new TlsHandshakeError("certificate", {
            cause: new Error("server sent an empty certificate_list"),
        });
    }
    await validateParsedCertificateChainForPolicy(
        { leaf, intermediates: certificates.slice(1) },
        serverName,
        certificatePolicy,
        now,
        crypto,
        "tls12",
    );
    onDebug?.(`TLS 1.2 flight: Certificate validated (${certificates.length - 1} intermediates)`);

    // ---- CertificateStatus: only while the ServerHello policy saw the
    // status_request echo, and even then optional — the server may have
    // "changed its mind" (do_read_certificate_status). The message IS hashed
    // (ssl_hash_message in do_read_certificate_status) and discarded after a
    // shallow parse (this client verifies no stapled OCSP response).
    if (accepted.ocspExpected) {
        input.setPhase("certificate");
        onDebug?.("TLS 1.2 flight: CertificateStatus optional (status_request was echoed)");
        const maybeStatus = await reader.next();
        if (maybeStatus.type === HandshakeType.CERTIFICATE_STATUS) {
            transcript.push(maybeStatus.whole);
            parseCertificateStatusBody(maybeStatus.body);
            onDebug?.("TLS 1.2 flight: CertificateStatus consumed (OCSP response discarded)");
        } else {
            reader.unread(maybeStatus);
        }
    }

    // ---- ServerKeyExchange: REQUIRED for the ECDHE suites, FORBIDDEN for the
    // static-RSA suites. Signature verified against the leaf key with the
    // offered-scheme gate (do_read_server_key_exchange →
    // tls12_check_peer_sigalg → ssl_public_key_verify).
    let ske: Tls12ParsedServerKeyExchange | undefined;
    if (suite.keyExchange === "RSA") {
        input.setPhase("server_key_exchange");
        onDebug?.("TLS 1.2 flight: RSA key exchange carries no ServerKeyExchange");
        // RFC 5246 §7.4.3: "It is not legal to send the ServerKeyExchange
        // message for the following key exchange methods: RSA …". The flight
        // position is the same; one arriving anyway is unexpected_message
        // (BoringSSL ssl_cipher_requires_server_key_exchange is false for
        // SSL_kRSA, ssl/ssl_cipher.cc:1341-1345).
        const next = await reader.next();
        if (next.type === HandshakeType.SERVER_KEY_EXCHANGE) {
            throw new Tls12UnexpectedMessageError(
                "server_key_exchange",
                "server sent a ServerKeyExchange in a static-RSA handshake — RFC 5246 §7.4.3 makes the message illegal for the RSA key exchange (BoringSSL ssl_cipher_requires_server_key_exchange is false for SSL_kRSA, ssl/ssl_cipher.cc:1341-1345)",
                next.type,
            );
        }
        reader.unread(next);
    } else {
        input.setPhase("server_key_exchange");
        onDebug?.("TLS 1.2 flight: expecting ServerKeyExchange (ECDHE always carries one)");
        const skeMessage = await expectMessage(reader, HandshakeType.SERVER_KEY_EXCHANGE, "server_key_exchange", "ServerKeyExchange");
        transcript.push(skeMessage.whole);
        ske = parseServerKeyExchange(skeMessage.body);
        verifyServerKeyExchange({
            ske,
            serverCertificate: leaf,
            negotiatedSuite: suite.name,
            clientRandom,
            serverRandom,
            offeredSchemes,
            provider: crypto,
        });
        onDebug?.(`TLS 1.2 flight: ServerKeyExchange verified (group ${ske.group}, scheme ${ske.scheme})`);
    }

    // ---- CertificateRequest (optional) then ServerHelloDone (mandatory). ----
    input.setPhase("certificate_request");
    onDebug?.("TLS 1.2 flight: expecting CertificateRequest or ServerHelloDone");
    reader.setPhase("certificate_request");
    const maybeRequest = await reader.next();
    let certificateRequested = false;
    if (maybeRequest.type === HandshakeType.CERTIFICATE_REQUEST) {
        transcript.push(maybeRequest.whole);
        parseCertificateRequest(maybeRequest.body);
        certificateRequested = true;
        onDebug?.("TLS 1.2 flight: CertificateRequest consumed (no client certificate is configured)");
    } else {
        reader.unread(maybeRequest);
    }

    input.setPhase("server_hello_done");
    const helloDone = await expectMessage(reader, HandshakeType.SERVER_HELLO_DONE, "server_hello_done", "ServerHelloDone");
    transcript.push(helloDone.whole);
    parseServerHelloDone(helloDone.body);
    if (reader.bufferedBytes().length > 0) {
        // The ServerHelloDone ends the server flight; BoringSSL answers
        // buffered excess data with SSL_R_EXCESS_HANDSHAKE_DATA +
        // unexpected_message (ssl/handshake_client.cc:1232-1238).
        throw new Tls12UnexpectedMessageError(
            "server_hello_done",
            `${reader.bufferedBytes().length} excess handshake bytes after ServerHelloDone (BoringSSL SSL_R_EXCESS_HANDSHAKE_DATA)`,
        );
    }

    // ---- Client flight. ----
    if (certificateRequested) {
        input.setPhase("client_key_exchange");
        // A Certificate message is ALWAYS sent when the server requested a
        // certificate; with no client certificate configured the list is
        // EMPTY — ssl_send_tls12_certificate adds entries only when
        // hs->credential != nullptr (ssl/handshake.cc:463-486). No
        // CertificateVerify follows (do_send_client_certificate_verify skips
        // straight to the Finished state without a credential).
        const emptyCertificate = buildEmptyCertificateMessage();
        transcript.push(emptyCertificate);
        await writePlaintextRecord(transport, ContentType.HANDSHAKE, emptyCertificate);
        onDebug?.("TLS 1.2 flight: empty client Certificate sent");
    }

    input.setPhase("client_key_exchange");
    let clientKeyExchange: Uint8Array;
    let preMasterSecret: Uint8Array;
    if (suite.keyExchange === "RSA") {
        // ---- Static-RSA ClientKeyExchange (RFC 5246 §7.4.7.1). ----
        // PreMasterSecret = client_version (2) || random (46); client_version
        // is "the version offered by the client in ClientHello.client_version,
        // not the version negotiated for the connection" — this client's
        // ClientHello carries legacy_version 0x0303 (TLS 1.2). BoringSSL fills
        // the same 48 bytes in do_send_client_key_exchange:
        // `pms.InitForOverwrite(SSL_MAX_MASTER_KEY_LENGTH)` (= 48),
        // `pms[0] = hs->client_version >> 8; pms[1] = hs->client_version &
        // 0xff;` and `RAND_bytes(&pms[2], SSL_MAX_MASTER_KEY_LENGTH - 2)`
        // (ssl/handshake_client.cc:1424-1431), then RSA-encrypts with
        // RSA_PKCS1_PADDING into a u16-length-prefixed vector (:1435-1440).
        assertRsaCertificateKey(suite.name, leaf);
        assertRsaCertificateKeyUsage(suite.name, leaf);
        const preMaster = new Uint8Array(TLS12_RSA_PRE_MASTER_SECRET_LENGTH);
        preMaster[0] = 0x03;
        preMaster[1] = 0x03;
        preMaster.set(crypto.randomBytes(TLS12_RSA_PRE_MASTER_SECRET_LENGTH - 2), 2);
        const encrypted = crypto.rsaEncryptPkcs1?.(leaf.subjectPublicKeyInfo, preMaster);
        if (encrypted === undefined) {
            // Unreachable: the ServerHello guard already rejected a provider
            // without rsaEncryptPkcs1. The explicit branch keeps the optional
            // provider method's type honest.
            throw new TlsHandshakeError("client_key_exchange", {
                cause: new Error(`${suite.name} needs the crypto provider's rsaEncryptPkcs1`),
            });
        }
        clientKeyExchange = buildRsaClientKeyExchangeMessage(encrypted);
        preMasterSecret = preMaster;
        onDebug?.(`TLS 1.2 flight: RSA ClientKeyExchange built (pre-master secret encrypted, ${encrypted.length} bytes)`);
    } else {
        if (ske === undefined) {
            // Unreachable: the ECDHE branch above always parses a
            // ServerKeyExchange; the guard keeps the narrowed type honest.
            throw new TlsHandshakeError("client_key_exchange", {
                cause: new Error(`ECDHE suite ${suite.name} reached the client key exchange without a ServerKeyExchange`),
            });
        }
        const keyShare = generateTls12KeyShare(ske.group, crypto);
        clientKeyExchange = buildClientKeyExchangeMessage(keyShare.publicKey);
        preMasterSecret = tls12PreMasterSecret(ske.group, keyShare, ske.serverPublicKey, crypto);
        onDebug?.(`TLS 1.2 flight: ClientKeyExchange sent (${keyShare.group}, ${keyShare.publicKey.length} bytes)`);
    }
    transcript.push(clientKeyExchange);
    await writePlaintextRecord(transport, ContentType.HANDSHAKE, clientKeyExchange);

    // The master secret is derived right after the ClientKeyExchange —
    // do_send_client_key_exchange tail calls tls1_generate_master_secret with
    // the transcript hash through ClientKeyExchange (the RFC 7627 §4 session
    // hash and the RFC 5246 §8.1 hello-random seed cover exactly those
    // messages).
    const masterSecret = deriveTls12MasterSecret(
        preMasterSecret,
        accepted.extendedMasterSecret
            ? { kind: "extended", sessionHash: transcriptHash(transcript, prfHash, crypto) }
            : { kind: "legacy", clientRandom, serverRandom },
        prfHash,
        crypto,
    );
    const keyBlock = deriveTls12KeyBlock(masterSecret, serverRandom, clientRandom, suite, crypto);
    const session: Tls12SessionState = {
        protection: createTls12RecordProtection({
            suite: suite.name,
            keys: {
                // The MAC keys ride along for the CBC suites (20 bytes each);
                // the AEAD suites ignore them (their key-block slots are empty).
                client: { key: keyBlock.clientWriteKey, fixedIv: keyBlock.clientWriteIv, macKey: keyBlock.clientWriteMacKey },
                server: { key: keyBlock.serverWriteKey, fixedIv: keyBlock.serverWriteIv, macKey: keyBlock.serverWriteMacKey },
            },
            crypto,
        }),
        clientWriteSeq: 0n,
        serverReadSeq: 0n,
        clientWriteActive: false,
    };

    // ---- ChangeCipherSpec (plaintext; not a handshake message and not
    // sequenced — RFC 5246 §7.1, §6.1) then the client Finished under the new
    // write keys. do_send_client_finished emits the CCS then the Finished.
    await writePlaintextRecord(transport, ContentType.CHANGE_CIPHER_SPEC, new Uint8Array([0x01]));
    session.clientWriteActive = true;
    input.onSessionReady(session);
    onDebug?.("TLS 1.2 flight: client ChangeCipherSpec sent — write keys active");

    input.setPhase("client_finished");
    const clientVerifyData = tls12FinishedVerifyData(
        masterSecret,
        "client finished",
        transcriptHash(transcript, prfHash, crypto),
        prfHash,
        crypto,
    );
    const clientFinished = buildTls12FinishedMessage(clientVerifyData);
    transcript.push(clientFinished);
    await writeProtectedRecord(transport, session, ContentType.HANDSHAKE, clientFinished);
    onDebug?.("TLS 1.2 flight: client Finished sent");

    // ---- Server tail: [NewSessionTicket] → ChangeCipherSpec → Finished. ----
    if (accepted.sessionTicket) {
        input.setPhase("new_session_ticket");
        const ticket = await expectMessage(reader, HandshakeType.NEW_SESSION_TICKET, "new_session_ticket", "NewSessionTicket");
        transcript.push(ticket.whole);
        parseTls12NewSessionTicket(ticket.body);
        onDebug?.("TLS 1.2 flight: NewSessionTicket consumed (no ticket cache in this handshake)");
    }

    input.setPhase("finished");
    const ccsHeader = await readHeaderBytes(reader.currentBuffer(), transport, onDebug);
    // The CCS record arrives under the null cipher: major-byte check only.
    assertTls12IncomingRecord("finished", ccsHeader.raw);
    const ccs = await readRawRecord(ccsHeader.readBuffer, transport, ccsHeader, onDebug);
    if (ccs.type !== ContentType.CHANGE_CIPHER_SPEC) {
        throw new Tls12UnexpectedMessageError(
            "finished",
            `expected the server ChangeCipherSpec record, got content type ${ccs.type}`,
            ccs.type,
        );
    }
    // RFC 5246 §7.1: the ChangeCipherSpec protocol carries exactly one byte,
    // value 1. BoringSSL rejects anything else with
    // SSL_R_BAD_CHANGE_CIPHER_SPEC + illegal_parameter
    // (ssl/s3_pkt.cc:305-309) — illegal_parameter, not decrypt_error.
    if (ccs.fragment.length !== 1 || ccs.fragment[0] !== 0x01) {
        throw new Tls12IllegalParameterError(
            `server ChangeCipherSpec record must be the single byte 0x01, got ${ccs.fragment.length} bytes (BoringSSL SSL_R_BAD_CHANGE_CIPHER_SPEC, ssl/s3_pkt.cc:305-309)`,
        );
    }

    // Server Finished: the first protected record(s), opened with the server
    // write keys at sequence 0. The transcript for this Finished covers
    // ClientHello..client Finished — hash BEFORE pushing the server's message.
    const hashThroughClientFinished = transcriptHash(transcript, prfHash, crypto);
    const { finished, readBuffer } = await readServerFinished(transport, session, ccs.readBuffer, onDebug);
    const serverVerifyDataOk = constantTimeEqual(
        finished.verifyData,
        tls12FinishedVerifyData(masterSecret, "server finished", hashThroughClientFinished, prfHash, crypto),
    );
    if (!serverVerifyDataOk) {
        throw new TlsHandshakeError("finished", {
            cause: new Error("TLS 1.2 server Finished verify_data does not match the PRF output over the handshake hash (BoringSSL SSL_R_DIGEST_CHECK_FAILED, SSL_AD_DECRYPT_ERROR)"),
        });
    }
    onDebug?.("TLS 1.2 flight: server Finished verified — handshake complete");

    return {
        readBuffer,
        session,
        peerCertificate: leaf,
        alpn: accepted.alpn,
        cipherSuite: suite.name,
    };
}
