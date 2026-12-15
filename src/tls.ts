/**
 * @browsercore/tls — public entry point.
 *
 * Establishes a TLS 1.3 connection over an existing byte-stream transport.
 * Wires together the record layer, handshake state machine, key schedule, and
 * certificate validation — consuming @browsercore/transport and @browsercore/crypto,
 * never node:crypto directly.
 *
 * TLS 1.3 only (RFC 8446) — there is no TLS 1.2 fallback. A profile that
 * cannot negotiate TLS 1.3 is rejected up front with a typed error, and a
 * server that selects a TLS 1.2 cipher suite aborts the handshake with the
 * same typed error.
 *
 * The connection class is intentionally a thin coordinator: it owns the mutable
 * connection state (read buffer, sequence counters, traffic secrets, transcript)
 * and the public API, while every pure computation — record framing, key exchange,
 * transcript hashing, alert translation, and the handshake choreography itself —
 * lives in a focused module under `./connection/`. Those modules thread state
 * through explicit parameters and the {@link HandshakeContext} this class
 * implements, which keeps the byte-level logic unit-testable in isolation and
 * this file focused on the public surface.
 */

import type { Clock, CompressionProvider, CryptoProvider, EventProvider, HashId, TlsResumptionTicket } from "@browsercore/contracts";
import { createScopedEventProvider, type Transport } from "@browsercore/transport";
import {
    systemClock,
    TLS_1_2,
    TLS_1_3,
    type ApplicationData,
    type ApplicationTrafficSecrets,
    type CipherSuite,
    type ClientHelloConfig,
    type CloseReason,
    type KeyPair,
    type ProtocolVersion,
    type TlsConnection,
    type TlsOptions,
    type TlsSessionId,
    type TlsState,
    type TrafficSecrets,
} from "./types.js";
import {
    AlertDescription,
    ensureTlsError,
    Tls12BadEcdhePointError,
    Tls12BadRecordMacError,
    Tls12BadSignatureError,
    Tls12IllegalParameterError,
    Tls12ProtocolVersionError,
    Tls12RecordOverflowError,
    Tls12ServerHelloDecodeError,
    Tls12UnsupportedExtensionError,
    Tls12UnexpectedMessageError,
    Tls12UnsupportedGroupError,
    Tls12WrongSignatureSchemeError,
    Tls13CertificateVerifyDecodeError,
    Tls13ServerHelloDecodeError,
    Tls13ServerHelloError,
    Tls13ServerHelloLegacyVersionError,
    Tls13WrongSignatureSchemeError,
    TlsDecryptError,
    TlsHandshakeError,
    TlsHandshakeFramingError,
    TlsLeafKeyUsageError,
    TlsMlDsaUnsupportedError,
    TlsOptionsError,
    TlsPskSelectionError,
    TlsError,
    type AlertLevel,
    type HandshakePhase,
} from "./errors.js";
import { resolveCertificatePolicy, type ResolvedCertificatePolicy } from "./certificates/certificate-policy.js";
import { createId } from "./utils.js";
import { HandshakeType, type ServerHello } from "./handshake/handshake.js";
import {
    ensureOpen,
    handleAlert as handleAlertRecord,
    withTimeout,
    ContentType,
    MAX_PLAINTEXT_FRAGMENT,
    readEncryptedRecord,
    writeEncryptedRecord,
    type encryptRecord,
    runClientHandshake,
    HandshakeMessageReassembler,
    updateTrafficSecrets,
    readHeaderBytes,
    readRawRecord,
    writeRecord,
    type Certificate,
    type HandshakeContext,
} from "./connection/index.js";
import { assertTls12IncomingRecord, assertTls12OpenedPlaintext, writeProtectedRecord as writeTls12ProtectedRecord, type Tls12SessionState } from "./tls12/driver.js";
// Type-only direct import (erased at runtime — no dependency-cycle risk): the
// ALPS codepoint union the handshake driver stores on the connection.
import type { AlpsCodepoint } from "./connection/handshake-messages.js";
import { SessionCache, parseNewSessionTicket, type ResumptionTicket } from "./session/session-cache.js";

/** Default handshake timeout in milliseconds. */
const DEFAULT_HANDSHAKE_TIMEOUT_MS = 10_000;

/**
 * Bound on the best-effort plaintext alert write (see {@link TlsConnectionImpl.sendAlert}).
 * The record is 7 bytes, so a healthy transport write completes in
 * microseconds: 1 s is far above any legitimate latency yet still caps the
 * delay a dead-but-unclosed socket can add to an already-failed handshake.
 */
const ALERT_WRITE_TIMEOUT_MS = 1_000;

/**
 * Record version of a plaintext alert sent BEFORE the ServerHello's version
 * seam selected a version. BoringSSL's `tls_record_version` returns TLS 1.0
 * (0x0301) while `ssl->s3->version` is unset (ssl/tls_record.cc:78-88);
 * Chrome 158 writes `15 03 01 00 02 02 …` for a truncated ServerHello or an
 * unoffered/unsupported version.
 */
const UNNEGOTIATED_ALERT_RECORD_VERSION = 0x0301;

/**
 * Record version of a plaintext alert sent AFTER the version seam selected a
 * version: TLS 1.2's own version, and the value TLS 1.3 freezes the record
 * layer at (ssl/tls_record.cc:85-88). Chrome 158 writes `15 03 03 …` for a
 * rejection after the seam (unoffered cipher suite, PSK violation).
 */
const NEGOTIATED_ALERT_RECORD_VERSION = 0x0303;

/**
 * Establish a TLS 1.3 connection over the given transport.
 *
 * Performs the full TLS 1.3 handshake, derives traffic secrets, and returns a
 * {@link TlsConnection} that transparently encrypts/decrypts application data.
 * Callers pass an already-connected {@link Transport}, the server name (for SNI
 * + certificate validation), and a resolved profile (cipher suites, key-share
 * groups, signature algorithms).
 */
export async function connectTls(options: TlsOptions): Promise<TlsConnection> {
    const provider = options.crypto;
    const conn = new TlsConnectionImpl(options, provider);
    await conn.handshake(options.handshakeTimeoutMs);
    return conn;
}

/** compress_certificate extension type code (RFC 8879). */
const COMPRESS_CERTIFICATE_EXT = 27;

/** Concatenate two byte arrays (helper for hybrid key share construction). */
function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
    const out = new Uint8Array(a.length + b.length);
    out.set(a, 0);
    out.set(b, a.length);
    return out;
}

/** Generate key shares for the requested groups (delegates to @browsercore/crypto). */
export function generateKeyShares(groups: readonly string[], provider: CryptoProvider): Promise<KeyPair[]> {
    // Wrapped in .then() so a synchronous throw (unsupported group) becomes a
    // rejected promise — callers await this and tests assert with .rejects.
    return Promise.resolve().then(() => {
        const shares: KeyPair[] = [];
        for (const group of groups) {
            switch (group) {
                // X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem): a REAL hybrid
                // key share. The key_share entry carries the 1184-byte ML-KEM-768
                // encapsulation key FOLLOWED BY the 32-byte X25519 public key
                // (1216 bytes total — verified byte-for-byte against OpenSSL's
                // own ClientHello; the ek comes first). The key pair's secret is
                // likewise mlkem_secret || x25519_secret so computeSharedSecret
                // can split it when the server selects the hybrid. Sending a
                // classical-only key under the hybrid group id (the pre-0.4.13
                // behavior) produces a structurally invalid share that strict
                // peers reject with decode_error.
                case "X25519MLKEM768": {
                    const classical = provider.x25519GenerateKeyPair();
                    const pq = provider.mlkem768GenerateKeyPair();
                    shares.push({
                        algorithm: group as KeyPair["algorithm"],
                        privateKey: concatBytes(pq.secretKey, classical.secretKey),
                        publicKey: concatBytes(pq.publicKey, classical.publicKey),
                    });
                    break;
                }
                // KNOWN LIMITATION: X25519Kyber768 has no backend in
                // @browsercore/crypto, so like the default case below it emits
                // NO key share for the group. supported_groups still lists it,
                // so the fingerprint is unchanged, but a server that selects
                // the hybrid gets no share and falls back to another group.
                // (Advertising a classical-only 32-byte share under the
                // hybrid's group id — the pre-0.6.2 behavior — is structurally
                // invalid: strict peers reject the ClientHello with
                // decode_error, tls #127.)
                case "X25519Kyber768":
                    break;
                case "Secp256r1MLKEM768":
                case "Secp384r1MLKEM1024":
                case "x25519": {
                    const kp = provider.x25519GenerateKeyPair();
                    shares.push({ algorithm: "x25519", privateKey: kp.secretKey, publicKey: kp.publicKey });
                    break;
                }
                case "secp256r1":
                case "secp384r1": {
                    const kp = provider.ecdhGenerateKeyPair(group);
                    shares.push({ algorithm: group, privateKey: kp.secretKey, publicKey: kp.publicKey });
                    break;
                }
                default:
                    // @browsercore/crypto only exposes X25519 and the two NIST
                    // ECDH curves today. Groups without a backend (secp521r1,
                    // FFDHE, x448, …) are SKIPPED rather than fatal: real
                    // browsers advertise more groups in supported_groups than
                    // they send shares for, and `supported_groups` keeps the
                    // full profile list so the fingerprint is unaffected. A
                    // hard failure here made whole profiles (firefox-128 with
                    // its secp521r1/ffdhe groups) unusable end-to-end.
                    break;
            }
        }
        return shares;
    });
}

/**
 * Prefix for the per-instance event channels this connection registers on the
 * injected EventProvider (see {@link TlsConnectionImpl} event scoping).
 */
const EVENT_CHANNEL_PREFIX = "tls";

/**
 * Process-wide serial that makes event channels unique per connection — the
 * same pattern TcpTransport applies. `id` is a caller-visible correlation
 * handle, not a uniqueness guarantee, so channel keys derived from it alone
 * could cross-deliver events between connections.
 */
let eventChannelSerial = 0;

/**
 * Concrete TLS 1.3 connection implementation.
 *
 * Implements {@link HandshakeContext} so the handshake driver in
 * `./connection/handshake-driver.ts` can read and mutate its fields directly
 * (read buffer, transcript, traffic secrets, sequence counters) without the
 * choreography of the handshake living inline in this class.
 */
export class TlsConnectionImpl implements TlsConnection, HandshakeContext {
    public readonly id: TlsSessionId = createId("tls") as TlsSessionId;
    public state: TlsState = { state: "connecting" };
    // This client speaks TLS 1.3 only, so the public fields default to the only
    // protocol version it can negotiate. They are overwritten once a ServerHello
    // is parsed. Defaults let a no-arg `new TlsConnectionImpl()` be inspected
    // without a live transport (used by the public-API-surface test).
    public cipherSuite: CipherSuite = "TLS_AES_128_GCM_SHA256";
    public protocolVersion: ProtocolVersion = TLS_1_3;
    public alpnProtocol?: string;
    /** True when the server accepted this connection's PSK offer (resumption). */
    public sessionReused = false;
    /** The peer's leaf certificate, once the handshake has validated it. */
    public peerCertificate?: Certificate;

    // `transport` is public-read because the handshake driver (HandshakeContext)
    // needs it; it is NOT on the TlsConnection interface, so it does not leak into
    // the package's public API surface.
    public readonly transport!: Transport;
    private readonly profile!: ClientHelloConfig;
    private readonly serverName!: string;
    private readonly trustAnchors: readonly Uint8Array[] = [];
    /**
     * The resolved certificate-verification policy (HandshakeContext): mode +
     * sub-policy with every default applied, validated at option resolution —
     * a conflicting surface throws {@link TlsOptionsError} HERE, before any
     * transport I/O.
     */
    public readonly certificatePolicy: ResolvedCertificatePolicy | undefined;
    /** Caller-supplied resumption ticket offered in the ClientHello, if any. */
    private readonly resumptionTicket: TlsResumptionTicket | undefined;
    /** Time source — the canonical contracts Clock (defaults to systemClock). Injected via TlsOptions.clock. */
    private readonly clock: Clock;
    /** Cryptographic provider, injected via the constructor (never defaulted). */
    public readonly crypto!: CryptoProvider;

    // --- HandshakeContext: mutable handshake state (read/written by the driver) ---
    public readBuffer: Uint8Array = new Uint8Array(0);
    public readonly transcript: Uint8Array[] = [];
    public aead!: Parameters<typeof encryptRecord>[4];
    public hash!: HashId;
    public serverHello!: ServerHello;
    public clientHsTraffic!: TrafficSecrets;
    public serverHsTraffic!: TrafficSecrets;
    public clientHsTrafficSecret!: Uint8Array;
    public serverHsTrafficSecret!: Uint8Array;
    public masterSecret!: Uint8Array;
    public clientHsSeq = 0;
    public serverHsSeq = 0;
    /**
     * Raw application traffic secrets, retained for KeyUpdate key rotation
     * (RFC 8446 §4.6.3). Set by the driver when application secrets are derived.
     */
    public clientAppSecret!: Uint8Array;
    public serverAppSecret!: Uint8Array;
    /** True once handshake traffic keys are derived — gates sendAlert during handshake. */
    public hsTrafficReady = false;
    /**
     * The application_settings codepoint the client must send (its own OFFERED
     * codepoint, after the server's ALPS ack passed the BoringSSL validation
     * gates — HandshakeContext). Set by the driver during the server flight;
     * the driver then emits the client's application_settings message before
     * the client Finished. Undefined → ALPS not negotiated → no message sent.
     */
    public applicationSettingsCodepoint: AlpsCodepoint | undefined;
    /** Mutable: current handshake phase, updated by the driver for timeout attribution. */
    public currentPhase: HandshakePhase = "init";
    /**
     * Mutable TLS 1.2 session state — set by the handshake flow as soon as the
     * TLS 1.2 handshake activates the client write keys (client
     * ChangeCipherSpec sent), so alerts and application records protect with
     * them. Undefined for the whole TLS 1.3 flow and until then.
     */
    public tls12Session: Tls12SessionState | undefined;
    /**
     * True once the ClientHello record has been written to the transport —
     * i.e. a peer exists that could receive an alert. Set by the handshake
     * driver immediately after the ClientHello (and ClientHello_2 after an
     * HRR) is sent. A fatal alert is written in clear only past this point:
     * a failure BEFORE it (the TLS 1.2-only profile check, key-share
     * generation, a ClientHello write error) has no peer to tell, so nothing
     * is written.
     */
    public clientHelloSent = false;
    /**
     * True once the ServerHello's version seam has selected a supported
     * version. Set by the handshake driver at the seam (BoringSSL assigns
     * `ssl->s3->version` there, ssl/handshake_client.cc:608, before the TLS 1.2
     * policy gates). {@link sendAlert} reads it to pick the plaintext alert
     * record version: undetermined → TLS 1.0 (0x0301), determined → 0x0303.
     */
    public versionNegotiated = false;
    /** Optional debug trace callback, set from TlsOptions.onDebug. */
    public onDebug: ((msg: string) => void) | undefined;

    /**
     * Session resumption cache. Stores parsed NewSessionTicket messages and
     * their derived PSKs so a future connection to the same host can offer
     * PSK-based resumption. Lazily populated post-handshake.
     */
    private readonly sessionCache = new SessionCache();

    private applicationSecrets!: ApplicationTrafficSecrets;
    private clientAppSeq = 0;
    private serverAppSeq = 0;
    /** Serializes encrypted-record writes — see {@link enqueueWrite}. */
    private writeChain: Promise<unknown> = Promise.resolve();
    /** Compression provider for RFC 8879 (undefined = ext 27 stripped below). Part of HandshakeContext. */
    public readonly compression: CompressionProvider | undefined;

    /** Decrypted application payloads awaiting consumption by read(). */
    private appReadQueue: Uint8Array[] = [];

    /**
     * Record-to-message reassembly buffer for POST-HANDSHAKE handshake records
     * (NewSessionTicket, KeyUpdate, CertificateRequest — RFC 8446 §4.6). A
     * post-handshake message may span several records (RFC 8446 §5.1); the
     * buffer retains the trailing partial message between read() calls until
     * the remaining records complete it.
     */
    private readonly postHandshakeReassembly = new HandshakeMessageReassembler();

    /**
     * Injected event provider backend (decouples from node:events).
     *
     * Lifecycle events ("close", "error") are delegated to this provider, which
     * is supplied by the composition root (browsersmith). The provider is
     * frequently shared process-wide (the composition root's singleton), so the
     * constructor wraps it in a per-instance scoped view: registrations and
     * emissions land on `<namespace>:<event>` channels, so sibling connections
     * never cross-deliver lifecycle events and the shared provider's listener
     * counts return to their baseline once connections close (see
     * {@link transition}). No fallback is created here — the field is
     * definitely assigned from `options.events` when options is provided; a
     * no-arg construction leaves it unset (tests only).
     */
    private readonly events!: EventProvider;

    // `options` is optional so a connection can be constructed in isolation (e.g.
    // to assert on its default public fields) without a live transport. The real
    // entry point, connectTls, always supplies a full options object. `provider`
    // is required — pure dependency injection, no fallback singleton.
    constructor(options: TlsOptions | undefined, provider: CryptoProvider) {
        // The clock defaults to the wall clock so production code never needs to
        // supply one. Assigned here (before the options guard) so both the no-arg
        // and full-options paths share the same default.
        this.clock = options?.clock ?? systemClock;
        this.crypto = provider;
        if (options !== undefined) {
            // `events` is required — a missing provider is a composition-root bug,
            // so fail fast with a typed error rather than silently dropping events.
            if (options.events === undefined) {
                throw new TlsOptionsError(
                    "TlsConnectionImpl requires an injected EventProvider (options.events)",
                );
            }
            this.events = createScopedEventProvider(
                options.events,
                `${EVENT_CHANNEL_PREFIX}:${++eventChannelSerial}:${this.id}`,
            );
            this.transport = options.transport;
            // The transport is the connection's lifeline: when it dies under an
            // OPEN connection (server FIN/RST, network failure) nothing else
            // notices — read() only rejects while a read is PENDING, and an
            // idle connection would stay "open" forever with its event
            // channels still attached. Subscribe here so transport death
            // terminals the connection ({@link handleTransportClosed}). A
            // close() initiated locally lands "closed" BEFORE tearing the
            // transport down, so this handler is a no-op on that path.
            this.transport.on("close", () => {
                this.handleTransportClosed();
            });
            this.serverName = options.serverName;
            this.trustAnchors = options.trustAnchors ?? [];
            this.resumptionTicket = options.resumptionTicket;
            // Option resolution runs FIRST — every mode/policy conflict
            // (the chrome-style default or an explicit chrome/custom without
            // anchors, chrome with an override, "none" with anchors, double
            // anchors, an out-of-range value) throws TlsOptionsError here,
            // before any transport I/O.
            this.certificatePolicy = resolveCertificatePolicy(options);
            this.onDebug = options.onDebug;

            this.compression = options.compression;
            // RFC 8879: advertising compress_certificate obligates the client to
            // decompress a CompressedCertificate reply. Without an injected
            // provider we cannot, so strip ext 27 and let the server send plain
            // DER — never advertise what we cannot honor.
            const baseProfile =
                options.compression === undefined &&
                options.profile.extensionOrder.includes(COMPRESS_CERTIFICATE_EXT)
                    ? {
                          ...options.profile,
                          extensionOrder: options.profile.extensionOrder.filter(
                              (ext) => ext !== COMPRESS_CERTIFICATE_EXT,
                          ),
                      }
                    : options.profile;
            // An explicit alpnProtocols option overrides whatever the profile says.
            this.profile =
                options.alpnProtocols !== undefined && options.alpnProtocols.length > 0
                    ? { ...baseProfile, alpnProtocols: options.alpnProtocols }
                    : baseProfile;
        }
    }

    // -------------------------------------------------------------------------
    // EventProvider delegation — decouples the connection from node:events.
    //
    // The injected EventProvider backend is the single source of truth for
    // lifecycle events. These methods forward to it so the connection stays
    // backend-agnostic (Node EventEmitter, EventTarget, mock).
    // -------------------------------------------------------------------------

    public on(event: "close" | "error", listener: (arg: CloseReason | TlsError) => void): this {
        // A closed connection has no channels left (finishTerminal detached
        // them) and will never emit again: late registration is a no-op — no
        // channel is re-created, nothing is retained, the listener never
        // fires.
        if (this.state.state === "closed") {
            return this;
        }
        // The injected provider type-erases listener args to `unknown`; cast at
        // the boundary (safe — callers pass "close"/"error" args per the
        // typed signature, and the provider forwards them verbatim).
        this.events.on(event, listener as (...args: unknown[]) => void);
        return this;
    }

    public once(event: string, listener: (...args: unknown[]) => void): void {
        if (this.state.state === "closed") {
            return;
        }
        this.events.once(event, listener);
    }

    public off(event: string, listener: (...args: unknown[]) => void): void {
        this.events.off(event, listener);
    }

    public removeListener(event: string, listener: (...args: unknown[]) => void): void {
        this.events.removeListener(event, listener);
    }

    public emit(event: string, ...args: unknown[]): boolean {
        return this.events.emit(event, ...args);
    }

    public listenerCount(event: string): number {
        return this.events.listenerCount(event);
    }

    public removeAllListeners(event?: string): void {
        this.events.removeAllListeners(event);
    }

    // -------------------------------------------------------------------------
    // Public async handshake API.
    // -------------------------------------------------------------------------

    /**
     * Drive the TLS 1.3 handshake to completion. Idempotent: calling it more than
     * once on an open connection is a no-op.
     */
    public async handshake(timeoutMs: number = DEFAULT_HANDSHAKE_TIMEOUT_MS): Promise<void> {
        if (this.state.state === "open") {
            return;
        }
        try {
            await withTimeout(timeoutMs, () => this.performHandshake(), this.clock, () => this.currentPhase);
        } catch (cause) {
            // A handshake FAILURE terminal-izes in performHandshake's own catch
            // (state reads "closed" there). The TIMEOUT arrival does not: the
            // budget elapsed while the driver may still be pending forever on
            // a dead transport, so nothing else would ever terminal-ize the
            // connection. Land it in the terminal state here ({@link
            // finishTerminal} is a no-op if the driver's catch won the race)
            // and tear the transport down best-effort, so neither a socket nor
            // this connection's event channels outlive the handshake budget.
            if (this.state.state !== "closed") {
                this.finishTerminal({ kind: "timeout", afterMs: timeoutMs });
                void this.transport.close().catch(() => false);
            }
            throw cause;
        }
    }

    /**
     * Read the next chunk of decrypted application data. Blocks until a record
     * arrives; non-application records (alerts, post-handshake messages) are
     * handled inline.
     */
    public async read(): Promise<ApplicationData> {
        ensureOpen(this.state);
        if (this.tls12Session !== undefined) {
            return this.readTls12();
        }
        if (this.appReadQueue.length > 0) {
            const payload = this.appReadQueue.shift();
            if (payload === undefined) {
                // Length was just checked; this is unreachable but required so the
                // non-null assertion can be dropped under noUncheckedIndexedAccess.
                throw new TlsHandshakeError("application", {
                    cause: new Error("application data queue emptied between check and shift"),
                });
            }
            return { payload };
        }
        // Read encrypted records until an application-data payload arrives.
        for (;;) {
            // Sequential by necessity: each iteration mutates readBuffer and
            // serverAppSeq and may early-return on APPLICATION_DATA; records must
            // be processed in order, so the read cannot be parallelized.
            // eslint-disable-next-line no-await-in-loop
            const { innerType, content, readBuffer } = await readEncryptedRecord(
                this.readBuffer,
                this.transport,
                this.aead,
                this.applicationSecrets.server,
                this.serverAppSeq,
                this.crypto,
                this.onDebug,
            );
            this.readBuffer = readBuffer;
            this.serverAppSeq++;
            if (innerType === ContentType.APPLICATION_DATA) {
                // RFC 8446 §5.1 / BoringSSL ssl/tls_record.cc:251-254: while a
                // handshake message is still being reassembled, no other record
                // type may interleave with it.
                if (this.postHandshakeReassembly.bufferedLength > 0) {
                    throw new TlsHandshakeFramingError(
                        "application",
                        AlertDescription.UNEXPECTED_MESSAGE,
                        "application data record interleaved with an incomplete " +
                            "post-handshake handshake message",
                    );
                }
                return { payload: content };
            }
            // eslint-disable-next-line no-await-in-loop
            await this.handlePostHandshakeRecord(innerType, content);
            // A terminal handling (peer close_notify or a fatal alert) closed
            // the connection: stop reading — the caller's pending read settles
            // with this rejection instead of parking on a connection that can
            // never carry data again.
            if (this.state.state === "closed") {
                throw new TlsHandshakeError("application", {
                    cause: new Error("connection closed by a TLS alert"),
                });
            }
        }
    }

    public write(data: Uint8Array): Promise<void> {
        return this.enqueueWrite(() => this.writeAppData(data));
    }

    /**
     * Serialize every encrypted-record write through one promise chain.
     *
     * TLS 1.3 record sequence numbers are write-order-critical: concurrent
     * callers that interleave would read the same `clientAppSeq` before either
     * increments it, producing duplicate nonces that peers reject with
     * `bad_record_mac`. Real HTTP/2 stacks do write concurrently (e.g. the
     * connection preface fires SETTINGS and WINDOW_UPDATE without awaiting
     * each other), so the chain is not optional.
     */
    private enqueueWrite<T>(op: () => Promise<T>): Promise<T> {
        const run = this.writeChain.then(op, op);
        // Keep the chain alive regardless of whether this write succeeded.
        // Both branches return a value so the chain never rejects.
        this.writeChain = run.then(
            () => true,
            () => false,
        );
        return run;
    }

    /**
     * TLS 1.2 application-data read loop: open each record with the server
     * write keys at the read sequence number (the outer record type IS the
     * content type — TLS 1.2 AEAD records carry no inner type byte) and
     * dispatch like the TLS 1.3 loop: application data resolves, alerts
     * transition/emitting, protected handshake messages (e.g. a late
     * NewSessionTicket) are discarded.
     */
    private async readTls12(): Promise<ApplicationData> {
        const session = this.tls12Session;
        if (session === undefined) {
            throw new TlsHandshakeError("application", {
                cause: new Error("TLS 1.2 read attempted without an established session"),
            });
        }
        for (;;) {
            // Sequential by necessity: each record mutates readBuffer and the
            // read sequence in order.
            let header: { raw: Uint8Array; length: number; readBuffer: Uint8Array };
            try {
                // eslint-disable-next-line no-await-in-loop
                header = await readHeaderBytes(this.readBuffer, this.transport, this.onDebug);
            } catch (cause) {
                // main's record-layer readHeaderBytes enforces the 16 704
                // ciphertext limit itself (TlsHandshakeFramingError carrying
                // record_overflow 22, ssl/tls_record.cc:132-137) — the same
                // abort applies to the TLS 1.2 path: alert, tear down, reject.
                const mapped = ensureTlsError(cause);
                // eslint-disable-next-line no-await-in-loop
                await this.sendAlert("fatal", this.errorToAlertDescription(mapped));
                this.finishTerminal({ kind: "error", error: mapped }, mapped);
                throw cause;
            }
            // The BoringSSL open-side guards run BEFORE decryption: the
            // version check (ssl/tls_record.cc:117-125 — a protected record
            // carries exactly 0x0303; mismatch → protocol_version) and the
            // ciphertext limit (:134-136 — over SSL3_RT_MAX_ENCRYPTED_LENGTH →
            // record_overflow; defense-in-depth behind readHeaderBytes' own
            // 16 704 check). Keys ARE active on every record this loop reads,
            // so the STRICT exact-0x0303 form applies — the major-byte-only
            // null-cipher branch is for the plaintext server flight and the
            // ChangeCipherSpec, never for protected records.
            try {
                assertTls12IncomingRecord("application", header.raw, { strictVersion: true });
            } catch (cause) {
                // `cause` already carries the typed record-layer class
                // (protocol_version or record_overflow); map and rethrow it so
                // the alert matches the failure exactly.
                const mapped = ensureTlsError(cause);
                // eslint-disable-next-line no-await-in-loop
                await this.sendAlert("fatal", this.errorToAlertDescription(mapped));
                this.finishTerminal({ kind: "error", error: mapped }, mapped);
                throw cause;
            }
            // eslint-disable-next-line no-await-in-loop
            const record = await readRawRecord(header.readBuffer, this.transport, header, this.onDebug);
            this.readBuffer = record.readBuffer;
            // Read-sequence exhaustion (RFC 5246 §6.1: the 64-bit sequence
            // MUST NOT wrap): BoringSSL's record layer refuses the record with
            // ERR_R_OVERFLOW + SSL_AD_INTERNAL_ERROR BEFORE decryption
            // (ssl/tls_record.cc:177-181) — the same guard the handshake tail
            // applies in readProtectedRecord. Local limit, not a peer fault:
            // internal_error 80, alert on the wire, teardown.
            if (session.serverReadSeq === 0xffff_ffff_ffff_ffffn) {
                const overflow = new TlsError(
                    "TLS 1.2 read sequence number exhausted (2^64-1) — BoringSSL ERR_R_OVERFLOW + SSL_AD_INTERNAL_ERROR, ssl/tls_record.cc:177-181",
                );
                // eslint-disable-next-line no-await-in-loop
                await this.sendAlert("fatal", AlertDescription.INTERNAL_ERROR);
                this.finishTerminal({ kind: "error", error: overflow }, overflow);
                throw overflow;
            }
            let plaintext: Uint8Array;
            try {
                plaintext = session.protection.openServer(session.serverReadSeq, record.type, record.fragment);
            } catch (cause) {
                // An AEAD Open failure — tampered ciphertext, a replayed or
                // out-of-order record — is bad_record_mac, NOT decrypt_error:
                // BoringSSL answers every Open failure with
                // SSL_R_DECRYPTION_FAILED_OR_BAD_RECORD_MAC + bad_record_mac
                // and tears the connection down (ssl/tls_record.cc:188-192).
                const typed = new Tls12BadRecordMacError(
                    "application",
                    "TLS 1.2 record authentication failed (tampered ciphertext, replayed or out-of-order record — BoringSSL SSL_R_DECRYPTION_FAILED_OR_BAD_RECORD_MAC, ssl/tls_record.cc:188-192)",
                    cause instanceof Error ? { cause } : undefined,
                );
                const mapped = ensureTlsError(typed);
                // eslint-disable-next-line no-await-in-loop
                await this.sendAlert("fatal", this.errorToAlertDescription(mapped));
                this.finishTerminal({ kind: "error", error: mapped }, mapped);
                throw typed;
            }
            session.serverReadSeq += 1n;
            // The OPEN-side plaintext limit (ssl/tls_record.cc:203-208): over
            // 2^14 → record_overflow, also alerted and torn down.
            try {
                assertTls12OpenedPlaintext("application", plaintext.length);
            } catch (cause) {
                const mapped = ensureTlsError(cause);
                // eslint-disable-next-line no-await-in-loop
                await this.sendAlert("fatal", this.errorToAlertDescription(mapped));
                this.finishTerminal({ kind: "error", error: mapped }, mapped);
                throw cause;
            }
            if (record.type === ContentType.APPLICATION_DATA) {
                return { payload: plaintext };
            }
            if (record.type === ContentType.ALERT) {
                // eslint-disable-next-line no-await-in-loop
                await this.handlePostHandshakeRecord(ContentType.ALERT, plaintext);
                if (this.state.state === "closed") {
                    throw new TlsHandshakeError("application", {
                        cause: new Error("connection closed by a TLS alert"),
                    });
                }
                continue;
            }
            if (record.type === ContentType.HANDSHAKE) {
                // RFC 5077 §3.3 lets the server send NewSessionTicket messages
                // post-handshake; they are parsed (discarding the ticket) so a
                // malformed one is at least diagnosed, anything else is
                // unexpected.
                const typeByte = plaintext[0];
                if (typeByte === undefined || plaintext.length < 4) {
                    throw new TlsHandshakeError("application", {
                        cause: new Error("protected handshake record truncated in the TLS 1.2 session"),
                    });
                }
                if (typeByte === 0) {
                    // A post-handshake HelloRequest is renegotiation:
                    // BoringSSL answers fatal no_renegotiation
                    // (ssl_lib.cc:773-797, SSL3_AD_NO_RENEGOTIATION 100).
                    const renegotiationError = new TlsHandshakeError("application", {
                        cause: new Error("server sent a post-handshake HelloRequest — renegotiation is not supported (BoringSSL SSL3_AD_NO_RENEGOTIATION, ssl_lib.cc:773-797)"),
                    });
                    const mappedRenegotiation = ensureTlsError(renegotiationError);
                    // eslint-disable-next-line no-await-in-loop
                    await this.sendAlert("fatal", AlertDescription.NO_RENEGOTIATION);
                    this.finishTerminal({ kind: "error", error: mappedRenegotiation }, mappedRenegotiation);
                    throw renegotiationError;
                }
                if (typeByte !== 4) {
                    throw new TlsHandshakeError("application", {
                        cause: new Error(`unexpected protected handshake message type ${typeByte} in the TLS 1.2 session`),
                    });
                }
                this.onDebug?.("TLS 1.2 session: post-handshake NewSessionTicket discarded");
                continue;
            }
            throw new TlsHandshakeError("application", {
                cause: new Error(`unexpected post-handshake record type ${record.type}`),
            });
        }
    }

    /** TLS 1.2 application-data write path: seal and frame at the 2^14 record cap. */
    private async writeTls12(data: Uint8Array): Promise<void> {
        const session = this.tls12Session;
        if (session === undefined) {
            throw new TlsHandshakeError("application", {
                cause: new Error("TLS 1.2 write attempted without an established session"),
            });
        }
        for (let offset = 0; offset < data.length; offset += MAX_PLAINTEXT_FRAGMENT) {
            const fragment = data.subarray(offset, Math.min(offset + MAX_PLAINTEXT_FRAGMENT, data.length));
            // Sequential by necessity: each record consumes the next write
            // sequence number.
            // eslint-disable-next-line no-await-in-loop
            await writeTls12ProtectedRecord(this.transport, session, ContentType.APPLICATION_DATA, fragment);
        }
    }

    private async writeAppData(data: Uint8Array): Promise<void> {
        try {
            ensureOpen(this.state);
            if (this.tls12Session !== undefined) {
                await this.writeTls12(data);
                return;
            }
            const traffic = this.applicationSecrets.client;
            // Split into record-sized plaintext fragments (TLS records cap at 2^14 bytes).
            for (let offset = 0; offset < data.length; offset += 16_384) {
                const fragment = data.subarray(offset, Math.min(offset + 16_384, data.length));
                // Sequential by necessity: each record carries a monotonically
                // increasing sequence number, so the writes cannot be parallelized.
                // eslint-disable-next-line no-await-in-loop
                await writeEncryptedRecord(
                    this.transport,
                    this.aead,
                    traffic,
                    ContentType.APPLICATION_DATA,
                    fragment,
                    this.clientAppSeq,
                    this.crypto,
                    this.onDebug,
                );
                this.clientAppSeq++;
            }
        } catch (cause) {
            throw ensureTlsError(cause);
        }
    }

    public async close(): Promise<void> {
        if (this.state.state === "closed") {
            return;
        }
        // Send close_notify under the current (application) traffic keys, then
        // tear down the transport. Best-effort: a failing alert must not mask the
        // close itself. Queued behind any pending application writes so the
        // record sequence stays consistent.
        if (this.state.state === "open") {
            try {
                await this.enqueueWrite(async () => {
                    const alert = new Uint8Array([0x01, 0x00]); // warning / close_notify
                    if (this.tls12Session !== undefined) {
                        await writeTls12ProtectedRecord(this.transport, this.tls12Session, ContentType.ALERT, alert);
                        return;
                    }
                    await writeEncryptedRecord(
                        this.transport,
                        this.aead,
                        this.applicationSecrets.client,
                        ContentType.ALERT,
                        alert,
                        this.clientAppSeq,
                        this.crypto,
                        this.onDebug,
                    );
                    this.clientAppSeq++;
                });
            } catch {
                // ignore — we are closing anyway
            }
        }
        // Terminal BEFORE tearing the transport down: finishTerminal lands
        // "closed" first (observers reading state in the callback see
        // "closed"), emits the one "close" to this connection's still-attached
        // channels, and only then detaches them. Doing this ahead of
        // transport.close() also makes the transport-death subscription a
        // no-op for this path — the reason stays close_notify.
        this.finishTerminal({ kind: "close_notify" });
        await this.transport.close();
    }

    // -------------------------------------------------------------------------
    // Handshake + post-handshake record handling.
    // -------------------------------------------------------------------------

    /**
     * Run the handshake via the driver module. The driver mutates this object's
     * HandshakeContext fields and returns the derived application secrets, which
     * we store for read()/write(). `now` is read here (in the orchestrator) so
     * certificate validation stays pure and testable.
     *
     * Error cleanup (RFC 8446 §6): on any failure the method sends a fatal
     * alert (best-effort), closes the transport to prevent socket leaks, and
     * transitions to the `closed` terminal state before re-throwing.
     */
    private async performHandshake(): Promise<void> {
        this.state = { state: "handshaking" };
        const now = Math.floor(this.clock.now() / 1000);
        // The caller-supplied resumption offer (RFC 8446 §4.2.11): read the
        // clock once, here in the orchestrator, so the driver stays pure.
        const resumptionOffer =
            this.resumptionTicket === undefined
                ? undefined
                : { ticket: this.resumptionTicket, nowMs: this.clock.now() };
        try {
            const outcome = await runClientHandshake(
                this,
                this.profile,
                this.serverName,
                this.trustAnchors,
                (groups) => generateKeyShares(groups, this.crypto),
                now,
                resumptionOffer,
            );
            if (outcome.kind === "tls12") {
                // The TLS 1.2 session is already live (the driver activated
                // the write keys at its ChangeCipherSpec); expose the
                // negotiated parameters on the same public surface.
                this.tls12Session = outcome.session;
                this.cipherSuite = outcome.cipherSuite;
                this.protocolVersion = TLS_1_2;
                this.peerCertificate = outcome.peerCertificate;
                if (outcome.alpn !== undefined) {
                    this.alpnProtocol = outcome.alpn;
                }
            } else {
                this.applicationSecrets = outcome.applicationSecrets;
                this.protocolVersion = this.serverHello.selectedVersion;
            }
        } catch (cause) {
            // Best-effort: send a fatal alert mapped to the error type, then
            // close the transport. Never let cleanup failures mask the original.
            const error = ensureTlsError(cause);
            await this.sendAlert("fatal", this.errorToAlertDescription(error));
            // Terminal BEFORE tearing the transport down: finishTerminal
            // delivers "error" + "close" with the ALERT reason while the
            // channels are still attached; tearing down first would let the
            // transport-close subscription win the race and mislabel the
            // reason "transport_closed".
            this.finishTerminal({ kind: "error", error }, error);
            try {
                await this.transport.close();
            } catch {
                // Best-effort — the transport may already be broken.
            }
            throw cause;
        }
        // Transition to the open state. Under exactOptionalPropertyTypes,
        // `alpnProtocol?` must be omitted (not `undefined`) when unset.
        this.transition({
            state: "open",
            sessionId: this.id,
            protocolVersion: this.protocolVersion,
            cipherSuite: this.cipherSuite,
            ...(this.alpnProtocol === undefined ? {} : { alpnProtocol: this.alpnProtocol }),
        });
    }

    /**
     * Send a TLS alert (RFC 8446 §6) to the peer.
     *
     * Best-effort: a failing or slow transport write never masks the original
     * error — the plaintext write is bounded by {@link ALERT_WRITE_TIMEOUT_MS}
     * and every failure is swallowed here; the caller's error-handling path
     * (transport close) is the fallback.
     *
     * Before record protection is active on the write side (TLS 1.3 before the
     * client handshake traffic keys are derived; TLS 1.2 before the client
     * ChangeCipherSpec is sent), a FATAL alert is written as ONE plaintext
     * record `15 03 <version> 00 02 02 <description>`, where `<version>` is
     * 0x0301 until the ServerHello's version seam has selected a version and
     * 0x0303 after. BoringSSL's `tls_record_version` (ssl/tls_record.cc:78-88)
     * returns TLS 1.0 while `ssl->s3->version` is unset and freezes TLS 1.3 at
     * TLS 1.2; Chrome 158 writes `15 03 01 …` for a truncated ServerHello or an
     * unoffered version but `15 03 03 …` for a rejection after the seam. The
     * write cipher state is still the null cipher at every ServerHello
     * rejection (the seal key is installed only at
     * `tls13_set_traffic_key(..., evp_aead_seal, ...)`, ssl/tls13_client.cc:644,
     * after the ServerHello checks), so `tls_seal_record`/`do_seal_record`
     * emit the record in clear (ssl/tls_record.cc:411, :266). This happens only
     * once {@link clientHelloSent} is true — a failure before the ClientHello
     * (the profile check, key-share generation, a ClientHello write error) has
     * no peer to tell, so nothing is written. WARNING alerts are NEVER written
     * in clear: a plaintext `close_notify` would be a wire-visible divergence,
     * so they stay dropped until protection is active.
     *
     * After protection is active, behaviour is unchanged: TLS 1.2 alerts are
     * protected records under the client write keys (RFC 5246 §6.2.1), TLS 1.3
     * handshake alerts under the client handshake traffic key and application
     * alerts under the client application traffic key.
     */
    public async sendAlert(level: AlertLevel, description: number): Promise<void> {
        try {
            const alertBody = new Uint8Array([level === "fatal" ? 0x02 : 0x01, description]);
            if (this.tls12Session !== undefined) {
                const session = this.tls12Session;
                if (session.clientWriteActive) {
                    // After the client ChangeCipherSpec alerts are protected
                    // records under the client write keys (RFC 5246: the
                    // connection state is in force once the CCS is sent).
                    await writeTls12ProtectedRecord(this.transport, session, ContentType.ALERT, alertBody);
                } else {
                    // Before it, BoringSSL has no write keys and alerts go out
                    // as plaintext records. A session exists only once the
                    // version seam accepted TLS 1.2, so the negotiated record
                    // version (0x0303) applies.
                    await withTimeout(ALERT_WRITE_TIMEOUT_MS, async () => {
                        await writeRecord(this.transport, ContentType.ALERT, alertBody, NEGOTIATED_ALERT_RECORD_VERSION);
                    }, this.clock);
                }
                return;
            }
            if (this.state.state === "handshaking" && this.hsTrafficReady) {
                await writeEncryptedRecord(
                    this.transport,
                    this.aead,
                    this.clientHsTraffic,
                    ContentType.ALERT,
                    alertBody,
                    this.clientHsSeq,
                    this.crypto,
                    this.onDebug,
                );
                this.clientHsSeq++;
                return;
            }
            if (this.state.state === "open") {
                await this.enqueueWrite(async () => {
                    await writeEncryptedRecord(
                        this.transport,
                        this.aead,
                        this.applicationSecrets.client,
                        ContentType.ALERT,
                        alertBody,
                        this.clientAppSeq,
                        this.crypto,
                        this.onDebug,
                    );
                    this.clientAppSeq++;
                });
                return;
            }
            // No record protection on the write side yet (TLS 1.3 before the
            // client handshake traffic keys; TLS 1.2 before the client
            // ChangeCipherSpec). A FATAL alert goes out in clear BEFORE the
            // transport is closed; a warning is dropped (never a plaintext
            // warning record). Only once the ClientHello reached the peer.
            if (level === "fatal" && this.clientHelloSent) {
                // The version seam may not have run at all (a truncated
                // ServerHello, an unoffered version) or may have selected a
                // version whose later policy gate rejected the message (an
                // unoffered cipher suite, a TLS 1.3 ServerHello violation).
                // `versionNegotiated` distinguishes the two: BoringSSL's
                // tls_record_version is TLS 1.0 (0x0301) until the seam
                // assigns ssl->s3->version, then TLS 1.2 (0x0303).
                const recordVersion = this.versionNegotiated
                    ? NEGOTIATED_ALERT_RECORD_VERSION
                    : UNNEGOTIATED_ALERT_RECORD_VERSION;
                await withTimeout(ALERT_WRITE_TIMEOUT_MS, async () => {
                    await writeRecord(this.transport, ContentType.ALERT, alertBody, recordVersion);
                }, this.clock);
            }
        } catch {
            // Never let an alert-sending failure mask the original error.
        }
    }

    /**
     * Map a typed TLS error to the appropriate alert description for sending
     * before connection teardown (RFC 8446 §6).
     *

     * Routing is by ERROR CLASS first (each TLS 1.2 class carries its
     * BoringSSL SSL_AD_* alert — see the class docs in errors.ts), then
     * framing errors carry their own IANA alert (record_overflow 22 /
     * illegal_parameter 47 / unexpected_message 10 / decode_error 50 — the
     * alerts BoringSSL sends for the same faults), then by the legacy
     * message-substring markers, then by handshake phase:
     *
     * - `decrypt_error` (51): Tls12BadSignatureError; TLS 1.3
     *   certificate_verify / finished failures; TlsDecryptError
     * - `illegal_parameter` (47): Tls12IllegalParameterError (TLS 1.2
     *   ServerHello policy), Tls12UnsupportedGroupError,
     *   Tls12BadEcdhePointError, Tls12WrongSignatureSchemeError,
     *   Tls13WrongSignatureSchemeError (TLS 1.3 CertificateVerify scheme vs
     *   certificate key); ALPS ack without a matching h2 ALPN (BoringSSL
     *   ssl/extensions.cc ssl_check_serverhello_tlsext); legacy
     *   "downgrade"/"illegal" message markers (TLS 1.3 downgrade sentinel)
     * - `protocol_version` (70): Tls12ProtocolVersionError — a TLS 1.2
     *   ServerHello negotiated a version outside this client's set
     * - `unsupported_extension` (110): Tls12UnsupportedExtensionError — a
     *   TLS 1.2 ServerHello carried an extension that must not be there;
     *   unsolicited server extensions on the TLS 1.3 path (e.g. an ALPS ack
     *   the ClientHello never offered, BoringSSL ssl_scan_serverhello_tlsext
     *   `hs->extensions.sent` check)
     * - `unexpected_message` (10): Tls12UnexpectedMessageError — a TLS 1.2
     *   server flight message out of sequence, or a required one missing
     * - `bad_record_mac` (20): Tls12BadRecordMacError — a TLS 1.2 record that
     *   failed AEAD authentication (tamper/replay)
     * - `record_overflow` (22): Tls12RecordOverflowError — a TLS 1.2 record
     *   beyond the RFC 5246 §6.2.1 limits



     * - `bad_certificate` (42): certificate chain or hostname validation failure
     * - `decode_error` (50): Tls12ServerHelloDecodeError (malformed TLS 1.2
     *   ServerHello/extension structure), Tls13ServerHelloDecodeError
     *   (truncated TLS 1.3 ServerHello), Tls13ServerHelloLegacyVersionError
     *   (a TLS 1.3 ServerHello whose legacy_version is not 0x0303),
     *   Tls13CertificateVerifyDecodeError (CertificateVerify grammar:
     *   truncation, length overrun, trailing bytes) and malformed TLS 1.2
     *   CertificateRequest
     * - `handshake_failure` (40): bad cipher suite / version negotiation, a
     *   TLS 1.2 CBC suite the crypto provider lacks the primitives for (checked
     *   at the ServerHello), and the remaining handshake failures
     * - `internal_error` (80): anything not covered above
     */
    private errorToAlertDescription(error: TlsError): number {
        // ensureTlsError wraps non-TlsError exceptions (TlsHandshakeError,
        // TlsDecryptError) in a TlsError with the original as .cause.
        const cause = error.cause;
        if (cause instanceof TlsHandshakeFramingError) {
            return cause.alertDescription;
        }
        if (cause instanceof TlsHandshakeError) {

            // TLS 1.2 typed errors route by CLASS, BEFORE the legacy
            // message-substring fallback: BoringSSL picks the alert from the
            // failure reason (SSL_R_* → SSL_AD_*, sent from
            // ssl/handshake_client.cc do_read_server_key_exchange and
            // do_read_server_hello), and a substring scan is neither
            // necessary nor sufficient for that — the class docs in
            // errors.ts carry the per-class citations.
            if (cause instanceof Tls12BadSignatureError) {
                // SSL_R_BAD_SIGNATURE → SSL_AD_DECRYPT_ERROR.
                return AlertDescription.DECRYPT_ERROR;
            }
            if (cause instanceof Tls12BadRecordMacError) {
                // An AEAD record-authentication failure → bad_record_mac,
                // NEVER decrypt_error: ssl/tls_record.cc:188-192 answers every
                // aead_read_ctx->Open failure (tag mismatch, tampering, a
                // replayed or out-of-order record — the sequence feeds the
                // nonce and the AAD) with SSL_R_DECRYPTION_FAILED_OR_BAD_RECORD_MAC
                // + SSL_AD_BAD_RECORD_MAC.
                return AlertDescription.BAD_RECORD_MAC;
            }
            if (cause instanceof Tls12RecordOverflowError) {
                // RFC 5246 §6.2.1 size limits → record_overflow
                // (ssl/tls_record.cc:134-136 ciphertext over 2^14+2048;
                // :203-208 plaintext over 2^14).
                return AlertDescription.RECORD_OVERFLOW;
            }
            if (cause instanceof Tls12ProtocolVersionError) {
                // SSL_R_UNSUPPORTED_PROTOCOL → SSL_AD_PROTOCOL_VERSION
                // (ssl/handshake_client.cc do_read_server_hello:596-600).
                return AlertDescription.PROTOCOL_VERSION;
            }
            if (cause instanceof Tls12UnsupportedExtensionError) {
                // SSL_R_UNEXPECTED_EXTENSION → SSL_AD_UNSUPPORTED_EXTENSION
                // (ssl/extensions.cc ssl_scan_serverhello_tlsext:4143-4159,
                // forbid_parse_serverhello:480-490).
                return AlertDescription.UNSUPPORTED_EXTENSION;
            }
            if (cause instanceof Tls12UnexpectedMessageError) {
                // SSL_R_UNEXPECTED_MESSAGE → SSL_AD_UNEXPECTED_MESSAGE (a
                // required ServerKeyExchange that never arrives,
                // ssl/handshake_client.cc do_read_server_key_exchange:1073-1081
                // — the eight ECDHE suites this client offers all require
                // one, ssl/ssl_cipher.cc ssl_cipher_requires_server_key_exchange
                // — and wrong-type / excess flight messages via
                // ssl_check_message_type and the ServerHelloDone excess check).
                return AlertDescription.UNEXPECTED_MESSAGE;
            }
            if (
                cause instanceof Tls12ServerHelloDecodeError
                || cause instanceof Tls13ServerHelloDecodeError
                || cause instanceof Tls13ServerHelloLegacyVersionError
                || cause instanceof Tls13CertificateVerifyDecodeError
            ) {
                // SSL_R_DECODE_ERROR → SSL_AD_DECODE_ERROR (the ServerHello
                // grammar reader ssl_parse_server_hello:547-566 and the
                // extension scanner's duplicate/structure checks,
                // ssl/extensions.cc:4121-4137); the TLS 1.3 re-parse's
                // legacy_version gate (parse_server_hello_tls13,
                // ssl/tls13_client.cc:121-131) and grammar truncation guards
                // (ssl_parse_server_hello); and the TLS 1.3 CertificateVerify
                // grammar (ssl/tls13_both.cc:343-349 — truncation, length
                // overrun, trailing bytes).
                return AlertDescription.DECODE_ERROR;
            }
            if (
                cause instanceof Tls12IllegalParameterError
                || cause instanceof Tls12UnsupportedGroupError
                || cause instanceof Tls12BadEcdhePointError
                || cause instanceof Tls12WrongSignatureSchemeError
                || cause instanceof Tls13WrongSignatureSchemeError
                || cause instanceof TlsMlDsaUnsupportedError
            ) {
                // SSL_R_TLS13_DOWNGRADE / SSL_R_WRONG_CIPHER_RETURNED /
                // SSL_R_UNSUPPORTED_COMPRESSION_ALGORITHM /
                // SSL_R_SERVER_ECHOED_INVALID_SESSION_ID (do_read_server_hello)
                // / SSL_R_WRONG_CURVE / SSL_R_BAD_ECPOINT /
                // SSL_R_WRONG_SIGNATURE_TYPE (tls12_check_peer_sigalg covers
                // the last, for BOTH of its conjuncts — not-offered and
                // key-incompatible alike — in the TLS 1.2 ServerKeyExchange
                // path and identically in the TLS 1.3 CertificateVerify path,
                // where tls13_process_certificate_verify sends the returned
                // alert verbatim, ssl/tls13_both.cc:353-356)
                // → SSL_AD_ILLEGAL_PARAMETER.
                return AlertDescription.ILLEGAL_PARAMETER;
            }
            if (cause instanceof Tls13ServerHelloError) {
                // The TLS 1.3 ServerHello policy gates carry their own
                // BoringSSL alert per violation (cipher suite →
                // illegal_parameter 47; version outside the supported set →
                // protocol_version 70; downgrade sentinel → illegal_parameter
                // 47; the TLS 1.3 re-parse's fixed values and a malformed
                // supported_versions body → decode_error 50). Routed by CLASS
                // before the legacy substring fallback so the message text
                // (which may contain "illegal"/"downgrade") never overrides
                // the per-violation alert.
                return cause.alert;
            }
            // Legacy substring markers: the TLS 1.3 downgrade sentinel and the
            // untyped illegal-parameter messages keep their historical
            // routing, but never override a typed class above.
            if (cause instanceof TlsPskSelectionError) {
                // The PSK selection failure carries its own BoringSSL alert
                // (0.4.25: the rejection reason → alert table in the class).
                return cause.alert;
            }
            if (cause instanceof TlsLeafKeyUsageError) {
                return cause.alert;
            }
            const message = cause.cause?.message ?? "";
            if (message.includes("downgrade") || message.includes("illegal")) {
                return AlertDescription.ILLEGAL_PARAMETER;
            }
            if (message.includes("unsupported_extension")) {
                return AlertDescription.UNSUPPORTED_EXTENSION;
            }
            if (cause.phase === "certificate") {
                return AlertDescription.BAD_CERTIFICATE;
            }
            if (cause.phase === "certificate_verify" || cause.phase === "finished") {
                return AlertDescription.DECRYPT_ERROR;
            }
            if (cause.phase === "certificate_request") {
                // Every malformed branch in BoringSSL's CertificateRequest
                // reader sends decode_error (ssl/handshake_client.cc
                // do_read_certificate_request: SSL_R_DECODE_ERROR +
                // SSL_AD_DECODE_ERROR for the certificate_types and
                // supported_signature_algorithms reads — whose
                // tls1_parse_peer_sigalgs rejects the empty/odd list — the CA
                // list, and trailing bytes).
                return AlertDescription.DECODE_ERROR;
            }
            // Remaining handshake failures — including the rest of the
            // server_key_exchange phase (suite/certificate key-type mismatch
            // and unsupported-table gaps, which BoringSSL prevents at cipher
            // selection rather than alerting here) — keep handshake_failure.
            return AlertDescription.HANDSHAKE_FAILURE;
        }
        if (cause instanceof TlsDecryptError) {
            return AlertDescription.DECRYPT_ERROR;
        }
        return AlertDescription.INTERNAL_ERROR;
    }

    /** Handle a non-application record encountered while reading application data. */
    private async handlePostHandshakeRecord(innerType: ContentType, content: Uint8Array): Promise<void> {
        if (innerType === ContentType.ALERT) {
            // Alerts need connection-specific handling (state transition + error
            // emission) that the shared dispatcher does not own.
            const { close, error } = handleAlertRecord(content);
            if (close) {
                this.finishTerminal({ kind: "close_notify" });
                return;
            }
            if (error !== undefined) {
                // A FATAL alert can never be recovered from: terminal-ize (state
                // "closed", one "error" + one "close" to the still-attached
                // channels, then detach) — the pending read settles through the
                // caller's closed-state check and future reads are refused.
                // WARNING alerts keep the emit-only behaviour: the connection
                // survives them.
                if (error.level === "fatal") {
                    // TlsAlertError is not a TlsError — wrap it so the
                    // CloseReason carries the canonical error shape while the
                    // cause chain keeps the alert (level + description).
                    const tlsError = ensureTlsError(error);
                    this.finishTerminal({ kind: "error", error: tlsError }, tlsError);
                    return;
                }
                // Surface the warning to observers via the injected provider
                // (decouples from node:events — delegated, not re-emitted here).
                this.events.emit("error", ensureTlsError(error));
            }
            return;
        }
        if (innerType === ContentType.HANDSHAKE) {
            // Post-handshake handshake messages (RFC 8446 §4.6): KeyUpdate
            // rotates traffic keys; NewSessionTicket and others are stored or
            // ignored. The record's content may hold a complete message, a
            // fragment of one, or both (RFC 8446 §5.1) — feed the reassembly
            // buffer and dispatch whatever became complete.
            const messages = this.postHandshakeReassembly.feed(content, "application");
            for (const msg of messages) {
                const typeByte = msg[0];
                if (typeByte === HandshakeType.KEY_UPDATE) {
                    // eslint-disable-next-line no-await-in-loop
                    await this.handleKeyUpdate(msg.subarray(4));
                } else if (typeByte === HandshakeType.NEW_SESSION_TICKET) {
                    this.handleNewSessionTicket(msg.subarray(4));
                }
            }
            return;
        }
        // CHANGE_CIPHER_SPEC or APPLICATION_DATA inside an encrypted record:
        // neither is valid post-handshake. Reject typed.
        throw new TlsHandshakeError("application", {
            cause: new Error(`unexpected post-handshake record type ${innerType}`),
        });
    }

    /**
     * Parse a NewSessionTicket (RFC 8446 §4.6.1) and store the derived PSK.
     *
     * Delegates parsing and PSK derivation to {@link parseNewSessionTicket};
     * the result is stored in the session cache keyed by the server name.
     * Storage only — the PSK is not yet offered in a subsequent ClientHello.
     */
    private handleNewSessionTicket(body: Uint8Array): void {
        const result = parseNewSessionTicket(
            body,
            this.masterSecret,
            this.transcript,
            this.hash,
            this.cipherSuite,
            this.serverName,
            this.clock.now(),
            this.crypto,
        );
        if (result === undefined) {
            this.onDebug?.("NewSessionTicket: malformed body, ignoring");
            return;
        }
        this.sessionCache.store(result.serverName, result.ticket);
        this.onDebug?.(
            `NewSessionTicket: stored resumption ticket for "${result.serverName}" ` +
            `(ticket_len=${result.ticket.ticket.length}, max_early_data=${result.ticket.maxEarlyDataSize})`,
        );
    }

    /**
     * Handle a received KeyUpdate (RFC 8446 §4.6.3).
     *
     * Upon receiving KeyUpdate, the receiver MUST immediately update its
     * *receiving* keys (the keys for reading records from the sender) and reset
     * the corresponding sequence counter to zero. If `request_update` is
     * `update_requested` (1), the receiver MUST send its own KeyUpdate (with
     * `update_not_requested`) and then update its *sending* keys.
     */
    private async handleKeyUpdate(body: Uint8Array): Promise<void> {
        if (body.length === 0) {
            throw new TlsHandshakeError("application", {
                cause: new Error("KeyUpdate message body too short for request_update byte"),
            });
        }
        const requestUpdate = body[0];
        if (requestUpdate === undefined || requestUpdate > 1) {
            throw new TlsHandshakeError("application", {
                cause: new Error(`invalid KeyUpdate request_update value: ${requestUpdate}`),
            });
        }

        // Update receiving (server) keys immediately (RFC 8446 §4.6.3).
        const serverUpdate = updateTrafficSecrets(this.serverAppSecret, this.cipherSuite, this.crypto);
        this.applicationSecrets = { ...this.applicationSecrets, server: serverUpdate.traffic };
        this.serverAppSecret = serverUpdate.secret;
        this.serverAppSeq = 0;
        this.onDebug?.(`KeyUpdate: server (read) keys rotated, serverAppSeq reset to 0`);

        // If the server requested an update, send our KeyUpdate and then rotate
        // our sending (client) keys. The KeyUpdate is sent under the OLD client
        // keys; the new keys apply to all subsequent writes.
        if (requestUpdate === 1) {
            // Build KeyUpdate message: type(KEY_UPDATE=24) || length(3) || request_update(0).
            const keyUpdateMsg = new Uint8Array([HandshakeType.KEY_UPDATE, 0, 0, 1, 0]);
            await writeEncryptedRecord(
                this.transport,
                this.aead,
                this.applicationSecrets.client,
                ContentType.HANDSHAKE,
                keyUpdateMsg,
                this.clientAppSeq,
                this.crypto,
                this.onDebug,
            );
            this.clientAppSeq++;

            // Now rotate the client sending keys.
            const clientUpdate = updateTrafficSecrets(this.clientAppSecret, this.cipherSuite, this.crypto);
            this.applicationSecrets = { ...this.applicationSecrets, client: clientUpdate.traffic };
            this.clientAppSecret = clientUpdate.secret;
            this.clientAppSeq = 0;
            this.onDebug?.(`KeyUpdate: client (write) keys rotated, clientAppSeq reset to 0`);
        }
    }

    private transition(next: TlsState): void {
        this.state = next;
    }

    /**
     * Detach this connection's channels from the injected (frequently
     * process-shared) provider. Called ONLY after the terminal emissions have
     * been delivered — see {@link finishTerminal} for the ordering contract.
     * Idempotent.
     */
    private detachEventChannels(): void {
        this.events.removeAllListeners();
    }

    /**
     * Land the connection in the terminal `"closed"` state and retire its
     * event channels. Every terminal path funnels through here (local close,
     * transport death, fatal alert, record-layer abort, handshake failure,
     * handshake timeout), which makes the guarantees uniform:
     *
     * 1. state first — observers reading `state` inside a callback see
     *    `"closed"` (0.4.28 delivered `"close"` while the state still read
     *    `"open"`);
     * 2. then the terminal emissions, in the shape the transport contract
     *    fixes: `"error"` first where one is delivered, always exactly one
     *    `"close"` last;
     * 3. then the detach — no listener may outlive a closed connection, and
     *    detaching only AFTER the synchronous emissions means every observer
     *    was notified while its registration was still live.
     *
     * Idempotent: the first arrival wins. Later terminal arrivals (the
     * transport-close subscription racing a local `close()`) are no-ops, so
     * no double emission and no state regression.
     */
    private finishTerminal(reason: CloseReason, error?: TlsError): void {
        if (this.state.state === "closed") {
            return;
        }
        this.transition({ state: "closed", reason });
        if (error !== undefined) {
            this.events.emit("error", error);
        }
        this.events.emit("close", reason);
        this.detachEventChannels();
    }

    /**
     * The transport under an open connection died (server FIN/RST, network
     * failure): terminal-ize with the `transport_closed` reason so an idle
     * connection cannot stay `"open"` forever with its channels attached.
     * Locally initiated close() reaches `"closed"` before tearing the
     * transport down, so this handler is a no-op on that path.
     */
    private handleTransportClosed(): void {
        this.finishTerminal({ kind: "transport_closed" });
    }

    /**
     * Retrieve a cached resumption ticket for the given server name, or
     * undefined if no NewSessionTicket has been received for this connection.
     * Used by higher layers to offer PSK-based session resumption.
     */
    public getResumptionTicket(serverName: string): ResumptionTicket | undefined {
        return this.sessionCache.get(serverName);
    }
}
