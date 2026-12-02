/**
 * Domain types for @browsercore/tls.
 *
 * This package owns TLS 1.3-only protocol logic (RFC 8446): a server that
 * negotiates TLS 1.2 is rejected with a typed error, never downgraded. It knows about
 * byte streams (@browsercore/transport) and cryptographic primitives (@browsercore/crypto)
 * but NEVER imports node:crypto directly — that boundary is @browsercore/crypto's job.
 */

import type { Clock, CompressionProvider, CryptoProvider, EventProvider, HashId, TlsResumptionTicket } from "@browsercore/contracts";

export type { Clock, CompressionProvider, TlsResumptionTicket };
import type { Transport } from "@browsercore/transport";
import type { Certificate } from "./certificates/certificates.js";
import type { AlertLevel, TlsError } from "./errors.js";

/** Branded TLS session identifier. */
export type TlsSessionId = string & { __brand: "TlsSessionId" };

/**
 * TLS protocol versions. Wire values follow RFC 8446 / RFC 5246:
 * TLS 1.2 = 0x0303, TLS 1.3 = 0x0304.
 */
export type ProtocolVersion =
    | { readonly name: "TLS 1.2"; readonly wire: 0x0303 }
    | { readonly name: "TLS 1.3"; readonly wire: 0x0304 };

/** TLS 1.2 protocol version constant. */
export const TLS_1_2: ProtocolVersion = { name: "TLS 1.2", wire: 0x0303 } as const;

/** TLS 1.3 protocol version constant. */
export const TLS_1_3: ProtocolVersion = { name: "TLS 1.3", wire: 0x0304 } as const;

/** AEAD algorithms used by TLS record protection. */
export type AeadAlgorithm =
    | "AES-128-GCM"
    | "AES-256-GCM"
    | "AES-128-CCM"
    | "CHACHA20-POLY1305";

/**
 * A TLS cipher suite. String-literal union — never bare string.
 *
 * This union covers every suite the shipped browser profiles offer: the four
 * TLS 1.3 AEAD suites (the only ones a TLS 1.3 handshake can *negotiate*) plus
 * the TLS 1.2 suites and the GREASE placeholder that real browsers place in the
 * *offered* ClientHello list for middlebox compatibility. The negotiated suite
 * is always one of the four AEAD suites; the TLS 1.2 names only ever appear in
 * the offered list.
 */
export type CipherSuite =
    | "TLS_GREASE_RESERVED_0"
    | "TLS_AES_128_GCM_SHA256"
    | "TLS_AES_256_GCM_SHA384"
    | "TLS_CHACHA20_POLY1305_SHA256"
    | "TLS_AES_128_CCM_SHA256"
    | "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
    | "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
    | "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
    | "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
    | "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
    | "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
    | "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"
    | "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"
    | "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"
    | "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"
    | "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"
    | "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384"
    | "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"
    | "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384"
    | "TLS_RSA_WITH_AES_128_GCM_SHA256"
    | "TLS_RSA_WITH_AES_256_GCM_SHA384"
    | "TLS_RSA_WITH_AES_128_CBC_SHA"
    | "TLS_RSA_WITH_AES_256_CBC_SHA"
    | "TLS_RSA_WITH_AES_128_CBC_SHA256"
    | "TLS_RSA_WITH_AES_256_CBC_SHA256"
    | "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA"
    | "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"
    | "TLS_RSA_WITH_3DES_EDE_CBC_SHA";

/** Named groups for key share (ECDHE). */
export type NamedGroup =
    | "secp256r1"
    | "secp384r1"
    | "secp521r1"
    | "x25519"
    | "x448"
    | "ffdhe2048"
    | "ffdhe3072"
    | "X25519MLKEM768"
    | "X25519Kyber768";

/**
 * Signature algorithms for certificate verification.
 *
 * Covers every scheme the shipped browser profiles offer (chrome-140,
 * firefox-128). The negotiated scheme is validated against this list by the
 * server; offering the real-browser set is what makes the fingerprint pass.
 */
export type SignatureScheme =
    | "ecdsa_secp256r1_sha256"
    | "ecdsa_secp384r1_sha384"
    | "ecdsa_secp521r1_sha512"
    | "ecdsa_sha1"
    | "ed25519"
    | "rsa_pss_rsae_sha256"
    | "rsa_pss_rsae_sha384"
    | "rsa_pss_rsae_sha512"
    | "mldsa44"
    | "mldsa65"
    | "mldsa87"
    | "rsa_pkcs1_sha256"
    | "rsa_pkcs1_sha384"
    | "rsa_pkcs1_sha512"
    | "rsa_pkcs1_sha1";

/** Why a TLS connection was closed. Discriminated union — every case is explicit. */
export type CloseReason =
    | { readonly kind: "close_notify"; readonly alert?: number }
    | { readonly kind: "error"; readonly error: TlsError }
    | { readonly kind: "transport_closed" }
    | { readonly kind: "timeout"; readonly afterMs: number };

/**
 * Lifecycle state of a TLS connection.
 *
 * `open` carries the negotiated parameters so they can be observed without
 * re-deriving them. `closed` carries the reason for observability.
 */
export type TlsState =
    | { readonly state: "connecting" }
    | { readonly state: "handshaking" }
    | {
        readonly state: "open";
        readonly sessionId: TlsSessionId;
        readonly protocolVersion: ProtocolVersion;
        readonly cipherSuite: CipherSuite;
        readonly alpnProtocol?: string;
    }
    | { readonly state: "closed"; readonly reason: CloseReason };

/**
 * Configuration for building a ClientHello.
 *
 * Driven by a browser profile: the offered cipher suites, the exact extension
 * order, the GREASE flag, key-share groups, signature algorithms, supported
 * versions, SNI, and ALPN. Higher layers (fetch) translate a `BrowserProfile`
 * into this shape.
 */
export interface ClientHelloConfig {
    /** Ordered list of cipher suites the client advertises (most-preferred first). */
    readonly cipherSuites: readonly CipherSuite[];
    /**
     * Extension types in the exact order they must appear in the ClientHello.
     * Every type present here is emitted; anything absent is omitted. This is
     * the primary fingerprinting signal, so the order is load-bearing.
     */
    readonly extensionOrder: readonly number[];
    /** Named groups for key share, ordered by preference. */
    readonly keyShareGroups: readonly NamedGroup[];
    /**
     * Named groups ADVERTISED in supported_groups, when the advertised set
     * differs from the groups actually shared in key_share. Real Chrome
     * advertises secp256r1+secp384r1 in supported_groups while key-sharing only
     * GREASE+X25519MLKEM768+x25519 (golden chrome-131: supported_groups
     * `caca|11ec|001d|0017|0018` vs key_share `caca|11ec|001d`). Maps to
     * @browsercore/profiles `keyShareAdvertisedGroups`. When omitted,
     * supported_groups is derived from {@link keyShareGroups} (backwards
     * compatible).
     */
    readonly supportedGroups?: readonly NamedGroup[];
    /** Signature algorithms the client accepts in CertificateVerify. */
    readonly signatureAlgorithms: readonly SignatureScheme[];
    /** Protocol versions the client advertises via supported_versions. */
    readonly supportedVersions: readonly ProtocolVersion[];
    /** Server Name Indication hostname (SNI). */
    readonly serverName: string;
    /** ALPN protocols the client wishes to negotiate (e.g. "h2", "http/1.1"). */
    readonly alpnProtocols?: readonly string[];
    /**
     * Whether to inject GREASE (RFC 8701) sentinel values: a GREASE cipher suite
     * at the front of the list, a GREASE extension, and a GREASE key-share
     * group. Real Chrome sets this; real Firefox does not.
     */
    readonly grease: boolean;
    /**
     * OPT-IN (default false; cross-repo contract name — `@browsercore/profiles`
     * carries `tls.greaseSignatureAlgorithms`). When true, the
     * `signature_algorithms` list on the wire STARTS with a GREASE value drawn
     * independently of every other GREASE slot (RFC 8701 §2: "A client MAY
     * select one or more GREASE signature algorithm values and advertise them
     * in the 'signature_algorithms' or 'signature_algorithms_cert' extensions,
     * if sent."). Real Chrome 158 does this in every captured ClientHello
     * (0x8a8a/0x9a9a/0x0a0a/… across 39 connections, coinciding with the other
     * slots only at the random rate). Existing profiles leave it false and
     * keep their exact ClientHello; BoringSSL ties the same GREASE to its
     * single `grease_enabled` flag (ssl/extensions.cc
     * `ext_sigalgs_add_clienthello`, "Add a fake signature algorithm. See RFC
     * 8701."), while this package exposes it per profile so older profiles do
     * not change.
     */
    readonly greaseSignatureAlgorithms?: boolean;
    /**
     * OPAQUE extensions taken verbatim from the profile (cross-repo contract
     * name — `@browsercore/profiles` carries
     * `tls.opaqueExtensions: { type, body: string }[]` (body hex-encoded) and
     * `@browsercore/fetch` forwards it). Each entry is emitted as
     * `uint16 type || uint16 length || body` at the position its `type` has in
     * {@link extensionOrder}; the bytes are NOT parsed (e.g. BoringSSL's
     * provisional `trust_anchors`, 0xCA34, whose 186-byte body comes from the
     * profile). An entry whose type is absent from {@link extensionOrder}, whose
     * type the builder encodes itself (server_name, supported_versions, ECH,
     * ALPS, …), or that duplicates another entry is a typed config error.
     */
    readonly opaqueExtensions?: readonly { readonly type: number; readonly body: Uint8Array }[];
    /**
     * EC point formats offered in the `ec_point_formats` extension (wire byte
     * values). Defaults to `[0x00]` (uncompressed) when omitted. Real browsers
     * list `[0x01, 0x00]` (ansiX962_compressed_prime + uncompressed) for
     * fingerprint compatibility.
     */
    readonly ecPointFormats?: readonly number[];
    /**
     * Algorithm IDs offered in the `compress_certificate` extension (RFC 8879),
     * as 16-bit IANA wire values. Defaults to `[0x02]` (brotli) when omitted.
     * Real Chrome lists `[0x02, 0x01, 0x03]` (brotli, zlib, zstd).
     */
    readonly compressCertificateAlgorithms?: readonly number[];
    /**
     * Target ClientHello message length in bytes for the PADDING extension
     * (RFC 7685 / RFC 8446 §4.1.2). When set, the ClientHello is padded with
     * zero bytes in the PADDING extension (type 21) to reach exactly this
     * length. Chrome defaults to 512. Omit to disable padding.
     */
    readonly recordPadding?: number;
}

/**
 * The default {@link Clock}: THE canonical contracts Clock, implemented over
 * the plain JS globals (`Date.now`, `performance.now`, `setTimeout`).
 *
 * The local tls Clock shape (`{ now; sleep }`) was deleted in 0.4.17 — the
 * five package-local sibling clocks (tls/http1/http2/http3/quic) all migrate
 * onto contracts' single `Clock` (replaceability audit 2026-11-16, item #6).
 * tls itself only CALLS `now`/`sleep` today (handshake timeout, certificate
 * validity, session ids); the remaining members are additive surface so this
 * same object can serve as the whole stack's `Platform.time` without a second
 * adapter. The globals carry no `node:*` import, keeping the default
 * runtime-agnostic.
 */
export const systemClock: Clock = {
    now: () => Date.now(),
    // Monotonic — for elapsed/deadline math; never compare against now().
    monotonic: () => performance.now(),
    sleep: (ms) => new Promise((resolve) => { setTimeout(resolve, ms); }),
    setTimeout: (ms, fn) => setTimeout(fn, ms),
    clearTimeout: (handle) => { clearTimeout(handle as Parameters<typeof clearTimeout>[0]); },
};

/**
 * The certificate-authentication big switch (RFC 8446 §4.4.2 handling):
 *
 * - `"none"` — no certificate authentication at all: hostname check, the
 *   signature-algorithm sweep, path validation and every sub-policy are
 *   skipped. The Certificate message must still PARSE (a structurally
 *   invalid message aborts) and the CertificateVerify signature over the
 *   transcript is still verified (proof of possession of the leaf's private
 *   key is protocol, not policy).
 * - `"chrome"` — Chrome's verification policy against the trust anchors the
 *   caller supplies: hostname matching per Chromium 140, the signature-alg
 *   sweep, anchored path validation with every sub-policy pinned at its
 *   Chrome value (see {@link CertificatePolicy}). Requires non-empty
 *   `trustAnchors`; `certificatePolicy` must be absent or empty.
 * - `"custom"` — the caller's own PKI: the same engine as `"chrome"` with
 *   the same defaults, each sub-policy overridable through
 *   {@link CertificatePolicy}. Requires non-empty anchors.
 *
 * The DEFAULT (option ABSENT) is Chrome-style verification — exactly the
 * `"chrome"` policy over `trustAnchors`. Verification needs anchors: with no
 * anchors anywhere the connection fails with a typed `TlsOptionsError`
 * BEFORE any I/O. This package never resolves a platform root store itself —
 * the caller supplies whatever store its runtime offers. `"none"` and
 * `"custom"` are the ways to disable or loosen verification.
 */
export type CertificateVerificationMode = "none" | "chrome" | "custom";

/**
 * Sub-policy for certificate verification. Defaults = Chrome 140
 * (BoringSSL pin 0a0009998fa180695f3e2071805dc03c9a5f3124 / Chromium
 * 140.0.7339.207). The DEFAULT mode resolves to this object with every field
 * at its Chrome value; in explicit `"chrome"` mode the whole object must be
 * absent — chrome pins every field; use `"custom"` to override.
 */
export interface CertificatePolicy {
    /**
     * Trust anchors (raw DER root certificates) for `"custom"` mode. Required
     * there; setting this together with the top-level `trustAnchors` field is
     * a typed error.
     */
    readonly trustAnchors?: readonly Uint8Array[];
    /** CUSTOM ONLY. Verify the leaf against `serverName`. Default true. */
    readonly verifyHostname?: boolean;
    /**
     * LENIENCY. Fall back to the subject CommonName when no SAN dNSName
     * matched (the pre-Chrome-parity matcher's behaviour). Default false —
     * Chromium 140 has no CommonName fallback (x509_certificate.cc:438-441).
     */
    readonly allowCommonNameFallback?: boolean;
    /** LENIENCY. Tolerate notBefore/notAfter skew by this many seconds. Default 0. */
    readonly validityToleranceSeconds?: number;
    /** LENIENCY. Accept a path ending at a self-signed non-anchor. Default false. */
    readonly allowUntrustedRoot?: boolean;
    /** LENIENCY. Accept a self-signed leaf. Default false. */
    readonly allowSelfSigned?: boolean;
    /** LENIENCY. Accept SHA-1 certificate signatures. Default false (Chrome rejects). */
    readonly allowSha1Signatures?: boolean;
    /**
     * Minimum RSA modulus in bits. Default 1024 (Chrome's
     * kMinRsaModulusLengthBits). Raise freely; lowering below 1024 is a
     * typed error.
     */
    readonly minimumRsaKeyBits?: number;
    /** CUSTOM ONLY. Enforce RFC 5280 nameConstraints. Default true. */
    readonly enforceNameConstraints?: boolean;
    /** CUSTOM ONLY. Enforce the serverAuth/anyEKU rule. Default true. */
    readonly enforceServerAuthEku?: boolean;
    /** CUSTOM ONLY. Reject unrecognized critical extensions. Default true. */
    readonly enforceCriticalExtensions?: boolean;
    /**
     * STRICTNESS. Setting this to true is a typed error: enforcing a valid
     * SCT list needs Certificate-Transparency verification infrastructure
     * (log parsing, inclusion proofs) this package does not have — the
     * certificate entry's extension bytes are not even parsed today. The
     * default (false) matches this package's actual behaviour.
     */
    readonly requireSct?: boolean;
    /** Max intermediates in a built path. Default 8 (stricter than Chrome). */
    readonly maxIntermediates?: number;
}

/** Public options for {@link connectTls}. */
export interface TlsOptions {
    /** The underlying byte-stream transport (already connected or connecting). */
    readonly transport: Transport;
    /** SNI server name. Defaults to host if omitted. */
    readonly serverName: string;
    /** ClientHello configuration (placeholder until @browsercore/profiles is built). */
    readonly profile: ClientHelloConfig;
    /** ALPN protocols to offer. Overrides profile.alpnProtocols if provided. */
    readonly alpnProtocols?: readonly string[];
    /** Connect + handshake timeout in milliseconds. Default 10_000. */
    readonly handshakeTimeoutMs?: number;
    /**
     * Trust anchors (raw DER) — the store verification runs against. In the
     * default and `"chrome"` modes these anchors ARE the store (required
     * there: with no anchors anywhere the connection fails with a typed
     * `TlsOptionsError` before any I/O); in `"custom"` mode they are the
     * fallback when `certificatePolicy.trustAnchors` is not set. Setting
     * these AND `certificatePolicy.trustAnchors` is a typed error. This
     * package never resolves a platform root store itself — the caller
     * supplies whatever store its runtime offers.
     */
    readonly trustAnchors?: readonly Uint8Array[];
    /**
     * The certificate-authentication big switch. The DEFAULT (absent) is
     * Chrome-style verification — exactly the `"chrome"` policy over
     * {@link trustAnchors}, which are required there. Explicit
     * `"chrome"`/`"custom"` require anchors; conflicting options are rejected
     * with a typed error before any I/O.
     */
    readonly certificateVerification?: CertificateVerificationMode;
    /**
     * Sub-policy for `"chrome"`/`"custom"` modes. Rejected in `"chrome"`
     * mode when non-empty (chrome pins every field); rejected in `"none"`
     * mode and when `certificateVerification` is absent.
     */
    readonly certificatePolicy?: CertificatePolicy;
    /**
     * Time source — the canonical `Clock` from `@browsercore/contracts`.
     * Defaults to {@link systemClock}. Inject a deterministic implementation
     * in tests so timeouts and cert-validity checks are reproducible.
     */
    readonly clock?: Clock;
    /**
     * Cryptographic provider. REQUIRED — pure dependency injection, no fallback.
     * Inject the @browsercore/crypto singleton (NodeCryptoProvider) for production,
     * or a custom/fake provider for testing or to swap the backend (WebCrypto, HSM).
     */
    readonly crypto: CryptoProvider;
    /**
     * Compression provider. OPTIONAL — required only to HONOR a profile that
     * advertises compress_certificate (ext 27, RFC 8879): servers that accept it
     * answer with a CompressedCertificate (type 25) that must be decompressed
     * before chain validation. When omitted, ext 27 is stripped from the
     * ClientHello so the server never compresses.
     */
    readonly compression?: CompressionProvider;
    /**
     * Event provider backend. REQUIRED — pure dependency injection, no fallback.
     * Decouples the connection from node:events so the backend is swappable
     * (Node EventEmitter, EventTarget, mock). The connection delegates its
     * lifecycle events ("close", "error") to this provider.
     *
     * Inject the runtime EventProvider via the composition root (browsersmith).
     */
    readonly events: EventProvider;
    /**
     * Optional debug trace callback. When provided, the handshake driver and
     * record layer emit a line before/after each I/O and crypto step
     * (transport.read, AEAD encrypt/decrypt, key derivation, each handshake
     * message type). This is the primary diagnostic tool for pinpointing
     * handshake stalls — pass `console.error` or a custom logger to capture it.
     */
    readonly onDebug?: (msg: string) => void;
    /**
     * A caller-supplied resumption ticket (THE canonical contracts record) to
     * offer as the single PSK identity in the ClientHello (RFC 8446 §4.2.11).
     * The caller owns ticket acquisition and lifetime — a NewSessionTicket from
     * an earlier connection, surfaced via `TlsConnection.getResumptionTicket`,
     * is the intended source. The offer is made only while the ticket's cipher
     * suite is among the offered suites; when the ServerHello declines (no
     * `pre_shared_key`), the full handshake proceeds unchanged. Omit for the
     * default: a ClientHello byte-identical to a non-resuming client. The
     * outcome is exposed as {@link TlsConnection.sessionReused}.
     */
    readonly resumptionTicket?: TlsResumptionTicket;
}

/**
 * An asymmetric key pair. Bytes are algorithm-specific; this package never
 * generates them — it asks @browsercore/crypto.
 *
 * Post-quantum hybrid groups (`X25519MLKEM768`, `X25519Kyber768`) carry an
 * X25519 key under the hood (the crypto backend has no PQ support), tagged with
 * the hybrid name so the key_share extension emits the correct group ID for
 * fingerprint compatibility.
 */
export interface KeyPair {
    readonly algorithm: "x25519" | "secp256r1" | "secp384r1" | "X25519MLKEM768" | "X25519Kyber768";
    /** Private key bytes (opaque to this package). */
    readonly privateKey: Uint8Array;
    /** Public key bytes, as would appear in a KeyShareEntry. */
    readonly publicKey: Uint8Array;
}

/** Traffic secrets derived by the TLS 1.3 key schedule for one direction. */
export interface TrafficSecrets {
    /** AEAD key for this direction. */
    readonly key: Uint8Array;
    /** AEAD IV (often called "write_iv") for this direction. */
    readonly iv: Uint8Array;
}

/** Full set of traffic secrets for both directions after the handshake. */
export interface ApplicationTrafficSecrets {
    readonly client: TrafficSecrets;
    readonly server: TrafficSecrets;
}

/** Application-data payload, decrypted and ready for the higher layer. */
export interface ApplicationData {
    readonly payload: Uint8Array;
}

/**
 * A parsed NewSessionTicket plus the derived resumption PSK — THE canonical
 * contracts record (`TlsResumptionTicket`) under its historical local name:
 * `getResumptionTicket` hands exactly that shape to higher layers offering
 * PSK-based session resumption, so a ticket read here is directly usable as
 * `TlsOptions.resumptionTicket` on a later connection, server lifetime hint
 * included. `session/session-cache.ts` re-exports it for import-site
 * compatibility (code-standards §22: one cross-package definition, aliased
 * rename-free).
 */
export type ResumptionTicket = TlsResumptionTicket;

/**
 * One offered PSK identity in wire-ready form — the value `buildClientHello`
 * consumes to append the `pre_shared_key` extension (RFC 8446 §4.2.11) as the
 * LAST ClientHello extension, after the trailing GREASE. Produced from a
 * stored ticket by `buildPskIdentity` (`session/psk-offer.ts`); the extension
 * body is laid out by `session/psk-extension.ts`.
 */
export interface PskIdentity {
    /** The opaque ticket bytes, echoed verbatim as the server's lookup key. */
    readonly ticket: Uint8Array;
    /**
     * Obfuscated ticket age placed in the identity —
     * `age_ms + ticketAgeAdd mod 2^32` (RFC 8446 §4.2.11;
     * bssl:extensions.cc `obfuscated_ticket_age = ticket_age +
     * ticket_age_add`). Hides the ticket's true age from observers.
     */
    readonly obfuscatedTicketAge: number;
    /** The resumption PSK (secret) — feeds the binder, never the wire. */
    readonly psk: Uint8Array;
    /**
     * The hash of the TICKET's cipher suite. The binder placeholder length
     * and the binder computation follow it — NOT the hash of an offered
     * suite (bssl:extensions.cc `binder_len =
     * EVP_MD_size(ssl_session_get_digest(ssl->session.get()))`).
     */
    readonly hash: HashId;
}

/**
 * The public interface for an established TLS connection.
 *
 * Extends {@link EventProvider} so the connection is observable through the
 * same injected backend it composes — no inheritance from node:events.
 */
export interface TlsConnection extends EventProvider {
    /** Opaque session identifier for logging / correlation. */
    readonly id: TlsSessionId;
    /** Current lifecycle state. */
    readonly state: TlsState;
    /** Negotiated protocol version (available once open). */
    readonly protocolVersion: ProtocolVersion;
    /** Negotiated cipher suite (available once open). */
    readonly cipherSuite: CipherSuite;
    /** ALPN protocol the server selected, if any. */
    readonly alpnProtocol?: string;
    /**
     * Whether the server accepted this connection's PSK offer — the present-fact
     * resumption outcome (RFC 8446 §2.2). False after every full handshake,
     * including when a `resumptionTicket` was offered and declined. The
     * negotiated suite of the resumed session is {@link cipherSuite}, as on any
     * connection.
     *
     * Optional on the INTERFACE so external implementations stay source-
     * compatible (additive member): `connectTls` ALWAYS sets it on every
     * connection it returns, so consumers reading a `connectTls` result can
     * rely on the value being present; an implementation of this interface
     * from another source may omit it, and consumers must treat an absent
     * value as "not resumed".
     */
    readonly sessionReused?: boolean;
    /**
     * The validated peer (server) certificate, once the Certificate message
     * has been consumed. Undefined during the handshake and on connections
     * negotiated without certificate validation (e.g. PSK resumption).
     */
    readonly peerCertificate?: Certificate;

    /**
     * Read the next decrypted application-data record. Resolves with the payload,
     * or rejects if the connection closes before a complete record arrives.
     */
    read(): Promise<ApplicationData>;

    /**
     * Encrypt and write application data. Resolves when the record has been
     * handed to the transport. Rejects if the connection is not open.
     */
    write(data: Uint8Array): Promise<void>;

    /**
     * Send close_notify and close the underlying transport. Resolves once the
     * connection reaches the `closed` terminal state. Idempotent.
     */
    close(): Promise<void>;

    /**
     * Send a TLS alert (RFC 8446 §6) to the peer. Best-effort: the record is
     * encrypted once traffic keys exist, plain during the early handshake.
     */
    sendAlert(level: AlertLevel, description: number): Promise<void>;

    /**
     * Retrieve a cached resumption ticket for the given server name, or
     * undefined if none is stored. Higher layers use this to offer PSK-based
     * session resumption on subsequent connections.
     */
    getResumptionTicket(serverName: string): ResumptionTicket | undefined;

    /** Subscribe to lifecycle events (close / error) for observability. */
    on(event: "close" | "error", listener: (arg: CloseReason | TlsError) => void): this;
}
