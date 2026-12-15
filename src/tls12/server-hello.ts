/**
 * TLS 1.2 ServerHello parsing and policy ().
 *
 * Applies BoringSSL's client-side TLS 1.2 ServerHello rules, in its order:
 * the shared grammar (ssl_parse_server_hello), the version selection
 * (parse_server_version), then the TLS 1.2 policy gates of
 * `do_read_server_hello` — downgrade sentinel, cipher suite, session-id echo,
 * compression, and the extension scan (`ssl_scan_serverhello_tlsext` with the
 * per-extension parse_serverhello handlers of ssl/extensions.cc). The rule
 * set is verbatim in structure, with the SSL_R_* → SSL_AD_* disposition of each
 * branch cited at the check that mirrors it, so every rejection maps to the
 * same alert Chrome would send.
 *
 * THE VERSION SEAM: a ServerHello is a TLS 1.3 ServerHello exactly when the
 * negotiated version is 0x0304 — the legacy_version field when it is not
 * 0x0303, else the supported_versions extension (parse_server_version,
 * ssl/handshake_client.cc:251-284). That is also BoringSSL's seam:
 * `do_read_server_hello` branches to `hs->state = state_tls13` on
 * `ssl_protocol_version(ssl) >= TLS1_3_VERSION` (ssl/handshake_client.cc:648)
 * BEFORE any of the TLS 1.2 policy gates, and the TLS 1.3 state machine then
 * RE-PARSES the same message with its own stricter rules
 * (`parse_server_hello_tls13`, ssl/tls13_client.cc:379). This module mirrors
 * that shape: `{ kind: "tls13-candidate" }` hands the raw body back to the
 * existing TLS 1.3 parser (src/handshake/server-hello.ts, which owns the
 * RFC 8446 §4.1.3 legacy_version 0x0303 rule of parse_server_hello_tls13
 * (ssl/tls13_client.cc:121-131 — a violation is decode_error THERE, before any
 * of that parser's other gates), the supported_versions requirement, the TLS
 * 1.3 cipher table and the TLS 1.3 downgrade-sentinel check) rather than
 * duplicating any of that policy here.
 *
 * Pure and synchronous: bytes in, typed result or typed error out. No wall
 * clock, no network, no node:* imports.
 */

import { TLS12_SUPPORTED_CIPHER_SUITES, type Tls12SupportedCipherSuite } from "./suites.js";
import { bodyReader } from "./messages.js";
import {
    Tls12IllegalParameterError,
    Tls12ProtocolVersionError,
    Tls12ServerHelloDecodeError,
    Tls12UnsupportedExtensionError,
    TlsHandshakeError,
} from "../errors.js";

// ---------------------------------------------------------------------------
// Wire constants.
// ---------------------------------------------------------------------------

/** TLS 1.2's wire version — the legacy_version field of a TLS 1.2 ServerHello. */
const TLS12_VERSION_WIRE = 0x0303;
/** TLS 1.3's wire version, as carried by supported_versions (RFC 8446 §4.2.1). */
const TLS13_VERSION_WIRE = 0x0304;
/** RFC 5246 §6.1: the only CompressionMethod ever assigned (null). */
const COMPRESSION_NULL = 0;
/** RFC 5246 §7.4.1.2 session_id is opaque<0..32>: the wire cap BoringSSL enforces at SSL3_SESSION_ID_SIZE. */
const MAX_SESSION_ID_LENGTH = 32;
/** RFC 4492 §5.1.2 TLSEXT_ECPOINTFORMAT_uncompressed — the format every implementation MUST support. */
const EC_POINT_FORMAT_UNCOMPRESSED = 0;

/**
 * Downgrade sentinels for the last 8 bytes of ServerHello.random (RFC 8446
 * §4.1.3). A TLS 1.3-capable server that negotiates TLS 1.2 sets
 * `DOWNGRD\x01`; one that negotiates TLS 1.1 or below sets `DOWNGRD\x00`;
 * JDK 11.0.1 (whose signal was broken) uses a non-standard marker instead.
 * Verified at the pinned revision against the SENDER side:
 * ssl/handshake_server.cc:919-935 writes kTLS13DowngradeRandom
 * (`44 4F 57 4E 47 52 44 01`, ssl/tls13_both.cc:49-50) when negotiating TLS
 * 1.2, kTLS12DowngradeRandom (`44 4F 57 4E 47 52 44 00`) when negotiating TLS
 * 1.1 or below, and kJDK11DowngradeRandom (`ed bf b4 a8 c2 47 10 ff`) for the
 * JDK 11 workaround. (The BoringSSL constant NAMES are the inverse of the
 * negotiated version — kTLS13DowngradeRandom is the TLS 1.2 sentinel — so the
 * names below follow the RFC/semantics, not BoringSSL's.)
 */
const DOWNGRADE_SENTINEL_TLS12 = new Uint8Array([0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01]);
const DOWNGRADE_SENTINEL_TLS11 = new Uint8Array([0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x00]);
const DOWNGRADE_SENTINEL_JDK11 = new Uint8Array([0xed, 0xbf, 0xb4, 0xa8, 0xc2, 0x47, 0x10, 0xff]);

/** Extension types this client SENDS and a TLS 1.2 server may legitimately echo. */
const TLS12_SERVERHELLO_EXTENSION_TYPES = {
    STATUS_REQUEST: 5,
    SUPPORTED_GROUPS: 10,
    EC_POINT_FORMATS: 11,
    APPLICATION_LAYER_PROTOCOL_NEGOTIATION: 16,
    SIGNED_CERTIFICATE_TIMESTAMP: 18,
    EXTENDED_MASTER_SECRET: 23,
    SESSION_TICKET: 35,
    RENEGOTIATION_INFO: 65281,
    SERVER_NAME: 0,
} as const;

/**
 * compress_certificate (RFC 8879) — this client SENDS the extension, so a
 * non-conformant server CAN echo it, but a server must never do so: BoringSSL's
 * handler (cert_compression_parse_serverhello, ssl/extensions.cc:3002-3011)
 * rejects every echo by returning false WITHOUT setting *out_alert, which makes
 * the scanner's per-handler default alert apply (ssl_scan_serverhello_tlsext:
 * `uint8_t alert = SSL_AD_DECODE_ERROR;`) — decode_error, NOT
 * unsupported_extension like the whitelist default arm.
 */
const COMPRESS_CERTIFICATE_EXTENSION_TYPE = 27;

// ---------------------------------------------------------------------------
// Result and input types.
// ---------------------------------------------------------------------------

/**
 * What this client offered in its ClientHello, as far as the TLS 1.2
 * ServerHello policy needs to know. Mirrors BoringSSL's inputs:
 * `SSL_get_ciphers(ssl)` (the offered cipher list) for the cipher check and
 * `hs->config->alpn_client_proto_list` for the ALPN check.
 */
export interface Tls12ServerHelloOffered {
    /**
     * The TLS 1.2 cipher suites this client advertised. BoringSSL rejects a
     * ServerHello cipher outside the client's configured list
     * (ssl/handshake_client.cc:709 `sk_SSL_CIPHER_find(SSL_get_ciphers(ssl),
     * nullptr, cipher)`); this client's TLS 1.2 offer is the twelve supported
     * suites (a subset — e.g. a profile offering only the two ECDHE_RSA CBC
     * suites — narrows the acceptance set accordingly).
     */
    readonly cipherSuites: readonly Tls12SupportedCipherSuite[];
    /** The ALPN protocol names this client advertised (RFC 7301 §3.2). */
    readonly alpnProtocols: readonly string[];
    /**
     * The legacy_session_id this client sent. BoringSSL rejects a server that
     * echoes it when no session was offered — "any server resuming it is in
     * error" (ssl/handshake_client.cc:717-730, SSL_R_SERVER_ECHOED_INVALID_SESSION_ID,
     * https://crbug.com/796910). This programme subset never offers a session,
     * so an exact echo of a NON-EMPTY client id is always rejected; the flag
     * keeps the rule explicit for the resumption subset that will follow.
     */
    readonly clientHelloSessionId?: Uint8Array;
    /** Whether a resumable session was offered (always false in this subset). */
    readonly sessionOffered?: boolean;
}

/**
 * The outcome of the TLS 1.2 ServerHello policy: either an accepted TLS 1.2
 * negotiation, or a hand-over of the message body to the TLS 1.3 parser.
 * A discriminated union so a caller cannot consume TLS 1.2 fields from a
 * message the policy routed elsewhere.
 */
export type Tls12ServerHello =
    | Tls12ServerHelloAccepted
    | Tls12ServerHelloTls13Candidate;

/** An accepted TLS 1.2 ServerHello: every fact later handshake steps need. */
export interface Tls12ServerHelloAccepted {
    readonly kind: "tls12";
    /** The legacy_version field — always 0x0303 for an accepted TLS 1.2 ServerHello. */
    readonly legacyVersionWire: number;
    /** ServerHello.random (32 bytes) — feeds the TLS 1.2 master secret and the downgrade-sentinel rule. */
    readonly random: Uint8Array;
    /** The echoed session_id (RFC 5246 §7.4.1.2, ≤ 32 bytes) — kept for the resumption subset. */
    readonly sessionId: Uint8Array;
    /** The negotiated suite, guaranteed one of the twelve supported TLS 1.2 suites. */
    readonly cipherSuite: Tls12SupportedCipherSuite;
    /** Always 0: a non-zero compression method is rejected (RFC 5246 §7.4.1.3, BoringSSL do_read_server_hello). */
    readonly compressionMethod: 0;
    /**
     * Whether the server echoed the extended_master_secret extension
     * (RFC 7627 §3). Drives the master-secret derivation flavour
     * (Tls12MasterSecretInput). BoringSSL keeps the same flag
     * (`hs->extended_master_secret`, ssl/extensions.cc ext_ems_parse_serverhello).
     */
    readonly extendedMasterSecret: boolean;
    /**
     * Whether the server sent the renegotiation_info extension with an empty
     * payload — RFC 5746 §3.4/§3.6 secure-renegotiation signalling on the
     * initial handshake (BoringSSL `ssl->s3->send_connection_binding`,
     * ssl/extensions.cc ext_ri_parse_serverhello:776). A server that OMITS the
     * extension is accepted with this flag false — BoringSSL tolerates exactly
     * that for servers without RI support (ext_ri_parse_serverhello:724-733).
     */
    readonly secureRenegotiation: boolean;
    /**
     * Whether the server sent an empty session_ticket extension — RFC 5077
     * §3.1: the NewSessionTicket message will follow (BoringSSL
     * `hs->ticket_expected`, ext_ticket_parse_serverhello:968).
     */
    readonly sessionTicket: boolean;
    /**
     * Whether the server sent an empty status_request extension — RFC 6961
     * §2.3.1: a CertificateStatus message will follow (BoringSSL
     * `hs->certificate_status_expected`, ext_ocsp_parse_serverhello:1080).
     */
    readonly ocspExpected: boolean;
    /**
     * The SignedCertificateTimestampList the server echoed (RFC 6962 §3.3.1),
     * shallow-validated like BoringSSL's ssl_is_sct_list_valid
     * (ssl/extensions.cc:4744-4763) and kept verbatim; `undefined` when the
     * extension was absent.
     */
    readonly signedCertTimestamps: Uint8Array | undefined;
    /**
     * The negotiated ALPN protocol — the single ProtocolName the server
     * selected (RFC 7301 §3.2), guaranteed to be one of
     * {@link Tls12ServerHelloOffered.alpnProtocols}; `undefined` when the
     * extension was absent. BoringSSL keeps the same bytes
     * (`ssl->s3->alpn_selected`, ext_alpn_parse_serverhello:1415).
     */
    readonly alpn: string | undefined;
}

/** A ServerHello the policy routed to the TLS 1.3 path (negotiated 0x0304). */
export interface Tls12ServerHelloTls13Candidate {
    readonly kind: "tls13-candidate";
    /**
     * The raw ServerHello message BODY (without the 4-byte handshake header) —
     * exactly the input the existing TLS 1.3 parser
     * (`parseServerHello` in src/handshake/server-hello.ts) takes. The TLS 1.3
     * machine re-parses and re-validates, as BoringSSL does at the same seam
     * (ssl/handshake_client.cc:648-657 → ssl/tls13_client.cc:379).
     */
    readonly body: Uint8Array;
}

// ---------------------------------------------------------------------------
// Parser entry point.
// ---------------------------------------------------------------------------

/**
 * The ServerHello wire reader: identical to the shared TLS 1.2 body reader
 * except that every truncation/trailing-bytes failure is the DEDICATED
 * decode-error class — BoringSSL's ServerHello grammar reader answers every
 * truncated CBS read with SSL_R_DECODE_ERROR + SSL_AD_DECODE_ERROR
 * (ssl/handshake_client.cc ssl_parse_server_hello:547-566), and the
 * error-to-alert mapping routes that class by type.
 */
function decodeReader(body: Uint8Array): ReturnType<typeof bodyReader> {
    return bodyReader("server_hello", body, (message) => new Tls12ServerHelloDecodeError(message));
}

/**
 * Parse a TLS 1.2 ServerHello body (without the 4-byte handshake header) and
 * apply the BoringSSL client policy. Returns the typed outcome — see
 * {@link Tls12ServerHello}. Throws the typed server_hello-phase errors:
 *
 * - {@link Tls12ServerHelloDecodeError} → decode_error: grammar and
 *   extension-structure violations (ssl/handshake_client.cc
 *   `ssl_parse_server_hello`; ssl/extensions.cc
 *   `ssl_scan_serverhello_tlsext` / `tls1_check_duplicate_extensions`).
 * - {@link Tls12ProtocolVersionError} → protocol_version: a negotiated
 *   version outside what this client supports (ssl_supports_version failure,
 *   SSL_R_UNSUPPORTED_PROTOCOL).
 * - {@link Tls12IllegalParameterError} → illegal_parameter: downgrade
 *   sentinel, unoffered cipher suite, non-null compression, session-id echo
 *   without a session, non-advertised ALPN protocol, ec_point_formats without
 *   the uncompressed format, duplicated supported_versions.
 * - {@link Tls12UnsupportedExtensionError} → unsupported_extension: any
 *   extension type outside the TLS 1.2 echo whitelist (unknown, unsolicited
 *   or TLS 1.3-only).
 * - a bare {@link TlsHandshakeError} → handshake_failure: a NON-EMPTY
 *   renegotiation_info payload on the initial handshake
 *   (SSL_R_RENEGOTIATION_MISMATCH, ext_ri_parse_serverhello:756-774).
 *
 * `onVersionSelected` fires once the version seam has accepted a supported
 * version, before any TLS 1.2 policy gate can throw — the caller records it to
 * pick the plaintext alert record version (see the version-selection note
 * below).
 */
export function parseTls12ServerHello(
    body: Uint8Array,
    offered: Tls12ServerHelloOffered,
    onVersionSelected?: () => void,
): Tls12ServerHello {
    const reader = decodeReader(body);

    // Grammar: legacy_version(2) random(32) session_id(1+N≤32) cipher(2)
    // compression(1) extensions(2+...). Every truncation fails through the
    // bodyReader with decode_error semantics (ssl_parse_server_hello,
    // ssl/handshake_client.cc:547-556).
    const legacyVersionWire = reader.readU16();
    const random = reader.take(32, "ServerHello.random");
    const sessionIdLength = reader.readByte();
    if (sessionIdLength > MAX_SESSION_ID_LENGTH) {
        // RFC 5246 §7.4.1.2 bounds session_id at 32 bytes; BoringSSL enforces
        // the same cap in the grammar read (ssl_parse_server_hello:549-550,
        // CBS_len(&out->session_id) > SSL3_SESSION_ID_SIZE → SSL_AD_DECODE_ERROR).
        throw new Tls12ServerHelloDecodeError(
            `ServerHello session_id length ${sessionIdLength} exceeds the RFC 5246 §7.4.1.2 maximum of ${MAX_SESSION_ID_LENGTH}`,
        );
    }
    const sessionId = reader.take(sessionIdLength, "ServerHello.session_id");
    const cipherSuiteWire = reader.readU16();
    const compressionMethod = reader.readByte();
    const extensionsBlock = takeExtensionsBlock(reader);

    // Version selection (parse_server_version, ssl/handshake_client.cc:251-284):
    // a legacy_version other than 0x0303 IS the negotiated version (with the
    // extension unexamined); otherwise supported_versions decides, and its
    // absence means TLS 1.2.
    let negotiatedVersionWire = legacyVersionWire;
    let supportedVersionsPresent = false;
    if (legacyVersionWire === TLS12_VERSION_WIRE) {
        for (const extension of parseExtensionHeaders(extensionsBlock)) {
            if (extension.type === TLS13_SUPPORTED_VERSIONS) {
                // A duplicate supported_versions reaching this scan answers
                // SSL_R_DUPLICATE_EXTENSION + SSL_AD_ILLEGAL_PARAMETER
                // (ssl/handshake.cc ssl_parse_extensions:215-219).
                if (supportedVersionsPresent) {
                    throw new Tls12IllegalParameterError(
                        `ServerHello carries a duplicate supported_versions extension (BoringSSL SSL_R_DUPLICATE_EXTENSION)`,
                    );
                }
                supportedVersionsPresent = true;
                negotiatedVersionWire = parseSupportedVersionsData(extension);
            }
        }
    }

    // The negotiated version must be one this client supports
    // (ssl_supports_version, ssl/ssl_versions.cc:286-297; failure answers
    // SSL_R_UNSUPPORTED_PROTOCOL + SSL_AD_PROTOCOL_VERSION,
    // ssl/handshake_client.cc:596-600). This client speaks exactly TLS 1.2 and
    // TLS 1.3: anything else — 0x0302/0x0301/0x0300 (below the TLS 1.2 floor)
    // or a value no wire version at all — is protocol_version.
    if (negotiatedVersionWire !== TLS13_VERSION_WIRE && negotiatedVersionWire !== TLS12_VERSION_WIRE) {
        throw new Tls12ProtocolVersionError(
            negotiatedVersionWire,
            `ServerHello negotiated version 0x${negotiatedVersionWire.toString(16).padStart(4, "0")} — this client supports only TLS 1.2 and TLS 1.3 (BoringSSL SSL_R_UNSUPPORTED_PROTOCOL)`,
        );
    }
    // BoringSSL assigns `ssl->s3->version` here (ssl/handshake_client.cc:608),
    // after `ssl_supports_version` and BEFORE the TLS 1.2 policy gates below
    // (downgrade sentinel, cipher suite, session-id echo, compression,
    // extensions). The plaintext alert record version reads that assignment —
    // `tls_record_version` (ssl/tls_record.cc:78-88) returns TLS 1.0 (0x0301)
    // while it is unset — so a rejection at the version seam itself (truncated
    // ServerHello, malformed or unsupported version) writes 0x0301, while a
    // rejection after it (an unoffered TLS 1.2 cipher suite, a TLS 1.3
    // ServerHello policy violation) writes 0x0303. Signal the assignment.
    onVersionSelected?.();
    if (negotiatedVersionWire === TLS13_VERSION_WIRE) {
        // BoringSSL's seam: do_read_server_hello branches to state_tls13
        // BEFORE the TLS 1.2 policy gates (ssl/handshake_client.cc:648-657);
        // the TLS 1.3 machine re-parses with its own rules
        // (ssl/tls13_client.cc:379). Hand the raw body over the same way.
        return { kind: "tls13-candidate", body };
    }

    // ---- TLS 1.2 policy gates, in do_read_server_hello's order. ----

    // Downgrade sentinel (ssl/handshake_client.cc:681-698): on the initial
    // handshake a client whose max version is TLS 1.3 — always true here —
    // aborts with SSL_R_TLS13_DOWNGRADE + SSL_AD_ILLEGAL_PARAMETER when
    // ServerHello.random ends in any sentinel. A sentinel means the server
    // COULD have spoken TLS 1.3 but chose not to: either buggy or hostile.
    checkDowngradeSentinel(random);

    // Cipher suite (ssl/handshake_client.cc:700-713): must be a known suite,
    // usable in the negotiated version, and IN THE CLIENT'S OFFERED LIST
    // (`sk_SSL_CIPHER_find(SSL_get_ciphers(ssl), ...)`); every failure is
    // SSL_R_WRONG_CIPHER_RETURNED + SSL_AD_ILLEGAL_PARAMETER. For this client
    // the "known and usable in TLS 1.2" conjunct is the twelve-suite table; the
    // "offered" conjunct is the caller's list.
    const cipherSuite = resolveCipherSuite(cipherSuiteWire, offered.cipherSuites);

    // Session-id echo (ssl/handshake_client.cc:717-730): a server that echoes
    // the client's session id signals RESUMPTION; with no session offered
    // that echo is invalid (SSL_R_SERVER_ECHOED_INVALID_SESSION_ID +
    // SSL_AD_ILLEGAL_PARAMETER, https://crbug.com/796910).
    assertSessionIdEchoValid(sessionId, offered);

    // Compression (ssl/handshake_client.cc:782-787): only the null method
    // exists (RFC 5246 §7.4.1.3); any other value answers
    // SSL_R_UNSUPPORTED_COMPRESSION_ALGORITHM + SSL_AD_ILLEGAL_PARAMETER.
    if (compressionMethod !== COMPRESSION_NULL) {
        throw new Tls12IllegalParameterError(
            `ServerHello compression_method ${compressionMethod} is not the null method (RFC 5246 §7.4.1.3; BoringSSL SSL_R_UNSUPPORTED_COMPRESSION_ALGORITHM)`,
        );
    }

    // Extension scan (ssl_scan_serverhello_tlsext, ssl/extensions.cc:4119-4187):
    // duplicates → decode_error; unknown/unsolicited → unsupported_extension;
    // per-type body rules per the parse_serverhello handlers.
    const extensionState = applyExtensionPolicy(extensionsBlock, offered);

    return {
        kind: "tls12",
        legacyVersionWire,
        random,
        sessionId,
        cipherSuite,
        compressionMethod: COMPRESSION_NULL,
        extendedMasterSecret: extensionState.extendedMasterSecret,
        secureRenegotiation: extensionState.secureRenegotiation,
        sessionTicket: extensionState.sessionTicket,
        ocspExpected: extensionState.ocspExpected,
        signedCertTimestamps: extensionState.signedCertTimestamps,
        alpn: extensionState.alpn,
    };
}

// ---------------------------------------------------------------------------
// Version-selection helpers.
// ---------------------------------------------------------------------------

/** The supported_versions extension type (RFC 8446 §4.2.1) as a wire value. */
const TLS13_SUPPORTED_VERSIONS = 43;

/**
 * Consume the optional extensions block (RFC 5246 §7.4.1.2: "extension:"
 * vectors may be omitted entirely; ssl_parse_server_hello:557-566 accepts an
 * absent block and rejects trailing bytes).
 */
function takeExtensionsBlock(reader: ReturnType<typeof bodyReader>): Uint8Array {
    if (reader.remaining() === 0) {
        return new Uint8Array(0);
    }
    const blockLength = reader.readU16();
    const block = reader.take(blockLength, "ServerHello extensions block");
    reader.expectEnd("trailing bytes after the ServerHello extensions block");
    return block;
}

/** One parsed extension header: type plus the raw body slice. */
interface ServerHelloExtension {
    readonly type: number;
    readonly data: Uint8Array;
}

/**
 * Walk the extensions block into header records (type(2) || data_length(2) ||
 * data). Structural failures — a truncated header, a body crossing the block
 * end — are decode_error, as in BoringSSL's scanner
 * (ssl/extensions.cc:4128-4137) and `ssl_parse_extensions`
 * (ssl/handshake.cc:187-195).
 *
 * Deliberately NOT src/extensions/extensions.ts parseExtensions: that parser
 * throws an untyped-phase error on an unknown wire TYPE (its
 * wireToExtensionType vocabulary) and reports no duplicate/unknown policy —
 * this module needs the raw type values to apply the unsupported_extension
 * policy itself.
 */
function parseExtensionHeaders(block: Uint8Array): readonly ServerHelloExtension[] {
    const reader = decodeReader(block);
    const extensions: ServerHelloExtension[] = [];
    while (reader.remaining() > 0) {
        const type = reader.readU16();
        const dataLength = reader.readU16();
        const data = reader.take(dataLength, `extension 0x${type.toString(16).padStart(4, "0")} data`);
        extensions.push({ type, data });
    }
    return extensions;
}

/**
 * Validate a supported_versions extension body (RFC 8446 §4.2.1: in
 * ServerHello "the extension data is a uint16") and return the selected
 * version. BoringSSL requires exactly two bytes
 * (parse_server_version:277-281, SSL_AD_DECODE_ERROR otherwise).
 */
function parseSupportedVersionsData(extension: ServerHelloExtension): number {
    if (extension.data.length !== 2) {
        throw new Tls12ServerHelloDecodeError(
            `supported_versions extension body must be exactly 2 bytes, got ${extension.data.length} (BoringSSL parse_server_version)`,
        );
    }
    const hi = extension.data[0];
    const lo = extension.data[1];
    /* v8 ignore next 3 -- unreachable: the length check above guarantees both
       indices exist; noUncheckedIndexedAccess cannot prove it. */
    if (hi === undefined || lo === undefined) {
        throw new Tls12ServerHelloDecodeError("supported_versions extension body truncated");
    }
    return (hi << 8) | lo;
}

// ---------------------------------------------------------------------------
// TLS 1.2 policy gates.
// ---------------------------------------------------------------------------

/**
 * Downgrade-sentinel check (ssl/handshake_client.cc:681-698). See the
 * constant docs for the sender-side values.
 */
function checkDowngradeSentinel(random: Uint8Array): void {
    const tail = random.subarray(random.length - 8);
    if (
        equalBytes(tail, DOWNGRADE_SENTINEL_TLS12)
        || equalBytes(tail, DOWNGRADE_SENTINEL_TLS11)
        || equalBytes(tail, DOWNGRADE_SENTINEL_JDK11)
    ) {
        throw new Tls12IllegalParameterError(
            "ServerHello.random ends in a TLS 1.3 downgrade sentinel — the server could have negotiated TLS 1.3 but selected TLS 1.2 (RFC 8446 §4.1.3; BoringSSL SSL_R_TLS13_DOWNGRADE)",
        );
    }
}

/** Byte equality for short compare targets (sentinels, session ids, ALPN names). */
function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
    if (a.length !== b.length) {
        return false;
    }
    return a.every((byte, i) => byte === b[i]);
}

/**
 * Resolve the ServerHello cipher suite to a supported suite name. Both
 * conjuncts — supported by this client (the twelve-suite table) and offered by
 * this client (the caller's advertised list) — must hold; BoringSSL checks
 * the same pair as one gate with SSL_R_WRONG_CIPHER_RETURNED +
 * SSL_AD_ILLEGAL_PARAMETER (ssl/handshake_client.cc:700-713).
 */
function resolveCipherSuite(
    cipherSuiteWire: number,
    offeredCipherSuites: readonly Tls12SupportedCipherSuite[],
): Tls12SupportedCipherSuite {
    const supported = TLS12_SUPPORTED_CIPHER_SUITES.find((suite) => suite.code === cipherSuiteWire);
    if (supported === undefined) {
        throw new Tls12IllegalParameterError(
            `ServerHello cipher suite 0x${cipherSuiteWire.toString(16).padStart(4, "0")} is not one this client supports (BoringSSL SSL_R_WRONG_CIPHER_RETURNED)`,
        );
    }
    if (!offeredCipherSuites.includes(supported.name)) {
        throw new Tls12IllegalParameterError(
            `ServerHello cipher suite ${supported.name} was not offered by this client (BoringSSL SSL_R_WRONG_CIPHER_RETURNED, sk_SSL_CIPHER_find over SSL_get_ciphers)`,
        );
    }
    return supported.name;
}

/**
 * Session-id echo rule (ssl/handshake_client.cc:717-730): an exact echo of a
 * non-empty client session id announces resumption; this programme subset
 * never offers a session, so such an echo is invalid
 * (SSL_R_SERVER_ECHOED_INVALID_SESSION_ID + SSL_AD_ILLEGAL_PARAMETER).
 */
function assertSessionIdEchoValid(sessionId: Uint8Array, offered: Tls12ServerHelloOffered): void {
    const sessionOffered = offered.sessionOffered ?? false;
    const clientHelloSessionId = offered.clientHelloSessionId;
    if (
        !sessionOffered
        && clientHelloSessionId !== undefined
        && clientHelloSessionId.length > 0
        && equalBytes(sessionId, clientHelloSessionId)
    ) {
        throw new Tls12IllegalParameterError(
            `ServerHello echoed the client's session_id although no session was offered (BoringSSL SSL_R_SERVER_ECHOED_INVALID_SESSION_ID, https://crbug.com/796910)`,
        );
    }
}

// ---------------------------------------------------------------------------
// Extension policy.
// ---------------------------------------------------------------------------

/**
 * The facts the extension scan yields — the flags the rest of the TLS 1.2
 * handshake consumes. Mirrors what BoringSSL stores from a TLS 1.2
 * ServerHello: hs->extended_master_secret, ssl->s3->send_connection_binding,
 * hs->ticket_expected, hs->certificate_status_expected, the SCT list and
 * ssl->s3->alpn_selected. The ec_point_formats list is NOT among them:
 * BoringSSL only checks the mandatory uncompressed format and discards the
 * list (ext_ec_point_parse_serverhello:1810-1836 keeps no state), so this
 * client has nothing to keep either.
 */
interface Tls12ExtensionState {
    readonly extendedMasterSecret: boolean;
    readonly secureRenegotiation: boolean;
    readonly sessionTicket: boolean;
    readonly ocspExpected: boolean;
    readonly signedCertTimestamps: Uint8Array | undefined;
    readonly alpn: string | undefined;
}

/**
 * Apply the per-extension policy to the ServerHello's extension block.
 *
 * STRUCTURE — duplicates anywhere in the block are decode_error via
 * tls1_check_duplicate_extensions (ssl/extensions.cc:52-99, answered at
 * ssl_scan_serverhello_tlsext:4121-4125). That check is a PRE-PASS over the
 * whole block BEFORE any per-type handler runs (BoringSSL sorts every
 * extension type and rejects a repeat), so even a duplicate pair whose members
 * would individually answer unsupported_extension is decode_error here. A
 * malformed header/body is decode_error (4133-4137). Duplicate
 * supported_versions never reaches this scan: the version-selection pass
 * (parse_server_version → ssl_parse_extensions) already answered it with
 * SSL_R_DUPLICATE_EXTENSION + illegal_parameter above.
 *
 * TYPE POLICY — every type outside {@link TLS12_SERVERHELLO_EXTENSION_TYPES} is
 * rejected with unsupported_extension. BoringSSL reaches the same alert from
 * three routes that all mean "this extension must not be here": a type it
 * does not know (tls_extension_find miss, 4143-4148), a type it never sent
 * (4153-4159), and its forbid_parse_serverhello handlers for TLS 1.3-only
 * extensions (supported_versions, key_share, psk_key_exchange_modes,
 * signature_algorithms, cookie, certificate_authorities, delegated_credential,
 * pake — ssl/extensions.cc:480-490) plus the TLS 1.2-rejecting handlers that
 * fail with the scanner's unsupported_extension default or set the alert
 * themselves (early_data for a non-resumed session 2154-2158,
 * application_settings "ALPS requires TLS 1.3" 3377-3384,
 * encrypted_client_hello 602-615; pre_shared_key is not in the extension table
 * at all). The one exception is compress_certificate: its handler
 * (cert_compression_parse_serverhello, 3002-3011) returns false WITHOUT
 * setting *out_alert, so the scanner's DECODE_ERROR default applies — it gets
 * a dedicated case below. One whitelist plus that exception encodes the union
 * faithfully.
 */
function applyExtensionPolicy(
    block: Uint8Array,
    offered: Tls12ServerHelloOffered,
): Tls12ExtensionState {
    const extensions = parseExtensionHeaders(block);

    // PRE-PASS (tls1_check_duplicate_extensions, ssl/extensions.cc:52-99,
    // answered at ssl_scan_serverhello_tlsext:4121-4125): ANY duplicate type in
    // the block is decode_error, decided before a single per-type handler runs
    // — including pairs of types that would individually answer
    // unsupported_extension (BoringSSL sorts the whole block's types first, so
    // the duplicate outcome wins over the per-type outcome).
    const seen = new Set<number>();
    for (const extension of extensions) {
        if (seen.has(extension.type)) {
            throw new Tls12ServerHelloDecodeError(
                `ServerHello carries a duplicate extension type 0x${extension.type.toString(16).padStart(4, "0")} (BoringSSL tls1_check_duplicate_extensions)`,
            );
        }
        seen.add(extension.type);
    }

    let extendedMasterSecret = false;
    let secureRenegotiation = false;
    let sessionTicket = false;
    let ocspExpected = false;
    let signedCertTimestamps: Uint8Array | undefined;
    let alpn: string | undefined;

    for (const extension of extensions) {
        switch (extension.type) {
            case TLS12_SERVERHELLO_EXTENSION_TYPES.EXTENDED_MASTER_SECRET:
                // ext_ems_parse_serverhello (ssl/extensions.cc:855-866): the
                // body must be EMPTY (any other content is decode_error), and
                // the echo switches the master-secret derivation to RFC 7627.
                assertEmptyExtensionBody(extension, "extended_master_secret");
                extendedMasterSecret = true;
                break;
            case TLS12_SERVERHELLO_EXTENSION_TYPES.SESSION_TICKET:
                // ext_ticket_parse_serverhello (948-970): empty body only; the
                // echo promises a NewSessionTicket (RFC 5077 §3.1).
                assertEmptyExtensionBody(extension, "session_ticket");
                sessionTicket = true;
                break;
            case TLS12_SERVERHELLO_EXTENSION_TYPES.STATUS_REQUEST:
                // ext_ocsp_parse_serverhello (1058-1082): empty body only; the
                // echo promises a CertificateStatus (RFC 6066 §8).
                assertEmptyExtensionBody(extension, "status_request");
                ocspExpected = true;
                break;
            case TLS12_SERVERHELLO_EXTENSION_TYPES.SERVER_NAME:
                // ext_sni_parse_serverhello (533-538): the server may
                // acknowledge SNI with an empty extension only.
                assertEmptyExtensionBody(extension, "server_name");
                break;
            case TLS12_SERVERHELLO_EXTENSION_TYPES.SUPPORTED_GROUPS:
                // ext_supported_groups_parse_serverhello (2535-2540):
                // tolerated unconditionally — "some BigIP servers send it
                // nonetheless, so do not enforce this".
                break;
            case TLS12_SERVERHELLO_EXTENSION_TYPES.EC_POINT_FORMATS:
                // ext_ec_point_parse_serverhello (1810-1836): an
                // u8-length-prefixed format list with no trailing bytes, and
                // it MUST contain the uncompressed format every
                // implementation supports (RFC 4492 §5.1.2); missing it is
                // illegal_parameter. The list itself is discarded.
                applyEcPointFormatsPolicy(extension);
                break;
            case TLS12_SERVERHELLO_EXTENSION_TYPES.APPLICATION_LAYER_PROTOCOL_NEGOTIATION:
                // ext_alpn_parse_serverhello (1374-1421): EXACTLY ONE
                // non-empty ProtocolName (else decode_error), and it must be
                // one we advertised (else SSL_R_INVALID_ALPN_PROTOCOL +
                // illegal_parameter). The selected name is kept
                // (ssl->s3->alpn_selected).
                alpn = applyAlpnPolicy(extension, offered.alpnProtocols);
                break;
            case TLS12_SERVERHELLO_EXTENSION_TYPES.SIGNED_CERTIFICATE_TIMESTAMP:
                // ext_sct_parse_serverhello (1266-1305): the body must
                // shallow-parse as a SignedCertificateTimestampList
                // (ssl_is_sct_list_valid, 4744-4763) and is kept verbatim.
                signedCertTimestamps = parseSctList(extension);
                break;
            case TLS12_SERVERHELLO_EXTENSION_TYPES.RENEGOTIATION_INFO:
                // ext_ri_parse_serverhello (707-778) on the INITIAL handshake:
                // absent → accepted without secure renegotiation; present →
                // the u8-prefixed payload must be EMPTY (the verify-data
                // concatenation is zero-length before Finished), matching the
                // empty-SCSV echo. A malformed encoding is illegal_parameter
                // (SSL_R_RENEGOTIATION_ENCODING_ERR, 743-748); a non-empty
                // payload is SSL_R_RENEGOTIATION_MISMATCH +
                // handshake_failure (756-774).
                secureRenegotiation = applyRenegotiationInfoPolicy(extension);
                break;
            case COMPRESS_CERTIFICATE_EXTENSION_TYPE:
                // cert_compression_parse_serverhello (ssl/extensions.cc:
                // 3002-3011): "The server may not echo this extension. Any
                // server to client negotiation is advertised in the
                // CertificateRequest message." The handler returns false
                // WITHOUT setting *out_alert, so the scanner's per-handler
                // default alert applies — decode_error (50), NOT the
                // unsupported_extension of the whitelist default arm. This
                // client's ClientHello offers the extension
                // (src/handshake/client-hello.ts), so the echo is reachable.
                throw new Tls12ServerHelloDecodeError(
                    `ServerHello echoed compress_certificate, which a server must never send (RFC 8879; BoringSSL cert_compression_parse_serverhello answers the scanner's decode_error default)`,
                );
            default:
                // Unknown, unsolicited or TLS 1.3-only extension →
                // unsupported_extension (see the function doc).
                throw new Tls12UnsupportedExtensionError(
                    extension.type,
                    `ServerHello extension type 0x${extension.type.toString(16).padStart(4, "0")} is not acceptable in a TLS 1.2 ServerHello (BoringSSL SSL_R_UNEXPECTED_EXTENSION)`,
                );
        }
    }

    return { extendedMasterSecret, secureRenegotiation, sessionTicket, ocspExpected, signedCertTimestamps, alpn };
}

/** Reject a non-empty extension body with decode_error (handler default alert). */
function assertEmptyExtensionBody(extension: ServerHelloExtension, name: string): void {
    if (extension.data.length > 0) {
        throw new Tls12ServerHelloDecodeError(
            `${name} extension body must be empty, got ${extension.data.length} bytes`,
        );
    }
}

/**
 * ec_point_formats rule (ext_ec_point_parse_serverhello:1810-1836): an
 * u8-length-prefixed format list with no trailing bytes (else decode_error)
 * that CONTAINS the uncompressed format (else illegal_parameter).
 */
function applyEcPointFormatsPolicy(extension: ServerHelloExtension): void {
    const reader = decodeReader(extension.data);
    const listLength = reader.readByte();
    const list = reader.take(listLength, "ec_point_formats list");
    reader.expectEnd("trailing bytes after the ec_point_formats list");
    let hasUncompressed = false;
    for (const format of list) {
        if (format === EC_POINT_FORMAT_UNCOMPRESSED) {
            hasUncompressed = true;
            break;
        }
    }
    if (!hasUncompressed) {
        throw new Tls12IllegalParameterError(
            "ec_point_formats list lacks the mandatory uncompressed format (RFC 4492 §5.1.2; BoringSSL SSL_AD_ILLEGAL_PARAMETER)",
        );
    }
}

/**
 * ALPN rule (ext_alpn_parse_serverhello:1374-1421): the body is a
 * ProtocolNameList of EXACTLY ONE non-empty ProtocolName (any other shape is
 * decode_error), and the protocol must be one the client advertised
 * (SSL_R_INVALID_ALPN_PROTOCOL + illegal_parameter). Returns the selected
 * protocol name — BoringSSL stores the bytes (ssl->s3->alpn_selected:1415).
 */
function applyAlpnPolicy(extension: ServerHelloExtension, offeredProtocols: readonly string[]): string {
    const reader = decodeReader(extension.data);
    const listLength = reader.readU16();
    const list = reader.take(listLength, "ALPN ProtocolNameList");
    reader.expectEnd("trailing bytes after the ALPN ProtocolNameList");
    const listReader = decodeReader(list);
    const protocolLength = listReader.readByte();
    if (protocolLength === 0) {
        // Empty protocol names are forbidden (ext_alpn_parse_serverhello:1404).
        throw new Tls12ServerHelloDecodeError("ALPN ProtocolName must not be empty");
    }
    const protocolBytes = listReader.take(protocolLength, "ALPN ProtocolName");
    listReader.expectEnd("a second ProtocolName in the ALPN ProtocolNameList");
    for (const offeredProtocol of offeredProtocols) {
        if (equalBytes(protocolBytes, encodeAscii(offeredProtocol))) {
            return offeredProtocol;
        }
    }
    throw new Tls12IllegalParameterError(
        `ServerHello selected an ALPN protocol this client did not advertise (BoringSSL SSL_R_INVALID_ALPN_PROTOCOL)`,
    );
}

/**
 * renegotiation_info rule on the initial handshake (ext_ri_parse_serverhello:
 * 707-778). Returns whether secure renegotiation is signalled (empty payload
 * → true). The body must be EXACTLY the u8-prefixed vector: BoringSSL reads it
 * with one conjunct — `!CBS_get_u8_length_prefixed(contents,
 * &renegotiated_connection) || CBS_len(contents) != 0` — so a missing length
 * byte, a declared length OVERRUNING the body, and trailing bytes are all the
 * SAME branch: SSL_R_RENEGOTIATION_ENCODING_ERR + SSL_AD_ILLEGAL_PARAMETER
 * (743-748), not the scanner's decode_error default. A non-empty payload is
 * renegotiation mismatch → handshake_failure, thrown as the bare
 * TlsHandshakeError so the default phase routing keeps that alert.
 */
function applyRenegotiationInfoPolicy(extension: ServerHelloExtension): boolean {
    const data = extension.data;
    const payloadLength = data[0];
    if (payloadLength === undefined || 1 + payloadLength !== data.length) {
        // Covers the empty body (nothing to read), the declared length
        // overrunning the body (CBS_get_u8_length_prefixed fails) and trailing
        // bytes (CBS_len(contents) != 0) — all SSL_R_RENEGOTIATION_ENCODING_ERR.
        throw new Tls12IllegalParameterError(
            "renegotiation_info body is not exactly a u8-length-prefixed renegotiated_connection vector (BoringSSL SSL_R_RENEGOTIATION_ENCODING_ERR)",
        );
    }
    if (payloadLength > 0) {
        // On the initial handshake both Finished values are empty, so any
        // payload exceeds the client_verify + server_verify concatenation.
        throw new TlsHandshakeError("server_hello", {
            cause: new Error(
                "renegotiation_info carried a non-empty renegotiated_connection on the initial handshake (RFC 5746 §3.5; BoringSSL SSL_R_RENEGOTIATION_MISMATCH)",
            ),
        });
    }
    // Empty payload: ssl->s3->send_connection_binding = true
    // (ext_ri_parse_serverhello:776).
    return true;
}

/**
 * Shallow SignedCertificateTimestampList validation (ssl_is_sct_list_valid,
 * ssl/extensions.cc:4744-4763): the body is an u16-prefixed list of
 * u16-prefixed non-empty SCTs; the raw bytes are kept. The validator rejects
 * `CBS_len(&sct_list) == 0` in the SAME conjunction as the grammar reads
 * ("neither the list nor any of the SCTs may be empty", RFC 6962 §3.3), so a
 * zero-length list is decode_error too — not a tolerated empty echo.
 */
function parseSctList(extension: ServerHelloExtension): Uint8Array {
    const reader = decodeReader(extension.data);
    const listLength = reader.readU16();
    if (listLength === 0) {
        throw new Tls12ServerHelloDecodeError(
            "SignedCertificateTimestampList is empty — neither the list nor any SCT may be empty (RFC 6962 §3.3; BoringSSL ssl_is_sct_list_valid)",
        );
    }
    const list = reader.take(listLength, "SignedCertificateTimestampList");
    reader.expectEnd("trailing bytes after the SignedCertificateTimestampList");
    const listReader = decodeReader(list);
    while (listReader.remaining() > 0) {
        const sctLength = listReader.readU16();
        if (sctLength === 0) {
            throw new Tls12ServerHelloDecodeError(
                "SignedCertificateTimestampList carries an empty SCT (RFC 6962 §3.3)",
            );
        }
        listReader.take(sctLength, "SignedCertificateTimestamp");
    }
    return extension.data;
}

/**
 * Encode an ALPN protocol name to its wire bytes. ALPN protocol names are
 * ASCII (RFC 7301 §3.1 "ProtocolName" opaque bytes; Chrome's names — "h2",
 * "http/1.1" — are pure ASCII), so a byte-wise UTF-8 encoding round-trips.
 */
function encodeAscii(value: string): Uint8Array {
    return new TextEncoder().encode(value);
}
