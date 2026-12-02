/**
 * Typed errors for @browsercore/tls.
 *
 * Errors are part of the API — every failure mode is an explicit type so callers
 * can match on `kind` instead of parsing messages.
 */

import { assertNever } from "./utils.js";

/** Base class for all TLS errors. Carries arbitrary structured details. */
export class TlsError extends Error {
    public readonly kind = "TlsError" as const;
    public readonly details: Record<string, unknown>;
    /** `Error | undefined` (not `?`) so assignment is valid under exactOptionalPropertyTypes. */
    public override readonly cause: Error | undefined;

    constructor(
        message: string,
        details: Record<string, unknown> = {},
        options?: { cause?: Error },
    ) {
        super(message, options);
        this.name = new.target.name;
        this.details = details;
        this.cause = options?.cause;
    }
}

/**
 * The handshake phase at which a {@link TlsHandshakeError} occurred.
 *
 * Granular enough that a timeout or error tells the caller (and the diagnostic
 * debug trace) EXACTLY which step was in progress. The driver updates a
 * `currentPhase` field before each step so {@link withTimeout} can report the
 * true stall location rather than a hardcoded phase.
 */
export type HandshakePhase =
    | "init"
    | "client_hello"
    | "server_hello"
    | "key_exchange"
    | "encrypted_extensions"
    | "certificate"
    | "certificate_verify"
    | "finished"
    | "client_finished"
    | "application"
    // TLS 1.2 handshake phases (RFC 5246 §7.3). The server_key_exchange,
    // certificate_request, server_hello_done, client_key_exchange and
    // new_session_ticket phases exist in TLS 1.3's message space too (except
    // the last, which TLS 1.3 reuses for its own NewSessionTicket) but are
    // DISTINCT handshake steps under RFC 5246 that the TLS 1.2 message layer
    // reports at this granularity, matching the TLS 1.3 phases above.
    | "server_key_exchange"
    | "certificate_request"
    | "server_hello_done"
    | "client_key_exchange"
    | "new_session_ticket";

/**
 * A TLS alert received from the peer, carried on
 * {@link TlsHandshakeError.receivedAlert} when the handshake failed on one.
 * Structured so a consumer can branch on the
 * description code (e.g. `no_application_protocol` for an ALPN mismatch)
 * instead of parsing the rendered message text.
 */
export interface ReceivedAlert {
    /** Wire alert level (RFC 8446 §6): warning or fatal. */
    readonly level: AlertLevel;
    /** Numeric description code (IANA TLS Alert Registry / RFC 8446 §B.2). */
    readonly description: number;
    /**
     * The RFC 8446 Appendix B.2 name for the code, or undefined when the value
     * is outside that table (unassigned/reserved-for-future-use).
     */
    readonly name: string | undefined;
}

/** The TLS handshake failed at a specific phase. */
export class TlsHandshakeError extends Error {
    public readonly kind = "TlsHandshakeError" as const;
    public readonly phase: HandshakePhase;
    public override readonly cause: Error | undefined;
    /**
     * The peer's alert when the failure was a received alert record (the
     * plaintext first-flight rejection, e.g. an ALPN mismatch); undefined for
     * every other handshake failure. Additive: the phase, message and class are
     * unchanged. Named `receivedAlert` so it cannot collide with the
     * "alert to send" `alert` fields on the policy-error subclasses.
     */
    public readonly receivedAlert: ReceivedAlert | undefined;

    constructor(phase: HandshakePhase, options?: { cause?: Error; receivedAlert?: ReceivedAlert }) {
        const cause = options?.cause;
        // Surface the underlying cause in the message so the specific reason is
        // visible without drilling into `.cause`; the cause is still attached for
        // programmatic inspection (matching the convention in the other test files).
        super(cause ? `TLS handshake failed during ${phase}: ${cause.message}` : `TLS handshake failed during ${phase}`);
        this.name = "TlsHandshakeError";
        this.phase = phase;
        this.cause = cause;
        this.receivedAlert = options?.receivedAlert;
    }
}

/**
 * A record/handshake FRAMING fault (RFC 8446 §5, §5.1): a record that exceeds
 * its length limit, a handshake message that exceeds the reassembly cap, or a
 * record type that violates the handshake-interleaving rules. A subclass of
 * {@link TlsHandshakeError} so the phase attribution and the handshake-failure
 * teardown path keep working; `alertDescription` carries the IANA alert the
 * connection sends for the fault — the same alert BoringSSL sends for the
 * corresponding condition (record_overflow at ssl/tls_record.cc:132-137 and
 * :202-210; illegal_parameter at ssl/s3_both.cc:418-436; unexpected_message at
 * ssl/tls_record.cc:251-254; decode_error at ssl/tls_record.cc:212-218). The
 * connection's error-to-alert mapping reads this property instead of guessing
 * from the message text.
 */
export class TlsHandshakeFramingError extends TlsHandshakeError {
    /** IANA alert description to send before teardown (RFC 8446 §6). */
    public readonly alertDescription: number;

    constructor(phase: HandshakePhase, alertDescription: number, message: string) {
        super(phase, { cause: new Error(message) });
        this.name = "TlsHandshakeFramingError";
        this.alertDescription = alertDescription;
    }
}

/**
 * Why certificate validation failed. One reason per failure decision in the
 * certificate path (RFC 5280 §6.1), at the granularity a caller matching on
 * the error needs: which rule failed, and (through the message) which
 * certificate tripped it.
 */
export type CertificateFailureReason =
    /** `verifyChain` was called with an empty trust-anchor list. */
    | "no-anchors"
    /** No trust anchor or server-sent certificate has the issuer's subject DN. */
    | "no-issuer"
    /** Candidate issuer(s) matched by DN but no key verified the signature. */
    | "bad-signature"
    /** A path certificate (leaf or intermediate) is past its notAfter. */
    | "expired"
    /** A path certificate (leaf or intermediate) is before its notBefore. */
    | "not-yet-valid"
    /** An intermediate on the path lacks basicConstraints cA=TRUE. */
    | "not-a-ca"
    /** An intermediate carries keyUsage but without the keyCertSign bit. */
    | "missing-key-cert-sign"
    /** A pathLenConstraint on an issuer is exceeded by the path below it. */
    | "path-too-long"
    /**
     * A path certificate (leaf or intermediate) carries a CRITICAL extension
     * this verifier does not handle (RFC 5280 §4.2; BoringSSL
     * `VerifyNoUnconsumedCriticalExtensions`). The message names the OID and
     * the certificate. The trust anchor is exempt.
     */
    | "unsupported-critical-extension"
    /**
     * A path certificate (leaf or intermediate) carries an extendedKeyUsage
     * extension that contains neither id-kp-serverAuth (1.3.6.1.5.5.7.3.1)
     * nor anyExtendedKeyUsage (2.5.29.37.0) — BoringSSL
     * `VerifyExtendedKeyUsage` KeyPurpose::SERVER_AUTH ("Legacy compatible",
     * kEkuLacksServerAuth), the policy Chromium 140 enforces. A missing EKU
     * EXTENSION is accepted; the message names the certificate.
     */
    | "missing-server-auth-eku"
    /**
     * A path certificate violates the nameConstraints extension of a
     * certificate ABOVE it on the path (RFC 5280 §4.2.1.10; BoringSSL
     * `NameConstraints::IsPermittedCert` → `kNotPermittedByNameConstraints`
     * / `kTooManyNameConstraintChecks`, both SEVERITY_HIGH). The message
     * names the constrained certificate (wire index + issuer DN), the
     * constraint-holding certificate, and the offending name; the thrown
     * error's `details.nameConstraint` carries the discriminated outcome.
     * Constraints never apply to the certificate that carries them; the
     * leaf's own nameConstraints apply to nothing (nothing follows it).
     */
    | "name-constraint-violation"
    /**
     * The leaf certificate does not match the server name the client is
     * connecting to (RFC 6125 §6; Chromium `X509Certificate::VerifyHostname`
     * — net/cert/x509_certificate.cc:435 "Either a dNSName or iPAddress
     * subjectAltName MUST be present in order to match"; BoringSSL's
     * `do_x509_check` skips the CommonName branch entirely under
     * X509_CHECK_FLAG_NEVER_CHECK_SUBJECT, crypto/x509/v3_utl.cc:975). The
     * message names the server name and the failure mode.
     */
    | "hostname-mismatch"
    /**
     * A certificate on the wire carries a signature algorithm the policy
     * rejects (SHA-1 / MD5 / non-conforming PSS parameters — Chromium 140
     * verifies with DigestPolicy::kStrong, net/cert/cert_verify_proc_builtin.cc:895-896,
     * so SHA-1 certificate signatures are rejected; MD5 is never acceptable).
     * The message names the certificate and the policy reason.
     */
    | "weak-signature"
    /**
     * A certificate's public key is below the policy's strength floor: an RSA
     * modulus smaller than `minimumRsaKeyBits` (Chromium 140:
     * kMinRsaModulusLengthBits = 1024, net/cert/cert_verify_proc_builtin.cc:87,
     * enforced per certificate by `SimplePathBuilderDelegate::IsPublicKeyAcceptable`
     * → kRsaModulusTooSmall) or an ECDSA key on a curve outside
     * P-256/P-384/P-521 (SimplePathBuilderDelegate.cc IsAcceptableCurveForEcdsa).
     */
    | "weak-key"
    /**
     * The leaf certificate carries a keyUsage extension that does not assert
     * the digitalSignature bit (RFC 5280 §4.2.1.3; BoringSSL enforces exactly
     * this on the leaf of every TLS 1.3 chain — ssl/tls13_both.cc:206-213 at
     * pin 0a0009998fa180695f3e2071805dc03c9a5f3124: "TLS 1.3 always uses
     * certificate keys for signing thus the correct keyUsage is enforced" →
     * fatal illegal_parameter). A MISSING keyUsage extension is accepted
     * (RFC 5280 makes it optional; BoringSSL treats an absent extension as
     * unrestricted).
     */
    | "missing-digital-signature"
    /**
     * The server presented a SELF-SIGNED leaf certificate that is not one of
     * the caller's trust anchors (Chromium → CERT_STATUS_AUTHORITY_INVALID
     * absent a user override). Accepted only under
     * `certificatePolicy.allowSelfSigned`.
     */
    | "self-signed"
    /**
     * The server-sent chain terminates in a self-signed certificate that is
     * not one of the caller's trust anchors — i.e. the chain is well-formed
     * but rooted in an authority the caller never trusted (Chromium →
     * CERT_STATUS_AUTHORITY_INVALID). Accepted only under
     * `certificatePolicy.allowUntrustedRoot`.
     */
    | "untrusted-root";

/**
 * Certificate validation failed for a specific, typed reason (RFC 5280 §6.1
 * path validation or a missing trust anchor). A subclass of
 * {@link TlsHandshakeError} with phase fixed to "certificate" so the existing
 * phase-based alert mapping (bad_certificate) and diagnostics keep working.
 * `kind` stays the inherited "TlsHandshakeError" (the base pins the literal
 * type; every handshake-phase failure IS a TlsHandshakeError) — `reason` is
 * the discriminator callers match on, via instanceof TlsCertificateError.
 */
export class TlsCertificateError extends TlsHandshakeError {
    public readonly reason: CertificateFailureReason;
    /** Structured outcome payload where one exists (e.g. name-constraint outcomes); otherwise `{}`. */
    public readonly details: Record<string, unknown>;

    constructor(
        reason: CertificateFailureReason,
        message: string,
        options?: { cause?: Error; details?: Record<string, unknown> | undefined },
    ) {
        // The detail message becomes the cause so TlsHandshakeError renders it
        // into the standard "TLS handshake failed during certificate: …"
        // message AND programmatic access to `.cause.message` stays uniform
        // with every other certificate-phase error.
        const cause = options?.cause ?? new Error(message);
        super("certificate", { cause });
        this.name = "TlsCertificateError";
        this.reason = reason;
        this.details = options?.details ?? {};
    }
}

/**
 * The {@link TlsOptions} passed to {@link connectTls} are contradictory or
 * unsatisfiable — e.g. a verifying certificate-verification mode (explicit or
 * the default) without any trust anchors, `"chrome"` together with a
 * sub-policy override, or both the `trustAnchors` field and
 * `certificatePolicy.trustAnchors`. Thrown at
 * option validation, BEFORE any transport I/O: a caller who requests a mode it
 * cannot satisfy has a programming error, and failing fast must never degrade
 * into a silent downgrade (e.g. hostname-only verification).
 */
export class TlsOptionsError extends TlsError {
    public override readonly name = "TlsOptionsError";

    constructor(message: string, details: Record<string, unknown> = {}) {
        super(message, details);
    }
}

/**
 * A certificate carries a KNOWN extension whose VALUE is structurally
 * malformed (RFC 5280 §4.2 extension syntax; BoringSSL parses these values
 * unconditionally in `ParsedCertificate::Create` — critical or not — and a
 * failed parse rejects the whole certificate). A SUBCLASS of
 * {@link TlsHandshakeError} (phase "certificate") so the existing phase-based
 * alert mapping keeps working; `extensionOid` names the offending extension so
 * callers can match without parsing messages.
 */
export class TlsMalformedExtensionError extends TlsHandshakeError {
    public readonly extensionOid: string;

    constructor(extensionOid: string, message: string) {
        super("certificate", { cause: new Error(`${extensionOid}: ${message}`) });
        this.name = "TlsMalformedExtensionError";
        this.extensionOid = extensionOid;
    }
}

/**
 * The leaf certificate's keyUsage extension does not assert digitalSignature
 * (RFC 5280 §4.2.1.3, reason `missing-digital-signature`). A subclass of
 * {@link TlsCertificateError} carrying the exact RFC 8446 §6 alert BoringSSL
 * sends for this fault — fatal `illegal_parameter` (47), ssl/tls13_both.cc
 * :206-213 at pin 0a0009998fa180695f3e2071805dc03c9a5f3124 ("TLS 1.3 always
 * uses certificate keys for signing thus the correct keyUsage is enforced" →
 * `ssl_send_alert(ssl, SSL3_AL_FATAL, SSL_AD_ILLEGAL_PARAMETER)`;
 * SSL3_AD_ILLEGAL_PARAMETER 47, include/openssl/ssl3.h:189) — so the
 * connection's teardown forwards the wire truth instead of the default
 * `bad_certificate` for certificate-phase failures.
 */
export class TlsLeafKeyUsageError extends TlsCertificateError {
    /** RFC 8446 §6 alert description the connection sends before teardown. */
    public readonly alert: number = AlertDescription.ILLEGAL_PARAMETER;

    constructor(message: string) {
        super("missing-digital-signature", message);
        this.name = "TlsLeafKeyUsageError";
    }
}

/**
 * A resumption-PSK input or wire artifact failed its validation (RFC 8446
 * §4.2.11): a ticket outside the u16 identity range, a binder longer than the
 * ClientHello it patches, or a ClientHello shorter than the binder tail that
 * binder computation removes. Thrown instead of emitting or hashing corrupt
 * bytes.
 */
export class TlsPskError extends Error {
    public readonly kind = "TlsPskError" as const;
    public override readonly cause: Error | undefined;

    constructor(message: string, options?: { cause?: Error }) {
        super(message);
        this.name = "TlsPskError";
        this.cause = options?.cause;
    }
}

/** Record decryption failed — authentication tag mismatch or corrupt input. */
export class TlsDecryptError extends Error {
    public readonly kind = "TlsDecryptError" as const;
    public readonly algorithm: string;
    /** `Error | undefined` (not `?`) so assignment is valid under exactOptionalPropertyTypes. */
    public override readonly cause: Error | undefined;

    constructor(algorithm: string, options?: { cause?: Error }) {
        super(`Decryption failed for ${algorithm}: authentication mismatch or corrupt input`);
        this.name = "TlsDecryptError";
        this.algorithm = algorithm;
        this.cause = options?.cause;
    }
}

/** Alert level of a TLS alert, per RFC 8446 §6. */
export type AlertLevel = "warning" | "fatal";

/**
 * TLS alert descriptions (IANA TLS Alert Registry, RFC 8446 §6).
 *
 * Only the values this client needs to *send* are defined here. Received alert
 * descriptions are passed through as raw numbers (see {@link TlsAlertError}).
 */
export const AlertDescription = {
    /** Graceful close (RFC 8446 §6.1). */
    CLOSE_NOTIFY: 0,
    /** An AEAD record failed authentication — tag mismatch, tampering or a replayed/out-of-order sequence number (RFC 5246 §6.2.3.3; BoringSSL SSL_AD_BAD_RECORD_MAC, include/openssl/ssl3.h SSL3_AD_BAD_RECORD_MAC 20, sent from tls_record.cc:188-192). */
    BAD_RECORD_MAC: 20,
    /** A message arrived out of the negotiated sequence, or one the current state cannot process (out of sequence, interleaved with a fragmented handshake message per RFC 8446 §5.1; BoringSSL SSL_AD_UNEXPECTED_MESSAGE, include/openssl/ssl3.h SSL3_AD_UNEXPECTED_MESSAGE 10). */
    UNEXPECTED_MESSAGE: 10,
    /** Unacceptable cipher suite or version negotiation. */
    HANDSHAKE_FAILURE: 40,
    /** Certificate chain validation or hostname check failed. */
    BAD_CERTIFICATE: 42,
    /** A handshake parameter was illegal or inconsistent (e.g. downgrade sentinel, ALPS ack without ALPN). */
    ILLEGAL_PARAMETER: 47,
    /** A handshake message was malformed and could not be decoded (a TLS 1.2 CertificateRequest with an empty/odd signature-algorithms list; a protected record whose outer type is not application_data in the reassembly reader). */
    DECODE_ERROR: 50,
    /** A handshake cryptographic operation failed (signature or Finished mismatch). */
    DECRYPT_ERROR: 51,
    /** A record exceeds the RFC 5246 §6.2.1 size limits (ciphertext 2^14+2048, plaintext 2^14; BoringSSL SSL_AD_RECORD_OVERFLOW = 22, include/openssl/ssl3.h, sent from tls_record.cc:134-136 and :203-208 — NOT 52, which would collide with an unassigned code point). */
    RECORD_OVERFLOW: 22,
    /** The negotiated protocol version is not one this client supports (BoringSSL SSL_AD_PROTOCOL_VERSION, include/openssl/tls1.h TLS1_AD_PROTOCOL_VERSION 70). */
    PROTOCOL_VERSION: 70,
    /** The ServerHello carried an extension this client cannot accept (BoringSSL SSL_AD_UNSUPPORTED_EXTENSION, include/openssl/tls1.h TLS1_AD_UNSUPPORTED_EXTENSION 110; an unsolicited ALPS ack takes the same alert). */
    UNSUPPORTED_EXTENSION: 110,
    /** Renegotiation attempted after the handshake (RFC 5746 §4.1; BoringSSL SSL3_AD_NO_RENEGOTIATION 100, include/openssl/tls1.h:39 — sent for a post-handshake HelloRequest, ssl_lib.cc:773-797). */
    NO_RENEGOTIATION: 100,
    /** Unexpected exception not covered by a more specific alert. */
    INTERNAL_ERROR: 80,
    /** A required extension was absent (RFC 8446 §6; BoringSSL tls1.h TLS1_AD_MISSING_EXTENSION). */
    MISSING_EXTENSION: 109,
    /** The server selected a PSK identity we did not offer (RFC 8446 §4.2.11; BoringSSL tls1.h TLS1_AD_UNKNOWN_PSK_IDENTITY). */
    UNKNOWN_PSK_IDENTITY: 115,
} as const;

/** Union of alert-description values this client can send. */
export type AlertDescription = (typeof AlertDescription)[keyof typeof AlertDescription];

/**
 * The RFC 8446 Appendix B.2 `AlertDescription` table, keyed by wire value.
 * Received alerts are named from here so a diagnostic never renders a known
 * code as "unknown" (120 is `no_application_protocol`, not `unknown(120)`).
 * Codes the RFC marks `_RESERVED` keep that registry name: they were used by
 * earlier TLS versions and a receiver may still see them.
 */
export const ALERT_DESCRIPTION_NAMES: Readonly<Record<number, string>> = {
    0: "close_notify",
    10: "unexpected_message",
    20: "bad_record_mac",
    21: "decryption_failed_RESERVED",
    22: "record_overflow",
    30: "decompression_failure_RESERVED",
    40: "handshake_failure",
    41: "no_certificate_RESERVED",
    42: "bad_certificate",
    43: "unsupported_certificate",
    44: "certificate_revoked",
    45: "certificate_expired",
    46: "certificate_unknown",
    47: "illegal_parameter",
    48: "unknown_ca",
    49: "access_denied",
    50: "decode_error",
    51: "decrypt_error",
    60: "export_restriction_RESERVED",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    86: "inappropriate_fallback",
    90: "user_canceled",
    100: "no_renegotiation_RESERVED",
    109: "missing_extension",
    110: "unsupported_extension",
    111: "certificate_unobtainable_RESERVED",
    112: "unrecognized_name",
    113: "bad_certificate_status_response",
    114: "bad_certificate_hash_value_RESERVED",
    115: "unknown_psk_identity",
    116: "certificate_required",
    120: "no_application_protocol",
};

/**
 * Render an alert description code for a diagnostic message: its RFC 8446
 * Appendix B.2 name, or `unknown(<code>)` when the value is outside the table.
 */
export function alertDescriptionLabel(description: number): string {
    return ALERT_DESCRIPTION_NAMES[description] ?? `unknown(${description})`;
}

/** A TLS alert received from the peer (or sent to the peer). */
export class TlsAlertError extends Error {
    public readonly kind = "TlsAlertError" as const;
    public readonly level: AlertLevel;
    /** Numeric alert description, per IANA TLS Alert Registry. */
    public readonly description: number;
    public override readonly cause: Error | undefined;

    constructor(level: AlertLevel, description: number, options?: { cause?: Error }) {
        super(`TLS alert (${level}): description ${description}`);
        this.name = "TlsAlertError";
        this.level = level;
        this.description = description;
        this.cause = options?.cause;
    }
}

/**
 * A code path that has not been implemented yet.
 *
 * Used by placeholder extension builders (and any future stubs) so the failure
 * is a typed, identifiable error rather than a bare `Error`. The message keeps
 * the "not implemented" phrase so existing `/not implemented/` assertions still
 * match.
 */
export class NotImplementedError extends Error {
    public readonly kind = "NotImplementedError" as const;
    public readonly feature: string;
    public override readonly cause: Error | undefined;

    constructor(feature: string, options?: { cause?: Error }) {
        super(`not implemented — ${feature} (see PLAN.md)`);
        this.name = "NotImplementedError";
        this.feature = feature;
        this.cause = options?.cause;
    }
}

/** A PEM block was missing the required BEGIN/END CERTIFICATE markers. */
export class TlsPemError extends Error {
    public readonly kind = "TlsPemError" as const;
    public override readonly cause: Error | undefined;

    constructor(message: string, options?: { cause?: Error }) {
        super(message);
        this.name = "TlsPemError";
        this.cause = options?.cause;
    }
}

/** A TLS key-schedule computation rejected its inputs (e.g. HKDF-Expand overflow). */
export class TlsKeyScheduleError extends Error {
    public readonly kind = "TlsKeyScheduleError" as const;
    public readonly hash: string;
    public override readonly cause: Error | undefined;

    constructor(hash: string, message: string, options?: { cause?: Error }) {
        super(message);
        this.name = "TlsKeyScheduleError";
        this.hash = hash;
        this.cause = options?.cause;
    }
}

/**
 * A TLS 1.2 PRF call rejected its inputs (RFC 5246 §5): non-ASCII label or an
 * output length outside 1..65535.
 */
export class Tls12PrfError extends Error {
    public readonly kind = "Tls12PrfError" as const;
    public readonly hash: string;
    public override readonly cause: Error | undefined;

    constructor(hash: string, message: string, options?: { cause?: Error }) {
        super(message);
        this.name = "Tls12PrfError";
        this.hash = hash;
        this.cause = options?.cause;
    }
}

/**
 * A TLS 1.2 cipher-suite code outside the supported set was looked up, or a
 * CBC suite was selected that the crypto provider cannot complete.
 *
 * The twelve TLS 1.2 suites this programme accepts are the six ECDHE AEAD
 * suites (RFC 5289 §3, RFC 7905 §2), the two ECDHE_RSA AES-CBC-SHA fallbacks
 * (RFC 4492 §6) and the four static-RSA suites Chrome advertises (RFC 5288 §3
 * AES-GCM, RFC 5246 Appendix C AES-CBC). The ECDSA-CBC and 3DES suites and
 * the AES-CBC-SHA256/384 suites stay out of scope, so the lookup fails with
 * this typed error instead of accepting the suite silently. "Where it stops"
 * therefore no longer includes the static-RSA suites.
 */
export class Tls12UnsupportedSuiteError extends Error {
    public readonly kind = "Tls12UnsupportedSuiteError" as const;
    public readonly code: number;
    public override readonly cause: Error | undefined;

    constructor(code: number, options?: { cause?: Error }) {
        super(`unsupported TLS 1.2 cipher suite 0x${code.toString(16).padStart(4, "0")}`);
        this.name = "Tls12UnsupportedSuiteError";
        this.code = code;
        this.cause = options?.cause;
    }
}

/**
 * Why the ServerHello's `pre_shared_key` selection was rejected. One reason
 * per acceptance rule, at the granularity BoringSSL's client enforces them
 * (pinned 0a0009998fa180695f3e2071805dc03c9a5f3124); each maps to the alert
 * BoringSSL sends for that failure.
 */
export type PskSelectionFailureReason =
    /** The extension appeared without a PSK offer on our ClientHello. */
    | "unsolicited"
    /** The extension appeared more than once in the ServerHello. */
    | "duplicate"
    /** The body was not exactly one uint16 (selected_identity). */
    | "malformed"
    /** selected_identity was not 0 — we advertise exactly one identity. */
    | "unknown-identity"
    /** The server selected the PSK without the key_share psk_dhe_ke requires. */
    | "missing-key-share"
    /** The ticket's PRF hash differs from the selected cipher's. */
    | "prf-hash-mismatch";

/**
 * The ServerHello's `pre_shared_key` selection violated an acceptance rule
 * (RFC 8446 §2.2/§4.2.11; BoringSSL ssl/tls13_client.cc + ssl/extensions.cc).
 * A subclass of TlsHandshakeError (phase "server_hello") whose `alert` is the
 * RFC 8446 §6 description BoringSSL sends for the matched rule — the
 * connection's abort path forwards it instead of guessing from the message.
 */
export class TlsPskSelectionError extends TlsHandshakeError {
    public readonly reason: PskSelectionFailureReason;
    public readonly alert: number;

    constructor(reason: PskSelectionFailureReason, message: string, alert: number) {
        super("server_hello", { cause: new Error(message) });
        this.name = "TlsPskSelectionError";
        this.reason = reason;
        this.alert = alert;

    }
}

/**
 * A TLS 1.2 key-derivation input was inconsistent with its hash (RFC 5246
 * §7.4.9, RFC 7627 §3): e.g. a session hash or handshake hash whose length
 * does not match the negotiated PRF hash's output length.
 */
export class Tls12KeyDerivationError extends Error {
    public readonly kind = "Tls12KeyDerivationError" as const;
    public readonly hash: string;
    public override readonly cause: Error | undefined;

    constructor(hash: string, message: string, options?: { cause?: Error }) {
        super(message);
        this.name = "Tls12KeyDerivationError";
        this.hash = hash;
        this.cause = options?.cause;
    }
}

/**
 * The TLS 1.2 ServerKeyExchange named an ECDHE parameter this client does not
 * support: a curve_type other than named_curve (RFC 4492 §5.4 — the explicit
 * curve types RFC 8422 §4 deprecates; Chrome/BoringSSL likewise accepts only
 * `named_curve`: ssl/handshake_client.cc `do_read_server_key_exchange` rejects
 * `group_type != NAMED_CURVE_TYPE`), or a named group outside the three curves
 * Chrome's TLS 1.2 ECDHE accepts — x25519, secp256r1, secp384r1 (BoringSSL
 * ssl/ssl_key_share.cc `DefaultSupportedGroupIds` lists exactly these three
 * classical ECDHE groups, and `tls1_check_group_id` in ssl/extensions.cc
 * rejects post-quantum groups below TLS 1.3). BoringSSL answers such a group
 * with the illegal_parameter alert (SSL_R_WRONG_CURVE, ssl/extensions.cc
 * `tls1_check_group_id` caller in handshake_client.cc); the error-to-alert
 * mapping routes this class to illegal_parameter (47) by CLASS identity,
 * checked before the legacy message-substring fallback. The message keeps the
 * "illegal" substring only as diagnostic continuity — it is no longer the
 * routing key.
 *
 * A subclass of {@link TlsHandshakeError} with phase fixed to
 * "server_key_exchange" (the message whose parameters were rejected) so the
 * existing phase-based diagnostics and alert mapping keep working; `kind`
 * stays the inherited "TlsHandshakeError".
 */
export class Tls12UnsupportedGroupError extends TlsHandshakeError {
    /**
     * The rejected wire value: the 16-bit named-group code when the
     * ServerECDHParams carried a supported curve_type with an unsupported
     * group, or the 1-byte curve_type value itself when the type was not
     * named_curve.
     */
    public readonly groupWire: number;

    constructor(groupWire: number, message: string, options?: { cause?: Error }) {
        // The detail message becomes the cause so TlsHandshakeError renders it
        // into the standard "TLS handshake failed during server_key_exchange: …"
        // message AND programmatic access to `.cause.message` stays uniform
        // with every other handshake-phase error (TlsCertificateError pattern).
        const cause = options?.cause ?? new Error(message);
        super("server_key_exchange", { cause });
        this.name = "Tls12UnsupportedGroupError";
        this.groupWire = groupWire;
    }
}

/**
 * The TLS 1.2 peer ECDHE public key (the ServerKeyExchange point or the
 * x25519 key bytes) failed key-agreement-time validation: a length or point
 * encoding outside what the group defines, a point that is not on the curve,
 * or an x25519 key producing the forbidden all-zero shared secret.
 *
 * WHY a dedicated class: BoringSSL rejects all of these at key agreement with
 * SSL_R_BAD_ECPOINT / SSL_AD_ILLEGAL_PARAMETER (ssl/ssl_key_share.cc
 * `ECKeyShare::Decap` — "ciphertext[0] != POINT_CONVERSION_UNCOMPRESSED" and
 * `EC_POINT_oct2point` — and `X25519KeyShare::Decap`), so the class identity
 * lets the error-to-alert mapping send illegal_parameter by TYPE — the class
 * branch runs BEFORE the legacy message-substring fallback, so the mapping is
 * correct even for messages without the historical "illegal" marker (the
 * marker now serves diagnostics only). A subclass of {@link TlsHandshakeError}
 * with phase fixed to "server_key_exchange" — the message whose parameters
 * were rejected.
 */
export class Tls12BadEcdhePointError extends TlsHandshakeError {
    constructor(message: string, options?: { cause?: Error }) {
        const cause = options?.cause ?? new Error(message);
        super("server_key_exchange", { cause });
        this.name = "Tls12BadEcdhePointError";
    }
}

/**
 * A TLS 1.2 ServerKeyExchange signature failed verification against the
 * server certificate's public key. BoringSSL answers with
 * `OPENSSL_PUT_ERROR(SSL, SSL_R_BAD_SIGNATURE)` +
 * `ssl_send_alert(ssl, SSL3_AL_FATAL, SSL_AD_DECRYPT_ERROR)`
 * (ssl/handshake_client.cc `do_read_server_key_exchange`), so the class
 * identity lets the error-to-alert mapping send decrypt_error by TYPE. A
 * subclass of {@link TlsHandshakeError} with phase fixed to
 * "server_key_exchange".
 */
export class Tls12BadSignatureError extends TlsHandshakeError {
    constructor(message: string, options?: { cause?: Error }) {
        const cause = options?.cause ?? new Error(message);
        super("server_key_exchange", { cause });
        this.name = "Tls12BadSignatureError";
    }
}

/**
 * A TLS 1.2 ServerKeyExchange signature scheme the client cannot accept. Two
 * throw sites share this class because BoringSSL decides both in ONE place:
 *
 * (a) PARSE TIME — a SignatureAndHashAlgorithm pair outside this package's
 *     IANA SignatureScheme vocabulary (ServerKeyExchange only;
 *     CertificateRequest pairs are carried raw, never rejected — see
 *     Tls12ParsedCertificateRequest.signatureSchemeCodes). BoringSSL has no
 *     parse-time reject for this: an unknown pair simply fails the checks
 *     below (`get_signature_algorithm` returns nullptr → conjunct false).
 * (b) VERIFY TIME — the pair fails the offered-list / key-compatibility gate
 *     (`peerHandshakeSignatureSchemeAcceptable`), which includes BoringSSL's
 *     RSA-PSS key-too-small rule.
 *
 * WHY illegal_parameter (47): ssl/extensions.cc `tls12_check_peer_sigalg`
 * makes the offered-list and key-compatibility decisions as ONE conjunct and
 * answers both with the same alert:
 * ```
 * if (std::find(sigalgs.begin(), sigalgs.end(), sigalg) == sigalgs.end() ||
 *     !ssl_pkey_supports_algorithm(hs->ssl, pkey, sigalg, is_verify=true)) {
 *   OPENSSL_PUT_ERROR(SSL, SSL_R_WRONG_SIGNATURE_TYPE);
 *   *out_alert = SSL_AD_ILLEGAL_PARAMETER;
 *   return false;
 * }
 * ```
 * and the TLS 1.2 client sends that alert for the ServerKeyExchange signature
 * (ssl/handshake_client.cc `do_read_server_key_exchange`):
 * `uint8_t alert = SSL_AD_DECODE_ERROR; if (!tls12_check_peer_sigalg(hs,
 * &alert, signature_algorithm, hs->peer_pubkey.get())) { ssl_send_alert(ssl,
 * SSL3_AL_FATAL, alert); }`. The RSA-PSS key-size gate
 * (`EVP_PKEY_size(pkey) < 2 * EVP_MD_size(...) + 2`) lives inside
 * `ssl_pkey_supports_algorithm` (ssl/ssl_privkey.cc), i.e. inside the SAME
 * conjunct — a PSS-restricted key that is too small for the hash is therefore
 * illegal_parameter too, not handshake_failure.
 *
 * WHY a dedicated class: the error-to-alert mapping routes by class identity
 * BEFORE the legacy message-substring fallback, so this error sends
 * illegal_parameter (47) even though its message deliberately carries neither
 * the "illegal" nor the "downgrade" substring. A subclass of
 * {@link TlsHandshakeError} with phase fixed to "server_key_exchange".
 */
export class Tls12WrongSignatureSchemeError extends TlsHandshakeError {
    /** The rejected 16-bit SignatureAndHashAlgorithm wire pair (hash<<8 | signature). */
    public readonly schemeWire: number;

    constructor(schemeWire: number, message: string, options?: { cause?: Error }) {
        // The detail message becomes the cause so TlsHandshakeError renders it
        // into the standard "TLS handshake failed during server_key_exchange: …"
        // message AND programmatic access to `.cause.message` stays uniform
        // with every other handshake-phase error (TlsCertificateError pattern).
        const cause = options?.cause ?? new Error(message);
        super("server_key_exchange", { cause });
        this.name = "Tls12WrongSignatureSchemeError";
        this.schemeWire = schemeWire;
    }
}

// ---------------------------------------------------------------------------
// TLS 1.2 ServerHello policy errors.
//
// Four classes, one per BoringSSL alert outcome, so the error-to-alert mapping
// (src/tls.ts) routes by CLASS identity — the same fail-closed pattern as the
// ServerKeyExchange classes above. Every class is a subclass of
// {@link TlsHandshakeError} with phase fixed to "server_hello" (the message
// whose fields/extensions were rejected) so the phase-based diagnostics keep
// working; `kind` stays the inherited "TlsHandshakeError".
// ---------------------------------------------------------------------------

/**
 * The TLS 1.2 ServerHello negotiated a protocol version this client does not
 * support. BoringSSL answers `ssl_supports_version` failure with
 * SSL_R_UNSUPPORTED_PROTOCOL + SSL_AD_PROTOCOL_VERSION
 * (ssl/handshake_client.cc `do_read_server_hello`: "ssl_send_alert(ssl,
 * SSL3_AL_FATAL, SSL_AD_PROTOCOL_VERSION)"), so the class identity lets the
 * error-to-alert mapping send protocol_version (70) by TYPE.
 */
export class Tls12ProtocolVersionError extends TlsHandshakeError {
    /** The rejected 16-bit negotiated version (wire form). */
    public readonly versionWire: number;

    constructor(versionWire: number, message: string, options?: { cause?: Error }) {
        const cause = options?.cause ?? new Error(message);
        super("server_hello", { cause });
        this.name = "Tls12ProtocolVersionError";
        this.versionWire = versionWire;
    }
}

/**
 * The TLS 1.2 ServerHello (or one of its extensions) was malformed: a
 * truncated field, an over-length vector, a malformed extension body, or a
 * duplicate extension. Every branch of BoringSSL's ServerHello reader and its
 * TLS 1.2 extension scanner answers with SSL_R_DECODE_ERROR +
 * SSL_AD_DECODE_ERROR (ssl/handshake_client.cc `ssl_parse_server_hello`;
 * ssl/extensions.cc `ssl_scan_serverhello_tlsext` →
 * `tls1_check_duplicate_extensions` and the per-handler default alert), so
 * the error-to-alert mapping sends decode_error (50) by TYPE.
 */
export class Tls12ServerHelloDecodeError extends TlsHandshakeError {
    constructor(message: string, options?: { cause?: Error }) {
        const cause = options?.cause ?? new Error(message);
        super("server_hello", { cause });
        this.name = "Tls12ServerHelloDecodeError";
    }
}

/**
 * The TLS 1.2 ServerHello carried an extension this client cannot accept:
 * a type it does not know, one it never sent, or one reserved to TLS 1.3
 * ServerHellos. BoringSSL answers all three with SSL_R_UNEXPECTED_EXTENSION +
 * SSL_AD_UNSUPPORTED_EXTENSION (ssl/extensions.cc
 * `ssl_scan_serverhello_tlsext`: unknown type 4143-4148, never-sent 4153-4159;
 * `forbid_parse_serverhello` 480-490), so the error-to-alert mapping sends
 * unsupported_extension (110) by TYPE.
 */
export class Tls12UnsupportedExtensionError extends TlsHandshakeError {
    /** The rejected 16-bit extension type. */
    public readonly extensionTypeWire: number;

    constructor(extensionTypeWire: number, message: string, options?: { cause?: Error }) {
        const cause = options?.cause ?? new Error(message);
        super("server_hello", { cause });
        this.name = "Tls12UnsupportedExtensionError";
        this.extensionTypeWire = extensionTypeWire;
    }
}

/**
 * A TLS 1.2 ServerHello field carried an illegal or unacceptable value: a
 * downgrade sentinel in ServerHello.random, a cipher suite outside what this
 * client offered, a non-zero compression method, a session-id echo without a
 * offered session, an ALPN protocol outside the advertised list, an
 * ec_point_formats list without the mandatory uncompressed format, or a
 * duplicated supported_versions extension. BoringSSL answers every one of
 * these with SSL_AD_ILLEGAL_PARAMETER from the same function
 * (ssl/handshake_client.cc `do_read_server_hello`: SSL_R_TLS13_DOWNGRADE,
 * SSL_R_WRONG_CIPHER_RETURNED, SSL_R_UNSUPPORTED_COMPRESSION_ALGORITHM,
 * SSL_R_SERVER_ECHOED_INVALID_SESSION_ID; ssl/extensions.cc ext_alpn
 * SSL_R_INVALID_ALPN_PROTOCOL and ext_ec_point's missing-uncompressed check;
 * ssl/handshake.cc `ssl_parse_extensions` SSL_R_DUPLICATE_EXTENSION), so the
 * error-to-alert mapping sends illegal_parameter (47) by TYPE.
 */
export class Tls12IllegalParameterError extends TlsHandshakeError {
    constructor(message: string, options?: { cause?: Error }) {
        const cause = options?.cause ?? new Error(message);
        super("server_hello", { cause });
        this.name = "Tls12IllegalParameterError";
    }
}

/**
 * A ServerHello validated by the TLS 1.3 parser carried a legacy_version other
 * than 0x0303. RFC 8446 §4.1.3: "TLS 1.3 ServerHellos MUST set legacy_version
 * to 0x0303." BoringSSL's TLS 1.3 re-parse enforces exactly that in its
 * "RFC 8446 fixes some legacy values" gate
 *
 * ```
 * if (out->legacy_version != expected_version ||  // expected: TLS1_2_VERSION
 *     out->compression_method != 0 || ...) {
 *   OPENSSL_PUT_ERROR(SSL, SSL_R_DECODE_ERROR);
 *   *out_alert = SSL_AD_DECODE_ERROR;
 *   return false;
 * }
 * ```
 * (parse_server_hello_tls13, ssl/tls13_client.cc:106-131) — decode_error (50),
 * NOT the TLS 1.2 path's protocol_version/illegal_parameter outcomes. The case
 * is reachable through {@link parseServerHello} (and hence connectTls): the
 * handshake driver reads the ServerHello through the version-seam policy
 * (parseTls12ServerHello), whose tls13-candidate outcome hands the same bytes
 * to this parser — a ServerHello with legacy_version 0x0304 and
 * supported_versions 0x0304 selects that seam and reaches this check.
 *
 * WHY a dedicated class (not Tls12ServerHelloDecodeError): this is the TLS 1.3
 * re-parse's rule and its own reader answers it — the class name documents
 * which machine rejected, while routing to the same decode_error alert by
 * class identity, BEFORE the legacy message-substring fallback. A subclass of
 * {@link TlsHandshakeError} with phase fixed to "server_hello".
 */
export class Tls13ServerHelloLegacyVersionError extends TlsHandshakeError {
    /** The rejected 16-bit legacy_version wire value. */
    public readonly legacyVersionWire: number;

    constructor(legacyVersionWire: number, message?: string, options?: { cause?: Error }) {
        const cause = options?.cause ?? new Error(
            message
            ?? `TLS 1.3 ServerHello legacy_version must be 0x0303 (RFC 8446 §4.1.3), got 0x${legacyVersionWire.toString(16).padStart(4, "0")} (BoringSSL parse_server_hello_tls13, SSL_R_DECODE_ERROR)`,
        );
        super("server_hello", { cause });
        this.name = "Tls13ServerHelloLegacyVersionError";
        this.legacyVersionWire = legacyVersionWire;
    }
}

/**
 * Why a TLS 1.3 ServerHello was rejected by {@link parseServerHello}'s policy
 * gates. One reason per acceptance rule, at the granularity BoringSSL's client
 * answers them (ssl/tls13_client.cc `do_read_hello_retry_request` /
 * `do_read_server_hello`, ssl/handshake_client.cc `ssl_parse_server_hello` /
 * `parse_server_version`, ssl/ssl_versions.cc `ssl_supports_version`); each
 * reason maps to the alert BoringSSL sends for that failure.
 */
export type Tls13ServerHelloFailureReason =
    /** The selected cipher suite was not one this client offered (SSL_R_WRONG_CIPHER_RETURNED). */
    | "cipher-suite-not-offered"
    /** The supported_versions extension selected a version absent from the offered list. */
    | "version-not-offered"
    /** The selected version is outside this client's supported set (SSL_R_UNSUPPORTED_PROTOCOL). */
    | "unsupported-version"
    /** ServerHello.random ends in a RFC 8446 §4.1.3 downgrade sentinel (SSL_R_TLS13_DOWNGRADE). */
    | "downgrade-sentinel"
    /** compression_method was not the null method (SSL_R_DECODE_ERROR in the TLS 1.3 re-parse). */
    | "compression-method"
    /** The required supported_versions extension was absent (SSL_R_SECOND_SERVERHELLO_VERSION_MISMATCH). */
    | "missing-supported-versions"
    /** The supported_versions body was not exactly one uint16 (SSL_R_DECODE_ERROR). */
    | "malformed-supported-versions";

/**
 * A TLS 1.3 ServerHello policy violation (RFC 8446 §4.1.3, §4.2.1). A subclass
 * of {@link TlsHandshakeError} with phase fixed to "server_hello" whose `alert`
 * is the RFC 8446 §6 description BoringSSL sends for the matched rule — the
 * connection's abort path forwards it by CLASS identity (the class-first table
 * in `errorToAlertDescription`), before the legacy message-substring fallback.
 *
 * BoringSSL names the alert per violation rather than answering every
 * ServerHello rejection with handshake_failure: the cipher check in
 * `do_read_hello_retry_request` (ssl/tls13_client.cc:208-216) and its recheck
 * in `do_read_server_hello` (:452-456) send SSL_R_WRONG_CIPHER_RETURNED +
 * SSL_AD_ILLEGAL_PARAMETER; the TLS 1.3 re-parse's fixed-legacy-values gate
 * (`parse_server_hello_tls13`, :125-131) sends SSL_R_DECODE_ERROR +
 * SSL_AD_DECODE_ERROR; the supported_versions recheck (:498-507) sends
 * SSL_R_SECOND_SERVERHELLO_VERSION_MISMATCH + SSL_AD_ILLEGAL_PARAMETER; the
 * version-support gate (`ssl_supports_version`, ssl/handshake_client.cc
 * :573-576) sends SSL_R_UNSUPPORTED_PROTOCOL + SSL_AD_PROTOCOL_VERSION; and
 * the TLS 1.2 anti-downgrade check (ssl/handshake_client.cc:658-675) sends
 * SSL_R_TLS13_DOWNGRADE + SSL_AD_ILLEGAL_PARAMETER.
 *
 * The pre-existing {@link Tls13ServerHelloDecodeError} (truncated grammar) and
 * {@link Tls13ServerHelloLegacyVersionError} (legacy_version != 0x0303) cover
 * the grammar's decode_error outcomes; this class covers the gates that used
 * to throw a bare `TlsHandshakeError`, which the phase fallback mapped to
 * handshake_failure (40).
 */
export class Tls13ServerHelloError extends TlsHandshakeError {
    public readonly reason: Tls13ServerHelloFailureReason;
    /** RFC 8446 §6 alert description the connection sends before teardown. */
    public readonly alert: number;

    constructor(reason: Tls13ServerHelloFailureReason, alert: number, message: string) {
        super("server_hello", { cause: new Error(message) });
        this.name = "Tls13ServerHelloError";
        this.reason = reason;
        this.alert = alert;
    }
}

/**
 * The TLS 1.3 CertificateVerify's signature scheme failed the
 * offered-list / certificate-key compatibility gate. BoringSSL's TLS 1.3
 * client runs `tls12_check_peer_sigalg` on the CertificateVerify scheme
 * (tls13_process_certificate_verify, ssl/tls13_both.cc:353-356: `if
 * (!tls12_check_peer_sigalg(hs, &alert, signature_algorithm,
 * hs->peer_pubkey.get())) ssl_send_alert(ssl, SSL3_AL_FATAL, alert)`), which
 * makes ONE conjunct of the two checks this package separates for the message
 * text but rejects identically:
 *
 * ```
 * // The peer must have selected an algorithm that is consistent with its public
 * // key, the TLS version, and what we advertised.
 * Span<const uint16_t> sigalgs = tls12_get_verify_sigalgs(hs);
 * if (std::find(sigalgs.begin(), sigalgs.end(), sigalg) == sigalgs.end() ||
 *     !ssl_pkey_supports_algorithm(hs->ssl, pkey, sigalg, is_verify=true)) {
 *   OPENSSL_PUT_ERROR(SSL, SSL_R_WRONG_SIGNATURE_TYPE);
 *   *out_alert = SSL_AD_ILLEGAL_PARAMETER;
 * ```
 * (ssl/extensions.cc tls12_check_peer_sigalg:336-350.) The second operand —
 * ssl_pkey_supports_algorithm (ssl/ssl_privkey.cc:107-166) — is where the
 * key rules live, applied to the END-ENTITY certificate's public key: the
 * scheme's key TYPE must equal the key's (EVP_PKEY_id vs alg->pkey_type), the
 * RSASSA-PSS modulus-size floor (`EVP_PKEY_size(pkey) < 2 * EVP_MD_size + 2`
 * — 1024-bit RSA is too small for rsa_pss_rsae_sha512), and — TLS 1.3 only —
 * the table's tls13_ok flag (rsa_pkcs1_* are certificate-only) plus the ECDSA
 * curve match (`EVP_PKEY_get_ec_curve_nid(pkey) != alg->curve` → e.g. a
 * P-384 key cannot sign ecdsa_secp256r1_sha256). The same gate re-runs inside
 * ssl_public_key_verify → setup_ctx (ssl/ssl_privkey.cc:265-283) before the
 * actual signature verification, so the scheme/key rule always precedes
 * SSL_R_BAD_SIGNATURE.
 *
 * This class covers BOTH conjuncts (not offered by this client, or
 * incompatible with the certificate key) because BoringSSL answers them with
 * ONE alert. WHY a dedicated class: the error-to-alert mapping routes by class
 * identity BEFORE the legacy message-substring fallback, so this error sends
 * illegal_parameter (47) by TYPE — its message deliberately carries neither
 * the "illegal" nor the "downgrade" substring. A subclass of
 * {@link TlsHandshakeError} with phase fixed to "certificate_verify" (the
 * message whose scheme was rejected).
 */
export class Tls13WrongSignatureSchemeError extends TlsHandshakeError {
    /** The rejected 16-bit signature scheme wire code. */
    public readonly schemeWire: number;

    constructor(schemeWire: number, message: string, options?: { cause?: Error }) {
        // The detail message becomes the cause so TlsHandshakeError renders it
        // into the standard "TLS handshake failed during certificate_verify:
        // …" message AND programmatic access to `.cause.message` stays uniform
        // with every other handshake-phase error (TlsCertificateError pattern).
        const cause = options?.cause ?? new Error(message);
        super("certificate_verify", { cause });
        this.name = "Tls13WrongSignatureSchemeError";
        this.schemeWire = schemeWire;
    }
}

/**
 * A peer used ML-DSA (FIPS 204) — a signature scheme this package ADVERTISES
 * (mldsa44/65/87, for fingerprint parity with Chrome 158) but cannot VERIFY,
 * because no CryptoProvider in this stack has an ML-DSA backend.
 *
 * Thrown at the two HANDSHAKE verification entry points, fail-closed, before
 * any provider call:
 * - a TLS 1.3 CertificateVerify whose scheme is mldsa44/65/87, or whose
 *   end-entity certificate SPKI is an ML-DSA key
 *   (id-ML-DSA-44/65/87 = 2.16.840.1.101.3.4.3.17/.18/.19 —
 *   draft-ietf-tls-mldsa-06 Table 1);
 * - a TLS 1.2 ServerKeyExchange in the same two situations.
 *
 * WHY illegal_parameter (47): BoringSSL's `ssl_pkey_supports_algorithm`
 * (ssl/ssl_privkey.cc:145-149) makes an ML-DSA scheme require an ML-DSA key
 * (`EVP_PKEY_id(pkey) != alg->pkey_type` → false) and an ML-DSA key match only
 * the ML_DSA rows; a peer whose scheme/key pair this client cannot verify fails
 * that gate, and `tls12_check_peer_sigalg` (ssl/extensions.cc:352-363) answers
 * with SSL_R_WRONG_SIGNATURE_TYPE + SSL_AD_ILLEGAL_PARAMETER. The class
 * identity routes the alert by TYPE (see src/tls.ts `errorToAlertDescription`).
 *
 * `scheme` is the peer's scheme NAME (e.g. "mldsa44") so the message names it;
 * `schemeWire` is its 16-bit code. A subclass of {@link TlsHandshakeError};
 * `phase` names the message that carried the signature.
 */
export class TlsMlDsaUnsupportedError extends TlsHandshakeError {
    /** The ML-DSA scheme name the peer used (e.g. "mldsa44"). */
    public readonly scheme: string;
    /** The rejected 16-bit signature scheme wire code. */
    public readonly schemeWire: number;

    constructor(phase: HandshakePhase, scheme: string, schemeWire: number, keyKind: string) {
        const detail = `ML-DSA signature scheme ${scheme} (0x${schemeWire.toString(16).padStart(4, "0")}) cannot be verified: this stack has no ML-DSA backend (FIPS 204), and the peer's ${keyKind} is not verifiable with it`;
        super(phase, { cause: new Error(detail) });
        this.name = "TlsMlDsaUnsupportedError";
        this.scheme = scheme;
        this.schemeWire = schemeWire;
    }
}

/**
 * A TLS 1.2 record failed AEAD authentication — an authentication-tag
 * mismatch (tampered ciphertext), a replayed or out-of-order record (the
 * sequence number feeds the nonce and the AAD, so a record replayed against a
 * moved counter fails the tag), or a truncated fragment. BoringSSL answers
 * every Open failure the same way:
 *
 * ```
 * if (!ssl->s3->aead_read_ctx->Open(...)) {
 *   OPENSSL_PUT_ERROR(SSL, SSL_R_DECRYPTION_FAILED_OR_BAD_RECORD_MAC);
 *   *out_alert = SSL_AD_BAD_RECORD_MAC;
 *   return ssl_open_record_error;
 * }
 * ```
 * (tls_open_record, ssl/tls_record.cc:188-192) — bad_record_mac (20), NOT
 * decrypt_error: decrypt_error is reserved for handshake-cryptographic
 * failures (Finished, CertificateVerify), never record protection. The
 * connection is torn down.
 *
 * WHY a dedicated class: the error-to-alert mapping routes by class identity
 * BEFORE the phase fallback, so this error sends bad_record_mac by TYPE. A
 * subclass of {@link TlsHandshakeError}; `phase` names the record position.
 */
export class Tls12BadRecordMacError extends TlsHandshakeError {
    constructor(phase: HandshakePhase, message: string, options?: { cause?: Error }) {
        const cause = options?.cause ?? new Error(message);
        super(phase, { cause });
        this.name = "Tls12BadRecordMacError";
    }
}

/**
 * A TLS 1.2 record exceeded the RFC 5246 §6.2.1 size limits: the ciphertext
 * fragment (which includes the AEAD tag and the GCM explicit nonce) over
 * 2^14 + 2048, or the opened plaintext over 2^14. BoringSSL answers both with
 * record_overflow:
 *
 * ```
 * if (ciphertext_len > SSL3_RT_MAX_ENCRYPTED_LENGTH) {
 *   OPENSSL_PUT_ERROR(SSL, SSL_R_ENCRYPTED_LENGTH_TOO_LONG);
 *   *out_alert = SSL_AD_RECORD_OVERFLOW;            // tls_record.cc:134-136
 * ```
 * and after decryption `out->size() > SSL3_RT_MAX_PLAIN_LENGTH` →
 * SSL_R_DATA_LENGTH_TOO_LONG + SSL_AD_RECORD_OVERFLOW (:203-208).
 *
 * WHY a dedicated class: the error-to-alert mapping routes by class identity
 * BEFORE the phase fallback, so this error sends record_overflow (22) by
 * TYPE. A subclass of {@link TlsHandshakeError}; `phase` names the record
 * position.
 */
export class Tls12RecordOverflowError extends TlsHandshakeError {
    constructor(phase: HandshakePhase, message: string, options?: { cause?: Error }) {
        const cause = options?.cause ?? new Error(message);
        super(phase, { cause });
        this.name = "Tls12RecordOverflowError";
    }
}

/**
 * A server flight message arrived out of the sequence the negotiated TLS 1.2
 * key exchange fixes, or one the sequence requires was missing. BoringSSL
 * answers both shapes with SSL_R_UNEXPECTED_MESSAGE +
 * SSL_AD_UNEXPECTED_MESSAGE:
 *
 * - a REQUIRED ServerKeyExchange that never arrives —
 *   `ssl_cipher_requires_server_key_exchange` is true exactly for the ECDHE
 *   suites (ssl/ssl_cipher.cc:1157-1161), so for this client's eight ECDHE
 *   suites a flight that moves on without one aborts:
 *   ```
 *   if (msg.type != SSL3_MT_SERVER_KEY_EXCHANGE) {
 *     if (ssl_cipher_requires_server_key_exchange(hs->new_cipher)) {
 *       OPENSSL_PUT_ERROR(SSL, SSL_R_UNEXPECTED_MESSAGE);
 *       ssl_send_alert(ssl, SSL3_AL_FATAL, SSL_AD_UNEXPECTED_MESSAGE);
 *   ```
 *   (ssl/handshake_client.cc `do_read_server_key_exchange`:1073-1081).
 * - a message of the wrong type where the sequence expects one —
 *   `ssl_check_message_type` (ssl/handshake.cc:418-431) aborts with
 *   SSL_R_UNEXPECTED_OPERATION_OR_DATA... on mismatch it raises
 *   SSL_R_UNEXPECTED_MESSAGE + SSL_AD_UNEXPECTED_MESSAGE, and the same
 *   disposition covers the excess-data check after ServerHelloDone
 *   (`SSL_R_EXCESS_HANDSHAKE_DATA` + SSL_AD_UNEXPECTED_MESSAGE,
 *   ssl/handshake_client.cc:1232-1238).
 *
 * WHY a dedicated class: the error-to-alert mapping routes by class identity
 * BEFORE the legacy message-substring fallback, so this error sends
 * unexpected_message (10) by TYPE. `phase` is the handshake position the
 * expected message belongs to (the caller's diagnostics report WHERE the
 * flight went wrong). A subclass of {@link TlsHandshakeError}.
 */
export class Tls12UnexpectedMessageError extends TlsHandshakeError {
    /** The handshake message type the flight carried, if a message arrived at all. */
    public readonly receivedTypeWire: number | undefined;

    constructor(phase: HandshakePhase, message: string, receivedTypeWire?: number, options?: { cause?: Error }) {
        const cause = options?.cause ?? new Error(message);
        super(phase, { cause });
        this.name = "Tls12UnexpectedMessageError";
        this.receivedTypeWire = receivedTypeWire;
    }
}

/**
 * The CertificateVerify message body was not the wire grammar BoringSSL's TLS
 * 1.3 client parses — `signature_scheme(2) || signature_length(2) ||
 * signature(N)` with NOTHING trailing:
 *
 * ```
 * if (!CBS_get_u16(&body, &signature_algorithm) ||        //
 *     !CBS_get_u16_length_prefixed(&body, &signature) ||  //
 *     CBS_len(&body) != 0) {
 *   OPENSSL_PUT_ERROR(SSL, SSL_R_DECODE_ERROR);
 *   ssl_send_alert(ssl, SSL3_AL_FATAL, SSL_AD_DECODE_ERROR);
 *   return false;
 * }
 * ```
 * (tls13_process_certificate_verify, ssl/tls13_both.cc:343-349) — every
 * truncation, length overrun and trailing byte is decode_error (50), NOT the
 * decrypt_error the phase routing would send for an untyped failure, and not
 * the tolerated-trailing-bytes behavior of a bare subarray slice.
 *
 * WHY a dedicated class: the error-to-alert mapping routes by class identity
 * BEFORE the phase fallback, so this error sends decode_error by TYPE. The
 * scheme/key rejection and the bad signature have their own dispositions
 * (illegal_parameter / decrypt_error) and their own classes. A subclass of
 * {@link TlsHandshakeError} with phase fixed to "certificate_verify".
 */
export class Tls13CertificateVerifyDecodeError extends TlsHandshakeError {
    constructor(message: string, options?: { cause?: Error }) {
        const cause = options?.cause ?? new Error(message);
        super("certificate_verify", { cause });
        this.name = "Tls13CertificateVerifyDecodeError";
    }
}

/**
 * The ServerHello body a TLS 1.3-shaped parser was reading was TRUNCATED —
 * a field that ran past the end of the message (BoringSSL's ServerHello
 * grammar reader answers every truncated CBS read with
 * `OPENSSL_PUT_ERROR(SSL, SSL_R_DECODE_ERROR)` +
 * `ssl_send_alert(ssl, SSL3_AL_FATAL, SSL_AD_DECODE_ERROR)`,
 * ssl_parse_server_hello, ssl/handshake_client.cc). decode_error (50), not
 * the handshake_failure the untyped phase fallback would send.
 *
 * The legacy_version rule has its own class
 * ({@link Tls13ServerHelloLegacyVersionError}); this class covers the
 * grammar's truncation guards. A subclass of {@link TlsHandshakeError} with
 * phase fixed to "server_hello".
 */
export class Tls13ServerHelloDecodeError extends TlsHandshakeError {
    constructor(message: string, options?: { cause?: Error }) {
        const cause = options?.cause ?? new Error(message);
        super("server_hello", { cause });
        this.name = "Tls13ServerHelloDecodeError";
    }
}

/**
 * A handshake message arrived that the negotiated handshake form forbids —
 * a certificate-family message in a resumed (PSK) handshake, or any wrong
 * type inside a server flight. BoringSSL maps every such mismatch to
 * `unexpected_message` (ssl/handshake.cc `ssl_check_message_type`). A
 * subclass of TlsHandshakeError so phase-based handling keeps working; the
 * `alert` is fixed to UNEXPECTED_MESSAGE.
 */
export class TlsUnexpectedMessageError extends TlsHandshakeError {
    /** Handshake message type the state machine required. */
    public readonly expected: string;
    /** Handshake message type that arrived. */
    public readonly received: string;
    /** True when the current handshake is a PSK resumption. */
    public readonly resumed: boolean;
    public readonly alert: number = AlertDescription.UNEXPECTED_MESSAGE;

    constructor(expected: string, received: string, resumed: boolean) {
        super("server_hello", {
            cause: new Error(
                `unexpected ${received} message${resumed ? " in a resumed handshake" : ""} — expected ${expected}`,
            ),
        });
        this.name = "TlsUnexpectedMessageError";
        this.expected = expected;
        this.received = received;
        this.resumed = resumed;
    }
}

/** Narrow a caught error to a typed TLS error, or wrap it in {@link TlsError}. */

export function ensureTlsError(e: unknown): TlsError {
    if (e instanceof TlsError) {
        return e;
    }
    if (e instanceof Error) {
        return new TlsError(e.message, {}, { cause: e });
    }
    return new TlsError(typeof e === "string" ? e : "unknown TLS error");
}

void assertNever; // referenced for tree-shaking safety in bundlers
