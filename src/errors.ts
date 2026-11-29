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
    | "application";

/** The TLS handshake failed at a specific phase. */
export class TlsHandshakeError extends Error {
    public readonly kind = "TlsHandshakeError" as const;
    public readonly phase: HandshakePhase;
    public override readonly cause: Error | undefined;

    constructor(phase: HandshakePhase, options?: { cause?: Error }) {
        const cause = options?.cause;
        // Surface the underlying cause in the message so the specific reason is
        // visible without drilling into `.cause`; the cause is still attached for
        // programmatic inspection (matching the convention in the other test files).
        super(cause ? `TLS handshake failed during ${phase}: ${cause.message}` : `TLS handshake failed during ${phase}`);
        this.name = "TlsHandshakeError";
        this.phase = phase;
        this.cause = cause;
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
     * error's `details.nameConstraint` carries the discriminated outcome
     * (`excluded` matched an excludedSubtrees entry, `not-permitted` matched
     * no permittedSubtrees entry, `unsupported-name-form` is the critical
     * constraint on a name form this verifier does not process,
     * `subject-email-unreadable` the subject emailAddress that cannot be
     * parsed under an rfc822Name constraint, `too-many-checks` the DoS
     * guard at 2^20 name/constraint pairs). Constraints never apply to the
     * certificate that carries them; the leaf's own nameConstraints apply to
     * nothing (nothing follows it).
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
 * A certificate carries a KNOWN extension whose VALUE is structurally
 * malformed (RFC 5280 §4.2 extension syntax; BoringSSL parses these values
 * unconditionally in `ParsedCertificate::Create` — critical or not — and a
 * failed parse rejects the whole certificate: `kFailedParsingBasicConstraints`,
 * `kFailedParsingKeyUsage`, `kFailedParsingSubjectAltName`,
 * `kFailedParsingNameConstraints`, `kFailedParsingAia`, `kFailedParsingPolicies`,
 * `kFailedParsingPolicyConstraints`, `kFailedParsingPolicyMappings`,
 * `kFailedParsingInhibitAnyPolicy`, `kFailedParsingSubjectKeyIdentifier`,
 * `kFailedParsingAuthorityKeyIdentifier`).
 *
 * A SUBCLASS of TlsHandshakeError (phase "certificate") so the existing
 * phase-based alert mapping keeps working; `extensionOid` names the offending
 * extension so callers can match without parsing the message.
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
 * Certificate validation failed for a specific, typed reason (RFC 5280 §6.1
 * path validation or a missing trust anchor). A subclass of
 * {@link TlsHandshakeError} with phase fixed to "certificate" so the existing
 * phase-based alert mapping (bad_certificate) and diagnostics keep working.
 * `kind` stays the inherited "TlsHandshakeError" (the base pins the literal
 * type; every handshake-phase failure IS a TlsHandshakeError) — `reason` is
 * the discriminator callers match on, via instanceof TlsCertificateError.
 *
 * `details` carries the structured outcome payload where one exists — for
 * `name-constraint-violation` it holds `nameConstraint`, the discriminated
 * BoringSSL outcome object (kind excluded / not-permitted /
 * unsupported-name-form / subject-email-unreadable / too-many-checks plus the
 * offending form and name) — so callers can match on it without parsing
 * messages. Reasons without a payload carry `{}`.
 */
export class TlsCertificateError extends TlsHandshakeError {
    public readonly reason: CertificateFailureReason;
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
 * unsatisfiable — e.g. an explicit certificate-verification mode without any
 * trust anchors, `"chrome"` together with a sub-policy override, or both the
 * legacy `trustAnchors` field and `certificatePolicy.trustAnchors`. Thrown at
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
    /** A record arrived that the current state cannot process (e.g. interleaved with a fragmented handshake message, RFC 8446 §5.1). */
    UNEXPECTED_MESSAGE: 10,
    /** Unacceptable cipher suite or version negotiation. */
    HANDSHAKE_FAILURE: 40,
    /** Certificate chain validation or hostname check failed. */
    BAD_CERTIFICATE: 42,
    /** A handshake parameter was illegal or inconsistent (e.g. downgrade sentinel, ALPS ack without ALPN). */
    ILLEGAL_PARAMETER: 47,
    /** A message could not be decoded (e.g. a protected record whose outer type is not application_data). */
    DECODE_ERROR: 50,
    /** A handshake cryptographic operation failed (signature or Finished mismatch). */
    DECRYPT_ERROR: 51,
    /** A record exceeds its length limit (RFC 8446 §6.2 record_overflow 22 = TLS1_AD_RECORD_OVERFLOW, include/openssl/tls1.h:29, pin 0a0009998fa180695f3e2071805dc03c9a5f3124). */
    RECORD_OVERFLOW: 22,
    /** Unexpected exception not covered by a more specific alert. */
    INTERNAL_ERROR: 80,
    /** A required extension was absent (RFC 8446 §6; BoringSSL tls1.h TLS1_AD_MISSING_EXTENSION). */
    MISSING_EXTENSION: 109,
    /** The server selected a PSK identity we did not offer (RFC 8446 §4.2.11; BoringSSL tls1.h TLS1_AD_UNKNOWN_PSK_IDENTITY). */
    UNKNOWN_PSK_IDENTITY: 115,
    /** A server extension the ClientHello never offered (e.g. an unsolicited ALPS ack or pre_shared_key). */
    UNSUPPORTED_EXTENSION: 110,
} as const;

/** Union of alert-description values this client can send. */
export type AlertDescription = (typeof AlertDescription)[keyof typeof AlertDescription];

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
