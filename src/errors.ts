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
    | "path-too-long";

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

    constructor(reason: CertificateFailureReason, message: string, options?: { cause?: Error }) {
        // The detail message becomes the cause so TlsHandshakeError renders it
        // into the standard "TLS handshake failed during certificate: …"
        // message AND programmatic access to `.cause.message` stays uniform
        // with every other certificate-phase error.
        const cause = options?.cause ?? new Error(message);
        super("certificate", { cause });
        this.name = "TlsCertificateError";
        this.reason = reason;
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
    /** Unacceptable cipher suite or version negotiation. */
    HANDSHAKE_FAILURE: 40,
    /** Certificate chain validation or hostname check failed. */
    BAD_CERTIFICATE: 42,
    /** A handshake parameter was illegal or inconsistent (e.g. downgrade sentinel). */
    ILLEGAL_PARAMETER: 47,
    /** A handshake message was malformed and could not be decoded (e.g. a TLS 1.2 CertificateRequest with an empty/odd signature-algorithms list). */
    DECODE_ERROR: 50,
    /** A handshake cryptographic operation failed (signature or Finished mismatch). */
    DECRYPT_ERROR: 51,
    /** Unexpected exception not covered by a more specific alert. */
    INTERNAL_ERROR: 80,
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
 * A TLS 1.2 cipher-suite code outside the supported set was looked up.
 *
 * The six TLS 1.2 ECDHE AEAD suites (RFC 5288 §8, RFC 7905 §4) are the only
 * TLS 1.2 suites this programme accepts; the CBC and static-RSA suites some
 * browsers advertise are deliberately out of scope, so the lookup fails with
 * this typed error instead of accepting the suite silently.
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
