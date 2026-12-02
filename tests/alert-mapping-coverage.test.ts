/**
 * Coverage tests for defensive error branches in tls.ts.
 *
 * Covers the private errorToAlertDescription() mapping (RFC 8446 §6) and the
 * handleKeyUpdate() empty-body guard (RFC 8446 §4.6.3). These branches are
 * exercised by constructing the appropriate typed error objects and invoking
 * the methods through a type-narrowed accessor — no source modification needed.
 *
 * Branches covered:
 * - errorToAlertDescription: cause message includes "downgrade" → ILLEGAL_PARAMETER
 * - errorToAlertDescription: cause message includes "illegal" → ILLEGAL_PARAMETER
 * - errorToAlertDescription: TlsHandshakeError phase "certificate" → BAD_CERTIFICATE
 * - errorToAlertDescription: cause message includes "unsupported_extension" → UNSUPPORTED_EXTENSION
 * - errorToAlertDescription: cause is TlsDecryptError → DECRYPT_ERROR
 * - errorToAlertDescription: TLS 1.2 classes route by class BEFORE the legacy
 *   substrings (Tls12BadSignatureError → DECRYPT_ERROR; Tls12UnsupportedGroupError /
 *   Tls12BadEcdhePointError / Tls12WrongSignatureSchemeError → ILLEGAL_PARAMETER;
 *   the TLS 1.2 ServerHello classes Tls12ProtocolVersionError → PROTOCOL_VERSION,
 *   Tls12UnsupportedExtensionError → UNSUPPORTED_EXTENSION,
 *   Tls12ServerHelloDecodeError → DECODE_ERROR, Tls12IllegalParameterError →
 *   ILLEGAL_PARAMETER; the TLS 1.3 classes Tls13ServerHelloLegacyVersionError →
 *   DECODE_ERROR and Tls13WrongSignatureSchemeError (CertificateVerify scheme
 *   vs certificate key) → ILLEGAL_PARAMETER; the TLS 1.2 flight class
 *   Tls12UnexpectedMessageError → UNEXPECTED_MESSAGE) — pinned with
 *   substring-free messages so disabling the class branch fails
 * - errorToAlertDescription: TlsHandshakeError phase "certificate_request" → DECODE_ERROR
 * - errorToAlertDescription: TlsMlDsaUnsupportedError (both certificate_verify
 *   and server_key_exchange phases) → ILLEGAL_PARAMETER
 * - handleKeyUpdate: body.length === 0 → throws TlsHandshakeError
 */

import { describe, it, expect } from "vitest";
import { TlsConnectionImpl } from "../src/tls.js";
import {
    Tls12BadEcdhePointError,
    Tls12BadSignatureError,
    Tls12IllegalParameterError,
    Tls12ProtocolVersionError,
    Tls12ServerHelloDecodeError,
    Tls12UnsupportedExtensionError,
    Tls12UnexpectedMessageError,
    Tls12UnsupportedGroupError,
    Tls12WrongSignatureSchemeError,
    Tls13CertificateVerifyDecodeError,
    Tls13ServerHelloDecodeError,
    Tls13ServerHelloLegacyVersionError,
    Tls13WrongSignatureSchemeError,
    TlsError,
    TlsHandshakeError,
    TlsMlDsaUnsupportedError,
    TlsDecryptError,
    AlertDescription,
    type TlsError as TlsErrorType,
} from "../src/errors.js";
import { createTestCryptoProvider } from "./test-helpers.js";

const crypto = createTestCryptoProvider();

/**
 * Access the private errorToAlertDescription method on a TlsConnectionImpl.
 * The connection is constructed without options (no transport needed) — the
 * method is pure and does not touch connection state.
 */
function errorToAlertDescription(error: TlsErrorType): number {
    const conn = new TlsConnectionImpl(undefined, crypto);
    return (
        conn as unknown as { errorToAlertDescription(e: TlsErrorType): number }
    ).errorToAlertDescription.call(conn, error);
}

/**
 * Invoke the private handleKeyUpdate method on a TlsConnectionImpl. The
 * empty-body guard fires before any connection state is accessed, so a bare
 * (optionless) instance is sufficient.
 */
function handleKeyUpdate(body: Uint8Array): Promise<void> {
    const conn = new TlsConnectionImpl(undefined, crypto);
    return (
        conn as unknown as { handleKeyUpdate(b: Uint8Array): Promise<void> }
    ).handleKeyUpdate.call(conn, body);
}

describe("errorToAlertDescription — ILLEGAL_PARAMETER for downgrade/illegal messages", () => {
    it("maps a 'downgrade' cause message to ILLEGAL_PARAMETER (47)", () => {
        const error = new TlsError("downgrade sentinel", {}, {
            cause: new TlsHandshakeError("server_hello", {
                cause: new Error("downgrade sentinel detected in ServerHello random"),
            }),
        });
        expect(errorToAlertDescription(error)).toBe(AlertDescription.ILLEGAL_PARAMETER);
    });

    it("maps an 'illegal' cause message to ILLEGAL_PARAMETER (47)", () => {
        const error = new TlsError("illegal parameter", {}, {
            cause: new TlsHandshakeError("server_hello", {
                cause: new Error("illegal parameter in key_share extension"),
            }),
        });
        expect(errorToAlertDescription(error)).toBe(AlertDescription.ILLEGAL_PARAMETER);
    });
});

describe("errorToAlertDescription — BAD_CERTIFICATE for certificate phase", () => {
    it("maps a certificate-phase TlsHandshakeError to BAD_CERTIFICATE (42)", () => {
        const error = new TlsError("cert failed", {}, {
            cause: new TlsHandshakeError("certificate", {
                cause: new Error("hostname does not match the leaf certificate"),
            }),
        });
        expect(errorToAlertDescription(error)).toBe(AlertDescription.BAD_CERTIFICATE);
    });
});

describe("errorToAlertDescription — UNSUPPORTED_EXTENSION for unsolicited server extensions", () => {
    it("maps an 'unsupported_extension' cause message to UNSUPPORTED_EXTENSION (110)", () => {
        const error = new TlsError("unsolicited ALPS ack", {}, {
            cause: new TlsHandshakeError("encrypted_extensions", {
                cause: new Error(
                    "server sent an unsolicited application_settings (ALPS) ack — aborting with fatal " +
                    "unsupported_extension (110)",
                ),
            }),
        });
        expect(errorToAlertDescription(error)).toBe(AlertDescription.UNSUPPORTED_EXTENSION);
    });
});

describe("errorToAlertDescription — DECRYPT_ERROR for TlsDecryptError cause", () => {
    it("maps a TlsDecryptError cause to DECRYPT_ERROR (51)", () => {
        const error = new TlsError("decrypt failed", {}, {
            cause: new TlsDecryptError("AES-128-GCM"),
        });
        expect(errorToAlertDescription(error)).toBe(AlertDescription.DECRYPT_ERROR);
    });
});

describe("handleKeyUpdate — empty body guard", () => {
    it("throws TlsHandshakeError when the body is empty (length 0)", async () => {
        await expect(handleKeyUpdate(new Uint8Array(0))).rejects.toThrow(TlsHandshakeError);
    });

    it("includes a descriptive cause message for the empty body", async () => {
        try {
            await handleKeyUpdate(new Uint8Array(0));
            expect.unreachable("expected handleKeyUpdate to throw");
        } catch (e) {
            const err = e as TlsHandshakeError;
            expect(err.cause?.message).toMatch(/too short for request_update/);
        }
    });
});

// ---------------------------------------------------------------------------
// TLS 1.2 classes (src/tls12): mapped by CLASS IDENTITY, checked BEFORE the
// legacy message-substring fallback (BoringSSL picks the alert from the
// failure reason — SSL_R_* → SSL_AD_*, sent from ssl/handshake_client.cc
// do_read_server_key_exchange). Every message below deliberately contains
// NEITHER the "illegal" nor the "downgrade" substring, so a test only passes
// while the class branch is actually reachable: disabling the class routing
// makes these fall through to the phase default (handshake_failure) and fail.
// ---------------------------------------------------------------------------

describe("errorToAlertDescription — TLS 1.2 classes route before legacy substrings", () => {
    /** Wrap a TlsHandshakeError subclass in the TlsError envelope the mapper receives. */
    const envelope = (handshakeError: TlsHandshakeError): TlsErrorType =>
        new TlsError("TLS 1.2 handshake failed", {}, { cause: handshakeError });

    it("maps Tls12BadSignatureError to DECRYPT_ERROR (51) — SSL_R_BAD_SIGNATURE", () => {
        const error = envelope(new Tls12BadSignatureError(
            "decrypt_error: ServerKeyExchange signature does not verify with the certificate public key (BoringSSL SSL_R_BAD_SIGNATURE, SSL_AD_DECRYPT_ERROR)",
        ));
        expect(errorToAlertDescription(error)).toBe(AlertDescription.DECRYPT_ERROR);
        expect(AlertDescription.DECRYPT_ERROR).toBe(51);
    });

    it("maps Tls12UnsupportedGroupError to ILLEGAL_PARAMETER (47) — SSL_R_WRONG_CURVE", () => {
        const handshakeError = new Tls12UnsupportedGroupError(
            0x001e,
            "TLS 1.2 ECDHE named group 0x001e (x448) is outside the supported set x25519, secp256r1, secp384r1 (BoringSSL SSL_R_WRONG_CURVE)",
        );
        expect(handshakeError.message).not.toContain("illegal");
        expect(errorToAlertDescription(envelope(handshakeError))).toBe(AlertDescription.ILLEGAL_PARAMETER);
        expect(AlertDescription.ILLEGAL_PARAMETER).toBe(47);
    });

    it("maps Tls12BadEcdhePointError to ILLEGAL_PARAMETER (47) — SSL_R_BAD_ECPOINT", () => {
        const handshakeError = new Tls12BadEcdhePointError(
            "TLS 1.2 secp256r1 public key must be the 65-byte uncompressed point 0x04 || X || Y (BoringSSL ECKeyShare::Decap, SSL_R_BAD_ECPOINT)",
        );
        expect(handshakeError.message).not.toContain("illegal");
        expect(errorToAlertDescription(envelope(handshakeError))).toBe(AlertDescription.ILLEGAL_PARAMETER);
    });

    it("maps Tls12WrongSignatureSchemeError to ILLEGAL_PARAMETER (47) — SSL_R_WRONG_SIGNATURE_TYPE", () => {
        const handshakeError = new Tls12WrongSignatureSchemeError(
            0x0401,
            'ServerKeyExchange signature scheme rsa_pkcs1_sha256 (0x0401) is not acceptable for the certificate key in context "server-key-exchange" (BoringSSL SSL_R_WRONG_SIGNATURE_TYPE, tls12_check_peer_sigalg)',
        );
        expect(handshakeError.message).not.toContain("illegal");
        expect(handshakeError.message).not.toContain("downgrade");
        expect(handshakeError.phase).toBe("server_key_exchange");
        expect(handshakeError.schemeWire).toBe(0x0401);
        expect(errorToAlertDescription(envelope(handshakeError))).toBe(AlertDescription.ILLEGAL_PARAMETER);
    });

    it("maps Tls13WrongSignatureSchemeError to ILLEGAL_PARAMETER (47) — tls13_process_certificate_verify sends tls12_check_peer_sigalg's alert", () => {
        const handshakeError = new Tls13WrongSignatureSchemeError(
            0x0804,
            'CertificateVerify signature scheme rsa_pss_rsae_sha256 (0x0804) is not acceptable for the certificate key in context "certificate-verify" (not offered by this client, or inconsistent with the key — BoringSSL SSL_R_WRONG_SIGNATURE_TYPE, tls12_check_peer_sigalg via tls13_process_certificate_verify)',
        );
        expect(handshakeError.message).not.toContain("illegal");
        expect(handshakeError.message).not.toContain("downgrade");
        expect(handshakeError.phase).toBe("certificate_verify");
        expect(handshakeError.schemeWire).toBe(0x0804);
        expect(errorToAlertDescription(envelope(handshakeError))).toBe(AlertDescription.ILLEGAL_PARAMETER);
        expect(AlertDescription.ILLEGAL_PARAMETER).toBe(47);
    });

    it("maps a certificate_request-phase failure to DECODE_ERROR (50) — BoringSSL do_read_certificate_request", () => {
        const error = envelope(new TlsHandshakeError("certificate_request", {
            cause: new Error("supported_signature_algorithms length 3 is not a whole number of 2-byte SignatureAndHashAlgorithm values"),
        }));
        expect(errorToAlertDescription(error)).toBe(AlertDescription.DECODE_ERROR);
        expect(AlertDescription.DECODE_ERROR).toBe(50);
    });

    it("maps a certificate_request-phase empty-list abort to DECODE_ERROR (50) — tls1_parse_peer_sigalgs", () => {
        const error = envelope(new TlsHandshakeError("certificate_request", {
            cause: new Error("supported_signature_algorithms length 0 is below the RFC 5246 §7.4.4 minimum of 2"),
        }));
        expect(errorToAlertDescription(error)).toBe(AlertDescription.DECODE_ERROR);
    });

    it("maps any other server_key_exchange failure to HANDSHAKE_FAILURE (40)", () => {
        const error = envelope(new TlsHandshakeError("server_key_exchange", {
            cause: new Error("suite TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 requires a EC certificate but the server certificate key is an RSA key"),
        }));
        expect(errorToAlertDescription(error)).toBe(AlertDescription.HANDSHAKE_FAILURE);
        expect(AlertDescription.HANDSHAKE_FAILURE).toBe(40);
    });

    // TLS 1.2 ServerHello policy classes — same pattern: messages carry
    // NEITHER "illegal" nor "downgrade" so only the class branch can produce
    // the pinned alert.
    it("maps Tls12ProtocolVersionError to PROTOCOL_VERSION (70) — SSL_R_UNSUPPORTED_PROTOCOL", () => {
        const handshakeError = new Tls12ProtocolVersionError(
            0x0302,
            "ServerHello negotiated version 0x0302 — this client supports only TLS 1.2 and TLS 1.3 (BoringSSL SSL_R_UNSUPPORTED_PROTOCOL)",
        );
        expect(handshakeError.message).not.toContain("illegal");
        expect(handshakeError.message).not.toContain("downgrade");
        expect(handshakeError.phase).toBe("server_hello");
        expect(handshakeError.versionWire).toBe(0x0302);
        expect(errorToAlertDescription(envelope(handshakeError))).toBe(AlertDescription.PROTOCOL_VERSION);
        expect(AlertDescription.PROTOCOL_VERSION).toBe(70);
    });

    it("maps Tls12UnexpectedMessageError to UNEXPECTED_MESSAGE (10) — SSL_R_UNEXPECTED_MESSAGE", () => {
        const handshakeError = new Tls12UnexpectedMessageError(
            "server_key_exchange",
            "expected ServerKeyExchange (handshake type 12) in the TLS 1.2 server flight, got handshake type 14",
            14,
        );
        expect(handshakeError.message).not.toContain("illegal");
        expect(handshakeError.message).not.toContain("downgrade");
        expect(handshakeError.phase).toBe("server_key_exchange");
        expect(handshakeError.receivedTypeWire).toBe(14);
        expect(errorToAlertDescription(envelope(handshakeError))).toBe(AlertDescription.UNEXPECTED_MESSAGE);
        expect(AlertDescription.UNEXPECTED_MESSAGE).toBe(10);
    });

    it("maps Tls12UnsupportedExtensionError to UNSUPPORTED_EXTENSION (110) — SSL_R_UNEXPECTED_EXTENSION", () => {
        const handshakeError = new Tls12UnsupportedExtensionError(
            0x1234,
            "ServerHello extension type 0x1234 is not acceptable in a TLS 1.2 ServerHello (BoringSSL SSL_R_UNEXPECTED_EXTENSION)",
        );
        expect(handshakeError.message).not.toContain("illegal");
        expect(handshakeError.message).not.toContain("downgrade");
        expect(handshakeError.extensionTypeWire).toBe(0x1234);
        expect(errorToAlertDescription(envelope(handshakeError))).toBe(AlertDescription.UNSUPPORTED_EXTENSION);
        expect(AlertDescription.UNSUPPORTED_EXTENSION).toBe(110);
    });

    it("maps Tls12ServerHelloDecodeError to DECODE_ERROR (50) — SSL_R_DECODE_ERROR", () => {
        const handshakeError = new Tls12ServerHelloDecodeError(
            "ServerHello session_id length 33 exceeds the RFC 5246 §7.4.1.2 maximum of 32",
        );
        expect(handshakeError.message).not.toContain("illegal");
        expect(handshakeError.message).not.toContain("downgrade");
        expect(errorToAlertDescription(envelope(handshakeError))).toBe(AlertDescription.DECODE_ERROR);
    });

    it("maps Tls13ServerHelloLegacyVersionError to DECODE_ERROR (50) — parse_server_hello_tls13's fixed-legacy-values gate", () => {
        const handshakeError = new Tls13ServerHelloLegacyVersionError(
            0x0304,
            "TLS 1.3 ServerHello legacy_version must be 0x0303 (RFC 8446 §4.1.3), got 0x0304 (BoringSSL parse_server_hello_tls13, SSL_R_DECODE_ERROR)",
        );
        expect(handshakeError.message).not.toContain("illegal");
        expect(handshakeError.message).not.toContain("downgrade");
        expect(handshakeError.phase).toBe("server_hello");
        expect(handshakeError.legacyVersionWire).toBe(0x0304);
        expect(errorToAlertDescription(envelope(handshakeError))).toBe(AlertDescription.DECODE_ERROR);
    });

    it("maps Tls13CertificateVerifyDecodeError to DECODE_ERROR (50) — CertificateVerify grammar, tls13_both.cc:343-349", () => {
        const handshakeError = new Tls13CertificateVerifyDecodeError(
            "CertificateVerify carries 3 trailing bytes after the signature",
        );
        expect(handshakeError.message).not.toContain("illegal");
        expect(handshakeError.message).not.toContain("downgrade");
        expect(handshakeError.phase).toBe("certificate_verify");
        expect(errorToAlertDescription(envelope(handshakeError))).toBe(AlertDescription.DECODE_ERROR);
    });

    it("maps Tls13ServerHelloDecodeError to DECODE_ERROR (50) — ssl_parse_server_hello truncation", () => {
        const handshakeError = new Tls13ServerHelloDecodeError(
            "ServerHello truncated at offset 41 (need 2, have 0)",
        );
        expect(handshakeError.message).not.toContain("illegal");
        expect(handshakeError.message).not.toContain("downgrade");
        expect(handshakeError.phase).toBe("server_hello");
        expect(errorToAlertDescription(envelope(handshakeError))).toBe(AlertDescription.DECODE_ERROR);
    });

    it("maps Tls12IllegalParameterError to ILLEGAL_PARAMETER (47) — do_read_server_hello's SSL_AD_ILLEGAL_PARAMETER branches", () => {
        const handshakeError = new Tls12IllegalParameterError(
            "ServerHello cipher suite 0x002f is not one this client supports (BoringSSL SSL_R_WRONG_CIPHER_RETURNED)",
        );
        expect(handshakeError.message).not.toContain("illegal");
        expect(handshakeError.message).not.toContain("downgrade");
        expect(errorToAlertDescription(envelope(handshakeError))).toBe(AlertDescription.ILLEGAL_PARAMETER);
    });
});

// ---------------------------------------------------------------------------
// TlsMlDsaUnsupportedError routes by CLASS, like the typed classes above: the
// message names the scheme and the missing backend but carries NEITHER the
// "illegal" nor the "downgrade" substring, so only the class branch can produce
// the pinned alert. The class spans both handshake phases it is thrown from —
// certificate_verify (TLS 1.3) and server_key_exchange (TLS 1.2) — and BoringSSL
// answers both with tls12_check_peer_sigalg's SSL_R_WRONG_SIGNATURE_TYPE +
// SSL_AD_ILLEGAL_PARAMETER.
// ---------------------------------------------------------------------------

describe("errorToAlertDescription — TlsMlDsaUnsupportedError routes to ILLEGAL_PARAMETER for both phases", () => {
    const envelope = (handshakeError: TlsHandshakeError): TlsErrorType =>
        new TlsError("ML-DSA handshake failed", {}, { cause: handshakeError });

    it("maps a certificate_verify-phase ML-DSA rejection to ILLEGAL_PARAMETER (47)", () => {
        const handshakeError = new TlsMlDsaUnsupportedError(
            "certificate_verify",
            "mldsa44",
            0x0904,
            "non-ML-DSA certificate key",
        );
        expect(handshakeError.message).not.toContain("illegal");
        expect(handshakeError.message).not.toContain("downgrade");
        expect(handshakeError.phase).toBe("certificate_verify");
        expect(handshakeError.scheme).toBe("mldsa44");
        expect(handshakeError.schemeWire).toBe(0x0904);
        expect(errorToAlertDescription(envelope(handshakeError))).toBe(AlertDescription.ILLEGAL_PARAMETER);
        expect(AlertDescription.ILLEGAL_PARAMETER).toBe(47);
    });

    it("maps a server_key_exchange-phase ML-DSA rejection to ILLEGAL_PARAMETER (47)", () => {
        const handshakeError = new TlsMlDsaUnsupportedError(
            "server_key_exchange",
            "mldsa65",
            0x0905,
            "non-ML-DSA certificate key",
        );
        expect(handshakeError.message).not.toContain("illegal");
        expect(handshakeError.message).not.toContain("downgrade");
        expect(handshakeError.phase).toBe("server_key_exchange");
        expect(handshakeError.scheme).toBe("mldsa65");
        expect(handshakeError.schemeWire).toBe(0x0905);
        expect(errorToAlertDescription(envelope(handshakeError))).toBe(AlertDescription.ILLEGAL_PARAMETER);
        expect(AlertDescription.ILLEGAL_PARAMETER).toBe(47);
    });
});
