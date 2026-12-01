/**
 * AlertDescription table pin (@browsercore/tls).
 *
 * Every `AlertDescription` entry is asserted against the literal IANA alert
 * number, one assertion per entry. The oracle is BoringSSL at the pinned
 * revision 0a0009998fa180695f3e2071805dc03c9a5f3124 — the constants this
 * client mirrors live in include/openssl/ssl3.h (`SSL3_AD_*`) and
 * include/openssl/tls1.h (`TLS1_AD_*`), and RFC 8446 §6.2 assigns the same
 * numbers. Any entry whose number drifts from the wire truth fails here, and
 * the key-set assertion fails when an entry is added without pinning it.
 */

import { describe, it, expect } from "vitest";
import { ALERT_DESCRIPTION_NAMES, AlertDescription, alertDescriptionLabel } from "../src/errors.js";

/** The exact key set of AlertDescription — new entries must be pinned here. */
const EXPECTED_KEYS = [
    "CLOSE_NOTIFY",
    "BAD_RECORD_MAC",
    "UNEXPECTED_MESSAGE",
    "HANDSHAKE_FAILURE",
    "BAD_CERTIFICATE",
    "ILLEGAL_PARAMETER",
    "DECODE_ERROR",
    "DECRYPT_ERROR",
    "RECORD_OVERFLOW",
    "PROTOCOL_VERSION",
    "NO_RENEGOTIATION",
    "INTERNAL_ERROR",
    "MISSING_EXTENSION",
    "UNKNOWN_PSK_IDENTITY",
    "UNSUPPORTED_EXTENSION",
] as const;

describe("AlertDescription — table pinned against BoringSSL ssl3.h/tls1.h (pin 0a0009998fa180695f3e2071805dc03c9a5f3124)", () => {
    it("exposes exactly the pinned key set", () => {
        expect(Object.keys(AlertDescription).sort()).toEqual([...EXPECTED_KEYS].sort());
    });

    it("CLOSE_NOTIFY is 0", () => {
        // SSL3_AD_CLOSE_NOTIFY 0 (include/openssl/ssl3.h:178); RFC 8446 §6.2 close_notify(0).
        expect(AlertDescription.CLOSE_NOTIFY).toBe(0);
    });

    it("UNEXPECTED_MESSAGE is 10", () => {
        // SSL3_AD_UNEXPECTED_MESSAGE 10 (include/openssl/ssl3.h:179); RFC 8446 §6.2 unexpected_message(10).
        // TLS 1.2 branch entries: a flight message out of sequence
        // (ssl/handshake_client.cc do_read_server_key_exchange:1073-1081),
        // empty-record/warning-alert budget exhaustion (ssl/tls_record.cc:30-46)
        // and a duplicate ChangeCipherSpec at the Finished position
        // (SSL_R_UNEXPECTED_RECORD, ssl/s3_both.cc:490-495).
        expect(AlertDescription.UNEXPECTED_MESSAGE).toBe(10);
    });

    it("HANDSHAKE_FAILURE is 40", () => {
        // SSL3_AD_HANDSHAKE_FAILURE 40 (include/openssl/ssl3.h:182); RFC 8446 §6.2 handshake_failure(40).
        expect(AlertDescription.HANDSHAKE_FAILURE).toBe(40);
    });

    it("BAD_CERTIFICATE is 42", () => {
        // SSL3_AD_BAD_CERTIFICATE 42 (include/openssl/ssl3.h:184); RFC 8446 §6.2 bad_certificate(42).
        expect(AlertDescription.BAD_CERTIFICATE).toBe(42);
    });

    it("ILLEGAL_PARAMETER is 47", () => {
        // SSL3_AD_ILLEGAL_PARAMETER 47 (include/openssl/ssl3.h:189); RFC 8446 §6.2 illegal_parameter(47).
        // TLS 1.2 branch entry: a handshake message above the 102 400-byte
        // reassembly budget, rejected before buffering
        // (tls_can_accept_handshake_data, ssl/s3_both.cc:418-436).
        expect(AlertDescription.ILLEGAL_PARAMETER).toBe(47);
    });

    it("DECODE_ERROR is 50", () => {
        // TLS1_AD_DECODE_ERROR 50 (include/openssl/tls1.h:32); RFC 8446 §6.2 decode_error(50).
        // TLS 1.2 branch entry: an alert record that is not exactly 2 bytes
        // (SSL_R_BAD_ALERT, ssl_process_alert, ssl/tls_record.cc:446-450).
        expect(AlertDescription.DECODE_ERROR).toBe(50);
    });

    it("DECRYPT_ERROR is 51", () => {
        // TLS1_AD_DECRYPT_ERROR 51 (include/openssl/tls1.h:33); RFC 8446 §6.2 decrypt_error(51).
        expect(AlertDescription.DECRYPT_ERROR).toBe(51);
    });

    it("RECORD_OVERFLOW is 22", () => {
        // TLS1_AD_RECORD_OVERFLOW 22 (include/openssl/tls1.h:29); RFC 8446 §6.2 record_overflow(22).
        expect(AlertDescription.RECORD_OVERFLOW).toBe(22);
    });

    it("BAD_RECORD_MAC is 20", () => {
        // SSL3_AD_BAD_RECORD_MAC 20 (include/openssl/ssl3.h:180); RFC 8446 §6.2 bad_record_mac(20).
        // TLS 1.2 branch entry: AEAD Open failures answer bad_record_mac
        // (ssl/tls_record.cc:188-192).
        expect(AlertDescription.BAD_RECORD_MAC).toBe(20);
    });

    it("PROTOCOL_VERSION is 70", () => {
        // TLS1_AD_PROTOCOL_VERSION 70 (include/openssl/tls1.h:35); RFC 8446 §6.2 protocol_version(70).
        // TLS 1.2 branch entry: ssl_supports_version failure (ssl/handshake_client.cc:596-600).
        expect(AlertDescription.PROTOCOL_VERSION).toBe(70);
    });

    it("NO_RENEGOTIATION is 100", () => {
        // TLS1_AD_NO_RENEGOTIATION 100 (include/openssl/tls1.h:39); RFC 5746 §4.1 no_renegotiation(100).
        // TLS 1.2 branch entry: a post-handshake HelloRequest (ssl_lib.cc:773-797).
        expect(AlertDescription.NO_RENEGOTIATION).toBe(100);
    });

    it("UNSUPPORTED_EXTENSION is 110", () => {
        // TLS1_AD_UNSUPPORTED_EXTENSION 110 (include/openssl/tls1.h:41); RFC 8446 §6.2 unsupported_extension(110).
        expect(AlertDescription.UNSUPPORTED_EXTENSION).toBe(110);
    });

    it("MISSING_EXTENSION is 109", () => {
        // TLS1_AD_MISSING_EXTENSION 109 (include/openssl/tls1.h:40); RFC 8446 §6.2 missing_extension(109) —
        // the resumption acceptance rules send it for a PSK selection without key_share.
        expect(AlertDescription.MISSING_EXTENSION).toBe(109);
    });

    it("UNKNOWN_PSK_IDENTITY is 115", () => {
        // TLS1_AD_UNKNOWN_PSK_IDENTITY 115 (include/openssl/tls1.h:46); RFC 8446 §6.2 unknown_psk_identity(115) —
        // the resumption acceptance rules send it for a selected_identity other than 0.
        expect(AlertDescription.UNKNOWN_PSK_IDENTITY).toBe(115);
    });

    it("INTERNAL_ERROR is 80", () => {
        // TLS1_AD_INTERNAL_ERROR 80 (include/openssl/tls1.h:37); RFC 8446 §6.2 internal_error(80).
        expect(AlertDescription.INTERNAL_ERROR).toBe(80);
    });
});

/**
 * The received-alert NAME table (RFC 8446 Appendix B.2) pinned by value and by
 * key set: a diagnostic names a known code instead of rendering "unknown(n)",
 * and adding/removing an entry without updating the pin fails here.
 */
describe("ALERT_DESCRIPTION_NAMES — RFC 8446 Appendix B.2 name table", () => {
    /** Every wire value in the Appendix B.2 AlertDescription enum. */
    const EXPECTED_CODES = [
        0, 10, 20, 21, 22, 30, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51,
        60, 70, 71, 80, 86, 90, 100, 109, 110, 111, 112, 113, 114, 115, 116, 120,
    ] as const;

    it("covers exactly the Appendix B.2 values", () => {
        expect(Object.keys(ALERT_DESCRIPTION_NAMES).map(Number).sort((a, b) => a - b))
            .toEqual([...EXPECTED_CODES]);
    });

    it("names 120 no_application_protocol (the ALPN rejection)", () => {
        expect(ALERT_DESCRIPTION_NAMES[120]).toBe("no_application_protocol");
    });

    it("names 50 decode_error and 110 unsupported_extension", () => {
        expect(ALERT_DESCRIPTION_NAMES[50]).toBe("decode_error");
        expect(ALERT_DESCRIPTION_NAMES[110]).toBe("unsupported_extension");
    });

    it("keeps bad_certificate at 42, not 41", () => {
        // RFC 8446 B.2: 41 is no_certificate_RESERVED; 42 is bad_certificate.
        expect(ALERT_DESCRIPTION_NAMES[41]).toBe("no_certificate_RESERVED");
        expect(ALERT_DESCRIPTION_NAMES[42]).toBe("bad_certificate");
    });

    it("renders an unassigned code as unknown(<code>)", () => {
        expect(alertDescriptionLabel(200)).toBe("unknown(200)");
        expect(alertDescriptionLabel(120)).toBe("no_application_protocol");
    });
});
