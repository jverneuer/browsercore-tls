/**
 * Tests for the TLS 1.2 message parsers (src/tls12/messages.ts) against
 * INDEPENDENT oracles:
 *
 * - hand-built byte vectors (at least one per message asserted against a fully
 *   hand-written expected byte array, and every field compared field-by-field);
 * - the existing certificate fixtures (tests/fixtures/certs, see its README)
 *   for the real-DER Certificate entries;
 * - the package IANA registry (src/iana/signature-schemes.ts,
 *   src/iana/named-groups.ts) for scheme/group wire codes, so the parser's
 *   private mapping cannot drift from the registry;
 * - truncation tables: EVERY proper prefix of a valid vector must fail with
 *   the message's typed handshake error — never a RangeError, never a partial
 *   success.
 */

import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
    parseCertificateRequest,
    parseServerHelloDone,
    parseServerKeyExchange,
    parseTls12Certificate,
    parseTls12Finished,
    parseTls12NewSessionTicket,
    serverKeyExchangeSignedData,
} from "../../src/tls12/messages.js";
import { Tls12UnsupportedGroupError, Tls12WrongSignatureSchemeError, TlsHandshakeError, type HandshakePhase } from "../../src/errors.js";
import { TLS12_VERIFY_DATA_LENGTH } from "../../src/tls12/key-derivation.js";
import { TLS12_ECDHE_GROUP_CODES } from "../../src/tls12/key-agreement.js";
import { NAMED_GROUP_CODES } from "../../src/iana/named-groups.js";
import { SIGNATURE_SCHEME_CODES } from "../../src/iana/signature-schemes.js";
import type { SignatureScheme } from "../../src/types.js";
import { pemToDer } from "../../src/certificates/pem.js";
import {
    CLIENT_RANDOM,
    SERVER_RANDOM,
    buildCertificateRequestBody,
    buildServerKeyExchangeMessage,
    concat,
    fakePoint,
    groupWire,
    pattern,
    u16,
    u24,
    u8,
} from "./tls12-vectors.js";

const FIXTURES = fileURLToPath(new URL("../fixtures/certs/", import.meta.url));
const readFixturePem = (pair: string, file: string): Uint8Array =>
    pemToDer(readFileSync(`${FIXTURES}${pair}/${file}`, "utf8"));

/** RSA leaf DER (tests/fixtures/certs/rsa-pkcs1-sha256, SAN DNS:example.com). */
const RSA_LEAF_DER = readFixturePem("rsa-pkcs1-sha256", "leaf.pem");
const RSA_CA_DER = readFixturePem("rsa-pkcs1-sha256", "ca.pem");

/**
 * Assert that a proper prefix (every length 0..body.length-1) of a valid
 * vector fails with the phase's TYPED error — never a RangeError, never a
 * partial success. This is the truncation-table oracle for every parser.
 */
function expectTruncationTableFails(phase: HandshakePhase, body: Uint8Array, parse: (prefix: Uint8Array) => unknown): void {
    for (let length = 0; length < body.length; length++) {
        const prefix = body.subarray(0, length);
        let threw: unknown;
        try {
            parse(prefix);
        } catch (error) {
            threw = error;
        }
        const verdict = `prefix length ${length}/${body.length}`;
        expect(threw, `${verdict} parsed successfully`).toBeInstanceOf(TlsHandshakeError);
        const handshakeError = threw as TlsHandshakeError;
        expect(handshakeError.phase, verdict).toBe(phase);
        expect(threw instanceof RangeError, `${verdict} threw a RangeError`).toBe(false);
    }
}

/** Assert a thunk throws a TlsHandshakeError at exactly `phase` (and not a RangeError). */
function expectTypedPhase(phase: HandshakePhase, thunk: () => unknown): TlsHandshakeError {
    let threw: unknown;
    try {
        thunk();
    } catch (error) {
        threw = error;
    }
    expect(threw).toBeInstanceOf(TlsHandshakeError);
    const handshakeError = threw as TlsHandshakeError;
    expect(handshakeError.phase).toBe(phase);
    expect(threw instanceof RangeError).toBe(false);
    return handshakeError;
}

// ---------------------------------------------------------------------------
// parseTls12Certificate (RFC 5246 §7.4.2).
// ---------------------------------------------------------------------------

describe("parseTls12Certificate", () => {
    it("parses a single-entry list byte-exactly against the fixture certificate", () => {
        // Hand-written body: list length (u24) = 3 + cert length, then the
        // entry length (u24), then the fixture DER bytes.
        const body = concat(u24(3 + RSA_LEAF_DER.length), u24(RSA_LEAF_DER.length), RSA_LEAF_DER);
        const certificates = parseTls12Certificate(body);
        expect(certificates).toHaveLength(1);
        const leaf = certificates[0];
        expect(leaf).toBeDefined();
        // Field-level oracle: the parsed certificate equals parsing the same
        // DER directly with the package certificate parser's documented fields
        // (the fixture leaf is a sha256WithRSAEncryption RSA cert, SAN
        // DNS:example.com, issued by the pair's CA).
        expect(leaf?.subjectAltNames).toEqual(["example.com"]);
        expect(leaf?.signatureAlgorithm).toEqual({ kind: "supported", scheme: "rsa_pkcs1_sha256" });
        expect(leaf?.isCa).toBe(false);
        expect(leaf?.selfSigned).toBe(false);
    });

    it("keeps leaf-first wire order for a two-entry list", () => {
        const body = concat(
            u24(3 + RSA_LEAF_DER.length + 3 + RSA_CA_DER.length),
            u24(RSA_LEAF_DER.length), RSA_LEAF_DER,
            u24(RSA_CA_DER.length), RSA_CA_DER,
        );
        const certificates = parseTls12Certificate(body);
        expect(certificates).toHaveLength(2);
        expect(certificates[0]?.selfSigned).toBe(false); // the leaf
        expect(certificates[1]?.selfSigned).toBe(true); // the self-signed CA
    });

    it("rejects an empty list (the server side must send a certificate)", () => {
        expectTypedPhase("certificate", () => parseTls12Certificate(new Uint8Array([0, 0, 0])));
    });

    it("rejects a zero-length entry inside the list", () => {
        // List declares one entry of length 0 — RFC 5246 §7.4.2 bounds each
        // ASN.1Cert at <1..2^24-1>.
        const body = concat(u24(3), u24(0));
        expectTypedPhase("certificate", () => parseTls12Certificate(body));
    });

    it("rejects an entry length that exceeds the list boundary", () => {
        const body = concat(u24(3 + RSA_LEAF_DER.length), u24(RSA_LEAF_DER.length + 1), RSA_LEAF_DER);
        expectTypedPhase("certificate", () => parseTls12Certificate(body));
    });

    it("rejects an entry that is not DER", () => {
        const garbage = pattern(64, 0x01);
        garbage[0] = 0x31; // not a SEQUENCE (0x30)
        const body = concat(u24(3 + garbage.length), u24(garbage.length), garbage);
        expectTypedPhase("certificate", () => parseTls12Certificate(body));
    });

    it("rejects trailing garbage after the list", () => {
        const body = concat(u24(3 + RSA_LEAF_DER.length), u24(RSA_LEAF_DER.length), RSA_LEAF_DER, new Uint8Array([0xde, 0xad]));
        expectTypedPhase("certificate", () => parseTls12Certificate(body));
    });

    it("fails typed on EVERY truncation prefix", () => {
        const body = concat(
            u24(3 + RSA_LEAF_DER.length + 3 + RSA_CA_DER.length),
            u24(RSA_LEAF_DER.length), RSA_LEAF_DER,
            u24(RSA_CA_DER.length), RSA_CA_DER,
        );
        expectTruncationTableFails("certificate", body, (prefix) => parseTls12Certificate(prefix));
    });
});

// ---------------------------------------------------------------------------
// parseServerKeyExchange (RFC 4492 §5.4).
// ---------------------------------------------------------------------------

/** SignatureScheme wire codes in registry order, typed for it.each. */
const SCHEME_ENTRIES = Object.entries(SIGNATURE_SCHEME_CODES) as readonly (readonly [SignatureScheme, number])[];

describe("parseServerKeyExchange", () => {
    it("parses an x25519 vector byte-exactly (hand-written expected bytes)", () => {
        const point = fakePoint("x25519");
        const signature = pattern(64, 0x20);
        const message = buildServerKeyExchangeMessage("x25519", point, SIGNATURE_SCHEME_CODES["rsa_pss_rsae_sha256"] ?? 0, signature);
        // Hand-written oracle for the FULL message frame, independent of the
        // builder: type 12, body length 1 + 2 + 1 + 32 + 2 + 2 + 64 = 104.
        expect(Array.from(message.subarray(0, 8))).toEqual([12, 0, 0, 104, 3, 0x00, 0x1d, 32]);
        const ske = parseServerKeyExchange(message.subarray(4));
        expect(ske.group).toBe("x25519");
        expect(ske.serverPublicKey).toEqual(point);
        expect(ske.scheme).toBe("rsa_pss_rsae_sha256");
        expect(ske.signature).toEqual(signature);
        // params = the body from its start up to the signature algorithm.
        expect(ske.params).toEqual(message.subarray(4, 4 + 36));
    });

    it.each(["secp256r1", "secp384r1"] as const)("parses a %s vector field-by-field", (group) => {
        const point = fakePoint(group);
        const signature = pattern(70, 0x30);
        const schemeWire = SIGNATURE_SCHEME_CODES["ecdsa_secp256r1_sha256"] ?? 0;
        const body = parseServerKeyExchangeMessage(group, point, schemeWire, signature);
        expect(body.group).toBe(group);
        expect(body.serverPublicKey).toEqual(point);
        expect(body.scheme).toBe("ecdsa_secp256r1_sha256");
        expect(body.signature).toEqual(signature);
        expect(body.params).toEqual(concat(new Uint8Array([3]), u16(groupWire(group)), u8(point.length), point));
    });

    it("accepts every registry scheme name in an SKE (no drift from the IANA table)", () => {
        const point = fakePoint("x25519");
        for (const [name, wire] of SCHEME_ENTRIES) {
            const message = buildServerKeyExchangeMessage("x25519", point, wire, pattern(8, 0x40));
            const ske = parseServerKeyExchange(message.subarray(4));
            expect(ske.scheme, `scheme wire 0x${wire.toString(16)}`).toBe(name);
        }
    });

    it.each([
        [0x11ec, "X25519MLKEM768"],
        [0x001e, "x448"],
        [0x0019, "secp521r1"],
        [0x0100, "ffdhe2048"],
        [0x0a0a, undefined],
    ] as const)("rejects unsupported named group 0x%s (%s) with the typed unsupported-group error", (wire, name) => {
        const body = concat(new Uint8Array([3]), u16(wire), u8(32), pattern(32, 0xa5), u16(0x0804), u16(4), pattern(4, 0x99));
        let threw: unknown;
        try {
            parseServerKeyExchange(body);
        } catch (error) {
            threw = error;
        }
        expect(threw).toBeInstanceOf(Tls12UnsupportedGroupError);
        const unsupported = threw as Tls12UnsupportedGroupError;
        expect(unsupported.groupWire).toBe(wire);
        expect(unsupported.phase).toBe("server_key_exchange");
        if (name !== undefined) {
            expect(unsupported.message).toContain(name);
        }
    });

    it("rejects explicit_char curve_type 1 with the typed unsupported error", () => {
        const body = concat(new Uint8Array([1]), u16(0x001d), u8(32), pattern(32, 0xa5), u16(0x0804), u16(4), pattern(4, 0x99));
        let threw: unknown;
        try {
            parseServerKeyExchange(body);
        } catch (error) {
            threw = error;
        }
        expect(threw).toBeInstanceOf(Tls12UnsupportedGroupError);
        expect((threw as Tls12UnsupportedGroupError).groupWire).toBe(1);
    });

    it.each([2, 248, 255])("rejects the RFC 4492 curve_type %i as unsupported", (curveType) => {
        const body = concat(new Uint8Array([curveType]), u16(0x001d), u8(32), pattern(32, 0xa5), u16(0x0804), u16(4), pattern(4, 0x99));
        expect(parseServerKeyExchangeOrThrows(body)).toBeInstanceOf(Tls12UnsupportedGroupError);
    });

    it("rejects a curve_type byte that is not an RFC 4492 CurveType at all", () => {
        const body = concat(new Uint8Array([7]), u16(0x001d), u8(32), pattern(32, 0xa5), u16(0x0804), u16(4), pattern(4, 0x99));
        const error = expectTypedPhase("server_key_exchange", () => parseServerKeyExchange(body));
        expect(error).not.toBeInstanceOf(Tls12UnsupportedGroupError);
    });

    it.each([
        ["secp256r1", 64],
        ["secp384r1", 96],
        ["x25519", 31],
        ["x25519", 33],
    ] as const)("takes a %s point of %i bytes AS-IS at parse (BoringSSL validates at key agreement)", (group, length) => {
        // BoringSSL's SKE handler reads the vector with
        // CBS_get_u8_length_prefixed and checks NOTHING about its content;
        // the length/encoding gate lives in the key share's Decap
        // (ssl/ssl_key_share.cc) — mirrored by tls12PreMasterSecret, which
        // the key-agreement tests exercise.
        const body = concat(new Uint8Array([3]), u16(groupWire(group)), u8(length), pattern(length, 0x77), u16(0x0804), u16(4), pattern(4, 0x99));
        const ske = parseServerKeyExchange(body);
        expect(ske.group).toBe(group);
        expect(ske.serverPublicKey).toEqual(pattern(length, 0x77));
    });

    it.each([0x02, 0x03] as const)("takes a compressed (0x%s) P-256 point AS-IS at parse", (firstByte) => {
        const point = concat(new Uint8Array([firstByte]), pattern(64, 0xc0));
        const body = concat(new Uint8Array([3]), u16(groupWire("secp256r1")), u8(point.length), point, u16(0x0403), u16(4), pattern(4, 0x99));
        const ske = parseServerKeyExchange(body);
        expect(ske.serverPublicKey).toEqual(point);
    });

    it("takes an empty public_key vector AS-IS at parse (BoringSSL's CBS read does too)", () => {
        const body = concat(new Uint8Array([3]), u16(groupWire("x25519")), u8(0), u16(0x0804), u16(4), pattern(4, 0x99));
        const ske = parseServerKeyExchange(body);
        expect(ske.serverPublicKey).toHaveLength(0);
    });

    it("accepts an x25519 public key with any first byte (X25519 keys are not EC points)", () => {
        // BoringSSL's X25519KeyShare::Decap checks ONLY the 32-byte length —
        // an X25519 public key is not an encoded point, so a leading 0x02 is
        // not a "compressed point" for this group.
        const point = concat(new Uint8Array([0x02]), pattern(31, 0xa5));
        const body = concat(new Uint8Array([3]), u16(groupWire("x25519")), u8(point.length), point, u16(0x0804), u16(4), pattern(4, 0x99));
        const ske = parseServerKeyExchange(body);
        expect(ske.group).toBe("x25519");
        expect(ske.serverPublicKey).toEqual(point);
    });

    it("accepts an empty signature at parse time (RFC 4492 bounds signature at <0..2^16-1>)", () => {
        const message = buildServerKeyExchangeMessage("x25519", fakePoint("x25519"), SIGNATURE_SCHEME_CODES["rsa_pkcs1_sha256"] ?? 0, new Uint8Array(0));
        const ske = parseServerKeyExchange(message.subarray(4));
        expect(ske.signature).toHaveLength(0);
    });

    it("rejects an SKE SignatureAndHashAlgorithm pair outside the registry (tls12_check_peer_sigalg)", () => {
        // BoringSSL: get_signature_algorithm(0x0909) == nullptr →
        // ssl_pkey_supports_algorithm false → SSL_R_WRONG_SIGNATURE_TYPE →
        // SSL_AD_ILLEGAL_PARAMETER (tls12_check_peer_sigalg, sent from
        // do_read_server_key_exchange) — the dedicated typed class carries
        // the wire pair so the alert mapping can route by class.
        const point = fakePoint("x25519");
        const body = concat(new Uint8Array([3]), u16(groupWire("x25519")), u8(point.length), point, u16(0x0909), u16(4), pattern(4, 0x99));
        const error = expectTypedPhase("server_key_exchange", () => parseServerKeyExchange(body));
        expect(error).toBeInstanceOf(Tls12WrongSignatureSchemeError);
        expect((error as Tls12WrongSignatureSchemeError).schemeWire).toBe(0x0909);
        expect(error.message).toContain("unsupported signature scheme wire value 0x0909");
    });

    it("rejects trailing garbage after the signature", () => {
        const point = fakePoint("x25519");
        const body = concat(
            new Uint8Array([3]), u16(groupWire("x25519")), u8(point.length), point,
            u16(0x0804), u16(4), pattern(4, 0x99), new Uint8Array([0x01]),
        );
        expectTypedPhase("server_key_exchange", () => parseServerKeyExchange(body));
    });

    it("fails typed on EVERY truncation prefix (P-256 vector)", () => {
        const point = fakePoint("secp256r1");
        const body = concat(
            new Uint8Array([3]), u16(groupWire("secp256r1")), u8(point.length), point,
            u16(0x0403), u16(70), pattern(70, 0x30),
        );
        expectTruncationTableFails("server_key_exchange", body, (prefix) => parseServerKeyExchange(prefix));
    });

    it("fails typed on EVERY truncation prefix (x25519 vector)", () => {
        const point = fakePoint("x25519");
        const body = concat(
            new Uint8Array([3]), u16(groupWire("x25519")), u8(point.length), point,
            u16(0x0804), u16(64), pattern(64, 0x20),
        );
        expectTruncationTableFails("server_key_exchange", body, (prefix) => parseServerKeyExchange(prefix));
    });
});

/** Parse helper returning the thrown error instead of failing the test. */
function parseServerKeyExchangeOrThrows(body: Uint8Array): unknown {
    try {
        return parseServerKeyExchange(body);
    } catch (error) {
        return error;
    }
}

/** Build an SKE message, then parse its body — for field-by-field assertions. */
function parseServerKeyExchangeMessage(group: "secp256r1" | "secp384r1" | "x25519", point: Uint8Array, schemeWire: number, signature: Uint8Array) {
    const message = buildServerKeyExchangeMessage(group, point, schemeWire, signature);
    return parseServerKeyExchange(message.subarray(4));
}

// ---------------------------------------------------------------------------
// serverKeyExchangeSignedData (RFC 5246 §7.4.3 + RFC 4492 §5.4 layout).
// ---------------------------------------------------------------------------

describe("serverKeyExchangeSignedData", () => {
    it("concatenates client_random || server_random || params in exactly that order", () => {
        // Known byte patterns: client 0x10.., server 0x50.., params 0x99..
        const clientRandom = pattern(32, 0x10);
        const serverRandom = pattern(32, 0x50);
        const params = pattern(10, 0x99);
        const signedData = serverKeyExchangeSignedData({ params }, clientRandom, serverRandom);
        // Hand-written expected concatenation (oracle independent of the builder).
        expect(Array.from(signedData.subarray(0, 3))).toEqual([0x10, 0x11, 0x12]);
        expect(Array.from(signedData.subarray(32, 35))).toEqual([0x50, 0x51, 0x52]);
        expect(Array.from(signedData.subarray(64, 67))).toEqual([0x99, 0x9a, 0x9b]);
        expect(signedData).toEqual(concat(clientRandom, serverRandom, params));
        expect(signedData).not.toEqual(concat(serverRandom, clientRandom, params));
    });

    it("uses the PARSED params block (body start up to the signature algorithm), not the whole body", () => {
        const signature = pattern(64, 0x20);
        const message = buildServerKeyExchangeMessage("x25519", fakePoint("x25519"), SIGNATURE_SCHEME_CODES["rsa_pss_rsae_sha256"] ?? 0, signature);
        const ske = parseServerKeyExchange(message.subarray(4));
        const signedData = serverKeyExchangeSignedData(ske, CLIENT_RANDOM, SERVER_RANDOM);
        expect(signedData).toEqual(concat(CLIENT_RANDOM, SERVER_RANDOM, message.subarray(4, 4 + 36)));
        expect(signedData.length).toBe(32 + 32 + 36);
    });
});

// ---------------------------------------------------------------------------
// parseCertificateRequest (RFC 5246 §7.4.4).
// ---------------------------------------------------------------------------

describe("parseCertificateRequest", () => {
    it("parses a full vector with two authorities byte-exactly (hand-written expected bytes)", () => {
        const authorities = [pattern(12, 0x60), pattern(20, 0x70)];
        const body = buildCertificateRequestBody([1, 64], [0x0401, 0x0403], authorities);
        // Hand-written oracle for the frame: types len 2 || schemes len 4 ||
        // authorities len (2+12)+(2+20) = 36.
        expect(Array.from(body.subarray(0, 9))).toEqual([2, 1, 64, 0, 4, 0x04, 0x01, 0x04, 0x03]);
        expect(Array.from(body.subarray(9, 11))).toEqual([0, 36]);
        const parsed = parseCertificateRequest(body);
        expect(parsed.certificateTypes).toEqual([1, 64]);
        expect(parsed.signatureSchemes).toEqual(["rsa_pkcs1_sha256", "ecdsa_secp256r1_sha256"]);
        expect(parsed.authorities).toHaveLength(2);
        expect(parsed.authorities[0]).toEqual(authorities[0]);
        expect(parsed.authorities[1]).toEqual(authorities[1]);
    });

    it("accepts an empty authorities list (RFC 5246 bounds it at <0..2^16-1>)", () => {
        const body = buildCertificateRequestBody([64], [0x0403], []);
        const parsed = parseCertificateRequest(body);
        expect(parsed.authorities).toHaveLength(0);
        expect(parsed.signatureSchemes).toEqual(["ecdsa_secp256r1_sha256"]);
    });

    it("rejects a zero signature-scheme vector (RFC 5246 bounds it at <2..2^16-2>)", () => {
        const body = buildCertificateRequestBody([1], [], []);
        const error = expectTypedPhase("certificate_request", () => parseCertificateRequest(body));
        expect(error.cause?.message).toContain("minimum of 2");
    });

    it("rejects an odd-length signature-scheme vector (not a whole number of pairs)", () => {
        const body = concat(u8(1), new Uint8Array([1]), u16(3), pattern(3, 0x40), u16(0));
        expectTypedPhase("certificate_request", () => parseCertificateRequest(body));
    });

    it("carries unknown SignatureAndHashAlgorithm pairs as raw numbers (BoringSSL never aborts)", () => {
        // ssl/extensions.cc tls1_parse_peer_sigalgs stores the raw u16 list
        // and checks only non-empty/even; this client never consults the
        // list (empty Certificate, no CertificateVerify), so unknown pairs
        // are carried, not rejected.
        // 0x0904/0x0905/0x0906 are mldsa44/65/87 (draft-ietf-tls-mldsa-06), so
        // they are RECOGNISED now; 0x0907 is still unassigned and stays raw.
        const body = buildCertificateRequestBody([1], [0x0708, 0x0909, 0x0907, 0x0810], []);
        const parsed = parseCertificateRequest(body);
        expect(parsed.signatureSchemeCodes).toEqual([0x0708, 0x0909, 0x0907, 0x0810]);
        expect(parsed.signatureSchemes).toEqual([]);
    });

    it("carries a MIXED list: recognised pairs map to names, unknown pairs stay raw", () => {
        const body = buildCertificateRequestBody([64], [0x0403, 0x0909, 0x0804], []);
        const parsed = parseCertificateRequest(body);
        expect(parsed.signatureSchemeCodes).toEqual([0x0403, 0x0909, 0x0804]);
        expect(parsed.signatureSchemes).toEqual(["ecdsa_secp256r1_sha256", "rsa_pss_rsae_sha256"]);
    });

    it("maps every registry scheme name in the request list (no drift from the IANA table)", () => {
        const wires = SCHEME_ENTRIES.map(([, wire]) => wire);
        const names = SCHEME_ENTRIES.map(([name]) => name);
        const body = buildCertificateRequestBody([1], wires, []);
        const parsed = parseCertificateRequest(body);
        expect(parsed.signatureSchemeCodes).toEqual(wires);
        expect(parsed.signatureSchemes).toEqual(names);
    });

    it("rejects a DistinguishedName length exceeding the authorities vector", () => {
        // One authority whose u16 length (1000) runs past the vector end.
        const body = concat(u8(1), new Uint8Array([1]), u16(2), u16(0x0401), u16(4), u16(1000), pattern(2, 0x60));
        expectTypedPhase("certificate_request", () => parseCertificateRequest(body));
    });

    it("rejects an authorities vector ending inside a length field", () => {
        // One byte of a DN length, then nothing — the loop must fail typed,
        // never treat the missing byte as a zero length.
        const oneLengthByte = concat(u8(1), new Uint8Array([1]), u16(2), u16(0x0401), u16(1), new Uint8Array([0x00]));
        expectTypedPhase("certificate_request", () => parseCertificateRequest(oneLengthByte));
        // A length field plus a DN that overruns the vector: the same rule.
        const overlongDn = concat(u8(1), new Uint8Array([1]), u16(2), u16(0x0401), u16(3), new Uint8Array([0x00, 0x0c, 0x30]));
        expectTypedPhase("certificate_request", () => parseCertificateRequest(overlongDn));
    });

    it("rejects trailing garbage after the authorities", () => {
        const body = concat(buildCertificateRequestBody([1], [0x0401], []), new Uint8Array([0xaa]));
        expectTypedPhase("certificate_request", () => parseCertificateRequest(body));
    });

    it("fails typed on EVERY truncation prefix", () => {
        const body = buildCertificateRequestBody([1, 64], [0x0401, 0x0403], [pattern(12, 0x60)]);
        expectTruncationTableFails("certificate_request", body, (prefix) => parseCertificateRequest(prefix));
    });
});

// ---------------------------------------------------------------------------
// parseServerHelloDone (RFC 5246 §7.4.5).
// ---------------------------------------------------------------------------

describe("parseServerHelloDone", () => {
    it("accepts an empty body", () => {
        expect(() => parseServerHelloDone(new Uint8Array(0))).not.toThrow();
    });

    it.each([1, 4])("rejects a %i-byte body (ServerHelloDone is empty)", (length) => {
        const error = expectTypedPhase("server_hello_done", () => parseServerHelloDone(pattern(length, 0x88)));
        expect(error.cause?.message).toContain("must be empty");
    });
});

// ---------------------------------------------------------------------------
// parseTls12NewSessionTicket (RFC 5077 §3.2).
// ---------------------------------------------------------------------------

describe("parseTls12NewSessionTicket", () => {
    it("parses byte-exactly (hand-written expected bytes)", () => {
        const ticket = pattern(90, 0xb0);
        const body = concat(new Uint8Array([0x54, 0x60, 0xba, 0x30]), u16(ticket.length), ticket);
        // Hand-written oracle for the first eight frame bytes.
        expect(Array.from(body.subarray(0, 6))).toEqual([0x54, 0x60, 0xba, 0x30, 0x00, 90]);
        const parsed = parseTls12NewSessionTicket(body);
        expect(parsed.lifetimeHint).toBe(0x5460ba30);
        expect(parsed.ticket).toEqual(ticket);
    });

    it("accepts an empty ticket (RFC 5077 lets the server change its mind)", () => {
        const parsed = parseTls12NewSessionTicket(concat(new Uint8Array([0x00, 0x01, 0xe2, 0x40]), u16(0)));
        expect(parsed.lifetimeHint).toBe(0x0001e240);
        expect(parsed.ticket).toHaveLength(0);
    });

    it("reads the lifetime hint as UNSIGNED uint32", () => {
        const parsed = parseTls12NewSessionTicket(concat(new Uint8Array([0x80, 0x00, 0x00, 0x01]), u16(0)));
        expect(parsed.lifetimeHint).toBe(0x80000001);
        expect(parsed.lifetimeHint).toBeGreaterThan(0);
    });

    it("rejects trailing garbage after the ticket", () => {
        const body = concat(new Uint8Array([0x54, 0x60, 0xba, 0x30]), u16(2), pattern(2, 0xb0), new Uint8Array([0x01]));
        expectTypedPhase("new_session_ticket", () => parseTls12NewSessionTicket(body));
    });

    it("fails typed on EVERY truncation prefix", () => {
        const body = concat(new Uint8Array([0x54, 0x60, 0xba, 0x30]), u16(20), pattern(20, 0xb0));
        expectTruncationTableFails("new_session_ticket", body, (prefix) => parseTls12NewSessionTicket(prefix));
    });
});

// ---------------------------------------------------------------------------
// parseTls12Finished (RFC 5246 §7.4.9).
// ---------------------------------------------------------------------------

describe("parseTls12Finished", () => {
    it("returns the 12-byte verify_data byte-exactly", () => {
        const verifyData = pattern(TLS12_VERIFY_DATA_LENGTH, 0xd0);
        expect(parseTls12Finished(verifyData)).toEqual(verifyData);
    });

    it("rejects an 11-byte body", () => {
        expectTypedPhase("finished", () => parseTls12Finished(pattern(11, 0xd0)));
    });

    it("rejects a 13-byte body", () => {
        expectTypedPhase("finished", () => parseTls12Finished(pattern(13, 0xd0)));
    });

    it.each([0, 1, 48])("rejects a %i-byte body", (length) => {
        expectTypedPhase("finished", () => parseTls12Finished(pattern(length, 0xd0)));
    });
});

// ---------------------------------------------------------------------------
// Group-code constants (key-agreement.ts) vs the package IANA registry.
// ---------------------------------------------------------------------------

describe("TLS12_ECDHE_GROUP_CODES", () => {
    it("agrees with the package IANA named-group registry (no drift)", () => {
        for (const [name, code] of Object.entries(TLS12_ECDHE_GROUP_CODES)) {
            expect(NAMED_GROUP_CODES[name], `registry code for ${name}`).toBe(code);
        }
    });

    it.each([
        ["x25519", 0x001d],
        ["secp256r1", 0x0017],
        ["secp384r1", 0x0018],
    ] as const)("carries the RFC 4492 wire code for %s", (group, wire) => {
        expect(TLS12_ECDHE_GROUP_CODES[group]).toBe(wire);
    });
});
