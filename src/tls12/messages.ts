/**
 * TLS 1.2 handshake message parsers and serializers ().
 *
 * Decodes the server's TLS 1.2 flight — Certificate (RFC 5246 §7.4.2),
 * ServerKeyExchange (RFC 4492 §5.4), CertificateRequest (RFC 5246 §7.4.4),
 * ServerHelloDone (RFC 5246 §7.4.5), NewSessionTicket (RFC 5077 §3.2),
 * Finished (RFC 5246 §7.4.9) — and encodes the client's reply messages
 * (Certificate, ClientKeyExchange RFC 4492 §5.7, Finished). Each function is a
 * pure transformation over its byte input; the future TLS 1.2 handshake driver
 * owns the transcript and wires these together.
 *
 * Failure policy: every parser fails with the package's TYPED handshake error
 * at the message's phase on ANY truncation, malformed length or trailing
 * garbage — never a RangeError, never a successful partial parse. This mirrors
 * BoringSSL, whose TLS message readers fail closed on every under-length CBS
 * (ssl/handshake_client.cc `do_read_server_key_exchange` and friends: every
 * truncated read ends in `OPENSSL_PUT_ERROR(SSL, SSL_R_DECODE_ERROR)` +
 * `ssl_send_alert(ssl, SSL3_AL_FATAL, SSL_AD_DECODE_ERROR)`).
 *
 * Unlike the TLS 1.3 Certificate body (RFC 8446 §4.4.2), the TLS 1.2
 * Certificate body is a bare length-prefixed list of DER blobs — NO
 * certificate_request_context and NO per-entry extensions (RFC 5246 §7.4.2:
 * `certificate_list<0..2^24-1>` of `ASN.1Cert<1..2^24-1>`).
 *
 * This module is an internal building block: it is deliberately NOT re-exported
 * from the package barrel — the integrating TLS 1.2 handshake commit wires it,
 * as with the other src/tls12 modules.
 */

import type { SignatureScheme } from "../types.js";
import { parseCertificateDetails, type Certificate, type ParsedCertificate } from "../certificates/certificates.js";
import { HandshakeType } from "../handshake/handshake-types.js";
import { constantTimeEqual } from "../utils.js";
import { Tls12UnsupportedGroupError, Tls12WrongSignatureSchemeError, TlsHandshakeError, type HandshakePhase } from "../errors.js";
import { NAMED_GROUP_CODES } from "../iana/named-groups.js";
import { TLS12_VERIFY_DATA_LENGTH } from "./key-derivation.js";
import { TLS12_ECDHE_GROUP_CODES, type Tls12EcdheGroup } from "./key-agreement.js";

// ---------------------------------------------------------------------------
// Re-exports: the TLS 1.2 message surface. The handshake driver consumes the
// message layer through THIS module alone, so its vocabulary (the handshake
// type constants, the constant-time comparison the Finished check needs, the
// parsed certificate type) is re-exported from one place.
// ---------------------------------------------------------------------------

export { HandshakeType };
export { constantTimeEqual };
export type { Certificate };

// ---------------------------------------------------------------------------
// Wire constants (RFC 5246 §7.4, RFC 4492 §5.4).
// ---------------------------------------------------------------------------

/** RFC 4492 §5.4 `CurveType` value for a named curve. */
const CURVE_TYPE_NAMED_CURVE = 3;

// ---------------------------------------------------------------------------
// Shared body reader: truncation is ALWAYS a typed error.
// ---------------------------------------------------------------------------

/**
 * Minimal typed-error descriptor for parser failures. Every parser in this
 * module fails through this one factory so the phase is always the message
 * being decoded (the caller's diagnostics — and the future alert mapping —
 * report the true location).
 */
function malformed(phase: HandshakePhase, message: string): TlsHandshakeError {
    return new TlsHandshakeError(phase, { cause: new Error(message) });
}

/**
 * Cursor over a handshake-message body. Every read that would pass the end of
 * the body throws the phase's typed error immediately — a truncated message can
 * never surface as a RangeError, an `undefined` byte, or a successful partial
 * parse. This is the structural analogue of BoringSSL's CBS reads, each of
 * which fails the handshake with DECODE_ERROR when it cannot fill the field.
 */
export interface MessageBodyReader {
    /** Read one byte. */
    readonly readByte: () => number;
    /** Read a 16-bit big-endian unsigned integer. */
    readonly readU16: () => number;
    /** Read a 24-bit big-endian unsigned integer (TLS vector lengths). */
    readonly readU24: () => number;
    /** Read a 32-bit big-endian unsigned integer. */
    readonly readU32: () => number;
    /** Consume exactly `length` bytes. */
    readonly take: (length: number, field: string) => Uint8Array;
    /** Bytes left in the body. */
    readonly remaining: () => number;
    /** Current offset — used to slice the signed parameter block out of the SKE. */
    readonly offset: () => number;
    /** Throw unless the body was consumed exactly (no trailing garbage). */
    readonly expectEnd: (message: string) => void;
}

/**
 * Shared wire-reader for TLS 1.2 handshake-message bodies. Exported for the
 * sibling src/tls12 parsers (server-hello.ts builds on the same fail-closed
 * truncation behaviour) — still an internal building block: NOT re-exported
 * from the package barrel.
 *
 * `onMalformed` lets a caller control the ERROR CLASS of truncation/trailing
 * failures: every default failure is the phase's plain TlsHandshakeError (the
 * messages.ts convention), while a message whose BoringSSL reader answers
 * decode_error can supply its dedicated class so the alert mapping routes by
 * type (ssl/handshake_client.cc ssl_parse_server_hello: SSL_R_DECODE_ERROR +
 * SSL_AD_DECODE_ERROR for every truncated ServerHello field).
 */
export function bodyReader(
    phase: HandshakePhase,
    body: Uint8Array,
    onMalformed: (message: string) => Error = malformed.bind(undefined, phase),
): MessageBodyReader {
    let o = 0;
    const readByte = (): number => {
        const b = body[o];
        if (b === undefined) {
            throw onMalformed(`message truncated: needed 1 byte at offset ${o}, body has ${body.length}`);
        }
        o += 1;
        return b;
    };
    const readU16 = (): number => (readByte() << 8) | readByte();
    const readU24 = (): number => (readByte() << 16) | (readByte() << 8) | readByte();
    const readU32 = (): number => {
        // RFC 5077 §3.2 lifetime_hint is uint32; `>>> 0` reinterprets the
        // 32-bit OR (which is negative for a top bit of 1) as unsigned.
        return ((readByte() << 24) | (readByte() << 16) | (readByte() << 8) | readByte()) >>> 0;
    };
    const take = (length: number, field: string): Uint8Array => {
        if (o + length > body.length) {
            throw onMalformed(
                `message truncated: ${field} declares ${length} bytes but only ${body.length - o} remain at offset ${o}`,
            );
        }
        const slice = body.subarray(o, o + length);
        o += length;
        return slice;
    };
    const expectEnd = (message: string): void => {
        if (o !== body.length) {
            throw onMalformed(`${message}: ${body.length - o} trailing bytes after the final field`);
        }
    };
    return {
        readByte,
        readU16,
        readU24,
        readU32,
        take,
        remaining: () => body.length - o,
        offset: () => o,
        expectEnd,
    };
}

// ---------------------------------------------------------------------------
// Signature scheme wire mapping (RFC 5246 §7.4.3 SignatureAndHashAlgorithm).
// ---------------------------------------------------------------------------

/**
 * Map a TLS 1.2 SignatureAndHashAlgorithm wire pair (hash<<8 | signature, e.g.
 * 0x0401 = sha256+rsa) to the package's canonical scheme name. The TLS 1.2
 * pair space and the TLS 1.3 SignatureScheme registry share their 16-bit codes
 * (RFC 8446 §4.2.3 reuses the TLS 1.2 encoding, and the rsa_pss_rsae_* /
 * ed25519 codes appear in TLS 1.2 too — BoringSSL's ssl_privkey.cc marks those
 * table entries tls12_ok=true), so ONE switch covers both.
 *
 * Unknown values throw typed: unlike BoringSSL, which stores CertificateRequest
 * pairs raw and filters at selection time (`parse_u16_array` into
 * `hs->peer_sigalgs`, ssl/extensions.cc), this package carries the list as the
 * typed {@link SignatureScheme} union and refuses to smuggle an unknown wire
 * value through the type system — the same fail-closed rule as
 * `wireToNamedGroup` in extensions.ts. The rejection is
 * {@link Tls12WrongSignatureSchemeError} (→ illegal_parameter), because that
 * is exactly how BoringSSL disposes of an unknown pair at the only place it
 * checks one for the ServerKeyExchange: `get_signature_algorithm(0x0909) ==
 * nullptr` makes `ssl_pkey_supports_algorithm` false, and
 * `tls12_check_peer_sigalg` (ssl/extensions.cc) answers
 * SSL_R_WRONG_SIGNATURE_TYPE + SSL_AD_ILLEGAL_PARAMETER.
 */
function wireToSignatureScheme(wire: number): SignatureScheme {
    const scheme = wireToSignatureSchemeOrUndefined(wire);
    if (scheme === undefined) {
        throw new Tls12WrongSignatureSchemeError(
            wire,
            `unsupported signature scheme wire value 0x${wire.toString(16).padStart(4, "0")} (not in the IANA TLS SignatureScheme registry — BoringSSL SSL_R_WRONG_SIGNATURE_TYPE, tls12_check_peer_sigalg)`,
        );
    }
    return scheme;
}

/**
 * Map a SignatureAndHashAlgorithm wire pair to the canonical scheme name, or
 * `undefined` when the pair is outside the IANA registry — used by
 * parseCertificateRequest, which must CARRY unknown pairs (BoringSSL keeps
 * the raw list, see Tls12ParsedCertificateRequest.signatureSchemeCodes), while
 * parseServerKeyExchange must reject them typed.
 */
function wireToSignatureSchemeOrUndefined(wire: number): SignatureScheme | undefined {
    switch (wire) {
        case 0x0403: return "ecdsa_secp256r1_sha256";
        case 0x0503: return "ecdsa_secp384r1_sha384";
        case 0x0603: return "ecdsa_secp521r1_sha512";
        case 0x0203: return "ecdsa_sha1";
        case 0x0804: return "rsa_pss_rsae_sha256";
        case 0x0805: return "rsa_pss_rsae_sha384";
        case 0x0806: return "rsa_pss_rsae_sha512";
        case 0x0904: return "mldsa44";
        case 0x0905: return "mldsa65";
        case 0x0906: return "mldsa87";
        case 0x0401: return "rsa_pkcs1_sha256";
        case 0x0501: return "rsa_pkcs1_sha384";
        case 0x0601: return "rsa_pkcs1_sha512";
        case 0x0201: return "rsa_pkcs1_sha1";
        case 0x0807: return "ed25519";
        default:
            return undefined;
    }
}

// ---------------------------------------------------------------------------
// Certificate (RFC 5246 §7.4.2).
// ---------------------------------------------------------------------------

/**
 * Parse a TLS 1.2 Certificate message body: `certificate_list<0..2^24-1>` of
 * `ASN.1Cert<1..2^24-1>` (RFC 5246 §7.4.2) — each entry is a bare DER
 * certificate, with none of TLS 1.3's per-entry extensions. The list is the
 * SERVER-SENT list verbatim: leaf first, then intermediates in wire order.
 *
 * An EMPTY list is a typed error here: this parser is the SERVER side of the
 * exchange, and a TLS 1.2 server MUST send a certificate for every suite this
 * package negotiates (the twelve suites carry certificate authentication —
 * RFC 4492 §2.2/§2.4 for the ECDHE suites, RFC 5246 §7.4.2 for the
 * static-RSA suites; BoringSSL's client rejects a server certificate_list that
 * carries no certificate for a certificate-authenticated suite,
 * SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE). The client's OWN Certificate
 * message may legitimately be empty (Chrome sends exactly that when the server
 * requests a certificate and the client has none) — that case is a serializer,
 * not this parser.
 *
 * Each DER blob is parsed with the package's detailed certificate parser
 * ({@link parseCertificateDetails} — the same parse the TLS 1.3 Certificate
 * path feeds into chain validation), so a malformed certificate fails with the
 * certificate-phase typed error exactly like the TLS 1.3 path.
 */
export function parseTls12Certificate(body: Uint8Array): readonly ParsedCertificate[] {
    const reader = bodyReader("certificate", body);
    const listLength = reader.readU24();
    if (listLength > reader.remaining()) {
        throw malformed("certificate", `certificate_list length ${listLength} exceeds message body (${reader.remaining()} bytes)`);
    }
    const listEnd = reader.offset() + listLength;
    const certificates: ParsedCertificate[] = [];
    while (reader.offset() < listEnd) {
        const certLength = reader.readU24();
        if (certLength === 0) {
            // RFC 5246 §7.4.2 bounds each ASN.1Cert at <1..2^24-1> — an empty
            // entry carries no certificate at all.
            throw malformed("certificate", `certificate entry ${certificates.length} is empty (ASN.1Cert is <1..2^24-1>)`);
        }
        if (reader.offset() + certLength > listEnd) {
            throw malformed("certificate", `certificate entry ${certificates.length} length ${certLength} exceeds the certificate_list boundary`);
        }
        certificates.push(parseCertificateDetails(reader.take(certLength, `certificate entry ${certificates.length}`)));
    }

    if (certificates.length === 0) {
        throw malformed("certificate", "server sent an empty certificate_list");
    }
    reader.expectEnd("trailing bytes after the certificate_list");
    return certificates;
}

/**
 * Serialize the CLIENT's Certificate message for the no-client-certificate
 * case: a Certificate message whose certificate_list is empty (body `00 00 00`).
 *
 * WHY an empty list: BoringSSL's client, on a CertificateRequest it cannot
 * satisfy, proceeds anonymously and still sends a Certificate message —
 * ssl/handshake_client.cc `do_send_client_certificate` always calls
 * `ssl_send_tls12_certificate(hs)`, and ssl/handshake.cc
 * `ssl_send_tls12_certificate` writes `CBB_add_u24_length_prefixed(&body,
 * &certs)` and then adds NO entries when `hs->credential == nullptr` — the
 * wire body is exactly the 3-byte list length 0. No CertificateVerify follows
 * (`do_send_client_certificate_verify`: `if (!hs->cert_request ||
 * hs->credential == nullptr) { hs->state = state_send_client_finished; }`).
 * The empty message keeps the transcript hash aligned with the server's
 * expectation — skipping the message entirely would desynchronize the RFC 5246
 * §7.4.9 handshake_messages hash and fail the Finished exchange.
 */
export function buildEmptyCertificateMessage(): Uint8Array {
    const message = new Uint8Array(4 + 3);
    message[0] = HandshakeType.CERTIFICATE;
    // Handshake header length = 3 (the u24 list-length field IS the body);
    // body = list length 0, matching ssl_send_tls12_certificate with no
    // credential.
    message[1] = 0;
    message[2] = 0;
    message[3] = 3;
    message[4] = 0;
    message[5] = 0;
    message[6] = 0;
    return message;
}

// ---------------------------------------------------------------------------
// ServerKeyExchange (RFC 4492 §5.4).
// ---------------------------------------------------------------------------

/** A parsed TLS 1.2 ServerKeyExchange. */
export interface Tls12ParsedServerKeyExchange {
    /** The negotiated ECDHE group (one of the three TLS 1.2 ECDHE curves). */
    readonly group: Tls12EcdheGroup;
    /** The server's ephemeral public key (raw point / u25519 bytes). */
    readonly serverPublicKey: Uint8Array;
    /** The signature scheme the server selected for this signature. */
    readonly scheme: SignatureScheme;
    /** The server's signature over client_random || server_random || params. */
    readonly signature: Uint8Array;
    /**
     * ServerECDHParams — the message body from its start up to (not
     * including) the SignatureAndHashAlgorithm: `curve_type(1) ||
     * named_curve(2) || public_key(1+N)`. This is the parameter block the
     * signature covers (together with the two randoms — see
     * {@link serverKeyExchangeSignedData}).
     */
    readonly params: Uint8Array;
}

/**
 * Resolve a ServerECDHParams `CurveType` byte (RFC 4492 §5.4:
 * `explicit_char(1) | explicit_prime(2) | named_curve(3) | reserved(248..255)`).
 *
 * Only `named_curve` is accepted; the other RFC-defined types are the typed
 * unsupported error (Chrome's TLS 1.2 ECDHE has no path for explicit curve
 * parameters — BoringSSL rejects `group_type != NAMED_CURVE_TYPE` outright,
 * ssl/handshake_client.cc `do_read_server_key_exchange`), and a byte that is no
 * RFC-defined type at all is a malformed message.
 */
function resolveCurveType(phase: HandshakePhase, curveType: number): void {
    if (curveType === CURVE_TYPE_NAMED_CURVE) {
        return;
    }
    if (curveType === 1 || curveType === 2 || (curveType >= 248 && curveType <= 255)) {
        throw new Tls12UnsupportedGroupError(
            curveType,
            `illegal TLS 1.2 ServerECDHParams curve_type ${curveType} — explicit curve parameters are not supported (RFC 4492 §5.4; BoringSSL accepts only named_curve)`,
        );
    }
    throw malformed(phase, `ServerECDHParams curve_type ${curveType} is not a CurveType value defined by RFC 4492 §5.4`);
}

/**
 * Resolve a ServerECDHParams named_curve value (RFC 4492 §5.4) to one of the
 * three TLS 1.2 ECDHE groups Chrome accepts.
 *
 * Chrome's TLS 1.2 ECDHE group set is exactly x25519, secp256r1, secp384r1:
 * BoringSSL's default advertised list is `DefaultSupportedGroupIds()` =
 * {X25519_MLKEM768, X25519, SECP256R1, SECP384R1} (ssl/ssl_key_share.cc), and
 * the group the server selects must be in the client's advertised list
 * (`tls1_check_group_id`, ssl/extensions.cc), which additionally rejects the
 * post-quantum groups below TLS 1.3 ("Post-quantum 'groups' require TLS 1.3").
 * X448 and secp521r1 have key-share implementations in BoringSSL but are NOT in
 * the default list (and FFDHE groups are not in kNamedGroups at all), so a
 * server selecting them fails `tls1_check_group_id` → SSL_R_WRONG_CURVE +
 * illegal_parameter. Every other 16-bit value is unknown and rejected the same
 * way, typed as {@link Tls12UnsupportedGroupError}.
 */
function resolveNamedGroup(wire: number): Tls12EcdheGroup {
    if (wire === TLS12_ECDHE_GROUP_CODES.x25519) {
        return "x25519";
    }
    if (wire === TLS12_ECDHE_GROUP_CODES.secp256r1) {
        return "secp256r1";
    }
    if (wire === TLS12_ECDHE_GROUP_CODES.secp384r1) {
        return "secp384r1";
    }
    // Name the group in the error when the package's IANA registry knows the
    // code, so the diagnostic says WHAT was offered (e.g. X25519MLKEM768) —
    // matching BoringSSL's WRONG_CURVE diagnosis while keeping one error type.
    const knownName = Object.entries(NAMED_GROUP_CODES).find(([, code]) => code === wire);
    throw new Tls12UnsupportedGroupError(
        wire,
        `illegal TLS 1.2 ECDHE named group 0x${wire.toString(16).padStart(4, "0")}${knownName === undefined ? "" : ` (${knownName[0]})`} — Chrome's TLS 1.2 ECDHE supports only x25519, secp256r1 and secp384r1`,
    );
}

/**
 * Parse a TLS 1.2 ServerKeyExchange body for the ECDHE suites (RFC 4492
 * §5.4):
 *
 * ```
 * ServerECDHParams:  curve_type(1)=named_curve(3) || named_curve(2)
 *                    || public_key<1..2^8-1>
 * SignatureAndHashAlgorithm(2)
 * signature<0..2^16-1>
 * ```
 *
 * The signature covers `client_random || server_random || ServerECDHParams`
 * (RFC 5246 §7.4.3 together with RFC 4492 §5.4; verified against BoringSSL
 * ssl/handshake_client.cc `do_read_server_key_exchange`, which builds exactly
 * `client_random || server_random || parameter` where `parameter` is
 * `msg.body` minus the signature part) — {@link serverKeyExchangeSignedData}
 * assembles it, so the parser keeps the raw `params` bytes.
 *
 * Curve type and named group are validated AT PARSE TIME per
 * {@link resolveCurveType} / {@link resolveNamedGroup}; the public_key bytes
 * are taken as they are — parse performs NO length, encoding or on-curve
 * validation of the point (that lives in `tls12PreMasterSecret` in
 * key-agreement.ts, whose per-group encoding rules BoringSSL enforces in
 * ECKeyShare::Decap / X25519KeyShare::Decap). Every truncation, trailing byte
 * or malformed length fails with the server_key_exchange-phase typed error.
 *
 * An empty signature is grammatically valid (`signature<0..2^16-1>`) and is
 * accepted here exactly as BoringSSL accepts it — the signature verification
 * (verifyServerKeyExchange) is where it fails.
 */
export function parseServerKeyExchange(body: Uint8Array): Tls12ParsedServerKeyExchange {
    const phase: HandshakePhase = "server_key_exchange";
    const reader = bodyReader(phase, body);
    const paramsStart = reader.offset();
    resolveCurveType(phase, reader.readByte());
    const group = resolveNamedGroup(reader.readU16());
    // The public_key bytes are taken AS THEY ARE: BoringSSL checks nothing
    // about their content here — its SKE handler reads the vector with
    // CBS_get_u8_length_prefixed (ssl/handshake_client.cc) and validates
    // length/encoding/on-curve at KEY AGREEMENT (ssl/ssl_key_share.cc
    // ECKeyShare::Decap / X25519KeyShare::Decap → SSL_R_BAD_ECPOINT +
    // illegal_parameter). This parser therefore checks only the u8-vector
    // structure; the encoding gate lives in tls12PreMasterSecret
    // (key-agreement.ts), including for an empty vector (BoringSSL's CBS read
    // accepts a zero-length vector at parse and fails it at Decap).
    const pointLength = reader.readByte();
    const serverPublicKey = reader.take(pointLength, "ServerECDHParams public_key");
    const params = body.subarray(paramsStart, reader.offset());

    const scheme = wireToSignatureScheme(reader.readU16());
    const signatureLength = reader.readU16();
    const signature = reader.take(signatureLength, "ServerKeyExchange signature");
    reader.expectEnd("trailing bytes after the ServerKeyExchange signature");
    return { group, serverPublicKey, scheme, signature, params };
}

/**
 * Assemble the exact bytes a TLS 1.2 ServerKeyExchange signature covers:
 * `client_random || server_random || ServerECDHParams` (RFC 5246 §7.4.3 with
 * RFC 4492 §5.4 — the ServerKeyExchange parameters signed by the server).
 *
 * Byte order verified against BoringSSL ssl/handshake_client.cc
 * `do_read_server_key_exchange`:
 * ```
 * !CBB_add_bytes(transcript.get(), ssl->s3->client_random, SSL3_RANDOM_SIZE) ||
 * !CBB_add_bytes(transcript.get(), ssl->s3->server_random, SSL3_RANDOM_SIZE) ||
 * !CBB_add_bytes(transcript.get(), CBS_data(&parameter), CBS_len(&parameter))
 * ```
 * — client random FIRST, then server random, then the raw parameter block from
 * the start of the message body up to the signature algorithm (RFC 5246 §7.4.3
 * `params` = "the server's parameters … client_random || server_random ||
 * ServerECDHParams" per the ECDHE case of RFC 4492 §5.4).
 *
 * Pure so the concatenation is separately testable against known bytes — the
 * signature verification is only as trustworthy as this ordering.
 */
export function serverKeyExchangeSignedData(
    ske: Pick<Tls12ParsedServerKeyExchange, "params">,
    clientRandom: Uint8Array,
    serverRandom: Uint8Array,
): Uint8Array {
    const signedData = new Uint8Array(clientRandom.length + serverRandom.length + ske.params.length);
    signedData.set(clientRandom, 0);
    signedData.set(serverRandom, clientRandom.length);
    signedData.set(ske.params, clientRandom.length + serverRandom.length);
    return signedData;
}

// ---------------------------------------------------------------------------
// CertificateRequest (RFC 5246 §7.4.4).
// ---------------------------------------------------------------------------

/** A parsed TLS 1.2 CertificateRequest. */
export interface Tls12ParsedCertificateRequest {
    /**
     * The `certificate_types` vector (RFC 5246 §7.4.4
     * `certificate_types<1..2^8-1>`): raw ClientCertificateType wire values
     * (e.g. 1 = rsa_sign, 64 = ecdsa_sign). Kept as raw numbers, not a union:
     * BoringSSL also stores them opaque (`hs->certificate_types.CopyFrom`,
     * ssl/handshake_client.cc `do_read_certificate_request`) and this client
     * (which has no client certificate) never selects one.
     */
    readonly certificateTypes: readonly number[];
    /**
     * The `supported_signature_algorithms` vector as RAW 2-byte wire pairs
     * (hash<<8 | signature), stored verbatim in wire order.
     *
     * WHY raw, not the typed union: BoringSSL never aborts on a pair outside
     * its scheme vocabulary — `tls1_parse_peer_sigalgs` (ssl/extensions.cc) is
     * exactly `return CBS_len(in_sigalgs) != 0 &&
     * parse_u16_array(in_sigalgs, &hs->peer_sigalgs);` (raw u16 storage; only
     * the non-empty and whole-16-bit checks abort) — and this client never
     * consults the list anyway (no client certificate → empty Certificate, no
     * CertificateVerify). Behaving like Chrome means carrying the pairs
     * through untouched; the recognised subset is exposed as
     * {@link signatureSchemes} for diagnostics only.
     */
    readonly signatureSchemeCodes: readonly number[];
    /**
     * The subset of {@link signatureSchemeCodes} the package's IANA
     * SignatureScheme registry recognises, as canonical names (order
     * preserved). Diagnostic convenience ONLY — never a validation gate; a
     * server requesting an unknown scheme is carried, not rejected.
     */
    readonly signatureSchemes: readonly SignatureScheme[];
    /**
     * The acceptable certificate authorities as opaque DistinguishedName
     * blobs (RFC 5246 §7.4.4 `certificate_authorities<0..2^16-1>` of
     * `DistinguishedName<1..2^16-1>`). Opaque because matching is a byte
     * comparison in this package (the path builder compares DN bytes, never
     * parsed strings); an empty list is valid and means "any authority".
     */
    readonly authorities: readonly Uint8Array[];
}

/**
 * Parse a TLS 1.2 CertificateRequest body (RFC 5246 §7.4.4):
 *
 * ```
 * certificate_types<1..2^8-1>
 * supported_signature_algorithms<2..2^16-2>
 * certificate_authorities<0..2^16-1> of DistinguishedName
 * ```
 *
 * The signature-algorithm list may not be empty (the RFC vector bound is
 * `<2..2^16-2>` — at least one 2-byte scheme; BoringSSL enforces the same rule:
 * ssl/extensions.cc `tls1_parse_peer_sigalgs` — "In all contexts, the
 * signature algorithms list may not be empty"), and the authorities list MAY be
 * empty (the RFC bounds it at `<0..2^16-1>`; BoringSSL's `SSL_parse_CA_list`
 * accepts a zero-length list). Trailing bytes after the authorities vector are
 * a typed error, as in BoringSSL (`do_read_certificate_request`:
 * `if (CBS_len(&body) != 0) → SSL_R_DECODE_ERROR`).
 */
export function parseCertificateRequest(body: Uint8Array): Tls12ParsedCertificateRequest {
    const phase: HandshakePhase = "certificate_request";
    const reader = bodyReader(phase, body);
    const typesLength = reader.readByte();
    const typesBytes = reader.take(typesLength, "certificate_types");
    const certificateTypes: number[] = Array.from(typesBytes);

    const schemesLength = reader.readU16();
    if (schemesLength < 2) {
        // RFC 5246 §7.4.4 bounds the vector at <2..2^16-2>: at least one
        // scheme. BoringSSL: "the signature algorithms list may not be empty".
        throw malformed(phase, `supported_signature_algorithms length ${schemesLength} is below the RFC 5246 §7.4.4 minimum of 2`);
    }
    if (schemesLength % 2 !== 0) {
        throw malformed(phase, `supported_signature_algorithms length ${schemesLength} is not a whole number of 2-byte SignatureAndHashAlgorithm values`);
    }
    const schemesBytes = reader.take(schemesLength, "supported_signature_algorithms");
    // Raw pairs, exactly as BoringSSL stores them (see
    // Tls12ParsedCertificateRequest.signatureSchemeCodes): no mapping, no
    // rejection of unknown schemes. schemesBytes.length is even and >= 2
    // (checked above), so every pair's bytes exist — reading through locals
    // for noUncheckedIndexedAccess.
    const signatureSchemeCodes: number[] = [];
    const signatureSchemes: SignatureScheme[] = [];
    for (let o = 0; o < schemesBytes.length; o += 2) {
        const hi = schemesBytes[o];
        const lo = schemesBytes[o + 1];
        /* v8 ignore next 3 -- unreachable: schemesBytes.length is even and >= 2 (checked above), so both indices exist; noUncheckedIndexedAccess cannot prove it */
        if (hi === undefined || lo === undefined) {
            throw malformed(phase, `supported_signature_algorithms truncated at pair offset ${o}`);
        }
        const wire = (hi << 8) | lo;
        signatureSchemeCodes.push(wire);
        const scheme = wireToSignatureSchemeOrUndefined(wire);
        if (scheme !== undefined) {
            signatureSchemes.push(scheme);
        }
    }

    const authoritiesLength = reader.readU16();
    const authoritiesBytes = reader.take(authoritiesLength, "certificate_authorities");
    const authorities: Uint8Array[] = [];
    let authoritiesOffset = 0;
    while (authoritiesOffset < authoritiesBytes.length) {
        // Each DistinguishedName is u16-length-prefixed (RFC 5246 §7.4.4); a
        // vector that ends inside a length field is truncated — fail typed,
        // never treat the missing byte as a zero length.
        const lenHi = authoritiesBytes[authoritiesOffset];
        const lenLo = authoritiesBytes[authoritiesOffset + 1];
        if (lenHi === undefined || lenLo === undefined) {
            throw malformed(phase, `certificate_authorities DistinguishedName length field truncated at offset ${authoritiesOffset}`);
        }
        const dnLength = (lenHi << 8) | lenLo;
        const dnStart = authoritiesOffset + 2;
        if (dnStart + dnLength > authoritiesBytes.length) {
            throw malformed(
                phase,
                `certificate_authorities DistinguishedName at offset ${authoritiesOffset} declares ${dnLength} bytes but only ${authoritiesBytes.length - dnStart} remain`,
            );
        }
        authorities.push(authoritiesBytes.subarray(dnStart, dnStart + dnLength));
        authoritiesOffset = dnStart + dnLength;
    }

    reader.expectEnd("trailing bytes after the certificate_authorities");
    return { certificateTypes, signatureSchemeCodes, signatureSchemes, authorities };
}

// ---------------------------------------------------------------------------
// ServerHelloDone (RFC 5246 §7.4.5).
// ---------------------------------------------------------------------------

/**
 * Parse a TLS 1.2 ServerHelloDone body: the message is EMPTY (RFC 5246 §7.4.5:
 * the ServerHelloDone structure has no fields). Any body bytes are a typed
 * error, as in BoringSSL (ssl/handshake_client.cc `do_read_server_hello_done`:
 * "ServerHelloDone is empty." `if (CBS_len(&msg.body) != 0)` →
 * SSL_R_DECODE_ERROR).
 */
export function parseServerHelloDone(body: Uint8Array): void {
    if (body.length > 0) {
        throw malformed("server_hello_done", `ServerHelloDone must be empty, got ${body.length} body bytes`);
    }
}

// ---------------------------------------------------------------------------
// NewSessionTicket (RFC 5077 §3.2).
// ---------------------------------------------------------------------------

/** A parsed TLS 1.2 NewSessionTicket. */
export interface Tls12ParsedNewSessionTicket {
    /** `lifetime_hint: uint32` — seconds the server considers the ticket valid. */
    readonly lifetimeHint: number;
    /** The opaque ticket, echoed verbatim in a future ClientHello. */
    readonly ticket: Uint8Array;
}

/**
 * Parse a TLS 1.2 NewSessionTicket body (RFC 5077 §3.2):
 * `lifetime_hint(uint32) || ticket<0..2^16-1>` — same grammar BoringSSL reads
 * (ssl/handshake_client.cc `do_read_new_session_ticket`: `CBS_get_u32(...,
 * &ticket_lifetime_hint) || CBS_get_u16_length_prefixed(..., &ticket) ||
 * CBS_len(&new_session_ticket) != 0` → SSL_R_DECODE_ERROR).
 *
 * An EMPTY ticket is valid: RFC 5077 lets the server change its mind and send
 * no ticket after negotiating the extension, and BoringSSL handles that case
 * explicitly ("RFC 5077 allows a server to change its mind..."). The parsed
 * value is structurally validated here and DISCARDED by the callers of this
 * subset — TLS 1.2 session resumption is a LATER subset of the programme, so
 * no ticket cache consumes it yet.
 */
export function parseTls12NewSessionTicket(body: Uint8Array): Tls12ParsedNewSessionTicket {
    const phase: HandshakePhase = "new_session_ticket";
    const reader = bodyReader(phase, body);
    const lifetimeHint = reader.readU32();
    const ticketLength = reader.readU16();
    const ticket = reader.take(ticketLength, "NewSessionTicket ticket");
    reader.expectEnd("trailing bytes after the NewSessionTicket ticket");
    return { lifetimeHint, ticket };
}

// ---------------------------------------------------------------------------
// Finished (RFC 5246 §7.4.9) + ClientKeyExchange (RFC 4492 §5.7) framing.
// ---------------------------------------------------------------------------

/**
 * Parse a TLS 1.2 Finished body into its verify_data: exactly
 * {@link TLS12_VERIFY_DATA_LENGTH} (12) bytes (RFC 5246 §7.4.9: "Any cipher
 * suite which does not explicitly specify verify_data_length has a
 * verify_data_length equal to 12. This includes all existing cipher suites" —
 * all twelve suites in scope are such suites). Any other length is a typed error,
 * including the 11- and 13-byte truncation/extension cases.
 */
export function parseTls12Finished(body: Uint8Array): Uint8Array {
    if (body.length !== TLS12_VERIFY_DATA_LENGTH) {
        throw malformed(
            "finished",
            `TLS 1.2 Finished verify_data must be exactly ${TLS12_VERIFY_DATA_LENGTH} bytes, got ${body.length}`,
        );
    }
    return body;
}

/**
 * Serialize a TLS 1.2 Finished message: handshake header (type 20 + uint24
 * length 12) followed by the verify_data — the full handshake message, ready
 * for the record layer. The verify_data itself comes from
 * `tls12FinishedVerifyData` (key-derivation.ts).
 *
 * @throws TlsHandshakeError (phase "finished") if `verifyData` is not exactly
 *         12 bytes — a wrong-length verify_data would desynchronize the
 *         handshake hash on the peer (RFC 5246 §7.4.9 fixes the length at 12
 *         for all suites in scope).
 */
export function buildTls12FinishedMessage(verifyData: Uint8Array): Uint8Array {
    if (verifyData.length !== TLS12_VERIFY_DATA_LENGTH) {
        throw malformed(
            "finished",
            `verify_data must be exactly ${TLS12_VERIFY_DATA_LENGTH} bytes, got ${verifyData.length}`,
        );
    }
    const message = new Uint8Array(4 + verifyData.length);
    message[0] = HandshakeType.FINISHED;
    message[1] = (verifyData.length >> 16) & 0xff;
    message[2] = (verifyData.length >> 8) & 0xff;
    message[3] = verifyData.length & 0xff;
    message.set(verifyData, 4);
    return message;
}

/**
 * Serialize a TLS 1.2 ClientKeyExchange message for ECDHE (RFC 4492 §5.7): the
 * handshake header (type 16 + uint24 length) followed by the body
 * `public_key<1..2^8-1>` — the client's ephemeral point, byte-identical to
 * BoringSSL's encoding (ssl/handshake_client.cc `do_send_client_key_exchange`:
 * `CBB_add_u8_length_prefixed(&body, &child)` then the key-share bytes).
 *
 * @throws TlsHandshakeError (phase "client_key_exchange") if `clientPublicKey`
 *         is empty or longer than 255 bytes — RFC 4492 §5.7 bounds
 *         `public_key` at `<1..2^8-1>`, and the single length byte cannot
 *         express anything outside that range.
 */
export function buildClientKeyExchangeMessage(clientPublicKey: Uint8Array): Uint8Array {
    if (clientPublicKey.length === 0 || clientPublicKey.length > 255) {
        throw malformed(
            "client_key_exchange",
            `ClientKeyExchange public_key length must be 1..255 (RFC 4492 §5.7 public_key<1..2^8-1>), got ${clientPublicKey.length}`,
        );
    }
    const message = new Uint8Array(4 + 1 + clientPublicKey.length);
    message[0] = HandshakeType.CLIENT_KEY_EXCHANGE;
    const bodyLength = 1 + clientPublicKey.length;
    message[1] = (bodyLength >> 16) & 0xff;
    message[2] = (bodyLength >> 8) & 0xff;
    message[3] = bodyLength & 0xff;
    message[4] = clientPublicKey.length;
    message.set(clientPublicKey, 5);
    return message;
}

/**
 * Serialize a TLS 1.2 ClientKeyExchange message for the static-RSA key
 * exchange (RFC 5246 §7.4.7.1): the handshake header (type 16 + uint24
 * length) followed by the body `EncryptedPreMasterSecret`, which is
 * `opaque<0..2^16-1>` — a 2-byte length then the RSA-encrypted pre-master
 * secret.
 *
 * The length bytes are REQUIRED by TLS even though the ciphertext length is
 * implied by the key size: "Public-key-encrypted data is represented as an
 * opaque vector <0..2^16-1> … Thus, the RSA-encrypted PreMasterSecret in a
 * ClientKeyExchange is preceded by two length bytes" (RFC 5246 §7.4.7.1).
 * BoringSSL writes the same shape with `CBB_add_u16_length_prefixed`
 * (ssl/handshake_client.cc `do_send_client_key_exchange`).
 *
 * @throws TlsHandshakeError (phase "client_key_exchange") if `encryptedPreMasterSecret`
 *         is empty or longer than 65 535 bytes — the single uint16 length
 *         field cannot express anything outside `<0..2^16-1>`, and an empty
 *         ciphertext is not a valid RSA encryption of a 48-byte secret.
 */
export function buildRsaClientKeyExchangeMessage(encryptedPreMasterSecret: Uint8Array): Uint8Array {
    if (encryptedPreMasterSecret.length === 0 || encryptedPreMasterSecret.length > 0xffff) {
        throw malformed(
            "client_key_exchange",
            `EncryptedPreMasterSecret length must be 1..65535 (RFC 5246 §7.4.7.1 opaque<0..2^16-1>), got ${encryptedPreMasterSecret.length}`,
        );
    }
    const message = new Uint8Array(4 + 2 + encryptedPreMasterSecret.length);
    message[0] = HandshakeType.CLIENT_KEY_EXCHANGE;
    const bodyLength = 2 + encryptedPreMasterSecret.length;
    message[1] = (bodyLength >> 16) & 0xff;
    message[2] = (bodyLength >> 8) & 0xff;
    message[3] = bodyLength & 0xff;
    message[4] = (encryptedPreMasterSecret.length >> 8) & 0xff;
    message[5] = encryptedPreMasterSecret.length & 0xff;
    message.set(encryptedPreMasterSecret, 6);
    return message;
}
