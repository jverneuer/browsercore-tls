/**
 * TLS 1.3 server-flight message handling.
 *
 * Decodes the server's encrypted second flight — EncryptedExtensions, Certificate,
 * CertificateVerify, Finished — and produces the client's Finished in reply. Each
 * function is a pure transformation over its inputs (the message bytes plus the
 * slice of connection state it needs); the connection class owns the state and
 * threads it through. This keeps the message-layout logic isolated from the
 * record layer and the handshake state machine.
 */

import type { CryptoProvider, HashId, SignatureScheme } from "@browsercore/contracts";
import type { Transport } from "@browsercore/transport";
import type { TrafficSecrets } from "../types.js";
import { Tls13CertificateVerifyDecodeError, Tls13WrongSignatureSchemeError, TlsHandshakeError } from "../errors.js";
import { ExtensionType, findExtension, parseExtensions } from "../extensions/extensions.js";
import { hkdfExpandLabel, hashLengthFor } from "../crypto/keySchedule.js";
import { ContentType, decryptRecord, type encryptRecord, readContentType } from "../record/record.js";
import { parseCertificateDetails, rejectedAlgorithmMessage, validateHostname, verifyChain, type Certificate, type CertificateChain, type ParsedCertificate, type TrustAnchor } from "../certificates/certificates.js";

export type { Certificate };
import { certificateVerifySchemeAcceptable, transcriptHash } from "./key-exchange.js";
import { readHeaderBytes as readHeaderBytesFromRecord, readRawRecord as readRawRecordFromRecord, xorNonce } from "./record-layer.js";

/** Extract the negotiated certificate-compression algorithm (RFC 8879) from EncryptedExtensions, if any. */
export function parseCertCompressionFromEncryptedExtensions(body: Uint8Array): number | undefined {
    const extensions = parseExtensions(body);
    const ext = findExtension(extensions, ExtensionType.COMPRESS_CERTIFICATE);
    if (ext === undefined || ext.data.length < 2) {
        return undefined;
    }
    const a = ext.data[0];
    const b = ext.data[1];
    if (a === undefined || b === undefined) {
        return undefined;
    }
    return (a << 8) | b;
}

/**
 * Expand a CompressedCertificate message (RFC 8879, handshake type 25) back
 * into a plain Certificate message body.
 *
 * Verified wire layout (Cloudflare/BoringSSL + OpenSSL): the type-25 body is
 * the CompressedCertificate structure ALONE — no certificate_request_context
 * prefix (server contexts are always empty and senders omit it):
 *
 *   algorithm (2) | uncompressed_length (3) | compressed<1..2^24-1> (3-byte length)
 *
 * The compressed bytes decode to the original certificate_list (3-byte length
 * + entries). Only brotli (0x0002) is advertised by the ClientHello encoder;
 * anything else is a protocol violation.
 */
/**
 * The slice of {@link CompressionProvider} the certificate path needs —
 * declared structurally so this module gains no new dependency.
 */
export interface BrotliDecompressor {
    brotliDecompress(data: Uint8Array): Uint8Array;
}

export function expandCompressedCertificate(
    body: Uint8Array,
    compression: BrotliDecompressor,
): Uint8Array {
    if (body.length < 8) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error(`CompressedCertificate truncated (${body.length} bytes, need 8)`),
        });
    }
    const b0 = body[0];
    const b1 = body[1];
    const b2 = body[2];
    const b3 = body[3];
    const b4 = body[4];
    const b5 = body[5];
    const b6 = body[6];
    const b7 = body[7];
    /* v8 ignore next 4 -- length >= 8 above guarantees all eight bytes exist */
    if (
        b0 === undefined || b1 === undefined || b2 === undefined || b3 === undefined ||
        b4 === undefined || b5 === undefined || b6 === undefined || b7 === undefined
    ) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error("CompressedCertificate header bytes missing"),
        });
    }
    const alg = (b0 << 8) | b1;
    const uncompressedLength = (b2 << 16) | (b3 << 8) | b4;
    const compressedLength = (b5 << 16) | (b6 << 8) | b7;
    if (8 + compressedLength !== body.length) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error(
                `CompressedCertificate length mismatch: body is ${body.length} bytes, header declares ${8 + compressedLength}`,
            ),
        });
    }
    if (alg !== 0x0002) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error(
                `server selected certificate compression algorithm 0x${alg.toString(16)} but only brotli (0x0002) is advertised`,
            ),
        });
    }
    const compressed = body.subarray(8);
    let certificateBody: Uint8Array;
    try {
        certificateBody = compression.brotliDecompress(compressed);
    } catch (cause) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error("brotli decompression of CompressedCertificate failed", cause instanceof Error ? { cause } : undefined),
        });
    }
    if (certificateBody.length !== uncompressedLength) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error(
                `CompressedCertificate expanded to ${certificateBody.length} bytes but the server declared ${uncompressedLength}`,
            ),
        });
    }
    // The compressed payload is the COMPLETE plain Certificate body —
    // certificate_request_context (1-byte length, empty for servers) followed
    // by certificate_list (3-byte length + entries). Verified against
    // Cloudflare: the decompressed stream starts `00 | 00 10 bb | ...` where
    // the leading 00 IS the context and 0x10bb the list length.
    return certificateBody;
}

/** Extract the negotiated ALPN protocol from EncryptedExtensions, if any. */
export function parseAlpnFromEncryptedExtensions(body: Uint8Array): string | undefined {
    const extensions = parseExtensions(body);
    const alpn = findExtension(extensions, ExtensionType.APPLICATION_LAYER_PROTOCOL_NEGOTIATION);
    if (alpn === undefined) {
        return undefined;
    }
    // Server ALPN body: length-prefixed list with a single entry.
    if (alpn.data.length < 3) {
        return undefined;
    }
    const nameLen = alpn.data[2];
    if (nameLen === undefined || 3 + nameLen > alpn.data.length) {
        return undefined;
    }
    return new TextDecoder().decode(alpn.data.subarray(3, 3 + nameLen));
}

/**
 * Parse a Certificate handshake message (RFC 8446 §4.4.2) into a chain. The body
 * is: certificate_request_context (length-prefixed, len 1) then a length-prefixed
 * list of CertificateEntry { cert_data, extensions }.
 *
 * The chain is the SERVER-SENT LIST, verbatim: the leaf first, then every
 * following entry (in wire order) as intermediates. There is deliberately no
 * `root` field — servers almost always omit the root, and whether the last
 * entry is a root, an intermediate or an unrelated certificate is decided by
 * path building (see certificate-path.ts), never by wire position.
 *
 * If a certificate entry's bytes cannot be parsed as DER, the error is wrapped
 * with a clear diagnostic suggesting the data may be compressed (RFC 8879).
 */
export function parseCertificateMessage(body: Uint8Array): CertificateChain {
    let o = 0;
    const readByte = (): number => {
        const byte = body[o];
        if (byte === undefined) {
            throw new TlsHandshakeError("certificate", {
                cause: new Error(`certificate message byte truncated at offset ${o}`),
            });
        }
        o++;
        return byte;
    };
    const ctxLen = readByte();
    o += ctxLen;
    const listLen = (readByte() << 16) | (readByte() << 8) | readByte();
    const listEnd = o + listLen;
    if (listEnd > body.length) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error("certificate_list length exceeds message body"),
        });
    }
    const certs: ParsedCertificate[] = [];
    let entryIndex = 0;
    while (o < listEnd) {
        const certLen = (readByte() << 16) | (readByte() << 8) | readByte();
        const certDer = body.subarray(o, o + certLen);
        o += certLen;
        const extLen = (readByte() << 8) | readByte();
        o += extLen;
        try {
            certs.push(parseCertificateDetails(certDer));
        } catch (cause) {
            // A DER Certificate always starts with a SEQUENCE (0x30). When the
            // entry starts elsewhere, the bytes may be a compressed blob
            // (RFC 8879) rather than raw DER — hint at that. When the entry IS
            // 0x30-prefixed, compression is ruled out: parseCertificate's own
            // typed error (e.g. a DER structural fault) is the primary
            // diagnostic and propagates unchanged. The previous unconditional
            // "may be compressed" wrapper misattributed every real parse
            // failure, hiding the actual cause message.
            if (certDer[0] === 0x30) {
                throw cause;
            }
            throw new TlsHandshakeError("certificate", {
                cause: new Error(
                    `failed to parse CertificateEntry ${entryIndex} as DER ` +
                        `(first byte: 0x${(certDer[0] ?? 0).toString(16).padStart(2, "0")}, ` +
                        `len: ${certDer.length}). The certificate data may be compressed ` +
                        `(RFC 8879). If the client advertised compress_certificate (ext 27), ` +
                        `remove it from the profile extensionOrder.`,
                    cause instanceof Error ? { cause } : undefined,
                ),
            });
        }
        entryIndex++;
    }
    if (certs.length === 0) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error("server sent an empty certificate_list"),
        });
    }
    // certs.length >= 1 guarantees the index is in bounds.
    const leaf = certs[0];
    if (leaf === undefined) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error("certificate list missing leaf"),
        });
    }
    return { leaf, intermediates: certs.slice(1) };
}

/**
 * Validate the Certificate message: hostname check against the leaf, then the
 * signature-algorithm policy sweep, then full chain verification when trust
 * anchors are available. Returns the parsed chain.
 *
 * `now` (epoch seconds) is injected rather than read from the clock, so this
 * helper is pure and testable — the connection supplies the current time, never
 * the validation logic itself.
 */
export async function validateCertificateChain(
    body: Uint8Array,
    serverName: string,
    trustAnchors: readonly Uint8Array[],
    now: number,
    provider: CryptoProvider,
): Promise<CertificateChain> {
    const chain = parseCertificateMessage(body);
    await validateParsedCertificateChain(chain, serverName, trustAnchors, now, provider);
    return chain;
}

/**
 * Validate an ALREADY-PARSED chain: hostname check against the leaf, then the
 * signature-algorithm policy sweep, then full chain verification when trust
 * anchors are available. This is the body-independent half of
 * {@link validateCertificateChain}, shared with the TLS 1.2 handshake whose
 * Certificate message parser (RFC 5246 §7.4.2: no request context, no
 * per-entry extensions) produces the same {@link CertificateChain} shape.
 */
export async function validateParsedCertificateChain(
    chain: CertificateChain,
    serverName: string,
    trustAnchors: readonly Uint8Array[],
    now: number,
    provider: CryptoProvider,
): Promise<void> {
    if (!validateHostname(chain.leaf, serverName)) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error(`hostname "${serverName}" does not match the leaf certificate`),
        });
    }
    // Signature-algorithm policy, enforced in EVERY mode (hostname-only
    // included) — Chrome rejects weak certificate signatures regardless of the
    // trust store, because a SHA-1/MD5 chain signature is forgeable no matter
    // who anchored it. Self-signed certificates are exempt: their signature
    // covers nothing the client relies on, and old trust anchors are commonly
    // self-signed with SHA-1.
    const certs = [chain.leaf, ...chain.intermediates];
    for (const [index, cert] of certs.entries()) {
        if (cert.selfSigned) {
            continue;
        }
        if (cert.signatureAlgorithm.kind === "rejected") {
            throw new TlsHandshakeError("certificate", {
                cause: new Error(rejectedAlgorithmMessage(index, cert, cert.signatureAlgorithm)),
            });
        }
    }
    // Full chain verification requires trust anchors. Without them we still
    // performed hostname + signature-algorithm validation above; chain
    // verification is best-effort.
    if (trustAnchors.length > 0) {
        // Trust anchors arrive as raw DER root certificates and are parsed
        // into full TrustAnchor records — a parsed certificate IS the anchor:
        // its SPKI verifies the top of the path, its subject DN bytes select
        // it as a candidate issuer. Parsing an anchor with a rejected
        // algorithm (e.g. a SHA-1-self-signed root) succeeds — the rejection
        // above already exempted self-signed certs, and the anchor's own
        // status is never checked by path validation (RFC 5280 §6.1: trusted
        // a priori).
        const anchors = trustAnchors.map((der): TrustAnchor => parseCertificateDetails(der));
        // verifyChain re-checks the hostname — required because it is also a
        // public entry point; here it was already checked above, so this is a
        // cheap repeated predicate, not a behavioral difference.
        await verifyChain(chain, anchors, serverName, now, provider);
    }
}

/**
 * Map a 2-byte IANA signature-scheme wire code to its canonical
 * {@link SignatureScheme} name.
 *
 * Mirrors the entries in `SIGNATURE_SCHEME_CODES` (src/iana/signature-schemes.ts)
 * but as a focused switch so this module stays under its dependency-count budget.
 * The values are IANA registry constants, not magic strings — adding a new
 * scheme to the registry requires updating BOTH this switch and the IANA table.
 * The return type is the package union (not bare `string`) so the mapped scheme
 * can feed the typed scheme/key compatibility gate directly.
 */
function wireToSignatureSchemeName(wire: number): SignatureScheme | undefined {
    switch (wire) {
        case 0x0403: return "ecdsa_secp256r1_sha256";
        case 0x0503: return "ecdsa_secp384r1_sha384";
        case 0x0603: return "ecdsa_secp521r1_sha512";
        case 0x0203: return "ecdsa_sha1";
        case 0x0804: return "rsa_pss_rsae_sha256";
        case 0x0805: return "rsa_pss_rsae_sha384";
        case 0x0806: return "rsa_pss_rsae_sha512";
        case 0x0401: return "rsa_pkcs1_sha256";
        case 0x0501: return "rsa_pkcs1_sha384";
        case 0x0601: return "rsa_pkcs1_sha512";
        case 0x0201: return "rsa_pkcs1_sha1";
        case 0x0807: return "ed25519";
        default: return undefined;
    }
}

/**
 * The context string for a server CertificateVerify (RFC 8446 §4.4.3).
 *
 * Fixed by the protocol — a different context string ("TLS 1.3, client
 * CertificateVerify") is used for the client's CertificateVerify. The 64-byte
 * 0x20 prefix and the context string together prevent cross-protocol signature
 * confusion attacks (the signing context is unique to this role + message).
 */
const SERVER_CERT_VERIFY_CONTEXT = "TLS 1.3, server CertificateVerify";

/**
 * Construct the to-be-signed content for a server CertificateVerify
 * (RFC 8446 §4.4.3):
 *
 * ```
 * 64 * 0x20 || "TLS 1.3, server CertificateVerify" || 0x00 || Transcript-Hash(ClientHello..Certificate)
 * ```
 *
 * The 64 space bytes and the context string form a domain-separation prefix
 * that prevents the signature from being replayed in a different context. The
 * 0x00 byte separates the context string from the transcript hash.
 *
 * Exposed as a pure function so it can be unit-tested in isolation against
 * known-answer test vectors.
 *
 * @param transcriptHashValue  Hash(ClientHello..Certificate) — the transcript
 *        hash up to and including the Certificate message (NOT including
 *        CertificateVerify itself).
 */
export function certificateVerifySignedContent(transcriptHashValue: Uint8Array): Uint8Array {
    const context = new TextEncoder().encode(SERVER_CERT_VERIFY_CONTEXT);
    const padding = new Uint8Array(64).fill(0x20);
    const separator = new Uint8Array([0x00]);
    const out = new Uint8Array(padding.length + context.length + separator.length + transcriptHashValue.length);
    let o = 0;
    out.set(padding, o);
    o += padding.length;
    out.set(context, o);
    o += context.length;
    out.set(separator, o);
    o += separator.length;
    out.set(transcriptHashValue, o);
    return out;
}

/**
 * Verify a CertificateVerify message (RFC 8446 §4.4.3): confirm the server
 * holds the private key corresponding to the leaf certificate's public key by
 * checking the signature over the transcript hash.
 *
 * The checks run in BoringSSL's order (tls13_process_certificate_verify,
 * ssl/tls13_both.cc:334-372):
 *
 * (a) GRAMMAR — `signature_scheme(2) || signature_length(2) || signature(N)`
 *     with nothing trailing; BoringSSL answers a malformed body (truncation,
 *     length overrun, trailing bytes) with SSL_R_DECODE_ERROR +
 *     SSL_AD_DECODE_ERROR and sends the decode_error alert
 *     (ssl/tls13_both.cc:343-349).
 * (b) SCHEME ACCEPTABILITY — the scheme must pass
 *     {@link certificateVerifySchemeAcceptable} (the shared
 *     peerHandshakeSignatureSchemeAcceptable rule for context
 *     "certificate-verify"): one this client OFFERED in its
 *     signature_algorithms extension AND consistent with the END-ENTITY
 *     certificate's key (key type; the RSA-PSS modulus-size floor; TLS 1.3's
 *     ECDSA curve match). BoringSSL is tls12_check_peer_sigalg
 *     (ssl/extensions.cc:336-350) → ssl_pkey_supports_algorithm
 *     (ssl/ssl_privkey.cc:107-166), re-checked by setup_ctx inside
 *     ssl_public_key_verify (:265-283) before any signature runs; failure is
 *     SSL_R_WRONG_SIGNATURE_TYPE + SSL_AD_ILLEGAL_PARAMETER, thrown here as
 *     {@link Tls13WrongSignatureSchemeError} so the alert mapping sends
 *     illegal_parameter by class.
 * (c) SIGNATURE — `provider.verifySignature(...)` over
 *     64×0x20 || "TLS 1.3, server CertificateVerify" || 0x00 ||
 *     Transcript-Hash(ClientHello..Certificate). BoringSSL answers a bad
 *     signature with SSL_R_BAD_SIGNATURE + SSL_AD_DECRYPT_ERROR, which the
 *     phase-based alert routing already produces for the bare
 *     {@link TlsHandshakeError}.
 *
 * This closes the MITM vulnerability where a forged CertificateVerify with a
 * dummy signature was silently accepted. After these checks, the client is
 * cryptographically assured that the server owns the leaf certificate's
 * private key.
 *
 * Throws {@link TlsHandshakeError} with phase "certificate_verify" on any
 * parsing error, scheme/key mismatch, or signature mismatch.
 *
 * @param body           The CertificateVerify handshake message body (after the
 *                       4-byte handshake header).
 * @param leafSpki       The leaf certificate's SubjectPublicKeyInfo (DER), as
 *                       extracted by {@link parseCertificate}.
 * @param transcript     The transcript up to and including Certificate — NOT
 *                       including CertificateVerify. The signed content covers
 *                       Transcript-Hash(ClientHello..Certificate) per §4.4.3.
 * @param hash           The negotiated cipher's hash (SHA-256 or SHA-384).
 * @param provider       The injected crypto provider (Platform injection — never
 *                       node:crypto directly) for hashing + signature verification.
 * @param offeredSchemes The schemes THIS CLIENT offered in its ClientHello
 *                       signature_algorithms extension (the profile's list) —
 *                       conjunct 1 of BoringSSL's tls12_check_peer_sigalg.
 */
export function verifyCertificateVerify(
    body: Uint8Array,
    leafSpki: Uint8Array,
    transcript: readonly Uint8Array[],
    hash: HashId,
    provider: CryptoProvider,
    offeredSchemes: readonly SignatureScheme[],
): void {
    // (a) Grammar: signature_scheme(2) || signature_length(2) || signature(N)
    // with NOTHING trailing — every truncation, length overrun and trailing
    // byte answers decode_error (tls13_process_certificate_verify,
    // ssl/tls13_both.cc:343-349: `!CBS_get_u16 || !CBS_get_u16_length_prefixed
    // || CBS_len(&body) != 0` → SSL_R_DECODE_ERROR + SSL_AD_DECODE_ERROR).
    if (body.length < 4) {
        throw new Tls13CertificateVerifyDecodeError(
            "CertificateVerify body too short for scheme + length fields",
        );
    }
    const b0 = body[0];
    const b1 = body[1];
    const b2 = body[2];
    const b3 = body[3];
    if (b0 === undefined || b1 === undefined || b2 === undefined || b3 === undefined) {
        throw new Tls13CertificateVerifyDecodeError("CertificateVerify body truncated");
    }
    const schemeWire = (b0 << 8) | b1;
    const sigLen = (b2 << 8) | b3;
    const sigEnd = 4 + sigLen;
    if (sigEnd > body.length) {
        throw new Tls13CertificateVerifyDecodeError(
            "CertificateVerify signature length exceeds remaining body",
        );
    }
    if (sigEnd !== body.length) {
        // BoringSSL requires the body to be consumed exactly (CBS_len(&body)
        // != 0 is the same decode_error branch) — trailing bytes after the
        // signature are rejected, not tolerated.
        throw new Tls13CertificateVerifyDecodeError(
            `CertificateVerify carries ${body.length - sigEnd} trailing bytes after the signature`,
        );
    }
    const signature = body.subarray(4, sigEnd);

    // Map the 2-byte wire scheme to the string name the crypto provider expects.
    const scheme = wireToSignatureSchemeName(schemeWire);
    if (scheme === undefined) {
        // An unregistered wire value has no signature algorithm: BoringSSL's
        // get_signature_algorithm returns null, which makes
        // ssl_pkey_supports_algorithm false, so the value fails
        // tls12_check_peer_sigalg exactly like a registered-but-unacceptable
        // scheme — SSL_R_WRONG_SIGNATURE_TYPE + illegal_parameter — not a
        // decode error.
        throw new Tls13WrongSignatureSchemeError(
            schemeWire,
            `CertificateVerify signature scheme wire value 0x${schemeWire.toString(16).padStart(4, "0")} is not in the IANA TLS SignatureScheme registry (BoringSSL SSL_R_WRONG_SIGNATURE_TYPE, tls12_check_peer_sigalg)`,
        );
    }

    // (b) Offered-list + key/scheme compatibility (tls12_check_peer_sigalg,
    // called from tls13_process_certificate_verify BEFORE any signature runs —
    // ssl/tls13_both.cc:353-356). The scheme must be one this client offered
    // AND consistent with the leaf certificate's key for the
    // "certificate-verify" context: RSA keys take only the rsa_pss_rsae_*
    // schemes (rsa_pkcs1_* are certificate-only in TLS 1.3, kSignatureAlgorithms
    // tls13_ok=false), EC keys the curve-matched ecdsa_* scheme (the TLS 1.3
    // branch of ssl_pkey_supports_algorithm), and every rsa_pss_* scheme the
    // modulus-size floor. Without this gate a server could sign
    // CertificateVerify with a scheme its certificate key cannot lawfully use.
    if (!certificateVerifySchemeAcceptable(leafSpki, scheme, offeredSchemes)) {
        throw new Tls13WrongSignatureSchemeError(
            schemeWire,
            `CertificateVerify signature scheme ${scheme} (0x${schemeWire.toString(16).padStart(4, "0")}) is not acceptable for the certificate key in context "certificate-verify" (not offered by this client, or inconsistent with the key — BoringSSL SSL_R_WRONG_SIGNATURE_TYPE, tls12_check_peer_sigalg via tls13_process_certificate_verify)`,
        );
    }

    // (c) Construct the signed content and verify against the leaf cert's public key.
    const transcriptHashValue = transcriptHash(transcript, hash, provider);
    const signedContent = certificateVerifySignedContent(transcriptHashValue);
    const valid = provider.verifySignature(scheme, leafSpki, signature, signedContent);
    if (!valid) {
        throw new TlsHandshakeError("certificate_verify", {
            cause: new Error(
                "CertificateVerify signature does not match the leaf certificate public key",
            ),
        });
    }
}

/** Build the client Finished message bytes under the client handshake traffic key. */
export function buildClientFinishedMessage(
    hash: HashId,
    clientHsTrafficSecret: Uint8Array,
    transcript: readonly Uint8Array[],
    provider: CryptoProvider,
): Uint8Array {
    const hashLen = hashLengthFor(hash);
    const finishedKey = hkdfExpandLabel(clientHsTrafficSecret, "finished", new Uint8Array(0), hashLen, hash, provider);
    const verifyData = provider.hmac(hash, finishedKey, transcriptHash(transcript, hash, provider))
    const message = new Uint8Array(4 + verifyData.length);
    message[0] = 20; // HandshakeType.FINISHED
    message[1] = (verifyData.length >> 16) & 0xff;
    message[2] = (verifyData.length >> 8) & 0xff;
    message[3] = verifyData.length & 0xff;
    message.set(verifyData, 4);
    return message;
}

/**
 * Split a decrypted record's content into individual handshake messages.
 *
 * RFC 8446 §5.1 permits a server to coalesce multiple handshake messages into a
 * single TLSCiphertext record. Each message is framed as type(1) || length(3)
 * || body (24-bit length in bytes 1..3), so the content can be split
 * deterministically by walking the framing.
 *
 * When the content holds exactly one message (the non-coalesced case), this
 * returns a single-element array containing the original content unchanged.
 *
 * @param content  The full decrypted record content (inner content type byte
 *                 and trailing zero-padding already stripped by the caller).
 */
export function splitHandshakeMessages(content: Uint8Array): Uint8Array[] {
    const messages: Uint8Array[] = [];
    let offset = 0;
    while (offset < content.length) {
        if (offset + 4 > content.length) {
            throw new TlsHandshakeError("encrypted_extensions", {
                cause: new Error("truncated handshake message header in coalesced record"),
            });
        }
        // 24-bit body length in bytes 1..3 (byte 0 is the handshake type).
        const b1 = content[offset + 1];
        const b2 = content[offset + 2];
        const b3 = content[offset + 3];
        if (b1 === undefined || b2 === undefined || b3 === undefined) {
            throw new TlsHandshakeError("encrypted_extensions", {
                cause: new Error("truncated handshake message header in coalesced record"),
            });
        }
        const bodyLen = (b1 << 16) | (b2 << 8) | b3;
        const totalLen = 4 + bodyLen;
        if (offset + totalLen > content.length) {
            throw new TlsHandshakeError("encrypted_extensions", {
                cause: new Error("handshake message body exceeds record content boundary"),
            });
        }
        messages.push(content.subarray(offset, offset + totalLen));
        offset += totalLen;
    }
    return messages;
}

/**
 * Read one encrypted handshake message, decrypting and stripping the inner type.
 * Returns the whole handshake message (header + body), the body alone, and the
 * buffer left after consuming the record.
 *
 * When the record contains multiple coalesced handshake messages (RFC 8446
 * §5.1), `whole` holds the concatenation of all messages and the caller must
 * use {@link splitHandshakeMessages} to separate them.
 */
export async function readEncryptedHandshakeMessage(
    readBuffer: Uint8Array,
    transport: Transport,
    aead: Parameters<typeof encryptRecord>[4],
    traffic: TrafficSecrets,
    seq: number,
    provider: CryptoProvider,
    onDebug?: (msg: string) => void,
): Promise<{ whole: Uint8Array; body: Uint8Array; readBuffer: Uint8Array }> {
    // RFC 8446 §5: a TLS 1.3 server may send a single change_cipher_spec record
    // (content type 20) between ServerHello and the encrypted flight for
    // middlebox compatibility. Clients MUST silently ignore it. CCS records are
    // unencrypted and pre-handshake, so they do NOT advance the AEAD sequence
    // number — only the real encrypted record that follows consumes `seq`.
    let header = await readHeaderBytesFromRecord(readBuffer, transport, onDebug);
    let record = await readRawRecordFromRecord(header.readBuffer, transport, header, onDebug);
    while (record.type === ContentType.CHANGE_CIPHER_SPEC) {
        onDebug?.(`CCS record detected (middlebox compatibility) — skipping, seq not advanced`);
        // Sequential by necessity: each read consumes a prefix of readBuffer and
        // returns the remainder, so the next read must wait for it. The loop
        // continuation (record.type) is also re-evaluated after every read.
        // eslint-disable-next-line no-await-in-loop
        header = await readHeaderBytesFromRecord(record.readBuffer, transport, onDebug);
        // eslint-disable-next-line no-await-in-loop
        record = await readRawRecordFromRecord(header.readBuffer, transport, header, onDebug);
    }
    if (record.type !== ContentType.APPLICATION_DATA) {
        throw new TlsHandshakeError("encrypted_extensions", {
            cause: new Error(`expected encrypted APPLICATION_DATA record, got ${record.type}`),
        });
    }
    const nonce = xorNonce(traffic.iv, seq);
    onDebug?.(`AEAD decrypt: algorithm=${aead}, seq=${seq}, ciphertext_len=${record.fragment.length}`);
    const plaintext = decryptRecord(record.fragment, traffic.key, nonce, header.raw, aead, provider);
    onDebug?.(`AEAD decrypt: success, plaintext_len=${plaintext.length}`);
    // plaintext = content || innerType || optional zero padding. Find the type.
    let end = plaintext.length;
    while (end > 0 && plaintext[end - 1] === 0) {
        end--;
    }
    if (end === 0) {
        throw new TlsHandshakeError("encrypted_extensions", {
            cause: new Error("encrypted record plaintext is all zero padding"),
        });
    }
    const innerTypeByte = plaintext[end - 1];
    if (innerTypeByte === undefined) {
        throw new TlsHandshakeError("encrypted_extensions", {
            cause: new Error("encrypted handshake plaintext ended before the inner content type byte"),
        });
    }
    const innerType = readContentType(innerTypeByte);
    const content = plaintext.subarray(0, end - 1);
    if (innerType !== ContentType.HANDSHAKE) {
        throw new TlsHandshakeError("encrypted_extensions", {
            cause: new Error(`expected inner handshake type, got ${innerType}`),
        });
    }
    // `content` is the full handshake message (4-byte header + body).
    return { whole: content, body: content.subarray(4), readBuffer: record.readBuffer };
}
