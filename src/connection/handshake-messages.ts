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

import type { CryptoProvider, HashId } from "@browsercore/contracts";
import type { Transport } from "@browsercore/transport";
// The package's OWN SignatureScheme union (src/types.ts) is the scheme
// vocabulary of the ClientHello builder and the compatibility table — it is a
// superset of @browsercore/contracts' duplicate (which lacks the mldsa* schemes
// until that package is updated; see the report's follow-ups).
import type { SignatureScheme, TrafficSecrets } from "../types.js";
import { AlertDescription, Tls13CertificateVerifyDecodeError, Tls13WrongSignatureSchemeError, TlsCertificateError, TlsHandshakeError, TlsHandshakeFramingError, TlsMlDsaUnsupportedError, type HandshakePhase } from "../errors.js";
import { isMlDsaScheme, parseSubjectPublicKeyInfo } from "../certificates/key-algorithms.js";
import { ExtensionType, findExtension, parseExtensions } from "../extensions/extensions.js";
import { hkdfExpandLabel, hashLengthFor } from "../crypto/keySchedule.js";
import { ContentType, decryptRecord, type encryptRecord } from "../record/record.js";
import { parseCertificateDetails, rejectedAlgorithmMessage, verifyChain, type Certificate, type CertificateChain, type ParsedCertificate, type TrustAnchor } from "../certificates/certificates.js";

export type { Certificate, ParsedCertificate };
import { validateHostnameChrome } from "../certificates/hostname.js";
import { resolveCertificatePolicy, type ResolvedCertificatePolicy } from "../certificates/certificate-policy.js";
import { certificateVerifySchemeAcceptable, transcriptHash } from "./key-exchange.js";
import { concat, dropCompatibilityChangeCipherSpec, readHeaderBytes as readHeaderBytesFromRecord, readRawRecord as readRawRecordFromRecord, stripInnerContentType, xorNonce } from "./record-layer.js";

/** Extract the negotiated certificate-compression algorithm (RFC 8879) from EncryptedExtensions, if any. */
export function parseCertCompressionFromEncryptedExtensions(body: Uint8Array): number | undefined {
    const extensions = parseExtensions(body, "encrypted_extensions");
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
 * The ALPS codepoint acknowledged or offered on the wire — application_settings
 * (17613) on Chrome 133+ servers, application_settings_old (17513) on earlier
 * BoringSSL servers. Empty array from the ack parser when the server did not
 * negotiate ALPS.
 */
export type AlpsCodepoint =
    | typeof ExtensionType.APPLICATION_SETTINGS
    | typeof ExtensionType.APPLICATION_SETTINGS_OLD;

/**
 * Extract EVERY application_settings codepoint the server acked in
 * EncryptedExtensions (the new 17613 codepoint first, then the legacy 17513
 * one).
 *
 * A BoringSSL server that supports ALPS (Google Front Ends, Cloudflare) answers
 * a ClientHello application_settings extension with the same extension in its
 * EncryptedExtensions. Per draft-ietf-tls-alps §3 the ack then OBLIGATES the
 * client to send its own application settings in the second flight (see
 * {@link buildClientApplicationSettingsMessage}): a client that instead sends
 * application data makes the server abort with a fatal
 * `unexpected_message` (10) alert — the exact failure mode observed against
 * google.com / youtube.com / http2.golang.org (GFE) before this client
 * implemented the message.
 *
 * Returns every acked codepoint — 0, 1, or 2 entries (17613 and/or 17513) — so
 * the caller can apply the BoringSSL serverhello checks
 * (ssl/extensions.cc `ssl_check_serverhello_tlsext`, pin
 * 0a0009998fa180695f3e2071805dc03c9a5f3124):
 *
 * - ack without a matching ClientHello offer → `unsupported_extension` (110)
 *   (ssl/extensions.cc:4153-4158, `ssl_scan_serverhello_tlsext`: an extension
 *   the client never sent is rejected with SSL_AD_UNSUPPORTED_EXTENSION);
 * - a codepoint ack in BOTH codepoints → `unsupported_extension` (110):
 *   the BoringSSL client registers both codepoints (ssl/extensions.cc:3671-3684)
 *   but SENDS only its configured one (ssl/extensions.cc:3323-3326, "Do
 *   nothing, we'll send the other codepoint"), so exactly one of the two never
 *   has its `hs->extensions.sent` bit set (ssl/extensions.cc:3920-3923) and its
 *   ack is always unsolicited; the `assert`s in
 *   `ext_alps_parse_serverhello_impl` (ssl/extensions.cc:3375-3379) are
 *   compiled out in release builds, so the fatal unsupported_extension from the
 *   scan loop is the observable behavior;
 * - ack without ALPN, or with a protocol the ClientHello did not offer inside
 *   application_settings → `illegal_parameter` (47)
 *   (ssl/extensions.cc:4219-4234, `ssl_check_serverhello_tlsext`:
 *   SSL_R_NEGOTIATED_ALPS_WITHOUT_ALPN / SSL_R_INVALID_ALPN_PROTOCOL, both
 *   SSL_AD_ILLEGAL_PARAMETER).
 */
export function parseApplicationSettingsAckFromEncryptedExtensions(body: Uint8Array): AlpsCodepoint[] {
    const extensions = parseExtensions(body, "encrypted_extensions");
    const acked: AlpsCodepoint[] = [];
    const ack = findExtension(extensions, ExtensionType.APPLICATION_SETTINGS);
    if (ack !== undefined) {
        acked.push(ExtensionType.APPLICATION_SETTINGS);
    }
    const ackOld = findExtension(extensions, ExtensionType.APPLICATION_SETTINGS_OLD);
    if (ackOld !== undefined) {
        acked.push(ExtensionType.APPLICATION_SETTINGS_OLD);
    }
    return acked;
}

/**
 * The application_settings codepoint the CLIENT HELLO offered, or undefined
 * when the ClientHello offered ALPS to no protocol.
 *
 * Mirrors the ClientHello encoder exactly (client-hello.ts
 * `encodeApplicationSettings`): the extension is emitted only when the profile
 * extension order lists one of the two codepoints AND the effective ALPN list
 * contains "h2" — real Chrome advertises ONLY "h2" inside application_settings
 * (golden chrome-131 body `00 03 02 'h2'`) and omits the extension entirely
 * when ALPN has no h2. When the profile lists both codepoints the new one
 * (17613) is the offer, matching BoringSSL's `alps_use_new_codepoint=true`
 * default (ssl/extensions.cc:3328-3331).
 */
export function offeredApplicationSettingsCodepoint(
    extensionOrder: readonly number[],
    alpnProtocols: readonly string[] | undefined,
): AlpsCodepoint | undefined {
    const effectiveAlpn = alpnProtocols !== undefined && alpnProtocols.length > 0 ? alpnProtocols : ["h2"];
    if (!effectiveAlpn.includes("h2")) {
        return undefined;
    }
    if (extensionOrder.includes(ExtensionType.APPLICATION_SETTINGS)) {
        return ExtensionType.APPLICATION_SETTINGS;
    }
    if (extensionOrder.includes(ExtensionType.APPLICATION_SETTINGS_OLD)) {
        return ExtensionType.APPLICATION_SETTINGS_OLD;
    }
    return undefined;
}

/**
 * Validate a server ALPS ack against what the ClientHello offered, with the
 * same alerts BoringSSL's client aborts with (see the oracle citations on
 * {@link parseApplicationSettingsAckFromEncryptedExtensions}):
 *
 * - no ClientHello offer → fatal `unsupported_extension` (110);
 * - ack in BOTH codepoints → fatal `unsupported_extension` (110) — exactly one
 *   of the two was never sent by a BoringSSL client, so its ack is always
 *   unsolicited (ssl/extensions.cc:4153-4158 + 3920-3923);
 * - ack without ALPN, or with a protocol outside the ClientHello's
 *   application_settings list ("h2") → fatal `illegal_parameter` (47)
 *   (ssl/extensions.cc:4219-4234);
 * - a single-codepoint ack is ACCEPTED in either codepoint (17613 or 17513) —
 *   BoringSSL parses the ack generically — but the client then SENDS its own
 *   offered codepoint, never the acked one (ssl/tls13_client.cc:873-876,
 *   `do_send_client_encrypted_extensions` reads `alps_use_new_codepoint`).
 *
 * Returns the codepoint the client must SEND (the offered one). Throws a
 * {@link TlsHandshakeError} (phase "encrypted_extensions") whose cause message
 * names the alert, so the connection's alert mapping sends the matching fatal
 * alert on teardown.
 */
export function validateApplicationSettingsAck(args: {
    readonly ackedCodepoints: readonly AlpsCodepoint[];
    readonly offeredCodepoint: AlpsCodepoint | undefined;
    readonly negotiatedAlpn: string | undefined;
}): AlpsCodepoint {
    const { ackedCodepoints, offeredCodepoint, negotiatedAlpn } = args;
    if (offeredCodepoint === undefined) {
        throw new TlsHandshakeError("encrypted_extensions", {
            cause: new Error(
                "server sent an unsolicited application_settings (ALPS) ack but the ClientHello offered no " +
                    "application_settings extension — aborting with fatal unsupported_extension (110) " +
                    "(BoringSSL ssl/extensions.cc ssl_scan_serverhello_tlsext: an extension the client " +
                    "never sent is rejected with SSL_AD_UNSUPPORTED_EXTENSION)",
            ),
        });
    }
    if (ackedCodepoints.length > 1) {
        throw new TlsHandshakeError("encrypted_extensions", {
            cause: new Error(
                `server acked ALPS in BOTH application_settings codepoints (${ackedCodepoints.map((c) => `${c}`).join(", ")}) — ` +
                    "a BoringSSL client sends only its configured codepoint, so the other ack is unsolicited and " +
                    "the connection aborts with fatal unsupported_extension (110) " +
                    "(ssl/extensions.cc ssl_scan_serverhello_tlsext + ext_alps_add_clienthello_impl)",
            ),
        });
    }
    // The ClientHello advertises exactly {"h2"} inside application_settings
    // (client-hello.ts encodeApplicationSettings), so the negotiated ALPN
    // protocol must be "h2" — BoringSSL checks the negotiated protocol against
    // its alps_configs (ssl/extensions.cc:4228-4234) and aborts with
    // illegal_parameter on a mismatch or a missing ALPN.
    if (negotiatedAlpn === undefined || negotiatedAlpn !== "h2") {
        throw new TlsHandshakeError("encrypted_extensions", {
            cause: new Error(
                negotiatedAlpn === undefined
                    ? "server acked application_settings (ALPS) without negotiating ALPN — ALPS requires ALPN; " +
                        "aborting with fatal illegal_parameter (47) (BoringSSL ssl/extensions.cc:4221-4224, " +
                        "SSL_R_NEGOTIATED_ALPS_WITHOUT_ALPN)"
                    : `server acked application_settings (ALPS) for protocol "${negotiatedAlpn}" but the ` +
                        'ClientHello offered ALPS only for "h2" — aborting with fatal illegal_parameter (47) ' +
                        "(BoringSSL ssl/extensions.cc:4228-4234, SSL_R_INVALID_ALPN_PROTOCOL)",
            ),
        });
    }
    return offeredCodepoint;
}

/**
 * Build the client's application_settings handshake message (ALPS, draft-ietf-tls-alps).
 *
 * Wire shape — byte-for-byte what BoringSSL's client emits
 * (ssl/tls13_client.cc `do_send_client_encrypted_extensions`) and what real
 * Chrome sends for h2:
 *
 *     msg_type = 8 (EncryptedExtensions — the ALPS message REUSES the
 *                 EncryptedExtensions handshake type on the wire)
 *     uint24 body length
 *     uint16 extensions length
 *     uint16 application_settings codepoint (17613 new / 17513 old — MUST be
 *            the codepoint the CLIENT OFFERED, its own configured codepoint)
 *     uint16 extension body length
 *     opaque application_settings bytes (the protocol's settings)
 *
 * Codepoint choice: like BoringSSL, the client SENDS its own configured
 * codepoint — the one its ClientHello offered — regardless of which codepoint
 * the server acked (ssl/tls13_client.cc:873-876, `do_send_client_encrypted_extensions`
 * reads `hs->config->alps_use_new_codepoint`, NOT the peer's ack; a BoringSSL
 * client configured for the new codepoint emits `00 04 44 cd` even when talking
 * to a legacy peer). A single ack arriving in the OTHER codepoint is still
 * accepted (see {@link validateApplicationSettingsAck}).
 *
 * The settings themselves are the application protocol's choice. Chromium
 * enables ALPS for HTTP/2 with EMPTY data
 * (net/http/http_network_session.cc: `application_settings_[kProtoHTTP2] = {};`),
 * so for Chrome fidelity the caller passes zero bytes — GFE (like BoringSSL
 * generally) only requires the extension's PRESENCE
 * (tls13_server.cc `do_read_client_encrypted_extensions`).
 *
 * Placement (BoringSSL client state machine): AFTER the server's Finished is
 * consumed and BEFORE the client's Finished, in the same flight, encrypted
 * under the CLIENT HANDSHAKE traffic key — the server (tls13_server.cc
 * `do_read_client_encrypted_extensions`) requires this message to be the FIRST
 * message of the client's second flight when ALPS was negotiated, and the
 * client Finished verify_data covers the transcript INCLUDING this message
 * (both sides push it through ssl_add_message_cbb → transcript).
 */
export function buildClientApplicationSettingsMessage(
    codepoint: AlpsCodepoint,
    settings: Uint8Array,
): Uint8Array {
    // extensions block: type(2) + body_len(2) + settings.
    const extensions = new Uint8Array(4 + settings.length);
    extensions[0] = (codepoint >> 8) & 0xff;
    extensions[1] = codepoint & 0xff;
    extensions[2] = (settings.length >> 8) & 0xff;
    extensions[3] = settings.length & 0xff;
    extensions.set(settings, 4);
    // body: extensions_len(2) + extensions.
    const body = new Uint8Array(2 + extensions.length);
    body[0] = (extensions.length >> 8) & 0xff;
    body[1] = extensions.length & 0xff;
    body.set(extensions, 2);
    // message: msg_type(1) + uint24 body_len + body.
    const message = new Uint8Array(4 + body.length);
    message[0] = 8; // HandshakeType.ENCRYPTED_EXTENSIONS
    message[1] = (body.length >> 16) & 0xff;
    message[2] = (body.length >> 8) & 0xff;
    message[3] = body.length & 0xff;
    message.set(body, 4);
    return message;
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
    const extensions = parseExtensions(body, "encrypted_extensions");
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
 * Validate the Certificate message under the DEFAULT verification policy —
 * the policy an absent `certificateVerification` resolves to (Chrome-style:
 * Chromium-parity hostname matching, the signature-algorithm sweep, anchored
 * path validation with every sub-policy at its Chrome value). Empty anchors
 * throw the typed `TlsOptionsError`, exactly as `connectTls` does at option
 * resolution. Returns the parsed chain.
 *
 * The handshake driver calls {@link validateCertificateChainForPolicy}, the
 * mode dispatcher this function delegates to with the resolved default.
 *
 * `now` (epoch seconds) is injected rather than read from the clock, so this
 * helper is pure and testable — the connection supplies the current time, never
 * the validation logic itself.
 */
export function validateCertificateChain(
    body: Uint8Array,
    serverName: string,
    trustAnchors: readonly Uint8Array[],
    now: number,
    provider: CryptoProvider,
): Promise<CertificateChain> {
    return validateCertificateChainForPolicy(
        body,
        serverName,
        resolveCertificatePolicy({ trustAnchors }),
        now,
        provider,
    );
}

/**
 * Mode-dispatching Certificate-message validation (the handshake driver's
 * entry point): parse the message, then apply the resolved verification
 * policy:
 *
 * - `"none"` — no hostname check, no signature-algorithm sweep, no path
 *   validation, no sub-policy. The message must still PARSE (a structurally
 *   invalid certificate_list or undecodable DER aborts — "none" means "trust
 *   no checks", not "accept garbage bytes"), and the driver still verifies
 *   the CertificateVerify signature over the transcript (proof of possession
 *   of the leaf's private key is protocol, not policy).
 * - `"chrome"`/`"custom"` (and the DEFAULT — an absent
 *   `certificateVerification` resolves to the chrome policy) — hostname
 *   (Chromium-parity matcher unless `verifyHostname` is off), the
 *   signature-algorithm sweep (with the SHA-1 leniency), the leaf
 *   digitalSignature requirement, the self-signed leaf guard, and anchored
 *   path validation with every sub-policy.
 *
 * `now` (epoch seconds) is injected rather than read from the clock, so this
 * helper is pure and testable — the connection supplies the current time,
 * never the validation logic itself.
 */
export async function validateCertificateChainForPolicy(
    body: Uint8Array,
    serverName: string,
    policy: ResolvedCertificatePolicy,
    now: number,
    provider: CryptoProvider,
): Promise<CertificateChain> {
    // Certificate message parsing runs in EVERY mode (protocol, not policy —
    // RFC 8446 §4.4.2 framing plus the strict per-certificate value checks).
    const chain = parseCertificateMessage(body);
    await validateParsedCertificateChainForPolicy(chain, serverName, policy, now, provider, "tls13");
    return chain;
}

/**
 * Mode-dispatching validation of an ALREADY-PARSED chain — the body-
 * independent half shared by both handshake versions. `handshakeVersion`
 * selects the version-scoped rules (see the module comment).
 */
export async function validateParsedCertificateChainForPolicy(
    chain: CertificateChain,
    serverName: string,
    policy: ResolvedCertificatePolicy,
    now: number,
    provider: CryptoProvider,
    handshakeVersion: "tls12" | "tls13" = "tls13",
): Promise<void> {
    if (policy.mode === "none") {
        return;
    }

    // Hostname check: the Chromium-parity matcher in every verifying mode
    // (skipped when `verifyHostname` is explicitly off in custom mode). The
    // check always names the failure the caller cares about most.
    if (policy.verifyHostname) {
        const matched = verifyChainHostname(chain.leaf, serverName, policy);
        if (!matched) {
            throw new TlsCertificateError(
                "hostname-mismatch",
                `hostname "${serverName}" does not match the leaf certificate`,
            );
        }
    }

    // Signature-algorithm policy, enforced in EVERY verifying mode (hostname-
    // only included) — Chrome rejects weak certificate signatures regardless
    // of the trust store, because a SHA-1/MD5 chain signature is forgeable no
    // matter who anchored it. Self-signed certificates are exempt: their
    // signature covers nothing the client relies on, and old trust anchors
    // are commonly self-signed with SHA-1.
    const certs = [chain.leaf, ...chain.intermediates];
    for (const [index, cert] of certs.entries()) {
        if (cert.selfSigned) {
            continue;
        }
        const algorithm = cert.signatureAlgorithm;
        if (algorithm.kind === "rejected") {
            // allowSha1Signatures relaxes exactly the SHA-1 verdicts; MD5 and
            // non-conforming PSS parameters stay rejected.
            if (policy.allowSha1Signatures && algorithm.reason === "sha1") {
                continue;
            }
            throw new TlsCertificateError(
                "weak-signature",
                rejectedAlgorithmMessage(index, cert, algorithm),
            );
        }
    }

    // Full chain verification requires trust anchors. chrome/custom validated
    // their anchor requirement at option resolution, so they never reach this
    // branch empty-handed.
    if (policy.trustAnchors.length > 0) {
        // Trust anchors arrive as raw DER root certificates and are parsed
        // into full TrustAnchor records — a parsed certificate IS the anchor:
        // its SPKI verifies the top of the path, its subject DN bytes select
        // it as a candidate issuer. Parsing an anchor with a rejected
        // algorithm (e.g. a SHA-1-self-signed root) succeeds — the rejection
        // above already exempted self-signed certs, and the anchor's own
        // status is never checked by path validation (RFC 5280 §6.1: trusted
        // a priori).
        const anchors = policy.trustAnchors.map((der): TrustAnchor => parseCertificateDetails(der));
        // verifyChain re-checks the hostname — required because it is also a
        // public entry point; here it was already checked above, so this is a
        // cheap repeated predicate, not a behavioral difference.
        await verifyChain(chain, anchors, serverName, now, provider, policy, handshakeVersion);
    }
}

/** The Chromium-parity hostname predicate with the policy's knobs applied. */
function verifyChainHostname(
    leaf: ParsedCertificate,
    serverName: string,
    policy: ResolvedCertificatePolicy,
): boolean {
    return validateHostnameChrome(leaf, serverName, {
        ipAddresses: leaf.sanNames?.ipAddresses,
        allowCommonNameFallback: policy.allowCommonNameFallback,
    });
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
        case 0x0904: return "mldsa44";
        case 0x0905: return "mldsa65";
        case 0x0906: return "mldsa87";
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
        // ML-DSA is ADVERTISED for fingerprint parity but UNVERIFIABLE (no
        // ML-DSA backend). The gate above is what rejects it — an mldsa* scheme
        // matches no row for a non-ML-DSA key, and an ML-DSA key matches no row
        // at all (BoringSSL ssl_pkey_supports_algorithm: EVP_PKEY_id must equal
        // the algorithm's pkey_type) — and the typed error names the scheme and
        // the missing backend instead of the generic wrong-signature-type text.
        const peerKey = parseSubjectPublicKeyInfo(leafSpki);
        if (isMlDsaScheme(scheme) || peerKey.kind === "ml-dsa") {
            throw new TlsMlDsaUnsupportedError(
                "certificate_verify",
                scheme,
                schemeWire,
                peerKey.kind === "ml-dsa"
                    ? "ML-DSA certificate key (id-ML-DSA-44/65/87, draft-ietf-tls-mldsa-06 Table 1)"
                    : "non-ML-DSA certificate key",
            );
        }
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
 * Maximum handshake message length the reassembly buffer accepts, in bytes.
 *
 * Mirrors BoringSSL's effective cap for a TLS 1.3 client:
 * `ssl_max_handshake_message_len` returns max(kMaxMessageLen = 16384,
 * ssl->max_cert_list = SSL_MAX_CERT_LIST_DEFAULT = 102400) both during the
 * handshake (a client must accept Certificate chains) and post-handshake (a
 * client must accept NewSessionTicket) — ssl/handshake.cc:134-167 with
 * include/openssl/ssl.h:4863. The same limit gates buffering in
 * `tls_can_accept_handshake_data` (ssl/s3_both.cc:418-436), which rejects with
 * an illegal_parameter alert beyond `4 + max`.
 */
export const MAX_HANDSHAKE_MESSAGE_LEN = 102_400 as const;

/**
 * Consecutive empty handshake records tolerated while reassembling.
 *
 * RFC 8446 §5.1 forbids SENDING zero-length handshake fragments, but BoringSSL
 * tolerates receiving them: the record layer counts empty records, resets the
 * count on any non-empty record, and rejects with unexpected_message beyond
 * kMaxEmptyRecords = 32 (ssl/tls_record.cc:34, enforced at :229-239).
 */
export const MAX_EMPTY_HANDSHAKE_RECORDS = 32 as const;

/**
 * Record-to-message reassembly buffer (RFC 8446 §5.1).
 *
 * A handshake message MAY span several TLS records: each decrypted record's
 * content is appended here, complete messages are split off the front, and a
 * trailing incomplete message stays buffered until the next record completes
 * it. BoringSSL runs the same design — every handshake record body is appended
 * to one hs_buf (ssl/s3_both.cc:451-458, :519-523) and the message parser
 * reads from the buffer, never from record boundaries (parse_message,
 * ssl/s3_both.cc:376-402, waits for `4 + len` bytes). The buffer is bounded:
 * a message whose declared length exceeds {@link MAX_HANDSHAKE_MESSAGE_LEN}
 * is rejected before its bytes are buffered, so at most 4 + 102400 bytes of
 * handshake data can ever accumulate (a declared 24-bit length cannot exceed
 * 2^24 − 1, and everything above the cap is rejected up front).
 */
export class HandshakeMessageReassembler {
    /** Trailing bytes of the message currently spanning a record boundary. */
    private buffered: Uint8Array = new Uint8Array(0);
    /**
     * No-progress records seen since the last non-empty one — BoringSSL's
     * shared `empty_record_count` (skipped CCS records and zero-length
     * handshake records both increment it; see {@link noteEmptyRecord}).
     */
    private emptyRecordCount = 0;

    /** Bytes of the incomplete trailing message waiting for the next record. */
    public get bufferedLength(): number {
        return this.buffered.length;
    }

    /**
     * Copy of the incomplete trailing message's bytes (empty when none).
     *
     * A record may end in the middle of a handshake message; those bytes belong
     * to the message stream, not to the record that carried them, so a reader
     * handing the stream to its next consumer (RFC 8446 §5.1 / RFC 5246
     * §6.2.1) must pass them along rather than drop them.
     */
    public bufferedBytes(): Uint8Array {
        return this.buffered.slice();
    }

    /**
     * Count one no-progress record against the shared empty-record budget.
     *
     * BoringSSL shares ONE `empty_record_count` between change_cipher_spec
     * records and zero-length records: every skipped CCS increments it
     * (ssl/tls_record.cc:151-164), every zero-length decrypted record
     * increments it (ssl/tls_record.cc:229-239), ONLY a decrypted record with
     * non-empty content resets it (ssl/tls_record.cc:241-243 — the CCS branch
     * returns before that point, so a CCS never resets the streak), and the
     * 33rd is rejected with unexpected_message (kMaxEmptyRecords = 32,
     * ssl/tls_record.cc:34). This bounds a peer that streams no-progress
     * records forever.
     *
     * @param phase  Handshake phase for error attribution.
     * @throws TlsHandshakeFramingError beyond {@link MAX_EMPTY_HANDSHAKE_RECORDS}
     *         (unexpected_message, BoringSSL ssl/tls_record.cc:158-162,
     *         :234-238).
     */
    public noteEmptyRecord(phase: HandshakePhase): void {
        this.emptyRecordCount++;
        if (this.emptyRecordCount > MAX_EMPTY_HANDSHAKE_RECORDS) {
            throw new TlsHandshakeFramingError(
                phase,
                AlertDescription.UNEXPECTED_MESSAGE,
                `too many consecutive empty handshake records (limit ${MAX_EMPTY_HANDSHAKE_RECORDS})`,
            );
        }
    }

    /**
     * Append one decrypted handshake record's content and return every message
     * that became complete with it. A trailing partial message (header or
     * body spanning the record boundary) is retained for the next feed call,
     * so the returned messages always carry exact 4-byte-framed boundaries.
     *
     * @param content  The record content after the inner content type byte and
     *                 zero padding are stripped; empty for a zero-length
     *                 handshake record.
     * @param phase    Handshake phase for error attribution.
     * @throws TlsHandshakeFramingError when a declared length exceeds
     *         {@link MAX_HANDSHAKE_MESSAGE_LEN} (illegal_parameter, matching
     *         BoringSSL tls_can_accept_handshake_data, ssl/s3_both.cc:429-433)
     *         or when more than {@link MAX_EMPTY_HANDSHAKE_RECORDS} consecutive
     *         no-progress records arrive (unexpected_message, BoringSSL
     *         ssl/tls_record.cc:229-239).
     */
    public feed(content: Uint8Array, phase: HandshakePhase): Uint8Array[] {
        if (content.length === 0) {
            this.noteEmptyRecord(phase);
            return [];
        }
        this.emptyRecordCount = 0;
        const joined = concat(this.buffered, content);
        const messages: Uint8Array[] = [];
        let offset = 0;
        while (offset + 4 <= joined.length) {
            // 24-bit body length in bytes 1..3 (byte 0 is the handshake type).
            const b1 = joined[offset + 1];
            const b2 = joined[offset + 2];
            const b3 = joined[offset + 3];
            /* v8 ignore next 5 -- the loop condition guarantees all three bytes exist */
            if (b1 === undefined || b2 === undefined || b3 === undefined) {
                throw new TlsHandshakeError("encrypted_extensions", {
                    cause: new Error("handshake message header bytes missing"),
                });
            }
            const bodyLen = (b1 << 16) | (b2 << 8) | b3;
            if (bodyLen > MAX_HANDSHAKE_MESSAGE_LEN) {
                throw new TlsHandshakeFramingError(
                    phase,
                    AlertDescription.ILLEGAL_PARAMETER,
                    `handshake message declares ${bodyLen} body bytes, above the ` +
                        `${MAX_HANDSHAKE_MESSAGE_LEN}-byte reassembly cap (illegal_parameter)`,
                );
            }
            const totalLen = 4 + bodyLen;
            if (offset + totalLen > joined.length) {
                // The message spans a record boundary — keep its bytes buffered
                // until the next record completes it (RFC 8446 §5.1).
                break;
            }
            messages.push(joined.subarray(offset, offset + totalLen));
            offset += totalLen;
        }
        this.buffered = joined.subarray(offset);
        return messages;
    }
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
 * The content must be COMPLETE — a message that spans a record boundary is
 * reassembled by {@link HandshakeMessageReassembler} before splitting.
 *
 * @param content  The full decrypted record content (inner content type byte
 *                 and trailing zero-padding already stripped by the caller).
 */
export function splitHandshakeMessages(content: Uint8Array): Uint8Array[] {
    const reassembly = new HandshakeMessageReassembler();
    const messages = reassembly.feed(content, "encrypted_extensions");
    if (reassembly.bufferedLength > 0) {
        throw new TlsHandshakeError("encrypted_extensions", {
            cause: new Error("handshake message body exceeds record content boundary"),
        });
    }
    return messages;
}

/** Result of {@link readEncryptedHandshakeMessage}: one message plus reader state. */
export interface EncryptedHandshakeMessage {
    /** The first complete handshake message (4-byte header + body). */
    whole: Uint8Array;
    /** The body of {@link whole} (after the 4-byte header). */
    body: Uint8Array;
    /** Further complete messages from the same batch of records, in order. */
    queued: Uint8Array[];
    /** Transport buffer left after the consumed records. */
    readBuffer: Uint8Array;
    /** AEAD sequence number the caller must use for the NEXT record. */
    nextSeq: number;
}

/**
 * Read one complete encrypted handshake message, reassembling across records.
 *
 * RFC 8446 §5.1: handshake messages MAY be coalesced into a single record or
 * fragmented across several records. This reader therefore loops over records
 * — decrypting each with its own AEAD sequence number, stripping the inner
 * content type, and feeding the content to {@link reassembly} — until at least
 * one complete message emerges; the trailing partial message (if any) stays in
 * the reassembly buffer for the next call. A middlebox-compatibility CCS record
 * (body exactly 0x01, RFC 8446 §5) is dropped at any point in the loop before
 * deprotection, without advancing the sequence number; a malformed CCS aborts
 * with `unexpected_message` (10).
 *
 * @param readBuffer  Transport bytes not yet consumed by the record framer.
 * @param seq         AEAD sequence number of the NEXT encrypted record.
 * @param reassembly  The caller's reassembly buffer (per handshake direction);
 *                    carries trailing partial messages between calls.
 * @param phase       Handshake phase for error attribution.
 * @returns The first complete message, the remaining complete messages, the
 *          transport buffer left after the consumed records, and the sequence
 *          number for the next record.
 */
export async function readEncryptedHandshakeMessage(
    readBuffer: Uint8Array,
    transport: Transport,
    aead: Parameters<typeof encryptRecord>[4],
    traffic: TrafficSecrets,
    seq: number,
    provider: CryptoProvider,
    reassembly: HandshakeMessageReassembler,
    phase: HandshakePhase,
    onDebug?: (msg: string) => void,
): Promise<EncryptedHandshakeMessage> {
    let buffer = readBuffer;
    let nextSeq = seq;
    // Sequential by necessity: each record consumes a prefix of the buffer and
    // one AEAD sequence number, and the loop continues only while a fragmented
    // handshake message is still incomplete (RFC 8446 §5.1).
    for (;;) {
        // RFC 8446 §5: a TLS 1.3 server may send the dummy compatibility
        // change_cipher_spec record (body exactly 0x01) anywhere in the
        // handshake; the check runs BEFORE deprotection, and a dropped record
        // does NOT advance the AEAD sequence number — only the real encrypted
        // record that follows consumes `nextSeq`. A malformed CCS aborts with
        // unexpected_message (dropCompatibilityChangeCipherSpec).
        // Sequential reads: each consumes a prefix of the buffer and returns
        // the remainder, so the next read must wait for it.
        // eslint-disable-next-line no-await-in-loop
        let header = await readHeaderBytesFromRecord(buffer, transport, onDebug, phase);
        // eslint-disable-next-line no-await-in-loop
        let record = await readRawRecordFromRecord(header.readBuffer, transport, header, onDebug);
        while (dropCompatibilityChangeCipherSpec(record.type, record.fragment, phase)) {
            onDebug?.(`CCS record detected (middlebox compatibility) — dropping, seq not advanced`);
            // Every skipped CCS counts against the same budget as zero-length
            // handshake records (BoringSSL's shared empty_record_count,
            // ssl/tls_record.cc:151-164) — without this bound each CCS record
            // would trigger another transport read with zero progress, forever.
            reassembly.noteEmptyRecord(phase);
            // eslint-disable-next-line no-await-in-loop
            header = await readHeaderBytesFromRecord(record.readBuffer, transport, onDebug, phase);
            // eslint-disable-next-line no-await-in-loop
            record = await readRawRecordFromRecord(header.readBuffer, transport, header, onDebug);
        }
        if (record.type !== ContentType.APPLICATION_DATA) {
            // A protected TLS 1.3 record must carry the outer type
            // application_data; BoringSSL rejects any other outer type with
            // decode_error (ssl/tls_record.cc:212-218).
            throw new TlsHandshakeFramingError(
                phase,
                AlertDescription.DECODE_ERROR,
                `expected encrypted APPLICATION_DATA record, got ${record.type}`,
            );
        }
        const nonce = xorNonce(traffic.iv, nextSeq);
        onDebug?.(`AEAD decrypt: algorithm=${aead}, seq=${nextSeq}, ciphertext_len=${record.fragment.length}`);
        const plaintext = decryptRecord(record.fragment, traffic.key, nonce, header.raw, aead, provider);
        const { innerType, content } = stripInnerContentType(plaintext, phase);
        onDebug?.(`AEAD decrypt: success, plaintext_len=${plaintext.length}, inner_type=${innerType}`);
        nextSeq++;
        if (innerType !== ContentType.HANDSHAKE) {
            // BoringSSL hands the stripped inner type to tls_open_handshake,
            // which rejects any non-handshake type with unexpected_message
            // (ssl/s3_both.cc:509-514).
            throw new TlsHandshakeFramingError(
                phase,
                AlertDescription.UNEXPECTED_MESSAGE,
                `expected inner handshake type, got ${innerType}`,
            );
        }
        const messages = reassembly.feed(content, phase);
        if (messages.length === 0) {
            // The message is still incomplete (or the record was empty) — the
            // next record completes it (RFC 8446 §5.1).
            buffer = record.readBuffer;
            continue;
        }
        const first = messages.shift();
        if (first === undefined) {
            // messages.length was just checked; unreachable but satisfies
            // noUncheckedIndexedAccess without a non-null assertion.
            throw new TlsHandshakeError(phase, {
                cause: new Error("reassembler returned an empty message list"),
            });
        }
        return { whole: first, body: first.subarray(4), queued: messages, readBuffer: record.readBuffer, nextSeq };
    }
}
