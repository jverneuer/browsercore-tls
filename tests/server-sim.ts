/**
 * Minimal TLS 1.3 server simulator for handshake-driver tests.
 *
 * Mirrors the server's side of RFC 8446 just enough to drive the client's
 * runHandshake to completion: parse the ClientHello's key share, build a
 * ServerHello + encrypted flight (EncryptedExtensions, Certificate,
 * CertificateVerify, Finished), and encrypt each under the server handshake
 * traffic key. Everything is real crypto — CertificateVerify now carries a
 * genuine ECDSA P-256 signature over the transcript hash, so the client's
 * {@link verifyCertificateVerify} check is fully exercised end-to-end.
 */

import { createTestCryptoProvider } from "./test-helpers.js";
import type { X25519Backend } from "@browsercore/crypto";
import type { SignatureScheme } from "../src/types.js";

const crypto = createTestCryptoProvider();
import { generateKeyPairSync, createSign, sign as nodeSign, constants } from "node:crypto";
import {
    ContentType,
    serializeRecordHeader,
    encryptRecord,
    decryptRecord,
} from "../src/record/record.js";
import { ExtensionType, namedGroupToWire, parseExtensions, findExtension } from "../src/extensions/extensions.js";
import { HandshakeType, HELLO_RETRY_REQUEST_RANDOM, buildMessageHashMessage } from "../src/handshake/handshake.js";
import {
    deriveHandshakeTrafficSecrets,
    deriveTrafficSecrets,
    hkdfExpandLabel,
    hashLengthFor,
} from "../src/crypto/keySchedule.js";
import { transcriptHash } from "../src/connection/key-exchange.js";
import { xorNonce, AEAD_TAG_LENGTH } from "../src/connection/record-layer.js";

// --- DER helpers (mirrors certificates.test.ts) ---
function concatBytes(...chunks: Uint8Array[]): Uint8Array {
    const total = chunks.reduce((s, c) => s + c.length, 0);
    const out = new Uint8Array(total);
    let o = 0;
    for (const c of chunks) { out.set(c, o); o += c.length; }
    return out;
}
function derTagged(tag: number, content: Uint8Array): Uint8Array {
    const len = content.length < 0x80
        ? new Uint8Array([content.length])
        : content.length < 0x100
            ? new Uint8Array([0x81, content.length])
            : new Uint8Array([0x82, (content.length >> 8) & 0xff, content.length & 0xff]);
    return concatBytes(new Uint8Array([tag]), len, content);
}
function derSequence(...parts: Uint8Array[]): Uint8Array { return derTagged(0x30, concatBytes(...parts)); }
function derSet(...parts: Uint8Array[]): Uint8Array { return derTagged(0x31, concatBytes(...parts)); }
function derNull(): Uint8Array { return new Uint8Array([0x05, 0x00]); }
function derInteger(value: Uint8Array): Uint8Array {
    const pad = value.length > 0 && (value[0]! & 0x80) !== 0;
    return derTagged(0x02, pad ? concatBytes(new Uint8Array([0x00]), value) : value);
}
function derBitString(content: Uint8Array): Uint8Array { return derTagged(0x03, concatBytes(new Uint8Array([0x00]), content)); }
function derUtf8String(bytes: Uint8Array): Uint8Array { return derTagged(0x0c, bytes); }
function derGeneralizedTime(text: string): Uint8Array { return derTagged(0x18, new TextEncoder().encode(text)); }
function derOid(oid: string): Uint8Array {
    const parts = oid.split(".").map((p) => Number.parseInt(p, 10));
    const first = parts[0]! * 40 + parts[1]!;
    const rest: number[] = [];
    for (const arc of parts.slice(2)) {
        if (arc === 0) { rest.push(0); continue; }
        const bytes: number[] = [];
        let value = arc;
        while (value > 0) { bytes.unshift((value & 0x7f) | (bytes.length === 0 ? 0 : 0x80)); value >>= 7; }
        rest.push(...bytes);
    }
    return derTagged(0x06, new Uint8Array([first, ...rest]));
}

export interface ServerOptions {
    /** ALPN protocol to negotiate in EncryptedExtensions (omit for none). */
    alpn?: string;
    /** Cipher suite wire value to negotiate (default 0x1301 = AES-128-GCM). */
    cipherWire?: number;
    /**
     * How to pack the server's encrypted flight into records.
     * - "separate" (default): one handshake message per record (the simple case).
     * - "coalesced": all four messages (EE + Cert + CV + Finished) in a single
     *   record — the common real-world pattern that caused the finished-phase stall.
     * - "partial": two messages per record (EE+Cert, then CV+Finished).
     */
    recordPacking?: "separate" | "coalesced" | "partial";
    /**
     * Whether to insert a ChangeCipherSpec (CCS) record between the ServerHello
     * and the encrypted flight, per RFC 8446 §5 middlebox-compatibility mode.
     * Real TLS 1.3 servers (example.com, Cloudflare, nginx) send this dummy CCS
     * record; the client MUST silently ignore it. Default false (sim only).
     */
    sendCcs?: boolean;
    /**
     * X25519 backend for the server-side shared secret. When set, the server
     * uses this independent backend rather than the shared `crypto` provider
     * the client drives — breaking the circular masking where both sides call
     * the same (potentially buggy) implementation.
     */
    x25519Backend?: X25519Backend;
    /**
     * When true, the server sim corrupts the CertificateVerify signature before
     * encryption so the client's {@link verifyCertificateVerify} rejects with a
     * signature mismatch. The corruption is in the plaintext (not the
     * ciphertext), so AEAD decryption still succeeds and the signature check is
     * actually exercised.
     */
    tamperCertificateVerify?: boolean;
    /**
     * When true, the server sends a CompressedCertificate (RFC 8879 type 25)
     * instead of a Certificate (type 11). This simulates a non-conformant server
     * or a middlebox that injected compress_certificate into the ClientHello —
     * the client must detect the unexpected type and produce an actionable error.
     */
    sendCompressedCertificate?: boolean;
    /**
     * When set, overrides the Certificate message's handshake type byte with an
     * arbitrary value. Used to exercise the driver's "expected Certificate" guard
     * for any type that is neither Certificate (11) nor CompressedCertificate
     * (25) — e.g. a malformed flight from a buggy server.
     */
    certHandshakeType?: number;
    /**
     * When set, the server sends a HelloRetryRequest (RFC 8446 §4.1.3) instead
     * of a ServerHello in response to the first ClientHello. The client must
     * rewrite the transcript with a synthetic message_hash, generate a fresh key
     * share for the requested group, echo the cookie, and resend the ClientHello.
     * The real ServerHello + encrypted flight is sent in response to the second
     * ClientHello.
     */
    helloRetryRequest?: {
        /** The selected_group to request in the HRR key_share extension. */
        selectedGroup?: import("../src/types.js").NamedGroup;
        /** Optional cookie to include in the HRR (RFC 8446 §4.2.2). */
        cookie?: Uint8Array;
    };
    /**
     * Replace the default self-signed ECDSA P-256 leaf with a pre-generated
     * certificate (typically a fixture from tests/fixtures/certs/) signed
     * with a non-default algorithm — RSA PKCS#1/PSS SHA-384, Ed25519, etc.
     * `certificateVerifyScheme` must be a scheme the leaf's KEY can produce;
     * the sim signs the CertificateVerify with it so the client's
     * verifyCertificateVerify path is exercised end-to-end with the same
     * algorithm family. The CertificateVerify scheme must also appear in the
     * client profile's signatureAlgorithms for real servers; the sim does not
     * enforce that.
     */
    leafCertificate?: {
        /** DER bytes of the leaf certificate. */
        readonly der: Uint8Array;
        /** PEM private key matching the leaf certificate's public key. */
        readonly privateKeyPem: string;
        /** Scheme used to sign the CertificateVerify signature. */
        readonly certificateVerifyScheme: SignatureScheme;
    };
    /**
     * Custom record packing for the encrypted flight (RFC 8446 §5.1). Receives
     * the four flight messages [EncryptedExtensions, Certificate,
     * CertificateVerify, Finished] and returns the record CONTENTS to send:
     * each entry becomes one encrypted APPLICATION_DATA record (sequence
     * numbers 0..n-1), and entries may be arbitrary byte slices — a message
     * split mid-header, an empty record, or coalesced messages. Overrides
     * `recordPacking` when set. Exercised by the fragmentation tests in
     * handshake-reassembly.test.ts against the client's reassembly buffer.
     */
    flightSplitter?: (flight: readonly [Uint8Array, Uint8Array, Uint8Array, Uint8Array]) => readonly Uint8Array[];
    /**
     * Negotiate ALPS (draft-ietf-tls-alps): the EncryptedExtensions carries the
     * application_settings extension with this codepoint (17613 new / 17513
     * old), mirroring a BoringSSL server that acked the ClientHello's
     * application_settings extension. When set, the sim enforces the server's
     * side of the contract STRICTLY, byte-for-byte like BoringSSL's
     * tls13_server.cc `do_read_client_encrypted_extensions`:
     * the FIRST message of the client's second flight MUST be an
     * EncryptedExtensions (type 8) handshake message carrying that same
     * application_settings extension; a client that sends anything else (e.g.
     * its Finished directly) makes the handshake fail with
     * "unexpected message" — the exact fatal unexpected_message (10) alert a
     * real Google Front End sends against a client that omits the message.
     * The client Finished is verified over the transcript INCLUDING the client's
     * application_settings message, exactly as BoringSSL does.
     */
    alpsCodepoint?: number;
    /**
     * Override the application_settings codepoints the sim ACKS in its
     * EncryptedExtensions (ignoring `alpsCodepoint` for the EE construction).
     * The list may carry BOTH codepoints (17613 and 17513) to simulate the
     * double ack a conforming client must reject with fatal
     * unsupported_extension (110): a BoringSSL client sends only its configured
     * codepoint, so the other codepoint's ack is always unsolicited
     * (ssl/extensions.cc ssl_scan_serverhello_tlsext `hs->extensions.sent`).
     */
    alpsAckCodepoints?: readonly number[];
}

/**
 * Everything the sim built for the most recent flight, exposed so tests can
 * verify the client's transcript byte-for-byte against the message stream the
 * sim actually produced (the reassembly invariant: fragmentation changes only
 * record packing, never the handshake stream the transcript hashes).
 */
export interface SimFlight {
    /** The ClientHello handshake message the sim received. */
    readonly clientHello: Uint8Array;
    /** The ServerHello handshake message the sim sent. */
    readonly serverHello: Uint8Array;
    /** The transcript entries preceding the encrypted flight (post-HRR this
     *  includes the synthetic message_hash + HRR + ClientHello_2). */
    readonly helloTranscript: readonly Uint8Array[];
    readonly encryptedExtensions: Uint8Array;
    readonly certificate: Uint8Array;
    readonly certificateVerify: Uint8Array;
    readonly finished: Uint8Array;
    /** Handshake traffic secrets the sim derived (both directions). */
    readonly clientTrafficSecret: Uint8Array;
    readonly serverTrafficSecret: Uint8Array;
    /** The master secret the sim derived (input to the application secrets). */
    readonly masterSecret: Uint8Array;
}

/**
 * Signing recipe per CertificateVerify scheme the sim can SIGN. The
 * curve/rsae component of the name is irrelevant for the digest — the sim
 * signs with the leaf's actual key; only the hash (or none, for Ed25519) and
 * the RSA padding matter. rsa_pss_* schemes sign with PSS padding and
 * saltLength = digest length, matching what the provider (and real peers)
 * verify.
 */
interface CertVerifyRecipe {
    /** Digest name for createSign, or null for PureEdDSA (null digest). */
    readonly digest: string | null;
    /** PSS salt length; undefined for PKCS#1 v1.5 padding (RSA default). */
    readonly pssSaltLength?: number;
}
const CERT_VERIFY_RECIPES: Partial<Record<SignatureScheme, CertVerifyRecipe>> = {
    ecdsa_secp256r1_sha256: { digest: "SHA256" },
    ecdsa_secp384r1_sha384: { digest: "SHA384" },
    ecdsa_secp521r1_sha512: { digest: "SHA512" },
    rsa_pkcs1_sha256: { digest: "SHA256" },
    rsa_pkcs1_sha384: { digest: "SHA384" },
    rsa_pkcs1_sha512: { digest: "SHA512" },
    rsa_pss_rsae_sha256: { digest: "SHA256", pssSaltLength: 32 },
    rsa_pss_rsae_sha384: { digest: "SHA384", pssSaltLength: 48 },
    rsa_pss_rsae_sha512: { digest: "SHA512", pssSaltLength: 64 },
    // PureEdDSA: node:crypto signs with a null digest.
    ed25519: { digest: null },
};

/** Wire codes for the CertificateVerify scheme (IANA TLS SignatureScheme). */
const CERT_VERIFY_WIRE: Partial<Record<SignatureScheme, [number, number]>> = {
    ecdsa_secp256r1_sha256: [0x04, 0x03],
    ecdsa_secp384r1_sha384: [0x05, 0x03],
    ecdsa_secp521r1_sha512: [0x06, 0x03],
    ed25519: [0x08, 0x07],
    rsa_pss_rsae_sha256: [0x08, 0x04],
    rsa_pss_rsae_sha384: [0x08, 0x05],
    rsa_pss_rsae_sha512: [0x08, 0x06],
    rsa_pkcs1_sha256: [0x04, 0x01],
    rsa_pkcs1_sha384: [0x05, 0x01],
    rsa_pkcs1_sha512: [0x06, 0x01],
};

export class TlsServerSim {
    private serverKeys = crypto.x25519GenerateKeyPair();
    private leafDer: Uint8Array;
    /** PEM-encoded ECDSA P-256 private key matching the leaf certificate. */
    private leafPrivateKeyPem: string;
    public responses: Uint8Array[] = [];
    /** The most recent flight's messages + secrets (see {@link SimFlight}). */
    public lastFlight: SimFlight | undefined;
    private clientKeySharePub: Uint8Array | undefined;
    private readonly opts: ServerOptions;
    private readonly x25519Backend: X25519Backend | undefined;
    /** True after the sim sent an HRR; the next ClientHello gets the real flight. */
    private hrrSent = false;
    /** Stored ClientHello_1 bytes for transcript computation after HRR. */
    private clientHello1Msg: Uint8Array | undefined;
    /** Cached HRR handshake message bytes for transcript consistency. */
    private hrrMsg: Uint8Array | undefined;

    constructor(opts: ServerOptions = {}) {
        this.opts = opts;
        this.x25519Backend = opts.x25519Backend;
        if (opts.leafCertificate !== undefined) {
            this.leafDer = opts.leafCertificate.der;
            this.leafPrivateKeyPem = opts.leafCertificate.privateKeyPem;
        } else {
            const { der, privateKeyPem } = this.makeSelfSignedCert("example.com");
            this.leafDer = der;
            this.leafPrivateKeyPem = privateKeyPem;
        }
    }

    /**
     * Build a self-signed ECDSA P-256 certificate DER for the given CN.
     * Returns both the DER certificate and the PEM private key so the sim can
     * generate real CertificateVerify signatures with the same key.
     */
    private makeSelfSignedCert(commonName: string): { der: Uint8Array; privateKeyPem: string } {
        const { publicKey, privateKey } = generateKeyPairSync("ec", {
            namedCurve: "P-256",
            publicKeyEncoding: { type: "spki", format: "der" },
            privateKeyEncoding: { type: "pkcs8", format: "pem" },
        });
        const spki = new Uint8Array(publicKey);
        const cnValue = derUtf8String(new TextEncoder().encode(commonName));
        const name = derSequence(derSet(derSequence(derOid("2.5.4.3"), cnValue)));
        const sigAlg = derSequence(derOid("1.2.840.10045.4.3.2"), derNull());
        const validity = derSequence(derGeneralizedTime("20240101000000Z"), derGeneralizedTime("20340101000000Z"));
        const serial = derInteger(new Uint8Array([0x01]));
        const tbs = derSequence(concatBytes(serial, sigAlg, name, validity, name, spki));
        const signer = createSign("SHA256");
        signer.update(Buffer.from(tbs));
        const signature = new Uint8Array(signer.sign({ key: privateKey, dsaEncoding: "der" }));
        return {
            der: derSequence(concatBytes(tbs, sigAlg, derBitString(signature))),
            privateKeyPem: privateKey,
        };
    }

    /** Extract the client's X25519 public key from a ClientHello handshake message. */
    private extractClientKeyShare(clientHelloMsg: Uint8Array): Uint8Array {
        // Walk the ClientHello to the extensions block.
        let o = 4; // skip type(1) + length(3)
        o += 2 + 32; // legacy_version(2) + random(32)
        const sidLen = clientHelloMsg[o]!; o += 1 + sidLen;
        const csLen = (clientHelloMsg[o]! << 8) | clientHelloMsg[o + 1]!; o += 2 + csLen;
        const compLen = clientHelloMsg[o]!; o += 1 + compLen;
        // Extensions: length-prefixed block (includes the 2-byte prefix).
        const extBlock = clientHelloMsg.subarray(o);
        const extensions = parseExtensions(extBlock);
        const ks = findExtension(extensions, ExtensionType.KEY_SHARE);
        if (ks === undefined) throw new Error("ClientHello has no key_share extension");
        // Client key_share: client_shares_len(2) || share { group(2), len(2), key }.
        // ks.data starts with the 2-byte client_shares_len. Real browsers may
        // prepend a GREASE key-share entry (group 0x0a0a), so we must scan for the
        // real X25519 (0x001d) group rather than blindly reading the first share.
        const data = ks.data;
        const sharesLen = (data[0]! << 8) | data[1]!;
        let s = 2;
        const end = 2 + sharesLen;
        while (s + 4 <= end) {
            const group = (data[s]! << 8) | data[s + 1]!;
            const keyLen = (data[s + 2]! << 8) | data[s + 3]!;
            if (group === 0x001d) {
                return data.subarray(s + 4, s + 4 + keyLen);
            }
            s += 4 + keyLen;
        }
        throw new Error("ClientHello key_share has no X25519 (0x001d) entry");
    }

    /**
     * Build a HelloRetryRequest message (RFC 8446 §4.1.3). Syntactically a
     * ServerHello with the sentinel random value. Its key_share extension
     * carries only the selected_group (2 bytes, no key data). An optional cookie
     * extension may be included.
     */
    private buildHelloRetryRequestMessage(): Uint8Array {
        const random = HELLO_RETRY_REQUEST_RANDOM;
        const cipherWire = this.opts.cipherWire ?? 0x1301;

        // supported_versions extension.
        const svData = new Uint8Array([0x03, 0x04]);
        const svExt = this.extension(ExtensionType.SUPPORTED_VERSIONS, svData);

        // key_share extension: just selected_group (2 bytes).
        const selectedGroup = this.opts.helloRetryRequest?.selectedGroup ?? "x25519";
        const gw = namedGroupToWire(selectedGroup);
        const ksData = new Uint8Array([(gw >> 8) & 0xff, gw & 0xff]);
        const ksExt = this.extension(ExtensionType.KEY_SHARE, ksData);

        // cookie extension (optional).
        const parts: Uint8Array[] = [svExt, ksExt];
        const hrrCookie = this.opts.helloRetryRequest?.cookie;
        if (hrrCookie !== undefined) {
            const cookieData = new Uint8Array(2 + hrrCookie.length);
            cookieData[0] = (hrrCookie.length >> 8) & 0xff;
            cookieData[1] = hrrCookie.length & 0xff;
            cookieData.set(hrrCookie, 2);
            parts.push(this.extension(ExtensionType.COOKIE, cookieData));
        }
        const extBytes = concatBytes(...parts);

        const body = new Uint8Array(2 + 32 + 1 + 2 + 1 + 2 + extBytes.length);
        let o = 0;
        body[o++] = 0x03; body[o++] = 0x03; // legacy_version
        body.set(random, o); o += 32;
        body[o++] = 0; // session_id_len
        body[o++] = (cipherWire >> 8) & 0xff;
        body[o++] = cipherWire & 0xff;
        body[o++] = 0; // compression
        body[o++] = (extBytes.length >> 8) & 0xff;
        body[o++] = extBytes.length & 0xff;
        body.set(extBytes, o);

        return this.handshakeMessage(HandshakeType.SERVER_HELLO, body);
    }

    /** Build the ServerHello handshake message (type + length + body). */
    private buildServerHelloMessage(): Uint8Array {
        const random = new Uint8Array(32).fill(0x55);
        const cipherWire = this.opts.cipherWire ?? 0x1301;

        // supported_versions extension: type(2) + len(2) + 0x0304(2).
        const svData = new Uint8Array([0x03, 0x04]);
        const svExt = this.extension(ExtensionType.SUPPORTED_VERSIONS, svData);

        // key_share extension: type(2) + len(2) + group(2) + keyLen(2) + key.
        const ksData = new Uint8Array(4 + this.serverKeys.publicKey.length);
        const gw = namedGroupToWire("x25519");
        ksData[0] = (gw >> 8) & 0xff;
        ksData[1] = gw & 0xff;
        ksData[2] = (this.serverKeys.publicKey.length >> 8) & 0xff;
        ksData[3] = this.serverKeys.publicKey.length & 0xff;
        ksData.set(this.serverKeys.publicKey, 4);
        const ksExt = this.extension(ExtensionType.KEY_SHARE, ksData);

        const extBytes = concatBytes(svExt, ksExt);

        const body = new Uint8Array(2 + 32 + 1 + 2 + 1 + 2 + extBytes.length);
        let o = 0;
        body[o++] = 0x03; body[o++] = 0x03; // legacy_version
        body.set(random, o); o += 32;
        body[o++] = 0; // session_id_len
        body[o++] = (cipherWire >> 8) & 0xff;
        body[o++] = cipherWire & 0xff;
        body[o++] = 0; // compression
        body[o++] = (extBytes.length >> 8) & 0xff;
        body[o++] = extBytes.length & 0xff;
        body.set(extBytes, o);

        return this.handshakeMessage(HandshakeType.SERVER_HELLO, body);
    }

    /** Build the EncryptedExtensions handshake message. */
    private buildEncryptedExtensionsMessage(): Uint8Array {
        const parts: Uint8Array[] = [];
        if (this.opts.alpn !== undefined) {
            const name = new TextEncoder().encode(this.opts.alpn);
            // ALPN ext body: list_len(2) + name_len(1) + name.
            const alpnData = new Uint8Array(2 + 1 + name.length);
            alpnData[0] = 0x00;
            alpnData[1] = (1 + name.length) & 0xff;
            alpnData[2] = name.length;
            alpnData.set(name, 3);
            parts.push(this.extension(ExtensionType.APPLICATION_LAYER_PROTOCOL_NEGOTIATION, alpnData));
        }
        if (this.opts.alpsAckCodepoints !== undefined) {
            // ALPS ack (explicit codepoint list — may ack BOTH codepoints).
            for (const codepoint of this.opts.alpsAckCodepoints) {
                parts.push(this.extension(codepoint, new Uint8Array(0)));
            }
        } else if (this.opts.alpsCodepoint !== undefined) {
            // ALPS ack: application_settings extension whose body is the
            // server's settings — an empty blob for h2, like real GFE flight
            // bytes observed against http2.golang.org (the EE grows by exactly
            // the 6-byte empty extension when ALPN picks h2).
            parts.push(this.extension(this.opts.alpsCodepoint, new Uint8Array(0)));
        }
        const extBytes = concatBytes(...parts);
        const body = new Uint8Array(2 + extBytes.length);
        body[0] = (extBytes.length >> 8) & 0xff;
        body[1] = extBytes.length & 0xff;
        body.set(extBytes, 2);
        return this.handshakeMessage(HandshakeType.ENCRYPTED_EXTENSIONS, body);
    }

    /** Build the Certificate handshake message with a single self-signed leaf. */
    private buildCertificateMessage(): Uint8Array {
        const cert = this.leafDer;
        const entry = new Uint8Array(3 + cert.length + 2);
        entry[0] = (cert.length >> 16) & 0xff;
        entry[1] = (cert.length >> 8) & 0xff;
        entry[2] = cert.length & 0xff;
        entry.set(cert, 3);
        const listLen = entry.length;
        const body = new Uint8Array(1 + 3 + listLen);
        let o = 0;
        body[o++] = 0; // request context length
        body[o++] = (listLen >> 16) & 0xff;
        body[o++] = (listLen >> 8) & 0xff;
        body[o++] = listLen & 0xff;
        body.set(entry, o);
        return this.handshakeMessage(HandshakeType.CERTIFICATE, body);
    }

    /**
     * Build a CertificateVerify with a REAL ECDSA P-256 signature over the
     * signed content defined in RFC 8446 §4.4.3:
     * 64 * 0x20 || "TLS 1.3, server CertificateVerify" || 0x00 || Hash(transcript)
     *
     * The transcript covers ClientHello..Certificate (everything before the
     * CertificateVerify message itself). When the `tamperCertificateVerify`
     * option is set, a byte of the signature is corrupted so the client's
     * verification rejects it — testing the signature check path.
     */
    private buildCertificateVerifyMessage(
        transcriptBeforeCertVerify: readonly Uint8Array[],
    ): Uint8Array {
        // Construct the signed content per RFC 8446 §4.4.3.
        const hash = "SHA-256" as const;
        const transcriptHashValue = transcriptHash(transcriptBeforeCertVerify, hash, crypto);
        const context = new TextEncoder().encode("TLS 1.3, server CertificateVerify");
        const signedContent = concatBytes(
            new Uint8Array(64).fill(0x20),
            context,
            new Uint8Array([0x00]),
            transcriptHashValue,
        );

        // Sign with the leaf cert's private key, using the configured scheme.
        // Default is the leaf's own ECDSA P-256 SHA-256; the leafCertificate
        // option switches both the key and the scheme together.
        const scheme = this.opts.leafCertificate?.certificateVerifyScheme ?? "ecdsa_secp256r1_sha256";
        const recipe = CERT_VERIFY_RECIPES[scheme];
        const wire = CERT_VERIFY_WIRE[scheme];
        if (recipe === undefined || wire === undefined) {
            throw new Error(`server sim cannot sign CertificateVerify with scheme ${scheme}`);
        }
        const signature =
            recipe.digest === null
                ? new Uint8Array(nodeSign(null, Buffer.from(signedContent), this.leafPrivateKeyPem))
                : (() => {
                    const signer = createSign(recipe.digest);
                    signer.update(Buffer.from(signedContent));
                    return new Uint8Array(
                        signer.sign({
                            key: this.leafPrivateKeyPem,
                            dsaEncoding: "der",
                            ...(recipe.pssSaltLength !== undefined
                                ? {
                                    padding: constants.RSA_PKCS1_PSS_PADDING,
                                    saltLength: recipe.pssSaltLength,
                                }
                                : {}),
                        }),
                    );
                })();

        // Optionally corrupt the signature so the client's verification fails.
        // The corruption is in the plaintext (before AEAD encryption), so
        // decryption still succeeds and the signature check is actually hit.
        if (this.opts.tamperCertificateVerify) {
            signature[signature.length - 1]! ^= 0xff;
        }

        // signature_scheme(2) + sig_len(2) + sig.
        const body = new Uint8Array(2 + 2 + signature.length);
        body[0] = wire[0];
        body[1] = wire[1];
        body[2] = (signature.length >> 8) & 0xff;
        body[3] = signature.length & 0xff;
        body.set(signature, 4);
        return this.handshakeMessage(HandshakeType.CERTIFICATE_VERIFY, body);
    }

    /** Build the Finished message: verify_data = HMAC(finished_key, transcript). */
    private buildFinishedMessage(
        serverHsTrafficSecret: Uint8Array,
        transcriptBeforeFinished: readonly Uint8Array[],
    ): Uint8Array {
        const hash = "SHA-256" as const;
        const hashLen = hashLengthFor(hash);
        const finishedKey = hkdfExpandLabel(serverHsTrafficSecret, "finished", new Uint8Array(0), hashLen, hash, crypto);
        const verifyData = crypto.hmac(hash, finishedKey, transcriptHash(transcriptBeforeFinished, hash, crypto));
        return this.handshakeMessage(HandshakeType.FINISHED, verifyData);
    }

    /** Wrap a handshake body in the 4-byte header (type + 24-bit length). */
    private handshakeMessage(type: number, body: Uint8Array): Uint8Array {
        const msg = new Uint8Array(4 + body.length);
        msg[0] = type;
        msg[1] = (body.length >> 16) & 0xff;
        msg[2] = (body.length >> 8) & 0xff;
        msg[3] = body.length & 0xff;
        msg.set(body, 4);
        return msg;
    }

    /** Build a typed extension: type(2) + data_len(2) + data. */
    private extension(type: number, data: Uint8Array): Uint8Array {
        const ext = new Uint8Array(2 + 2 + data.length);
        ext[0] = (type >> 8) & 0xff;
        ext[1] = type & 0xff;
        ext[2] = (data.length >> 8) & 0xff;
        ext[3] = data.length & 0xff;
        ext.set(data, 4);
        return ext;
    }

    /** Encrypt a handshake message as a standalone APPLICATION_DATA record. */
    private encryptHandshakeRecord(
        msg: Uint8Array,
        traffic: { key: Uint8Array; iv: Uint8Array },
        seq: number,
    ): Uint8Array {
        const plaintext = concatBytes(msg, new Uint8Array([ContentType.HANDSHAKE]));
        const header = serializeRecordHeader(ContentType.APPLICATION_DATA, plaintext.length + AEAD_TAG_LENGTH);
        const nonce = xorNonce(traffic.iv, seq);
        const ciphertext = encryptRecord(plaintext, traffic.key, nonce, header, "AES-128-GCM", crypto);
        return concatBytes(header, ciphertext);
    }

    /**
     * Process a ClientHello record (5-byte header + handshake message) written
     * by the client. Builds the full server flight and populates `responses`
     * (ServerHello record + 4 encrypted records) for the transport to replay.
     *
     * When the `helloRetryRequest` option is set, the *first* call responds
     * with an HRR; the *second* call (ClientHello_2) gets the real flight. The
     * server tracks both ClientHellos to compute the correct transcript hash
     * (which includes the synthetic message_hash per RFC 8446 §4.4.1).
     */
    onClientHello(clientHelloRecord: Uint8Array): void {
        const clientHelloMsg = clientHelloRecord.subarray(5); // strip record header
        this.clientKeySharePub = this.extractClientKeyShare(clientHelloMsg);

        // HRR flow: first ClientHello → send HRR, wait for ClientHello_2.
        if (this.opts.helloRetryRequest && !this.hrrSent) {
            this.hrrSent = true;
            this.clientHello1Msg = clientHelloMsg;
            this.hrrMsg = this.buildHelloRetryRequestMessage();
            const hrrRecord = concatBytes(
                serializeRecordHeader(ContentType.HANDSHAKE, this.hrrMsg.length),
                this.hrrMsg,
            );
            this.responses = [hrrRecord];
            return;
        }

        // ServerHello (plaintext handshake record).
        const serverHelloMsg = this.buildServerHelloMessage();
        const shRecord = concatBytes(
            serializeRecordHeader(ContentType.HANDSHAKE, serverHelloMsg.length),
            serverHelloMsg,
        );

        // Shared secret + handshake traffic secrets. Use the injected backend
        // when provided, otherwise fall back to the shared crypto provider.
        const sharedSecret = this.x25519Backend
            ? this.x25519Backend.sharedSecret(this.serverKeys.secretKey, this.clientKeySharePub)
            : crypto.x25519SharedSecret(this.serverKeys.secretKey, this.clientKeySharePub);
        const cipherSuite = "TLS_AES_128_GCM_SHA256" as const;

        // Compute the hello transcript hash. After HRR, the transcript includes
        // the synthetic message_hash(ClientHello_1) || HRR || ClientHello_2 ||
        // ServerHello_2 (RFC 8446 §4.4.1).
        let helloTranscript: Uint8Array[];
        if (this.hrrSent && this.clientHello1Msg !== undefined && this.hrrMsg !== undefined) {
            const ch1Hash = transcriptHash([this.clientHello1Msg], "SHA-256", crypto);
            const messageHashMsg = buildMessageHashMessage(ch1Hash);
            helloTranscript = [messageHashMsg, this.hrrMsg, clientHelloMsg, serverHelloMsg];
        } else {
            helloTranscript = [clientHelloMsg, serverHelloMsg];
        }
        const helloHash = transcriptHash(helloTranscript, "SHA-256", crypto);
        const { masterSecret, clientTrafficSecret, serverTrafficSecret } =
            deriveHandshakeTrafficSecrets(sharedSecret, helloHash, cipherSuite, crypto);
        const serverHsTraffic = deriveTrafficSecrets(serverTrafficSecret, cipherSuite, "SHA-256", crypto);

        // Build the server flight messages (each pushed to the transcript as the
        // client will see them post-decryption).
        const ee = this.buildEncryptedExtensionsMessage();
        const cert = this.buildCertificateMessage();
        // Simulate RFC 8879 CompressedCertificate (type 25) by flipping the
        // handshake type byte. The client must reject this with an actionable
        // error since it never advertised compress_certificate (ext 27).
        if (this.opts.sendCompressedCertificate) {
            cert[0] = 25;
        }
        // Override the Certificate handshake type with an arbitrary value so the
        // driver's generic "expected Certificate" guard fires for any type that
        // is neither Certificate (11) nor CompressedCertificate (25).
        if (this.opts.certHandshakeType !== undefined) {
            cert[0] = this.opts.certHandshakeType;
        }
        // The transcript for CertificateVerify covers ClientHello..Certificate.
        // After HRR, it includes the message_hash prefix + HRR + ClientHello_2.
        const transcriptBeforeCertVerify = [...helloTranscript, ee, cert];
        const cv = this.buildCertificateVerifyMessage(transcriptBeforeCertVerify);
        const transcriptBeforeFinished = [...transcriptBeforeCertVerify, cv];
        const fin = this.buildFinishedMessage(serverTrafficSecret, transcriptBeforeFinished);

        // Expose the flight so tests can verify the client's transcript (and
        // the secrets derived from it) byte-for-byte against the unfragmented
        // message stream the sim produced.
        this.lastFlight = {
            clientHello: clientHelloMsg,
            serverHello: serverHelloMsg,
            helloTranscript,
            encryptedExtensions: ee,
            certificate: cert,
            certificateVerify: cv,
            finished: fin,
            clientTrafficSecret,
            serverTrafficSecret,
            masterSecret,
        };

        // Encrypt the server flight under the server handshake key. RFC 8446
        // §5.1 permits coalescing multiple handshake messages into a single
        // record AND fragmenting one message across several records; real
        // servers do both (Cloudflare/nginx coalesce, Meta's edge fragments).
        const packing = this.opts.recordPacking ?? "separate";
        let encrypted: Uint8Array[];
        if (this.opts.flightSplitter !== undefined) {
            encrypted = [];
            let seq = 0;
            for (const content of this.opts.flightSplitter([ee, cert, cv, fin])) {
                encrypted.push(this.encryptHandshakeRecord(content, serverHsTraffic, seq));
                seq++;
            }
        } else if (packing === "coalesced") {
            encrypted = [
                this.encryptHandshakeRecord(concatBytes(ee, cert, cv, fin), serverHsTraffic, 0),
            ];
        } else if (packing === "partial") {
            encrypted = [
                this.encryptHandshakeRecord(concatBytes(ee, cert), serverHsTraffic, 0),
                this.encryptHandshakeRecord(concatBytes(cv, fin), serverHsTraffic, 1),
            ];
        } else {
            encrypted = [];
            let seq = 0;
            for (const msg of [ee, cert, cv, fin]) {
                encrypted.push(this.encryptHandshakeRecord(msg, serverHsTraffic, seq));
                seq++;
            }
        }

        // RFC 8446 §5 middlebox-compatibility CCS record: content type 0x14,
        // version 0x0303, length 1, payload 0x01. The client MUST silently
        // ignore it. Real TLS 1.3 servers insert this between ServerHello and
        // the encrypted flight.
        const ccsRecord = concatBytes(
            serializeRecordHeader(ContentType.CHANGE_CIPHER_SPEC, 1),
            new Uint8Array([0x01]),
        );

        this.responses = this.opts.sendCcs
            ? [shRecord, ccsRecord, ...encrypted]
            : [shRecord, ...encrypted];

        // When ALPS is negotiated, remember the client-flight verification
        // state: the client's application_settings + Finished arrive AFTER the
        // ClientHello, encrypted under the CLIENT handshake traffic key, and
        // must satisfy the strict BoringSSL order (see onClientFlightRecord).
        if (this.opts.alpsCodepoint !== undefined || this.opts.alpsAckCodepoints !== undefined) {
            this.pendingFlight = {
                clientHsTraffic: deriveTrafficSecrets(clientTrafficSecret, cipherSuite, "SHA-256", crypto),
                clientHsTrafficSecret: clientTrafficSecret,
                transcriptAfterServerFlight: [...helloTranscript, ee, cert, cv, fin],
                verified: false,
            };
            this.clientFlightSeq = 0;
        }
    }

    /** Decryption state for the client's second flight (ALPS mode only). */
    private pendingFlight: {
        clientHsTraffic: { key: Uint8Array; iv: Uint8Array };
        clientHsTrafficSecret: Uint8Array;
        transcriptAfterServerFlight: Uint8Array[];
        verified: boolean;
    } | undefined;
    /** AEAD sequence counter for client-flight records. */
    private clientFlightSeq = 0;
    /** The client's application_settings extension body, once verified. */
    public clientApplicationSettings: Uint8Array | undefined;
    /** The full client application_settings handshake message bytes, once received. */
    public clientApplicationSettingsMessage: Uint8Array | undefined;
    /** True once the client's Finished verified over the transcript incl. its application_settings. */
    public clientFlightVerified = false;
    /** True when the sim acked ALPS and expects the client's second flight records. */
    public get expectsClientFlight(): boolean {
        return this.pendingFlight !== undefined;
    }
    /** Transcript as the server sees it after the client's application_settings message. */
    private lastTranscript: Uint8Array[] | undefined;

    /**
     * Decrypt one APPLICATION_DATA record of the client's second flight and
     * enforce the strict BoringSSL ALPS order:
     *
     *   first flight message → EncryptedExtensions (type 8) carrying an
     *                  application_settings codepoint (the client's own offered
     *                  one). Anything else here is the "unexpected message"
     *                  rejection a real GFE/BoringSSL server sends (fatal
     *                  alert 10).
     *   Finished → verify_data = HMAC over the transcript INCLUDING the
     *                  client's application_settings message.
     */
    public onClientFlightRecord(record: Uint8Array): void {
        const flight = this.pendingFlight;
        if (flight === undefined) {
            throw new Error("server sim: onClientFlightRecord called without ALPS negotiation");
        }
        const ciphertext = record.subarray(5);
        const nonce = xorNonce(flight.clientHsTraffic.iv, this.clientFlightSeq);
        const plaintext = decryptRecord(
            ciphertext,
            flight.clientHsTraffic.key,
            nonce,
            record.subarray(0, 5),
            "AES-128-GCM",
            crypto,
        );
        this.clientFlightSeq += 1;
        const innerType = plaintext[plaintext.length - 1];
        const content = plaintext.subarray(0, plaintext.length - 1);
        if (innerType !== ContentType.HANDSHAKE) {
            throw new Error(`server sim: expected handshake inner type in client flight, got ${innerType}`);
        }
        const messages = this.splitHandshakeMessages(content);
        const finishedIndex = messages.findIndex((m) => m[0] === HandshakeType.FINISHED);
        // Every message BEFORE the Finished must be the application_settings
        // EncryptedExtensions (BoringSSL accepts no other client EE extension
        // use today — tls13_server.cc parses exactly that one extension).
        const limit = finishedIndex === -1 ? messages.length : finishedIndex;
        for (let i = 0; i < limit; i += 1) {
            const msg = messages[i]!;
            const type = msg[0];
            const body = msg.subarray(4);
            if (type !== HandshakeType.ENCRYPTED_EXTENSIONS) {
                // BoringSSL tls13_server.cc do_read_client_encrypted_extensions:
                // ssl_check_message_type fails → the server aborts the
                // connection with fatal unexpected_message (10).
                throw new Error(
                    `server sim (ALPS): expected client EncryptedExtensions (application_settings) as the first ` +
                        `message of the second flight, got handshake type ${type} — a real BoringSSL server ` +
                        `answers this with a fatal unexpected_message alert`,
                );
            }
            // Parse the client EE: uint16 extensions length, then extensions.
            const extLen = (body[0]! << 8) | body[1]!;
            const extBlock = body.subarray(2, 2 + extLen);
            // The client sends its OWN OFFERED codepoint (17613 for these
            // profiles) regardless of which codepoint the sim acked —
            // BoringSSL's client likewise emits its configured codepoint
            // (ssl/tls13_client.cc do_send_client_encrypted_extensions) — so
            // the sim accepts either application_settings codepoint here.
            let found: number | undefined;
            let o = 0;
            while (o + 4 <= extBlock.length) {
                const t = (extBlock[o]! << 8) | extBlock[o + 1]!;
                const l = (extBlock[o + 2]! << 8) | extBlock[o + 3]!;
                if (t === ExtensionType.APPLICATION_SETTINGS || t === ExtensionType.APPLICATION_SETTINGS_OLD) {
                    this.clientApplicationSettings = extBlock.subarray(o + 4, o + 4 + l);
                    found = t;
                }
                o += 4 + l;
            }
            if (found === undefined) {
                throw new Error(
                    `server sim (ALPS): client EncryptedExtensions lacks the application_settings extension ` +
                        `(17613/17513) — BoringSSL requires its presence`,
                );
            }
            // The EE is part of the handshake transcript.
            this.lastTranscript = [...flight.transcriptAfterServerFlight, msg];
            this.clientApplicationSettingsMessage = msg;
        }
        if (finishedIndex !== -1) {
            const transcript = this.lastTranscript;
            if (transcript === undefined) {
                throw new Error("server sim (ALPS): Finished received before client application_settings");
            }
            const hash = "SHA-256" as const;
            const hashLen = hashLengthFor(hash);
            const finishedKey = hkdfExpandLabel(flight.clientHsTrafficSecret, "finished", new Uint8Array(0), hashLen, hash, crypto);
            const expected = crypto.hmac(hash, finishedKey, transcriptHash(transcript, hash, crypto));
            const verifyData = messages[finishedIndex]!.subarray(4);
            const ok = expected.length === verifyData.length && expected.every((b, i) => b === verifyData[i]);
            if (!ok) {
                throw new Error(
                    "server sim (ALPS): client Finished verify_data mismatch — the client's Finished did not " +
                        "cover its application_settings message (transcript divergence)",
                );
            }
            flight.verified = true;
            this.clientFlightVerified = true;
        }
    }

    /** Handshake-message splitter (mirrors connection/handshake-messages.ts). */
    private splitHandshakeMessages(content: Uint8Array): Uint8Array[] {
        const messages: Uint8Array[] = [];
        let offset = 0;
        while (offset < content.length) {
            const b1 = content[offset + 1]!;
            const b2 = content[offset + 2]!;
            const b3 = content[offset + 3]!;
            const length = (b1 << 16) | (b2 << 8) | b3;
            messages.push(content.subarray(offset, offset + 4 + length));
            offset += 4 + length;
        }
        return messages;
    }
}
