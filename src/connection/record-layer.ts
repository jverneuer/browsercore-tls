/**
 * TLS record-layer I/O (RFC 8446 §5).
 *
 * Reading and writing records, and the AEAD encrypt/decrypt step that turns a
 * plaintext fragment into an encrypted record (and back). These are expressed
 * as pure functions over an explicit `readBuffer` + `transport` rather than as
 * methods reaching into private connection state — the class owns its fields and
 * threads the buffer through, while this module owns the byte mechanics.
 *
 * `readBuffer` is treated as an immutable input that each function consumes a
 * prefix of and returns the remainder as part of its result; the caller (the
 * connection) reassigns its buffer to that remainder. This keeps the framing
 * logic testable in isolation without exposing the buffer.
 */

import type { Transport } from "@browsercore/transport";
import type { CryptoProvider } from "@browsercore/contracts";
import type { TrafficSecrets } from "../types.js";
import { AlertDescription, TlsDecryptError, TlsHandshakeFramingError, type HandshakePhase } from "../errors.js";
import { ContentType, MAX_PLAINTEXT_FRAGMENT, decryptRecord, encryptRecord, parseRecordHeader, readContentType, serializeRecordHeader } from "../record/record.js";
// Re-exported so the version-specific drivers consume the whole record surface
// (frame constants + content types + header serializer) from this one module.
export {
    CLIENT_HELLO_RECORD_VERSION,
    cipherSuiteToAead,
    ContentType,
    MAX_PLAINTEXT_FRAGMENT,
    serializeRecordHeader,
} from "../record/record.js";
export type { encryptRecord } from "../record/record.js";
// Note: handshake-driver's record/record constants flow through ../tls12/driver.js
// re-exports (isTls12AeadCipherSuite etc.) and this module's re-exports — keeping
// handshake-driver inside the import budget.
/** AEAD authentication tag length for every cipher we support (bytes). */
export const AEAD_TAG_LENGTH = 16;

/**
 * Maximum TLSCiphertext fragment length, in bytes (RFC 8446 §5 / BoringSSL
 * SSL3_RT_MAX_ENCRYPTED_LENGTH): SSL3_RT_MAX_ENCRYPTED_OVERHEAD (256 +
 * SSL3_RT_MAX_MD_SIZE = 320, include/openssl/ssl3.h:144) plus
 * SSL3_RT_MAX_PLAIN_LENGTH (16384, ssl3.h:133) = 320 + 16384 (ssl3.h:157-158).
 * A record header declaring more is rejected with a record_overflow alert
 * before its fragment is read (BoringSSL ssl/tls_record.cc:132-137; the RFC
 * caps TLSPlaintext.length at 2^14 and mandates the record_overflow alert).
 */
export const MAX_ENCRYPTED_RECORD_LENGTH = 16_704 as const;

/**
 * Maximum decrypted TLS 1.3 record payload INCLUDING the inner content type
 * byte: SSL3_RT_MAX_PLAIN_LENGTH + 1 (BoringSSL checks the plaintext against
 * this limit while the type byte is still attached and rejects with
 * record_overflow, ssl/tls_record.cc:202-210).
 */
export const MAX_TLS13_PLAINTEXT_RECORD: number = MAX_PLAINTEXT_FRAGMENT + 1;

/** Concatenate byte chunks into a single buffer. */
export function concat(...chunks: readonly Uint8Array[]): Uint8Array {
    let total = 0;
    for (const c of chunks) {
        total += c.length;
    }
    const out = new Uint8Array(total);
    let o = 0;
    for (const c of chunks) {
        out.set(c, o);
        o += c.length;
    }
    return out;
}

/**
 * Build the per-record AEAD nonce by XOR-ing the (zero-padded, big-endian)
 * sequence number into the static IV — exactly TLS 1.3 §5.3.
 */
export function xorNonce(iv: Uint8Array, seq: number): Uint8Array {
    const nonce = Uint8Array.from(iv);
    let s = seq;
    for (let i = nonce.length - 1; i >= nonce.length - 8 && s > 0; i--) {
        // The loop bounds guarantee i is a valid index, but noUncheckedIndexedAccess
        // cannot see that — read through a local and guard before mutating.
        const byte = nonce[i];
        if (byte === undefined) {
            throw new TlsDecryptError("xor_nonce", {
                cause: new Error(`nonce index ${i} out of bounds (iv length ${nonce.length})`),
            });
        }
        nonce[i] = byte ^ (s & 0xff);
        s = Math.floor(s / 256);
    }
    return nonce;
}

/**
 * The transport surface the record-frame helpers use — a structural slice of
 * the canonical contracts Transport (declared locally so callers can pass any
 * transport-shaped object; every full Transport satisfies it).
 */
export interface RecordTransport {
    read(): Promise<Uint8Array>;
}

/** Pull bytes from the transport until at least `n` are buffered. Returns the new buffer. */
export async function ensureBytes(
    readBuffer: Uint8Array,
    transport: RecordTransport,
    n: number,
    onDebug?: (msg: string) => void,
): Promise<Uint8Array> {
    let buffer = readBuffer;
    while (buffer.length < n) {
        // Sequential by necessity: each transport.read() delivers a variable
        // number of bytes and the loop continuation (buffer.length < n) must be
        // re-evaluated after every read, so the reads cannot be parallelized.
        onDebug?.(`ensureBytes: need ${n} bytes, have ${buffer.length}, calling transport.read()`);
        // eslint-disable-next-line no-await-in-loop
        const chunk = await transport.read();
        onDebug?.(`ensureBytes: transport.read() returned ${chunk.length} bytes (now ${buffer.length + chunk.length}/${n})`);
        buffer = concat(buffer, chunk);
    }
    return buffer;
}

/**
 * Read the 5-byte record header and return it raw (needed as AEAD AAD) plus the
 * parsed length and the buffer left after consuming the header.
 *
 * A header declaring more than {@link MAX_ENCRYPTED_RECORD_LENGTH} ciphertext
 * bytes is rejected with a record_overflow alert (RFC 8446 §5.1 caps
 * TLSPlaintext.length at 2^14; BoringSSL enforces the same bound at
 * ssl/tls_record.cc:132-137) — before the (possibly hostile) fragment is read.
 */
export async function readHeaderBytes(
    readBuffer: Uint8Array,
    transport: RecordTransport,
    onDebug?: (msg: string) => void,
    phase: HandshakePhase = "application",
): Promise<{ raw: Uint8Array; length: number; readBuffer: Uint8Array }> {
    const buffer = await ensureBytes(readBuffer, transport, 5, onDebug);
    const raw = buffer.subarray(0, 5);
    const parsed = parseRecordHeader(raw);
    if (parsed.length > MAX_ENCRYPTED_RECORD_LENGTH) {
        throw new TlsHandshakeFramingError(
            phase,
            AlertDescription.RECORD_OVERFLOW,
            `record header declares ${parsed.length} ciphertext bytes, above the ` +
                `${MAX_ENCRYPTED_RECORD_LENGTH}-byte limit (record_overflow)`,
        );
    }
    return { raw, length: parsed.length, readBuffer: buffer };
}

/**
 * Strip the TLS 1.3 record payload protection remnants: find the inner content
 * type byte (the last non-zero byte of the plaintext), validate it, and return
 * it together with the content that precedes it.
 *
 * The plaintext — content || inner type || optional zero padding — is checked
 * against {@link MAX_TLS13_PLAINTEXT_RECORD} while the type byte is still
 * attached and rejected with a record_overflow alert (BoringSSL
 * ssl/tls_record.cc:202-210). An all-zero plaintext has no type byte at all;
 * BoringSSL's padding-strip loop rejects the same fault with decrypt_error
 * (ssl/tls_record.cc:220-225).
 */
export function stripInnerContentType(
    plaintext: Uint8Array,
    phase: HandshakePhase,
): { innerType: ContentType; content: Uint8Array } {
    if (plaintext.length > MAX_TLS13_PLAINTEXT_RECORD) {
        throw new TlsHandshakeFramingError(
            phase,
            AlertDescription.RECORD_OVERFLOW,
            `decrypted record plaintext is ${plaintext.length} bytes, above the ` +
                `${MAX_TLS13_PLAINTEXT_RECORD}-byte limit (record_overflow)`,
        );
    }
    // plaintext = content || innerType || optional zero padding. Find the type.
    let end = plaintext.length;
    while (end > 0 && plaintext[end - 1] === 0) {
        end--;
    }
    if (end === 0) {
        throw new TlsHandshakeFramingError(
            phase,
            AlertDescription.DECRYPT_ERROR,
            "encrypted record plaintext is all zero padding",
        );
    }
    const innerTypeByte = plaintext[end - 1];
    if (innerTypeByte === undefined) {
        // end > 0 above guarantees the index is in bounds.
        throw new TlsHandshakeFramingError(
            phase,
            AlertDescription.DECODE_ERROR,
            "encrypted record plaintext ended before the inner content type byte",
        );
    }
    const innerType = readContentType(innerTypeByte);
    return { innerType, content: plaintext.subarray(0, end - 1) };
}

/** Read a complete record given its already-consumed header. Returns the new buffer. */
export async function readRawRecord(
    readBuffer: Uint8Array,
    transport: RecordTransport,
    header: { raw: Uint8Array; length: number },
    onDebug?: (msg: string) => void,
): Promise<{ type: ContentType; fragment: Uint8Array; readBuffer: Uint8Array }> {
    const buffer = await ensureBytes(readBuffer, transport, 5 + header.length, onDebug);
    // type is byte 0 of the header; validate it back to the union (the cast that
    // used to live here is replaced by a properly-typed parse step).
    const typeByte = header.raw[0];
    if (typeByte === undefined) {
        throw new TlsDecryptError("record", { cause: new Error("record header missing content type byte") });
    }
    const type = readContentType(typeByte);
    onDebug?.(`record read: content_type=${typeByte} (0x${typeByte.toString(16).padStart(2, "0")}), fragment_length=${header.length}`);
    const fragment = buffer.subarray(5, 5 + header.length);
    return { type, fragment, readBuffer: buffer.subarray(5 + header.length) };
}

/**
 * Classify an incoming record as the middlebox-compatibility
 * ChangeCipherSpec (RFC 8446 §5 third paragraph / Appendix D.4).
 *
 * Returns true ONLY for an unencrypted CCS whose body is exactly the single
 * byte `0x01` — the dummy record a compatibility-mode peer sends, which the
 * receiver MUST drop "without further processing". The check runs BEFORE any
 * deprotection attempt (§5: "it is necessary to detect this condition prior to
 * attempting to deprotect the record"), so a dropped record consumes no AEAD
 * sequence number and never reaches the reassembler/transcript.
 *
 * Any other CCS value or length aborts with fatal `unexpected_message` (10):
 * §5 — "An implementation which receives any other change_cipher_spec value …
 * MUST abort the handshake with an 'unexpected_message' alert." A non-CCS
 * record returns false so the caller keeps its existing framing checks.
 *
 * @param phase  Handshake phase for error attribution (timeout reporting).
 * @throws TlsHandshakeFramingError carrying {@link AlertDescription.UNEXPECTED_MESSAGE}.
 */
export function dropCompatibilityChangeCipherSpec(
    type: ContentType,
    fragment: Uint8Array,
    phase: HandshakePhase,
): boolean {
    if (type !== ContentType.CHANGE_CIPHER_SPEC) {
        return false;
    }
    if (fragment.length === 1 && fragment[0] === 0x01) {
        return true;
    }
    const hex = Array.from(fragment, (byte) => byte.toString(16).padStart(2, "0")).join(" ");
    throw new TlsHandshakeFramingError(
        phase,
        AlertDescription.UNEXPECTED_MESSAGE,
        `invalid change_cipher_spec record: RFC 8446 §5 allows only the single byte 0x01 ` +
            `(got ${fragment.length} byte(s): ${hex === "" ? "empty" : hex}) — aborting with unexpected_message`,
    );
}

/**
 * Read and decrypt one record, returning its inner content type and content.
 * TLS 1.3 wraps encrypted handshake messages in records whose outer type is
 * application_data; the real type is the last non-zero byte of the plaintext.
 *
 * A compatibility ChangeCipherSpec may arrive at a point where protected
 * records are expected (RFC 8446 §5); it is detected by outer content type
 * BEFORE deprotection, dropped, and the next record is read — so the AEAD
 * sequence number is consumed only by the real record that follows.
 */
export async function readEncryptedRecord(
    readBuffer: Uint8Array,
    transport: Transport,
    aead: Parameters<typeof encryptRecord>[4],
    traffic: TrafficSecrets,
    seq: number,
    provider: CryptoProvider,
    onDebug?: (msg: string) => void,
): Promise<{ innerType: ContentType; content: Uint8Array; readBuffer: Uint8Array }> {
    let buffer = readBuffer;
    for (;;) {
        // Sequential by necessity: each iteration consumes a prefix of the
        // buffer, and a dropped CCS leaves the rest for the next record.
        // eslint-disable-next-line no-await-in-loop
        const header = await readHeaderBytes(buffer, transport, onDebug);
        // eslint-disable-next-line no-await-in-loop
        const record = await readRawRecord(header.readBuffer, transport, header, onDebug);
        if (dropCompatibilityChangeCipherSpec(record.type, record.fragment, "application")) {
            onDebug?.("CCS record detected (middlebox compatibility) — dropping before deprotection, AEAD seq not advanced");
            buffer = record.readBuffer;
            continue;
        }
        if (record.type !== ContentType.APPLICATION_DATA) {
            // A protected TLS 1.3 record must carry the outer type application_data;
            // BoringSSL rejects any other outer type with decode_error
            // (ssl/tls_record.cc:212-218).
            throw new TlsHandshakeFramingError(
                "application",
                AlertDescription.DECODE_ERROR,
                `expected encrypted APPLICATION_DATA record, got ${record.type}`,
            );
        }
        const nonce = xorNonce(traffic.iv, seq);
        onDebug?.(`AEAD decrypt: algorithm=${aead}, seq=${seq}, ciphertext_len=${record.fragment.length}`);
        const plaintext = decryptRecord(record.fragment, traffic.key, nonce, header.raw, aead, provider);
        onDebug?.(`AEAD decrypt: success, plaintext_len=${plaintext.length}`);
        const { innerType, content } = stripInnerContentType(plaintext, "application");
        return { innerType, content, readBuffer: record.readBuffer };
    }
}

/**
 * Write an unencrypted record (used for the initial ClientHello/ServerHello).
 *
 * `version` overrides the legacy record version (default 0x0303). The only
 * caller that needs it is the initial ClientHello, which carries 0x0301 like
 * real Chrome (RFC 8446 §5.1) — see {@link CLIENT_HELLO_RECORD_VERSION}.
 */
export async function writeRecord(
    transport: RecordTransport & { write(data: Uint8Array): Promise<void> },
    type: ContentType,
    fragment: Uint8Array,
    version = 0x0303,
): Promise<void> {
    await transport.write(concat(serializeRecordHeader(type, fragment.length, version), fragment));
}

/**
 * Encrypt a payload under `traffic` and write it as an encrypted record whose
 * outer type is application_data. The inner content type byte is appended to
 * the plaintext before encryption.
 */
export async function writeEncryptedRecord(
    transport: Transport,
    aead: Parameters<typeof encryptRecord>[4],
    traffic: TrafficSecrets,
    innerType: ContentType,
    content: Uint8Array,
    seq: number,
    provider: CryptoProvider,
    onDebug?: (msg: string) => void,
): Promise<void> {
    const plaintext = concat(content, new Uint8Array([innerType]));
    const header = serializeRecordHeader(ContentType.APPLICATION_DATA, plaintext.length + AEAD_TAG_LENGTH);
    const nonce = xorNonce(traffic.iv, seq);
    onDebug?.(`AEAD encrypt: algorithm=${aead}, seq=${seq}, inner_type=${innerType}, plaintext_len=${plaintext.length}`);
    const ciphertext = encryptRecord(plaintext, traffic.key, nonce, header, aead, provider);
    onDebug?.(`AEAD encrypt: success, ciphertext_len=${ciphertext.length}`);
    await transport.write(concat(header, ciphertext));
}
