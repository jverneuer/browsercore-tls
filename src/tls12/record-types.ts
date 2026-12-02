/**
 * Types and wire constants for TLS 1.2 record protection (RFC 5246
 * §6.2.3.1–§6.2.3.3, RFC 5288, RFC 7905).
 *
 * WHY this file exists: the TLS 1.2 record-protection layer needs wire-format
 * constants and typed shapes, separate from the TLS 1.3 shapes in
 * `../types.ts`. The two record layers share almost nothing — per-record nonce
 * construction, AAD layout, explicit-nonce carriage, and inner-content-type /
 * padding all differ — so a dedicated module keeps the boundary that the
 * integrating commit will wire deliberately explicit. This is an internal
 * building block: it is intentionally NOT re-exported from the package barrel
 * yet (the integrating commit owns that wiring and documentation).
 *
 * The suite vocabulary (the {@link Tls12AeadCipherSuite} /
 * {@link Tls12CbcCipherSuite} / {@link Tls12SupportedCipherSuite} unions and
 * the membership guards) is DERIVED from the one cipher-suite table in
 * `./suites.js` — this module deliberately does not define its own copy of the
 * suite list, so key derivation and record protection cannot disagree about
 * which suites exist or what lengths they use.
 *
 * Sequence numbers are `bigint` by necessity: TLS sequence numbers are uint64
 * (RFC 5246 §6.1) while JS `number` loses integer precision above 2^53, so a
 * `number` sequence number could silently corrupt the AAD and per-record nonce
 * of records numbered past 2^53 (the tag check would then reject perfectly
 * valid peer records, and worse, the corruption is invisible in a debugger).
 * `bigint` represents the full 0..2^64-1 range exactly and encodes to the
 * 8-byte big-endian `seq_num` wire form (RFC 5288 §3) without precision loss.
 */

import type { CryptoProvider } from "@browsercore/contracts";
import type { CipherSuite } from "../types.js";
import type { ContentType } from "../record/record.js";
import type { Tls12CbcCipher } from "./types.js";
import { TLS12_SUPPORTED_CIPHER_SUITES, type Tls12AeadCipherSuite, type Tls12CbcCipherSuite, type Tls12SupportedCipherSuite } from "./suites.js";

/**
 * Type guard: is a negotiated suite one of the eight TLS 1.2 AEAD suites
 * this module protects (the six ECDHE AEAD suites and the two static-RSA
 * AES-GCM suites)? Membership is tested against the single suite table in
 * `./suites.js` (RFC 5289 §3, RFC 7905 §2, RFC 5288 §3), NOT a local list — one
 * source of truth for both the key-derivation and record-protection consumers.
 *
 * AEAD-ONLY by design: the CBC suites are supported too, but they dispatch to
 * a different record-protection member, so callers that specifically need the
 * AEAD subset (the connection layer's offer filter, the TLS 1.3 seam) use this
 * guard and {@link isTls12CbcCipherSuite} / {@link isTls12SupportedCipherSuite}
 * for the rest.
 */
export function isTls12AeadCipherSuite(suite: CipherSuite): suite is Tls12AeadCipherSuite {
    return TLS12_SUPPORTED_CIPHER_SUITES.some((row) => row.kind === "AEAD" && row.name === suite);
}

/**
 * Type guard: is a negotiated suite one of the four TLS 1.2 AES-CBC suites
 * (the two ECDHE_RSA fallback suites of RFC 4492 §6 and the two static-RSA
 * suites of RFC 5246 Appendix C)? Membership is tested against the single
 * suite table in `./suites.js`, NOT a local list.
 */
export function isTls12CbcCipherSuite(suite: CipherSuite): suite is Tls12CbcCipherSuite {
    return TLS12_SUPPORTED_CIPHER_SUITES.some((row) => row.kind === "CBC" && row.name === suite);
}

/**
 * Type guard: is a negotiated suite one this client accepts — AEAD or CBC?
 * This is the offer filter the connection layer applies before advertising the
 * TLS 1.2 suites, so a server-selected CBC suite is still "offered".
 */
export function isTls12SupportedCipherSuite(suite: CipherSuite): suite is Tls12SupportedCipherSuite {
    return TLS12_SUPPORTED_CIPHER_SUITES.some((row) => row.name === suite);
}

/** Per-direction TLS 1.2 key material (RFC 5246 §6.3 write keys). */
export interface Tls12DirectionKeyMaterial {
    /**
     * Encryption key: 16 bytes for the AES-128 suites, 32 bytes for the
     * AES-256 and ChaCha20-Poly1305 suites (RFC 5289 §3, RFC 7905 §2, RFC 5288 §3).
     */
    readonly key: Uint8Array;
    /**
     * Fixed IV: 4 bytes for the RFC 5288 AES-GCM suites (the "implicit" nonce
     * part), 12 bytes for RFC 7905 ChaCha20-Poly1305 (the "write_iv" of the
     * XOR construction), or 16 bytes for the CBC suites (the key-block record
     * IV, RFC 5246 §6.2.3.2).
     */
    readonly fixedIv: Uint8Array;
    /**
     * MAC key for the CBC suites (RFC 5246 §6.3 client_write_MAC_key /
     * server_write_MAC_key, 20 bytes for HMAC-SHA1). Absent for AEAD suites,
     * whose key block leaves the MAC slots empty ("Unused values are empty",
     * RFC 5246 §6.3); the CBC factory requires it and validates its length.
     */
    readonly macKey?: Uint8Array;
}

/**
 * Key material for both directions, as the handshake key schedule produces it.
 *
 * Convention (SOURCE-oriented, and the one the implementation, tests and every
 * doc below use): a direction is named after WHO WRITES the records protected
 * under it — `client` = client_write material, `server` = server_write
 * material (RFC 5246 §6.3). Consequently keys.client is what the CLIENT
 * endpoint seals with (sealClient) and what the peer uses to open
 * client-written records (openClient); keys.server is what the SERVER endpoint
 * seals with (sealServer) and what a client endpoint uses to open
 * server-written records (openServer).
 */
export interface Tls12KeyMaterial {
    /** Client_write material: seals client→server records (sealClient). */
    readonly client: Tls12DirectionKeyMaterial;
    /** Server_write material: seals server→client records (sealServer). */
    readonly server: Tls12DirectionKeyMaterial;
}

/** Options for {@link createTls12RecordProtection} (defined in record-protection.ts). */
export interface Tls12RecordProtectionOptions {
    /**
     * The negotiated suite. Typed as the full {@link CipherSuite} union because
     * negotiation code carries the broad type; anything outside
     * {@link Tls12SupportedCipherSuite} is rejected at construction with a
     * typed error rather than mis-encrypting later.
     */
    readonly suite: CipherSuite;
    /** Both directions' key material (see {@link Tls12KeyMaterial}). */
    readonly keys: Tls12KeyMaterial;
    /**
     * The injected cryptographic provider (canonical contracts surface). Every
     * AEAD operation goes through it — this module never imports `node:crypto`.
     */
    readonly crypto: CryptoProvider;
}

/**
 * Shared surface of a {@link Tls12RecordProtection} member: pure seal/open per
 * direction. `seq` is the 64-bit record sequence number as `bigint` (see the
 * module header for why not `number`). The plaintext handed to seal is
 * TLSCompressed.fragment — NO inner content type byte and NO padding, unlike
 * TLS 1.3 (RFC 5246 §6.2.3.3 vs RFC 8446 §5.2). Seal returns the
 * GeneralFragment bytes only (the 5-byte record header is the caller's job);
 * open takes the fragment and returns TLSCompressed.fragment. open() throws
 * the package's TlsDecryptError on any failure (tag mismatch, truncated
 * fragment, wrong AAD); seal() throws TlsError on caller-contract violations
 * (oversized plaintext, out-of-range sequence number).
 *
 * Direction convention (same source-oriented convention as
 * {@link Tls12KeyMaterial}): sealClient/openServer are the CLIENT endpoint's
 * send/receive pair — sealClient seals client→server records with
 * client_write material, openServer opens server→client records (written by
 * the peer) with server_write material. sealServer/openClient are the mirror
 * SERVER endpoint pair.
 */
interface Tls12RecordProtectionBase {
    /** The negotiated suite, echoed for observability/debugging. */
    readonly suite: Tls12SupportedCipherSuite;
    /** Encrypt one client→server record body (the client endpoint's send). */
    sealClient(seq: bigint, contentType: ContentType, plaintext: Uint8Array): Uint8Array;
    /** Decrypt one server→client record body (the client endpoint's receive). */
    openServer(seq: bigint, contentType: ContentType, fragment: Uint8Array): Uint8Array;
    /** Encrypt one server→client record body (the server endpoint's send). */
    sealServer(seq: bigint, contentType: ContentType, plaintext: Uint8Array): Uint8Array;
    /** Decrypt one client→server record body (the server endpoint's receive). */
    openClient(seq: bigint, contentType: ContentType, fragment: Uint8Array): Uint8Array;
}

/**
 * A TLS 1.2 record protector for one negotiated suite, both directions.
 *
 * Discriminated union on `kind` — the RFC 5288 AES-GCM suites share one
 * fragment layout (explicit nonce prefix), RFC 7905 ChaCha20-Poly1305 has none,
 * and the RFC 5246 §6.2.3.2 CBC suites use MAC-then-encrypt with a 16-byte
 * record IV prefix. Exhaustive switches force callers to handle every layout.
 */
export type Tls12RecordProtection =
    | (Tls12RecordProtectionBase & { readonly kind: "gcm"; readonly algorithm: "AES-128-GCM" | "AES-256-GCM" })
    | (Tls12RecordProtectionBase & { readonly kind: "chacha20-poly1305"; readonly algorithm: "CHACHA20-POLY1305" })
    | (Tls12RecordProtectionBase & { readonly kind: "cbc"; readonly algorithm: Tls12CbcCipher });

/**
 * RFC 5288 §3: the nonce is the concatenation of the 4-byte fixed (implicit)
 * part carried in the key material and the 8-byte explicit part carried in the
 * record.
 */
export const TLS12_GCM_FIXED_IV_LENGTH = 4 as const;

/** RFC 5288 §3: explicit nonce length — 8 bytes, carried at the fragment start. */
export const TLS12_GCM_EXPLICIT_NONCE_LENGTH = 8 as const;

/** RFC 7905 §2: ChaCha20-Poly1305 write_iv length — 12 bytes (96 bits). */
export const TLS12_CHACHA20_IV_LENGTH = 12 as const;

/**
 * Authentication tag length for all six AEAD suites: 16 octets for the GCM tag
 * (RFC 5288 §3) and the 16-octet Poly1305 tag (RFC 7905 §2). The CBC suites
 * have no tag (their MAC is TLS12_CBC_MAC_LENGTH).
 */
export const TLS12_AEAD_TAG_LENGTH = 16 as const;

/** RFC 5246 §6.1: sequence numbers are uint64. */
export const TLS12_SEQUENCE_NUMBER_LENGTH = 8 as const;

/**
 * RFC 5246 §6.2.1 (TLSCompressed.version) with Appendix E: TLS 1.2 records —
 * including the AAD of their AEAD records — carry {3,3}. BoringSSL's
 * tls_record.cc feeds the same 0x0303 record version to both the header and
 * SSLAEADContext::GetAdditionalData.
 */
export const TLS12_RECORD_VERSION = 0x0303 as const;

/**
 * AAD length: seq_num (8) || type (1) || version (2) || length (2), per
 * RFC 5288 §3 and RFC 7905 §2 (identical layout).
 */
export const TLS12_AAD_LENGTH = 13 as const;

/**
 * RFC 5246 §6.2.3.2: the CBC block length is the cipher's block size; AES is
 * 16 octets for both the 128- and 256-bit key sizes.
 */
export const TLS12_CBC_BLOCK_SIZE = 16 as const;

/**
 * RFC 5246 §6.2.3.2: `record_iv_length` equals `block_size`, and the IV is
 * carried as the first field of the GenericBlockCipher fragment.
 */
export const TLS12_CBC_IV_LENGTH = 16 as const;

/**
 * RFC 5246 Appendix C (MAC table: `SHA` is HMAC-SHA1, mac_length 20): the CBC
 * suites' MAC length.
 */
export const TLS12_CBC_MAC_LENGTH = 20 as const;

/**
 * RFC 5246 §6.2.1: TLSCiphertext.length — the whole CBC fragment, record IV
 * included — is capped at 2^14 + 2048 octets.
 */
export const TLS12_CBC_MAX_CIPHERTEXT_LENGTH = 18_432 as const;

/**
 * RFC 5246 §6.2.1: TLSCompressed.fragment is capped at 2^14 octets; the opened
 * CBC plaintext (content) must satisfy the same bound.
 */
export const TLS12_CBC_MAX_PLAINTEXT_LENGTH = 16_384 as const;
