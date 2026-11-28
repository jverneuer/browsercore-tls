/**
 * Types and wire constants for TLS 1.2 AEAD record protection (RFC 5246 §6.2.3.3,
 * RFC 5288, RFC 7905).
 *
 * WHY this file exists: the TLS 1.2 record-protection layer needs its own typed
 * suite vocabulary and wire-format constants, separate from the TLS 1.3 shapes in
 * `../types.ts`. The two record layers share almost nothing — per-record nonce
 * construction, AAD layout, explicit-nonce carriage, and inner-content-type /
 * padding all differ — so a dedicated module keeps the boundary that the
 * integrating commit will wire deliberately explicit. This is an internal
 * building block: it is intentionally NOT re-exported from the package barrel
 * yet (the integrating commit owns that wiring and documentation).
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
import type { AeadAlgorithm, CipherSuite } from "../types.js";
import type { ContentType } from "../record/record.js";

/**
 * The six TLS 1.2 ECDHE AEAD cipher suites this module protects (RFC 5288 §2,
 * RFC 7905 §2) — wire codes 0xC02B / 0xC02F / 0xC02C / 0xC030 (AES-GCM) and
 * 0xCCA9 / 0xCCA8 (ChaCha20-Poly1305). The name→code table lives in
 * `iana/cipher-suites.ts`; record protection keys off the names only.
 *
 * Non-ECDHE and CBC suites (including RSA-key-exchange GCM) are out of scope:
 * this client never negotiates them (see `Tls12AeadCipherSuite` membership),
 * and the factory rejects them with a typed error so an integrating record
 * layer cannot silently protect records under a suite this module does not
 * implement correctly.
 */
export type Tls12AeadCipherSuite =
    | "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
    | "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
    | "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
    | "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
    | "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
    | "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256";

/**
 * The six {@link Tls12AeadCipherSuite} names, typed as the broad CipherSuite
 * union so {@link isTls12AeadCipherSuite} can test a negotiated suite with
 * `includes` without a contravariance error.
 */
export const TLS12_AEAD_CIPHER_SUITES: readonly CipherSuite[] = [
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
];

/**
 * Type guard: is a negotiated suite one of the six TLS 1.2 ECDHE AEAD suites
 * this module protects? Used by the factory to fail closed on anything else
 * (TLS 1.3 suites, CBC, RSA-GCM, GREASE).
 */
export function isTls12AeadCipherSuite(suite: CipherSuite): suite is Tls12AeadCipherSuite {
    return TLS12_AEAD_CIPHER_SUITES.includes(suite);
}

/** Per-direction TLS 1.2 AEAD key material (RFC 5246 §6.3 write keys). */
export interface Tls12DirectionKeyMaterial {
    /**
     * AEAD encryption key: 16 bytes for the AES-128 suites, 32 bytes for the
     * AES-256 and ChaCha20-Poly1305 suites (RFC 5288 §2, RFC 7905 §2).
     */
    readonly key: Uint8Array;
    /**
     * Fixed IV: 4 bytes for the RFC 5288 AES-GCM suites (the "implicit" nonce
     * part) or 12 bytes for RFC 7905 ChaCha20-Poly1305 (the "write_iv" of the
     * XOR construction).
     */
    readonly fixedIv: Uint8Array;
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
     * {@link Tls12AeadCipherSuite} is rejected at construction with a typed
     * error rather than mis-encrypting later.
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
    readonly suite: Tls12AeadCipherSuite;
    /** AEAD primitive this member dispatches to in the CryptoProvider. */
    readonly algorithm: AeadAlgorithm;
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
 * fragment layout (explicit nonce prefix) while RFC 7905 ChaCha20-Poly1305 has
 * none, and exhaustive switches force callers to handle both layouts.
 */
export type Tls12RecordProtection =
    | (Tls12RecordProtectionBase & { readonly kind: "gcm" })
    | (Tls12RecordProtectionBase & { readonly kind: "chacha20-poly1305" });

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
 * Authentication tag length for all six suites: 16 octets for the GCM tag
 * (RFC 5288 §3) and the 16-octet Poly1305 tag (RFC 7905 §2).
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
