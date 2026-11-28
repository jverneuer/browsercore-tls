/**
 * TLS 1.2 AEAD record protection — pure functions over the injected
 * CryptoProvider (RFC 5246 §6.2.3.3, RFC 5288, RFC 7905).
 *
 * WHY this file exists: it is the record-protection building block of the TLS
 * 1.2 handshake programme (subset L2). Nothing here touches the handshake
 * driver or the TLS 1.3 record path — the TLS 1.2 wire format differs from
 * TLS 1.3 (RFC 8446 §5.2) in ALL of nonce construction, AAD layout, and
 * fragment carriage:
 *
 * - AES-GCM suites (RFC 5288 §2–§3): per-record nonce = fixed_iv (4 bytes)
 *   || explicit nonce (8 bytes); the explicit nonce is carried at the START
 *   of the GeneralFragment; additional data = seq_num (8, big-endian) ||
 *   TLSCompressed.type (1) || TLSCompressed.version (2, 0x0303) ||
 *   TLSCompressed.length (2, big-endian); fragment = explicit || ciphertext
 *   || tag (16).
 * - ChaCha20-Poly1305 suites (RFC 7905 §2–§3): nonce = write_iv (12) XOR
 *   (four zero bytes || seq_num (8, big-endian)); NO explicit nonce on the
 *   wire; identical AAD layout; fragment = ciphertext || tag (16).
 *
 * EXPLICIT-NONCE POLICY (established from BoringSSL, not preference — the
 * bytes are visible on the wire and fingerprintable): BoringSSL
 * `ssl/ssl_aead_ctx.cc` sets `random_variable_nonce_` only for CBC suites;
 * for TLS 1.2 AES-GCM its SealScatter comments and implements:
 *
 *     // When sending we use the sequence number as the variable part of the
 *     // nonce.
 *     assert(variable_nonce_len_ == 8);
 *     CRYPTO_store_u64_be(nonce + nonce_len, seqnum);
 *
 * and emits those 8 bytes as the record prefix (`out_prefix`). Its Open path
 * reads the explicit nonce FROM THE WIRE (`OPENSSL_memcpy(nonce + nonce_len,
 * in.data(), variable_nonce_len_)`) rather than assuming its own sequence
 * number, using the local sequence number only in the AAD. This module
 * implements exactly that: seal writes seq as the explicit nonce, open reads
 * it back from the fragment.
 *
 * Unlike TLS 1.3, the plaintext is TLSCompressed.fragment with NO inner
 * content type byte and NO padding — RFC 5246 §6.2.3.3 defines
 * TLSCiphertext.fragment for AEAD ciphers as exactly
 * [explicit_nonce ||] ciphertext || tag.
 *
 * Pure, synchronous, no I/O, no Clock: key material, sequence numbers and the
 * CryptoProvider are all explicit arguments; AEAD dispatch reuses the existing
 * `encryptRecord`/`decryptRecord` translators from `../record/record.js` so
 * provider failures surface as the same typed `TlsDecryptError` the TLS 1.3
 * path throws. This module is intentionally NOT re-exported from the package
 * barrel yet (the integrating commit wires and documents it).
 */

import type { CryptoProvider } from "@browsercore/contracts";
import { TlsDecryptError, TlsError } from "../errors.js";
import { assertNever } from "../utils.js";
import {
    MAX_PLAINTEXT_FRAGMENT,
    decryptRecord,
    encryptRecord,
    type ContentType,
} from "../record/record.js";
import {
    TLS12_AEAD_TAG_LENGTH,
    TLS12_AAD_LENGTH,
    TLS12_CHACHA20_IV_LENGTH,
    TLS12_GCM_EXPLICIT_NONCE_LENGTH,
    TLS12_GCM_FIXED_IV_LENGTH,
    TLS12_RECORD_VERSION,
    TLS12_SEQUENCE_NUMBER_LENGTH,
    isTls12AeadCipherSuite,
    type Tls12KeyMaterial,
    type Tls12RecordProtection,
    type Tls12RecordProtectionOptions,
} from "./record-types.js";
// The suite union lives with the ONE cipher-suite table (suites.ts); this
// module consumes it — it does not define its own copy (single-source rule).
import type { Tls12AeadCipherSuite } from "./suites.js";

/**
 * AEAD parameters per suite: the provider algorithm plus the exact key and
 * fixed-IV lengths the handshake key schedule must produce (16-byte keys for
 * AES-128, 32 for AES-256/ChaCha20; 4-byte fixed IV for RFC 5288, 12-byte
 * write_iv for RFC 7905 — verified against BoringSSL's
 * `ssl_cipher_get_evp_aead` expected lengths).
 */
interface Tls12AeadParams {
    readonly algorithm: "AES-128-GCM" | "AES-256-GCM" | "CHACHA20-POLY1305";
    readonly keyLength: number;
    readonly fixedIvLength: number;
}

/**
 * Suite table for the six TLS 1.2 ECDHE AEAD suites. The factory only reaches
 * the lookup after {@link isTls12AeadCipherSuite} narrows the negotiated suite,
 * so the table is typed with the six names as its exact keys — anything else
 * (TLS 1.3 suites, CBC, RSA-GCM, GREASE) fails closed in the guard instead of
 * guessing a layout.
 *
 * This record-protection table must stay in agreement with the canonical
 * derivation table in `./suites.js` (same names, same key/fixed-IV lengths):
 * tests/tls12/suite-agreement.test.ts pins the two consumers together by
 * driving the factory with lengths taken from the suites.ts table, so a
 * one-byte disagreement in either direction fails the build's tests.
 */
const SUITE_PARAMS: Readonly<Record<Tls12AeadCipherSuite, Tls12AeadParams>> = {
    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: { algorithm: "AES-128-GCM", keyLength: 16, fixedIvLength: TLS12_GCM_FIXED_IV_LENGTH },
    TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: { algorithm: "AES-128-GCM", keyLength: 16, fixedIvLength: TLS12_GCM_FIXED_IV_LENGTH },
    TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: { algorithm: "AES-256-GCM", keyLength: 32, fixedIvLength: TLS12_GCM_FIXED_IV_LENGTH },
    TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384: { algorithm: "AES-256-GCM", keyLength: 32, fixedIvLength: TLS12_GCM_FIXED_IV_LENGTH },
    TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: { algorithm: "CHACHA20-POLY1305", keyLength: 32, fixedIvLength: TLS12_CHACHA20_IV_LENGTH },
    TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256: { algorithm: "CHACHA20-POLY1305", keyLength: 32, fixedIvLength: TLS12_CHACHA20_IV_LENGTH },
};

/** 2^64 — exclusive upper bound of the uint64 sequence-number space (RFC 5246 §6.1). */
const TLS12_SEQUENCE_MODULUS: bigint = 2n ** 64n;

/** Largest value the 2-byte AAD length field can encode (RFC 5288 §3 length field). */
const MAX_UINT16 = 65_535 as const;

/**
 * Encode a uint64 sequence number as its 8-byte big-endian wire form.
 *
 * `bigint` is required because `number` cannot represent 2^53+ exactly; the
 * explicit conversion keeps seq = 2^64-1 (all 0xFF bytes) byte-exact for the
 * nonce, the GCM explicit nonce and the AAD alike.
 */
function seqToBytes(seq: bigint): Uint8Array {
    if (seq < 0n || seq >= TLS12_SEQUENCE_MODULUS) {
        // Caller-contract violation, not a peer's corrupt record — hence the
        // general TlsError rather than TlsDecryptError.
        throw new TlsError("TLS 1.2 sequence number out of uint64 range", { seq: seq.toString() });
    }
    const out = new Uint8Array(TLS12_SEQUENCE_NUMBER_LENGTH);
    let remaining = seq;
    // Big-endian: least-significant byte at the last index (RFC 5288 §3 seq_num).
    for (let i = TLS12_SEQUENCE_NUMBER_LENGTH - 1; i >= 0; i--) {
        out[i] = Number(remaining & 0xffn);
        remaining >>= 8n;
    }
    return out;
}

/**
 * Build the 13-byte AEAD additional-data block shared by all six suites:
 * seq_num (8, big-endian) || type (1) || version (2, 0x0303) || length (2,
 * big-endian) — RFC 5288 §3 and RFC 7905 §2 use this identical layout, which
 * is NOT the TLS 1.3 "whole record header" AAD (RFC 8446 §5.2).
 */
function buildTls12Aad(seq: bigint, contentType: ContentType, plaintextLength: number): Uint8Array {
    // The 2-byte length field encodes TLSCompressed.length; anything larger
    // would silently truncate here and produce a valid-looking but wrong AAD.
    // Negative lengths are impossible by construction (seal caps at 2^14;
    // open's truncation pre-check guarantees plaintextLength >= 0).
    if (plaintextLength > MAX_UINT16) {
        throw new TlsError("TLS 1.2 plaintext length does not fit the 2-byte AAD length field", {
            plaintextLength,
        });
    }
    const aad = new Uint8Array(TLS12_AAD_LENGTH);
    aad.set(seqToBytes(seq), 0);
    aad[TLS12_SEQUENCE_NUMBER_LENGTH] = contentType;
    aad[TLS12_SEQUENCE_NUMBER_LENGTH + 1] = (TLS12_RECORD_VERSION >> 8) & 0xff;
    aad[TLS12_SEQUENCE_NUMBER_LENGTH + 2] = TLS12_RECORD_VERSION & 0xff;
    aad[TLS12_SEQUENCE_NUMBER_LENGTH + 3] = (plaintextLength >> 8) & 0xff;
    aad[TLS12_SEQUENCE_NUMBER_LENGTH + 4] = plaintextLength & 0xff;
    return aad;
}

/**
 * Per RFC 7905 §2: nonce = write_iv XOR (0x00000000 || seq_num). The first
 * four bytes XOR zero and keep the write_iv bytes, so only the last eight
 * bytes of the IV are touched — for seq values below 2^32 the high half of
 * the XOR target stays zero too.
 */
function buildChaCha20Nonce(fixedIv: Uint8Array, seq: bigint): Uint8Array {
    const nonce = Uint8Array.from(fixedIv);
    const seqBytes = seqToBytes(seq);
    const seqOffset = TLS12_CHACHA20_IV_LENGTH - TLS12_SEQUENCE_NUMBER_LENGTH;
    for (let i = 0; i < TLS12_SEQUENCE_NUMBER_LENGTH; i++) {
        const seqByte = seqBytes[i];
        const nonceByte = nonce[seqOffset + i];
        // Unreachable by construction: seqBytes was built 8 bytes above and
        // fixedIv was length-validated in the factory — the guard exists only
        // to satisfy noUncheckedIndexedAccess on the element reads.
        if (seqByte === undefined || nonceByte === undefined) {
            throw new TlsError("ChaCha20 nonce assembly indexed out of bounds", { index: i });
        }
        nonce[seqOffset + i] = nonceByte ^ seqByte;
    }
    return nonce;
}

/** Copy both inputs into one fresh array; inputs are never mutated. */
function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
    const out = new Uint8Array(a.length + b.length);
    out.set(a, 0);
    out.set(b, a.length);
    return out;
}

/**
 * Enforce the seal-side plaintext cap. RFC 5246 §6.2.1 caps
 * TLSCompressed.fragment at 2^14 + 2048; the brief fixes the stricter 2^14
 * bound, which keeps TLSCiphertext.fragment (plaintext + explicit nonce + tag)
 * inside that envelope for all six suites and matches the existing TLS 1.3
 * path's MAX_PLAINTEXT_FRAGMENT in `../record/record.ts`.
 */
function assertSealablePlaintext(algorithm: Tls12AeadParams["algorithm"], plaintext: Uint8Array): void {
    if (plaintext.length > MAX_PLAINTEXT_FRAGMENT) {
        throw new TlsError("TLSCompressed.fragment exceeds the 2^14 seal limit", {
            algorithm,
            plaintextLength: plaintext.length,
            maxPlaintextLength: MAX_PLAINTEXT_FRAGMENT,
        });
    }
}

/**
 * RFC 5288 §3 AES-GCM seal: nonce = fixed_iv || explicit, where the explicit
 * part is the 64-bit big-endian sequence number (the BoringSSL policy quoted
 * in the module header), and the fragment is explicit || ciphertext || tag.
 */
function sealTls12GcmFragment(
    crypto: CryptoProvider,
    key: Uint8Array,
    fixedIv: Uint8Array,
    algorithm: "AES-128-GCM" | "AES-256-GCM",
    seq: bigint,
    contentType: ContentType,
    plaintext: Uint8Array,
): Uint8Array {
    assertSealablePlaintext(algorithm, plaintext);
    const explicitNonce = seqToBytes(seq);
    const nonce = concatBytes(fixedIv, explicitNonce);
    const aad = buildTls12Aad(seq, contentType, plaintext.length);
    const ciphertext = encryptRecord(plaintext, key, nonce, aad, algorithm, crypto);
    return concatBytes(explicitNonce, ciphertext);
}

/**
 * RFC 5288 §3 AES-GCM open. The explicit nonce is read FROM THE WIRE (the
 * BoringSSL Open path does the same), so the receiver tolerates a peer whose
 * explicit-nonce policy differs, while the sequence number still protects the
 * record through the AAD. Minimum fragment = explicit nonce + tag: anything
 * shorter cannot carry a ciphertext-and-tag pair and is rejected before the
 * provider sees it. Length checking is deliberately minimal here: the RFC
 * 5246 §6.2.1 TLSCiphertext envelope (2^14 + 2048) is the record FRAMING
 * layer's check — this module enforces only the minimum fragment length and
 * the uint16 AAD length field.
 */
function openTls12GcmFragment(
    crypto: CryptoProvider,
    key: Uint8Array,
    fixedIv: Uint8Array,
    algorithm: "AES-128-GCM" | "AES-256-GCM",
    seq: bigint,
    contentType: ContentType,
    fragment: Uint8Array,
): Uint8Array {
    const minLength = TLS12_GCM_EXPLICIT_NONCE_LENGTH + TLS12_AEAD_TAG_LENGTH;
    if (fragment.length < minLength) {
        throw new TlsDecryptError(algorithm, {
            cause: new Error(`TLS 1.2 GCM fragment truncated: ${fragment.length} < ${minLength} (explicit nonce + tag, RFC 5288 §3)`),
        });
    }
    // The explicit nonce is authenticated indirectly: a mismatch with the
    // receiver's AAD sequence fails the tag check in decryptRecord.
    const explicitNonce = fragment.subarray(0, TLS12_GCM_EXPLICIT_NONCE_LENGTH);
    const ciphertext = fragment.subarray(TLS12_GCM_EXPLICIT_NONCE_LENGTH);
    const nonce = concatBytes(fixedIv, explicitNonce);
    // TLSCompressed.length for the AAD: fragment minus explicit nonce and tag.
    const plaintextLength = ciphertext.length - TLS12_AEAD_TAG_LENGTH;
    const aad = buildTls12Aad(seq, contentType, plaintextLength);
    return decryptRecord(ciphertext, key, nonce, aad, algorithm, crypto);
}

/**
 * RFC 7905 §2 ChaCha20-Poly1305 seal: nonce = write_iv XOR (0x00000000 ||
 * seq_num), no explicit nonce on the wire, fragment = ciphertext || tag.
 */
function sealTls12ChaChaFragment(
    crypto: CryptoProvider,
    key: Uint8Array,
    fixedIv: Uint8Array,
    seq: bigint,
    contentType: ContentType,
    plaintext: Uint8Array,
): Uint8Array {
    assertSealablePlaintext("CHACHA20-POLY1305", plaintext);
    const nonce = buildChaCha20Nonce(fixedIv, seq);
    const aad = buildTls12Aad(seq, contentType, plaintext.length);
    return encryptRecord(plaintext, key, nonce, aad, "CHACHA20-POLY1305", crypto);
}

/**
 * RFC 7905 §2 ChaCha20-Poly1305 open: nonce re-derived from the sequence
 * number (BoringSSL Open does the same — the XOR construction has no wire
 * nonce), fragment = ciphertext || tag with a 16-byte minimum. As with the
 * GCM open path, the RFC 5246 §6.2.1 record-size envelope is the framing
 * layer's check; this module enforces only the minimum length and the uint16
 * AAD length field.
 */
function openTls12ChaChaFragment(
    crypto: CryptoProvider,
    key: Uint8Array,
    fixedIv: Uint8Array,
    seq: bigint,
    contentType: ContentType,
    fragment: Uint8Array,
): Uint8Array {
    if (fragment.length < TLS12_AEAD_TAG_LENGTH) {
        throw new TlsDecryptError("CHACHA20-POLY1305", {
            cause: new Error(`TLS 1.2 ChaCha20-Poly1305 fragment truncated: ${fragment.length} < ${TLS12_AEAD_TAG_LENGTH} (ciphertext + tag, RFC 7905 §2)`),
        });
    }
    const nonce = buildChaCha20Nonce(fixedIv, seq);
    const plaintextLength = fragment.length - TLS12_AEAD_TAG_LENGTH;
    const aad = buildTls12Aad(seq, contentType, plaintextLength);
    return decryptRecord(fragment, key, nonce, aad, "CHACHA20-POLY1305", crypto);
}

/**
 * Validate one direction's key material against the suite's exact lengths
 * BEFORE any record is sealed — a wrong-length key would otherwise surface as
 * a provider-side error mid-connection instead of a construction-time failure.
 */
function assertDirectionKeyMaterial(
    suite: string,
    direction: "client" | "server",
    material: Tls12KeyMaterial["client"],
    params: Tls12AeadParams,
): void {
    if (material.key.length !== params.keyLength) {
        throw new TlsError(`invalid ${direction} key length for TLS 1.2 suite ${suite}`, {
            suite,
            direction,
            expectedKeyLength: params.keyLength,
            actualKeyLength: material.key.length,
        });
    }
    if (material.fixedIv.length !== params.fixedIvLength) {
        throw new TlsError(`invalid ${direction} fixed IV length for TLS 1.2 suite ${suite}`, {
            suite,
            direction,
            expectedFixedIvLength: params.fixedIvLength,
            actualFixedIvLength: material.fixedIv.length,
        });
    }
}

/**
 * Assemble the GCM union member: client/server seal/open closures over the
 * respective direction's key material. Pure — the closures capture only the
 * validated key material and the injected provider.
 */
function makeGcmProtection(
    suite: Tls12AeadCipherSuite,
    algorithm: "AES-128-GCM" | "AES-256-GCM",
    keys: Tls12KeyMaterial,
    crypto: CryptoProvider,
): Tls12RecordProtection {
    return {
        suite,
        kind: "gcm",
        algorithm,
        sealClient: (seq, contentType, plaintext) =>
            sealTls12GcmFragment(crypto, keys.client.key, keys.client.fixedIv, algorithm, seq, contentType, plaintext),
        openServer: (seq, contentType, fragment) =>
            openTls12GcmFragment(crypto, keys.server.key, keys.server.fixedIv, algorithm, seq, contentType, fragment),
        sealServer: (seq, contentType, plaintext) =>
            sealTls12GcmFragment(crypto, keys.server.key, keys.server.fixedIv, algorithm, seq, contentType, plaintext),
        openClient: (seq, contentType, fragment) =>
            openTls12GcmFragment(crypto, keys.client.key, keys.client.fixedIv, algorithm, seq, contentType, fragment),
    };
}

/** Assemble the ChaCha20-Poly1305 union member (mirror wiring of makeGcmProtection). */
function makeChaChaProtection(
    suite: Tls12AeadCipherSuite,
    keys: Tls12KeyMaterial,
    crypto: CryptoProvider,
): Tls12RecordProtection {
    return {
        suite,
        kind: "chacha20-poly1305",
        algorithm: "CHACHA20-POLY1305",
        sealClient: (seq, contentType, plaintext) =>
            sealTls12ChaChaFragment(crypto, keys.client.key, keys.client.fixedIv, seq, contentType, plaintext),
        openServer: (seq, contentType, fragment) =>
            openTls12ChaChaFragment(crypto, keys.server.key, keys.server.fixedIv, seq, contentType, fragment),
        sealServer: (seq, contentType, plaintext) =>
            sealTls12ChaChaFragment(crypto, keys.server.key, keys.server.fixedIv, seq, contentType, plaintext),
        openClient: (seq, contentType, fragment) =>
            openTls12ChaChaFragment(crypto, keys.client.key, keys.client.fixedIv, seq, contentType, fragment),
    };
}

/**
 * Create a TLS 1.2 AEAD record protector for one negotiated suite, both
 * directions. Fails closed with typed errors on any suite outside the six
 * ECDHE AEAD suites and on any key material whose lengths do not match
 * RFC 5288 §2 / RFC 7905 §2.
 */
export function createTls12RecordProtection(options: Tls12RecordProtectionOptions): Tls12RecordProtection {
    const { suite, keys, crypto } = options;
    if (!isTls12AeadCipherSuite(suite)) {
        throw new TlsError(`cipher suite ${suite} is not a TLS 1.2 ECDHE AEAD suite`, { suite });
    }
    // The guard narrows `suite` to the table's exact key type, so the lookup
    // is total — noUncheckedIndexedAccess adds no undefined here (verified).
    const params = SUITE_PARAMS[suite];
    assertDirectionKeyMaterial(suite, "client", keys.client, params);
    assertDirectionKeyMaterial(suite, "server", keys.server, params);
    switch (params.algorithm) {
        case "AES-128-GCM":
        case "AES-256-GCM":
            return makeGcmProtection(suite, params.algorithm, keys, crypto);
        case "CHACHA20-POLY1305":
            return makeChaChaProtection(suite, keys, crypto);
        default:
            // Unreachable by construction: the three cases above cover the
            // whole params.algorithm union. Kept per the code-standards
            // exhaustive-switch rule (default: assertNever) so a future union
            // member fails compilation here instead of silently mis-dispatching.
            return assertNever(params.algorithm);
    }
}
