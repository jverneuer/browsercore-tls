/**
 * TLS 1.2 pseudorandom function (RFC 5246 §5).
 *
 * WHY: the TLS 1.2 handshake derives every secret (master secret, key block,
 * Finished verify_data) through this one PRF. It is structurally DIFFERENT
 * from TLS 1.3's HKDF-Expand-Label: in TLS 1.2 the label and seed are
 * concatenated FIRST into a single seed that feeds every A(i) iteration, so
 * the 1.3 helper in src/crypto/keySchedule.ts must not be reused here.
 *
 * All HMACs are delegated to the injected CryptoProvider — this module owns
 * the RFC 5246 structure only and imports no runtime builtin.
 */

import type { CryptoProvider, HashId } from "@browsercore/contracts";
import { Tls12PrfError } from "../errors.js";
import { hashLengthFor } from "../crypto/keySchedule.js";

/**
 * Upper bound for a single PRF request.
 *
 * WHY 0xffff: RFC 5246 §5 itself sets no cap on PRF output. This guard is an
 * API bound of this module, justified by what the output feeds: the TLS
 * presentation language carries derived fields in uint16 length fields
 * (RFC 5246 §4.3 defines the vector mechanism with arbitrary ceilings; the
 * 2^16-1 ceilings come from the specific uint16 `<0..2^16-1>` length fields
 * scattered through the protocol), so material beyond that could never be
 * represented in a handshake structure. The eight TLS 1.2 suite rows in scope
 * need at most 136 bytes (TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA's key block:
 * 2 x 20-byte MAC keys, 2 x 32-byte encryption keys, 2 x 16-byte IVs).
 */
const MAX_PRF_OUTPUT_BYTES = 0xffff;

/**
 * P_hash(secret, seed) per RFC 5246 §5:
 *
 *   P_hash(secret, seed) = HMAC_hash(secret, A(1) + seed) +
 *                          HMAC_hash(secret, A(2) + seed) + ...
 *   A(0) = seed
 *   A(i) = HMAC_hash(secret, A(i-1))
 *
 * Concatenation "+" is byte concatenation; the result is truncated to
 * `outputLength` bytes ("the last ... bytes of the final iteration will then
 * be discarded", RFC 5246 §5). The seed here is ALREADY the full seed — for
 * the TLS PRF that is `label + seed` (see {@link tls12Prf}), concatenated
 * once so every A(i) iteration seeds from the same bytes.
 *
 * A zero-length secret is valid: HMAC_hash is well-defined for an empty key,
 * so it is not special-cased.
 *
 * @throws Tls12PrfError if `outputLength` is not an integer in 1..65535.
 */
export function tls12PHash(
    secret: Uint8Array,
    seed: Uint8Array,
    outputLength: number,
    hash: HashId,
    provider: CryptoProvider,
): Uint8Array {
    assertValidOutputLength(outputLength, hash);
    const hashLen = hashLengthFor(hash);

    // A(1) = HMAC_hash(secret, A(0)) with A(0) = seed (RFC 5246 §5). The loop
    // then computes each HMAC over A(i) + seed before stepping A(i) forward.
    let a = provider.hmac(hash, secret, seed);
    const output = new Uint8Array(outputLength);
    let written = 0;
    while (written < outputLength) {
        // HMAC_hash(secret, A(i) + seed): the seed feeds EVERY block, not just
        // A(0) (RFC 5246 §5) — assemble A(i) + seed fresh each iteration.
        const input = new Uint8Array(a.length + seed.length);
        input.set(a, 0);
        input.set(seed, a.length);
        const block = provider.hmac(hash, secret, input);

        // Truncate the final block if it overflows the request (RFC 5246 §5).
        const take = Math.min(hashLen, outputLength - written);
        output.set(block.subarray(0, take), written);
        written += take;
        a = provider.hmac(hash, secret, a); // A(i+1) = HMAC_hash(secret, A(i))
    }
    return output;
}

/**
 * The TLS 1.2 PRF per RFC 5246 §5:
 *
 *   PRF(secret, label, seed) = P_<hash>(secret, label + seed)
 *
 * The label is an ASCII string included "in the exact form it is given
 * without a length byte or trailing null character" (RFC 5246 §5). The
 * concatenation happens ONCE here — the resulting single seed is what every
 * A(i) inside P_hash sees; this is the deliberate difference from TLS 1.3's
 * HKDF-Expand-Label structure.
 *
 * @throws Tls12PrfError if `label` is not pure ASCII or `outputLength` is
 *         not an integer in 1..65535.
 */
export function tls12Prf(
    secret: Uint8Array,
    label: string,
    seed: Uint8Array,
    outputLength: number,
    hash: HashId,
    provider: CryptoProvider,
): Uint8Array {
    // RFC 5246 §5: "The label is an ASCII string." TextEncoder would silently
    // re-encode non-ASCII to UTF-8 (multi-byte), changing the seed bytes, so
    // encode-and-throw instead: every UTF-16 code unit must be in the ASCII
    // range (surrogate halves of astral characters are >0x7f and rejected).
    const labelBytes = new Uint8Array(label.length);
    for (let i = 0; i < label.length; i++) {
        const unit = label.codePointAt(i);
        if (unit === undefined || unit > 0x7f) {
            throw new Tls12PrfError(hash, `PRF label must be ASCII; character ${i} of "${label}" is not`);
        }
        labelBytes[i] = unit;
    }
    const fullSeed = new Uint8Array(labelBytes.length + seed.length);
    fullSeed.set(labelBytes, 0);
    fullSeed.set(seed, labelBytes.length);
    return tls12PHash(secret, fullSeed, outputLength, hash, provider);
}

/** Reject non-integer, non-positive or over-large PRF output requests. */
function assertValidOutputLength(outputLength: number, hash: HashId): void {
    if (!Number.isInteger(outputLength) || outputLength <= 0 || outputLength > MAX_PRF_OUTPUT_BYTES) {
        throw new Tls12PrfError(hash, `PRF output length must be an integer in 1..${MAX_PRF_OUTPUT_BYTES}, got ${outputLength}`);
    }
}
