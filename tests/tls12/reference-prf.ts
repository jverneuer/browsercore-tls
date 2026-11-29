/**
 * Independent TLS 1.2 PRF reference implementation (RFC 5246 §5) — TEST-ONLY
 * ORACLE.
 *
 * WHY: the tests for src/tls12/prf.ts need an oracle that does not share any
 * code with the implementation, so a bug cannot hide on both sides of the
 * comparison. This file is written directly from RFC 5246 §5 in a deliberately
 * different style from src/tls12/prf.ts: the A(i) chain is an explicit,
 * recursively-built memo array (A(0) = seed materialised at index 0), HMACs
 * come straight from node:crypto `createHmac` (never the injected
 * CryptoProvider), and outputs are accumulated in a growable Buffer list
 * instead of a preallocated Uint8Array. Published vectors (NIST ACVP via
 * OpenSSL/ACVP-Server, RFC 4231) are the primary oracles; this implementation
 * cross-checks every combination the published vectors do not cover.
 *
 * Only ASCII labels are accepted here (RFC 5246 §5: "The label is an ASCII
 * string"); the reference is not obliged to reproduce the implementation's
 * error behaviour for anything else.
 */

import { createHmac } from "node:crypto";

/** node:crypto algorithm names for the two TLS 1.2 PRF hashes. */
export type ReferenceHashName = "sha256" | "sha384";

/** Output length of each supported reference hash (bytes). */
const REFERENCE_HASH_LENGTHS: Readonly<Record<ReferenceHashName, number>> = {
    sha256: 32,
    sha384: 48,
};

/** HMAC_hash per RFC 5246 §5, backed directly by node:crypto. */
export function referenceHmac(hashName: ReferenceHashName, key: Uint8Array, data: Uint8Array): Buffer {
    return createHmac(hashName, key).update(data).digest();
}

/**
 * The A(i) chain of RFC 5246 §5 as an explicit recursion over a memo array:
 * A(0) = seed; A(i) = HMAC_hash(secret, A(i-1)). Index i of `memo` holds
 * A(i) once computed, so each A value is derived exactly once per call.
 */
function aOf(i: number, secret: Uint8Array, seed: Uint8Array, hashName: ReferenceHashName, memo: Buffer[]): Buffer {
    const cached = memo[i];
    if (cached !== undefined) {
        return cached;
    }
    // A(0) = seed, materialised as its own buffer (RFC 5246 §5); every deeper
    // level is HMAC_hash(secret, A(i-1)) — note the seed does NOT appear in
    // the A chain itself, only in the block inputs (see referencePHash).
    const value =
        i === 0
            ? Buffer.from(seed)
            : referenceHmac(hashName, secret, aOf(i - 1, secret, seed, hashName, memo));
    memo[i] = value;
    return value;
}

/**
 * P_hash(secret, seed) per RFC 5246 §5: the concatenation of
 * HMAC_hash(secret, A(i) + seed) for i = 1, 2, 3, ..., truncated to
 * `outputLength` bytes.
 */
export function referencePHash(
    secret: Uint8Array,
    seed: Uint8Array,
    outputLength: number,
    hashName: ReferenceHashName,
): Buffer {
    if (!Number.isInteger(outputLength) || outputLength <= 0) {
        throw new Error(`reference P_hash: invalid output length ${outputLength}`);
    }
    const memo: Buffer[] = [];
    const blocks: Buffer[] = [];
    let produced = 0;
    for (let i = 1; produced < outputLength; i++) {
        // Block input is A(i) + seed: the seed feeds EVERY block (RFC 5246 §5).
        const a = aOf(i, secret, seed, hashName, memo);
        const input = Buffer.concat([a, Buffer.from(seed)]);
        const block = referenceHmac(hashName, secret, input);
        blocks.push(block);
        produced += block.length;
    }
    // Truncate the final block's excess (RFC 5246 §5 example: 96 bytes
    // produced, "the last 16 bytes of the final iteration will then be
    // discarded").
    return Buffer.concat(blocks).subarray(0, outputLength);
}

/**
 * PRF(secret, label, seed) = P_<hash>(secret, label + seed) per RFC 5246 §5,
 * with the label ASCII-encoded and concatenated FIRST — one combined seed for
 * the whole P_hash expansion.
 */
export function referencePrf(
    secret: Uint8Array,
    label: string,
    seed: Uint8Array,
    outputLength: number,
    hashName: ReferenceHashName,
): Buffer {
    if (!/^[\x20-\x7e]*$/.test(label)) {
        throw new Error(`reference PRF: label is not printable ASCII: "${label}"`);
    }
    const combinedSeed = Buffer.concat([Buffer.from(label, "ascii"), Buffer.from(seed)]);
    return referencePHash(secret, combinedSeed, outputLength, hashName);
}

/** Map a contracts HashId to the reference implementation's hash name. */
export function referenceHashName(hash: "SHA-256" | "SHA-384"): ReferenceHashName {
    switch (hash) {
        case "SHA-256":
            return "sha256";
        case "SHA-384":
            return "sha384";
    }
}

/** Reference hash output length in bytes (RFC 5246 §5: SHA-256 or SHA-384). */
export function referenceHashLength(hashName: ReferenceHashName): number {
    return REFERENCE_HASH_LENGTHS[hashName];
}

/** Lower-case hex of a byte array — the comparison currency of these tests. */
export function hex(bytes: Uint8Array): string {
    return Buffer.from(bytes).toString("hex");
}

/** Decode hex bytes from a published vector. */
export function unhex(value: string): Uint8Array {
    return new Uint8Array(Buffer.from(value, "hex"));
}
