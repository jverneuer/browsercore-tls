/**
 * TLS 1.2 key derivation: master secret, key block and Finished verify_data.
 *
 * WHY: these three derivations are the entire secret-material surface of a
 * TLS 1.2 handshake (RFC 5246 §8.1, §6.3, §7.4.9; RFC 7627 §4). They are pure
 * functions over caller-supplied bytes — the ECDHE pre-master secret (the raw
 * shared value the key exchange produces) is an input here, nothing is
 * computed from private keys at this layer.
 *
 * Every HMAC goes through the injected CryptoProvider; these functions are
 * pure — no I/O, no clock, no randomness. The TLS 1.2 PRF lives in ./prf.ts —
 * deliberately NOT reused from the TLS 1.3 key schedule, because the 1.2 PRF
 * concatenates label+seed into one seed before expanding (RFC 5246 §5),
 * unlike HKDF-Expand-Label's structured info.
 */

import type { CryptoProvider, HashId } from "@browsercore/contracts";
import { Tls12KeyDerivationError } from "../errors.js";
import { assertNever } from "../utils.js";
import { hashLengthFor } from "../crypto/keySchedule.js";
import { tls12Prf } from "./prf.js";
import type { Tls12CipherSuiteInfo, Tls12FinishedLabel, Tls12KeyBlock, Tls12MasterSecretInput } from "./types.js";

/**
 * Master-secret length for every TLS 1.2 derivation flavour.
 *
 * RFC 5246 §8.1 defines the legacy master secret as
 * `PRF(pre_master_secret, "master secret", ClientHello.random + ServerHello.random)[0..47]`
 * and RFC 7627 §4 defines the extended master secret as
 * `PRF(pre_master_secret, "extended master secret", session_hash)[0..47]` —
 * both explicitly slice to bytes 0..47, i.e. exactly 48 bytes, for EVERY TLS
 * 1.2 suite, including the SHA-384 ones where the single P_hash block is
 * itself 48 bytes; for SHA-256 the P_hash output is truncated from 64 to 48
 * bytes. BoringSSL agrees: `tls1_generate_master_secret` (ssl/t1_enc.cc)
 * checks `BSSL_CHECK(out.size() == SSL3_MASTER_SECRET_SIZE)` once, before the
 * EMS/legacy branches, and `SSL3_MASTER_SECRET_SIZE` is `48`
 * (include/openssl/ssl3.h, line 46) — no SHA-384 exception. The two RFCs and
 * BoringSSL therefore agree and 48 is used unconditionally.
 */
export const TLS12_MASTER_SECRET_LENGTH = 48;

/**
 * verify_data length for every TLS 1.2 cipher suite that does not explicitly
 * specify a shorter/longer one — "Any cipher suite which does not explicitly
 * specify verify_data_length has a verify_data_length equal to 12. This
 * includes all existing cipher suites." (RFC 5246 §7.4.9); all twelve suites in
 * scope are such suites.
 */
export const TLS12_VERIFY_DATA_LENGTH = 12;

/** RFC 5246 §8.1 label for the legacy master secret. */
const LEGACY_MASTER_SECRET_LABEL = "master secret";

/** RFC 7627 §4 label for the extended master secret. */
const EXTENDED_MASTER_SECRET_LABEL = "extended master secret";

/** RFC 5246 §6.3 label for the key block. */
const KEY_EXPANSION_LABEL = "key expansion";

/**
 * MAC-key length for the AEAD rows: with AEAD "No MAC key is used"
 * (RFC 5246 §6.2.3.3) — the authentication is part of the AEAD operation — so
 * the two MAC-key slots of the RFC 5246 §6.3 partition are unused: "Unused
 * values are empty" (RFC 5246 §6.3). The CBC rows carry their own
 * `macKeyLength` (20 for HMAC-SHA1).
 */
const AEAD_MAC_KEY_LENGTH = 0;

/**
 * Derive the TLS 1.2 master secret from the (pre-)master secret.
 *
 * The input flavour is a discriminated union ({@link Tls12MasterSecretInput}):
 *
 * - `{ kind: "extended", sessionHash }` — RFC 7627 §4:
 *   `PRF(pre_master_secret, "extended master secret", session_hash)[0..47]`,
 *   where `sessionHash = Hash(handshake_messages)` over ClientHello..ClientKeyExchange
 *   including type and length fields (RFC 7627 §3) — caller-supplied here.
 * - `{ kind: "legacy", clientRandom, serverRandom }` — RFC 5246 §8.1:
 *   `PRF(pre_master_secret, "master secret", ClientHello.random + ServerHello.random)[0..47]`.
 *
 * The pre-master secret is whatever the negotiated key exchange produced —
 * for the ECDHE suites in scope, the raw shared x-coordinate from the
 * ECDH computation (caller-supplied; this layer does no point arithmetic).
 *
 * @throws Tls12KeyDerivationError if the session hash length does not match
 *         the PRF hash output (the session hash must be the PRF hash itself,
 *         RFC 7627 §3).
 */
export function deriveTls12MasterSecret(
    preMasterSecret: Uint8Array,
    input: Tls12MasterSecretInput,
    hash: HashId,
    provider: CryptoProvider,
): Uint8Array {
    switch (input.kind) {
        case "extended": {
            // RFC 7627 §3: session_hash = Hash(handshake_messages), and for
            // TLS 1.2 the Hash is "the one defined in Section 7.4.9 of
            // [RFC5246]" — i.e. the suite's PRF hash, so a wrong-length hash
            // means the caller hashed with the wrong algorithm.
            if (input.sessionHash.length !== hashLengthFor(hash)) {
                throw new Tls12KeyDerivationError(
                    hash,
                    `session hash length ${input.sessionHash.length} does not match PRF hash output ${hashLengthFor(hash)}`,
                );
            }
            return tls12Prf(preMasterSecret, EXTENDED_MASTER_SECRET_LABEL, input.sessionHash, TLS12_MASTER_SECRET_LENGTH, hash, provider);
        }
        case "legacy": {
            // RFC 5246 §8.1: seed is ClientHello.random + ServerHello.random
            // (client first — NOT the key-block's reversed order of §6.3).
            const seed = new Uint8Array(input.clientRandom.length + input.serverRandom.length);
            seed.set(input.clientRandom, 0);
            seed.set(input.serverRandom, input.clientRandom.length);
            return tls12Prf(preMasterSecret, LEGACY_MASTER_SECRET_LABEL, seed, TLS12_MASTER_SECRET_LENGTH, hash, provider);
        }
        default:
            return assertNever(input);
    }
}

/**
 * Expand the master secret into the RFC 5246 §6.3 key block and split it.
 *
 *   key_block = PRF(master_secret, "key expansion", server_random + client_random)
 *
 * NOTE the reversed random order versus §8.1: the SERVER random comes first
 * here. The block is partitioned, in order, into client_write_MAC_key,
 * server_write_MAC_key, client_write_key, server_write_key, client_write_IV,
 * server_write_IV; for the AEAD rows the two MAC-key slots are empty ("Unused
 * values are empty", RFC 5246 §6.3 — with AEAD "No MAC key is used",
 * RFC 5246 §6.2.3.3), while the CBC rows carry `macKeyLength` (20) bytes each.
 * The IV lengths come from the row: the AEAD implicit-nonce ("fixed IV")
 * lengths — 4 bytes for AES-GCM (RFC 5288 §3) and 12 bytes for
 * ChaCha20-Poly1305 (RFC 7905 §3) — or the CBC record-IV length (16, the AES
 * block size, RFC 5246 §6.2.3.2).
 *
 * The six returned fields are DISJOINT subarrays of one underlying key-block
 * buffer (the single PRF output), not copies: safe to hand directly to the
 * record-protection primitives, but zeroizing one field would need an explicit
 * copy, and each field's `.buffer` exposes the whole key block — keep that in
 * mind before serializing or wiping.
 *
 * @throws Tls12KeyDerivationError if the master secret is not 48 bytes
 *         (RFC 5246 §8.1 fixes the master secret at bytes [0..47]).
 */
export function deriveTls12KeyBlock(
    masterSecret: Uint8Array,
    serverRandom: Uint8Array,
    clientRandom: Uint8Array,
    suite: Tls12CipherSuiteInfo,
    provider: CryptoProvider,
): Tls12KeyBlock {
    if (masterSecret.length !== TLS12_MASTER_SECRET_LENGTH) {
        throw new Tls12KeyDerivationError(
            suite.prfHash,
            `master secret must be ${TLS12_MASTER_SECRET_LENGTH} bytes, got ${masterSecret.length}`,
        );
    }
    // Seed is server_random + client_random (RFC 5246 §6.3) — assembled
    // explicitly so the reversal is visible at the only place it matters.
    const seed = new Uint8Array(serverRandom.length + clientRandom.length);
    seed.set(serverRandom, 0);
    seed.set(clientRandom, serverRandom.length);

    // Per-row slot lengths: the AEAD rows have no MAC key ("No MAC key is
    // used", RFC 5246 §6.2.3.3) and name their implicit-nonce length
    // `fixedIvLength`; the CBC rows carry `macKeyLength` and `ivLength`.
    const macKeyLength = suite.kind === "AEAD" ? AEAD_MAC_KEY_LENGTH : suite.macKeyLength;
    const ivLength = suite.kind === "AEAD" ? suite.fixedIvLength : suite.ivLength;

    // Total = the six partition slots summed; unused (zero-length) slots
    // contribute nothing. The PRF is asked for exactly this many bytes.
    const keyBlockLength = 2 * macKeyLength + 2 * suite.keyLength + 2 * ivLength;
    const keyBlock = tls12Prf(masterSecret, KEY_EXPANSION_LABEL, seed, keyBlockLength, suite.prfHash, provider);

    // Partition offsets in the exact RFC 5246 §6.3 order: the two MAC-key
    // slots come first, then client key, server key, client IV, server IV.
    // Offsets advance by each field's length; the empty AEAD MAC fields
    // advance by zero but still pin client-before-server ordering.
    const serverMacStart = macKeyLength;
    const clientKeyStart = serverMacStart + macKeyLength;
    const serverKeyStart = clientKeyStart + suite.keyLength;
    const clientIvStart = serverKeyStart + suite.keyLength;
    const serverIvStart = clientIvStart + ivLength;
    return {
        clientWriteMacKey: keyBlock.subarray(0, macKeyLength),
        serverWriteMacKey: keyBlock.subarray(serverMacStart, serverMacStart + macKeyLength),
        clientWriteKey: keyBlock.subarray(clientKeyStart, serverKeyStart),
        serverWriteKey: keyBlock.subarray(serverKeyStart, clientIvStart),
        clientWriteIv: keyBlock.subarray(clientIvStart, serverIvStart),
        serverWriteIv: keyBlock.subarray(serverIvStart, keyBlockLength),
    };
}

/**
 * Compute the Finished verify_data (RFC 5246 §7.4.9):
 *
 *   verify_data = PRF(master_secret, finished_label, Hash(handshake_messages))[0..11]
 *
 * `label` is the closed union "client finished" / "server finished" (RFC 5246
 * §7.4.9: client-sent Finished uses the former, server-sent the latter). The
 * handshake hash is supplied by the caller — "the Hash MUST be the Hash used
 * as the basis for the PRF" (RFC 5246 §7.4.9), so it must be `hash` bytes
 * long.
 *
 * @throws Tls12KeyDerivationError if the master secret is not 48 bytes or the
 *         handshake hash length does not match the PRF hash output.
 */
export function tls12FinishedVerifyData(
    masterSecret: Uint8Array,
    label: Tls12FinishedLabel,
    handshakeHash: Uint8Array,
    hash: HashId,
    provider: CryptoProvider,
): Uint8Array {
    if (masterSecret.length !== TLS12_MASTER_SECRET_LENGTH) {
        throw new Tls12KeyDerivationError(
            hash,
            `master secret must be ${TLS12_MASTER_SECRET_LENGTH} bytes, got ${masterSecret.length}`,
        );
    }
    if (handshakeHash.length !== hashLengthFor(hash)) {
        throw new Tls12KeyDerivationError(
            hash,
            `handshake hash length ${handshakeHash.length} does not match PRF hash output ${hashLengthFor(hash)}`,
        );
    }
    return tls12Prf(masterSecret, label, handshakeHash, TLS12_VERIFY_DATA_LENGTH, hash, provider);
}
