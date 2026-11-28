/**
 * PSK binder computation for TLS 1.3 session resumption (RFC 8446 §4.2.11.2).
 *
 * When the ClientHello carries a `pre_shared_key` extension, its last field is
 * a binder: an HMAC over the handshake transcript, keyed by a binder key
 * derived from the offered PSK. The server recomputes it over the bytes it
 * received; a mismatch aborts the handshake with `decrypt_error`, so both the
 * key derivation and the hashed byte range must be exact.
 *
 * Wire mechanics (mirroring BoringSSL, pinned 0a0009998fa180695f3e2071805dc0
 * 3c9a5f3124):
 *
 * - The ClientHello is serialized with a ZERO placeholder binder of
 *   `Hash.length` bytes (bssl:extensions.cc `ext_pre_shared_key_add_clienthello`
 *   — "Fill in a placeholder zero binder of the appropriate length. It will be
 *   computed and filled in later after length prefixes are computed").
 * - Once the full message exists, the binder is computed over the TRUNCATED
 *   ClientHello — the complete length-prefixed handshake message with the
 *   trailing `binders<16>` vector removed, i.e. minus `2 + 1 + Hash.length`
 *   bytes (the u16 binders-list length, the u8 binder length, the binder;
 *   bssl:tls13_enc.cc `tls13_write_psk_binder`, `binders_len = 3 + hash_len`)
 *   — and concatenated with every previous handshake message in the transcript
 *   (bssl:tls13_enc.cc `tls13_psk_binder`: `Hash(transcript || truncated)`).
 *   Post-HelloRetryRequest the transcript already holds the message_hash-
 *   rewritten CH_1 + HRR, which {@link computePskBinder} receives as
 *   `transcriptMessages` — the caller (handshake driver) performs the rewrite.
 * - Key schedule (bssl:tls13_enc.cc `tls13_psk_binder`; RFC 8446 §7.1):
 *   `binder_key = Derive-Secret(HKDF-Extract(0, psk), "res binder", "")` and
 *   the HMAC key is `HKDF-Expand-Label(binder_key, "finished", "", Hash.length)`
 *   (bssl:tls13_enc.cc `tls13_verify_data` — label "finished", empty context).
 *
 * Pure computation over the injected {@link CryptoProvider} — no I/O, no
 * runtime imports (code-standards §21).
 */

import type { CryptoProvider, HashId } from "@browsercore/contracts";
import { TlsPskError } from "../errors.js";
import { hkdfExpandLabel, hashLengthFor } from "../crypto/keySchedule.js";
import { transcriptHash } from "../connection/key-exchange.js";

/** RFC 8446 §7.1 binder-key label — "res binder", distinct from "ext binder" (0-RTT). */
const RES_BINDER_LABEL = "res binder";
/** RFC 8446 §7.1 Finished label — the binder is an HMAC under this derived key. */
const FINISHED_LABEL = "finished";

/**
 * Length of the wire tail that {@link truncateClientHelloForBinder} removes:
 * the u16 `binders` vector length + the u8 binder length + the binder itself
 * (`binders_len = 3 + hash_len`, bssl:tls13_enc.cc `tls13_write_psk_binder`).
 */
export function binderWireTailLength(hash: HashId): number {
    return 3 + hashLengthFor(hash);
}

/**
 * Truncate a serialized ClientHello for binder computation: the full
 * length-prefixed handshake message with the trailing `binders` vector
 * removed (RFC 8446 §4.2.11.2). The result therefore ends just before the
 * placeholder binders, keeping the handshake header, extension header, and
 * both length prefixes of the `pre_shared_key` extension.
 *
 * The input must be the FULL message returned by `buildClientHello` (with the
 * placeholder binder in place) — not the extension body.
 */
export function truncateClientHelloForBinder(clientHello: Uint8Array, hash: HashId): Uint8Array {
    const tail = binderWireTailLength(hash);
    if (clientHello.length < tail) {
        throw new TlsPskError(`ClientHello (${clientHello.length}B) shorter than the binder tail (${tail}B)`);
    }
    return clientHello.subarray(0, clientHello.length - tail);
}

/**
 * Compute the single PSK binder for the identity the client offers.
 *
 *   early_secret = HKDF-Extract(salt=0, IKM=psk)
 *   binder_key   = HKDF-Expand-Label(early_secret, "res binder", Hash(""), Hash.length)
 *   finished_key = HKDF-Expand-Label(binder_key, "finished", "", Hash.length)
 *   binder       = HMAC(finished_key, Hash(transcriptMessages || truncatedClientHello))
 *
 * @param psk                   The ticket's resumption PSK (never crosses the wire).
 * @param hash                  The hash of the TICKET's cipher suite — the binder
 *                              length and transcript hash follow it, not the offered
 *                              list (post-HRR the offered list may differ until the
 *                              re-offer guard drops the PSK).
 * @param provider              Injected crypto backend (HMAC + hashes).
 * @param transcriptMessages    Every handshake message that precedes the ClientHello
 *                              on the wire (empty for the first ClientHello; the
 *                              message_hash-rewritten CH_1 + HRR for the second).
 * @param truncatedClientHello  The ClientHello message up to (not including) the
 *                              `binders` vector — see {@link truncateClientHelloForBinder}.
 * @returns The binder, exactly `hashLengthFor(hash)` bytes, ready to patch over
 *          the placeholder (see `patchPskBinder`).
 */
export function computePskBinder(
    psk: Uint8Array,
    hash: HashId,
    provider: CryptoProvider,
    transcriptMessages: readonly Uint8Array[],
    truncatedClientHello: Uint8Array,
): Uint8Array {
    const hashLen = hashLengthFor(hash);
    const zeros = new Uint8Array(hashLen);

    // early_secret = HKDF-Extract(salt=0, IKM=psk) — the PSK is the IKM, not
    // the salt (RFC 8446 §7.1; bssl:tls13_enc.cc HKDF_extract(..., secret,
    // nullptr, 0) passes the session secret as IKM).
    const earlySecret = provider.hmac(hash, zeros, psk);

    // binder_key = Derive-Secret(early_secret, "res binder", "") — the context
    // is Hash("") like every Derive-Secret with an empty context (Bug 6 rule:
    // the hash of empty, never empty bytes).
    const emptyHash = hash === "SHA-384" ? provider.sha384(new Uint8Array(0)) : provider.sha256(new Uint8Array(0));
    const binderKey = hkdfExpandLabel(earlySecret, RES_BINDER_LABEL, emptyHash, hashLen, hash, provider);

    // finished_key = HKDF-Expand-Label(binder_key, "finished", "", Hash.length).
    const finishedKey = hkdfExpandLabel(binderKey, FINISHED_LABEL, new Uint8Array(0), hashLen, hash, provider);

    // binder = HMAC(finished_key, Hash(all previous messages || truncated CH)).
    const context = transcriptHash([...transcriptMessages, truncatedClientHello], hash, provider);
    return provider.hmac(hash, finishedKey, context);
}
