/**
 * `pre_shared_key` extension encoding (RFC 8446 §4.2.11) — the wire body for
 * the ClientHello's resumption offer and the placeholder patch.
 *
 * Byte layout (RFC 8446 §4.2.11; BoringSSL pinned revision
 * 0a0009998fa180695f3e2071805dc03c9a5f3124, ssl/extensions.cc
 * `ext_pre_shared_key_add_clienthello`):
 *
 *     struct {
 *         opaque identity<1..2^16-1>;      // ticket<16..2^16-1> || obfuscated_ticket_age<4>
 *         opaque binder<0..255>;
 *     } PskIdentity;
 *
 *     struct {
 *         PskIdentity identities<16..2^16-1>;   // exactly ONE entry
 *         opaque binders<32..2^16-1>;           // exactly ONE binder
 *         select (PskKeyExchangeMode) ...
 *     } OfferedPsks;
 *
 * Exactly one identity and one binder are emitted (BoringSSL "We only
 * advertise one PSK identity"; the ServerHello parser rejects any
 * `selected_identity != 0`). The binder starts as a zero-filled placeholder of
 * `Hash.length` bytes — the hash of the TICKET's cipher suite — and is
 * overwritten by `patchPskBinder` once the full message (and with it the final
 * length prefixes) exists, the same build-then-patch order BoringSSL uses
 * (ssl/handshake_client.cc `ssl_add_client_hello`: "Now that the length
 * prefixes have been computed, fill in the placeholder PSK binder").
 *
 * Pure byte layout — no crypto here (the binder itself is computed in
 * `./binder.js`); no I/O, no runtime imports (code-standards §21).
 */

import { TlsPskError } from "../errors.js";
import { hashLengthFor } from "../crypto/keySchedule.js";
import type { PskIdentity } from "../types.js";

export type { PskIdentity } from "../types.js";

/**
 * Build the `pre_shared_key` extension BODY (without the 4-byte type+length
 * wrapper): one identity `{ ticket<16>, obfuscated_ticket_age=u32 }` followed
 * by one zero-placeholder binder `{ u8 len=hashLen, hashLen zero bytes }`.
 */
export function buildPskExtensionBody(psk: PskIdentity): Uint8Array {
    // ticket<1..2^16-1> — an empty ticket is not a legal identity.
    if (psk.ticket.length === 0) {
        throw new TlsPskError(`PSK ticket length ${psk.ticket.length} outside 1..65535`);
    }
    const binderLen = hashLengthFor(psk.hash);
    // The extension BODY is 11 + ticket.length + binderLen bytes under a u16
    // length prefix, so the real ticket bound is 0xffff - 11 - binderLen
    // (65492 for SHA-256, 65476 for SHA-384) — not the ticket range itself
    // (RFC 8446 §4.6.1 permits tickets up to 2^16-1 bytes). A longer ticket
    // would overflow the prefix and go on the wire as a corrupt
    // pre_shared_key, so fail loudly instead.
    if (psk.ticket.length > 0xffff - 11 - binderLen) {
        throw new TlsPskError(
            `PSK ticket length ${psk.ticket.length} exceeds the u16 pre_shared_key body (max ${0xffff - 11 - binderLen} for ${psk.hash})`,
        );
    }
    const identityLen = 2 + psk.ticket.length + 4; // ticket<16> header + ticket + u32 age
    const bindersLen = 1 + binderLen; // binder<8..255> header + zero placeholder
    const bodyLen = 2 + identityLen + 2 + bindersLen; // identities<16> + binders<16>

    const body = new Uint8Array(bodyLen);
    let o = 0;
    // identities<16..2^16-1>
    body[o++] = (identityLen >> 8) & 0xff;
    body[o++] = identityLen & 0xff;
    // identity: ticket<1..2^16-1>
    body[o++] = (psk.ticket.length >> 8) & 0xff;
    body[o++] = psk.ticket.length & 0xff;
    body.set(psk.ticket, o);
    o += psk.ticket.length;
    // identity: obfuscated_ticket_age u32 (already wrapped mod 2^32 upstream)
    body[o++] = (psk.obfuscatedTicketAge >>> 24) & 0xff;
    body[o++] = (psk.obfuscatedTicketAge >>> 16) & 0xff;
    body[o++] = (psk.obfuscatedTicketAge >>> 8) & 0xff;
    body[o++] = psk.obfuscatedTicketAge & 0xff;
    // binders<16..2^16-1>
    body[o++] = (bindersLen >> 8) & 0xff;
    body[o++] = bindersLen & 0xff;
    // binder<0..255>: u8 length + zero placeholder, patched post-serialization.
    body[o++] = binderLen & 0xff;
    // The remaining binderLen bytes are already 0 — the placeholder.
    return body;
}

/**
 * Overwrite the zero placeholder with the computed binder: returns a copy of
 * `clientHello` whose LAST `binder.length` bytes are the binder (BoringSSL
 * patches `msg.last(hash_len)` in place after serialization —
 * bssl:tls13_enc.cc `tls13_write_psk_binder`; the copy keeps this module
 * side-effect-free). The binder MUST be `hashLengthFor(psk.hash)` bytes — the
 * length the builder reserved.
 */
export function patchPskBinder(clientHello: Uint8Array, binder: Uint8Array): Uint8Array {
    if (binder.length > clientHello.length) {
        throw new TlsPskError(`binder (${binder.length}B) exceeds ClientHello (${clientHello.length}B)`);
    }
    const patched = new Uint8Array(clientHello);
    patched.set(binder, clientHello.length - binder.length);
    return patched;
}
