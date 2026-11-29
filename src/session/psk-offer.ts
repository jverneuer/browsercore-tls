/**
 * Resumption-offer policy — whether a stored ticket may be offered in the
 * ClientHello, its wire-ready {@link PskIdentity} conversion, and the offered
 * ClientHello assembly (identity + binder + patch).
 *
 * The offer is gated on the cipher-suite membership rule only: a ticket is
 * offered while its issuing suite is among the suites the ClientHello offers.
 * A ticket whose suite is not offered can never be selected, so offering it
 * wastes an identity and a binder (BoringSSL keeps the offer decision on the
 * session alone — bssl:extensions.cc `should_offer_psk` — and matches the
 * cipher exactly at ServerHello time, bssl:ssl_session.cc:494-499; the
 * membership gate is the client-side analogue that avoids spending a
 * single-use ticket on a suite the server cannot pick).
 *
 * Expiry (with its one-second back-date wiggle) is a reuse-policy decision
 * that needs the injectable clock; this module holds no clock — the caller
 * passes `nowMs` — so expiry is the caller's gate, checked before
 * `buildPskIdentity` runs. The HRR PRF-hash re-offer guard lives in the
 * handshake driver (bssl:extensions.cc:1883-1889); neither check is here.
 *
 * Pure functions over their inputs; no runtime imports (code-standards §21).
 */

import type { CryptoProvider, TlsResumptionTicket } from "@browsercore/contracts";
import type { CipherSuite, ClientHelloConfig, KeyPair, PskIdentity } from "../types.js";
import { cipherSuiteToHash } from "../crypto/keySchedule.js";
import { buildClientHello } from "../handshake/client-hello.js";
import { computePskBinder, truncateClientHelloForBinder } from "./binder.js";
import { patchPskBinder } from "./psk-extension.js";

/**
 * Decide whether the ticket may be offered in this ClientHello: its cipher
 * suite must be among the offered suites (exact match — the server can only
 * resume under the ticket's own suite, so a ticket outside the offered list
 * is dead weight on the wire).
 */
export function mayOfferTicket(
    ticket: TlsResumptionTicket,
    offeredCipherSuites: readonly CipherSuite[],
): boolean {
    return offeredCipherSuites.includes(ticket.cipherSuite);
}

/**
 * Obfuscated ticket age for the PSK identity (RFC 8446 §4.2.11):
 *
 *   obfuscated_ticket_age = (nowMs − receivedAt + ticketAgeAdd) mod 2^32
 *
 * The addition wraps like BoringSSL's uint32 arithmetic
 * (bssl:extensions.cc: `ticket_age + ssl->session->ticket_age_add`); the
 * `>>> 0` normalizes the bitwise result back to an unsigned u32.
 */
export function obfuscatedTicketAge(receivedAtMs: number, nowMs: number, ticketAgeAdd: number): number {
    return (nowMs - receivedAtMs + ticketAgeAdd) >>> 0;
}

/**
 * Convert a stored ticket into the wire-ready {@link PskIdentity} for
 * `buildClientHello`: the verbatim ticket bytes, the obfuscated age computed
 * from the caller's clock reading, and the TICKET suite's hash (which sizes
 * the binder placeholder and drives the binder computation).
 *
 * Passes the age through verbatim — mutation trap: adding to it here would
 * break every fixed-age vector (the addend already carries the server's
 * obfuscation).
 */
export function buildPskIdentity(ticket: TlsResumptionTicket, nowMs: number): PskIdentity {
    return {
        ticket: ticket.ticket,
        obfuscatedTicketAge: obfuscatedTicketAge(ticket.receivedAt, nowMs, ticket.ticketAgeAdd),
        psk: ticket.psk,
        hash: cipherSuiteToHash(ticket.cipherSuite),
    };
}

/**
 * Assemble an OFFERING ClientHello handshake message: serialize with the
 * zero-placeholder binder, compute the binder over `transcriptMessages` + the
 * truncated message, and return the PATCHED message whose transcript copy
 * carries the real binder. The truncated message is hashed with the TICKET
 * suite's hash (bssl:extensions.cc sizes the binder with
 * `ssl_session_get_digest`), while `transcriptMessages` are the raw prior
 * handshake messages (empty for the first ClientHello; message_hash(CH1) +
 * HRR for the post-HRR one).
 */
export function buildOfferedClientHello(
    provider: CryptoProvider,
    profile: ClientHelloConfig,
    keyPairs: readonly KeyPair[],
    random: () => number,
    identity: PskIdentity,
    psk: Uint8Array,
    cookie: Uint8Array | undefined,
    transcriptMessages: readonly Uint8Array[],
): Uint8Array {
    const clientHello = buildClientHello(profile, keyPairs, random, provider, cookie, identity);
    const truncated = truncateClientHelloForBinder(clientHello, identity.hash);
    const binder = computePskBinder(psk, identity.hash, provider, transcriptMessages, truncated);
    return patchPskBinder(clientHello, binder);
}
