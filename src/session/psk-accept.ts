/**
 * ServerHello `pre_shared_key` acceptance rules (RFC 8446 §2.2, §4.2.11).
 *
 * The rules and their alerts mirror BoringSSL's client (pinned revision
 * 0a0009998fa180695f3e2071805dc03c9a5f3124) rule-for-rule, in the same order
 * BoringSSL applies them:
 *
 *   1. Solicitation — the extension may appear only in response to a PSK
 *      offer on our ClientHello (bssl:tls13_client.cc:424-431 builds the
 *      extension slot with `pre_shared_key_allowed`; bssl:handshake.cc:196-214
 *      `ssl_parse_extensions` rejects an unsolicited slot with
 *      SSL_R_UNEXPECTED_EXTENSION → SSL_AD_UNSUPPORTED_EXTENSION).
 *   2. Duplicates — bssl:handshake.cc:216-221 (SSL_R_DUPLICATE_EXTENSION →
 *      SSL_AD_ILLEGAL_PARAMETER).
 *   3. Position — the extension must be the LAST extension of the ServerHello.
 *      This mirrors BoringSSL's own must-be-last enforcement, which it applies
 *      in the ClientHello direction (bssl:extensions.cc:1965-1972,
 *      SSL_R_PRE_SHARED_KEY_MUST_BE_LAST → SSL_AD_ILLEGAL_PARAMETER); the
 *      symmetric ServerHello check keeps both directions strict.
 *   4. Identity — the selected index must be 0: we advertise exactly ONE PSK
 *      identity ("We only advertise one PSK identity, so the only legal index
 *      is zero", bssl:extensions.cc:1950-1956 → SSL_R_PSK_IDENTITY_NOT_FOUND
 *      → SSL_AD_UNKNOWN_PSK_IDENTITY).
 *   5. Forward secrecy — a PSK selection without a key_share is illegal: we
 *      offer psk_dhe_ke only, and BoringSSL "require[s] per-connection
 *      forward secrecy and do[es] not support psk_ke"
 *      (bssl:tls13_client.cc:466-472, SSL_R_MISSING_KEY_SHARE →
 *      SSL_AD_MISSING_EXTENSION).
 *   6. PRF hash — the ticket's cipher PRF hash must equal the selected
 *      cipher's (bssl:tls13_client.cc:499-505,
 *      SSL_R_OLD_SESSION_PRF_HASH_MISMATCH → SSL_AD_ILLEGAL_PARAMETER; the
 *      ticket-version guard at :492-498 is structural here — our client only
 *      negotiates TLS 1.3, and parseServerHello already validated the version).
 *
 * The extension's ABSENCE means the server declined the offer — a full
 * handshake proceeds and this function reports `resumed: false` without
 * touching any rule (bssl:tls13_client.cc:477-483: "Full handshake:
 * key_share present && !pre_shared_key present"; the offered session is
 * discarded at :522). A malformed body (anything but exactly one uint16) is
 * rejected at parse time — `parseServerHello` throws
 * {@link TlsPskSelectionError} with reason "malformed" and the decode_error
 * alert (bssl:extensions.cc:1943-1948).
 *
 * Pure over its inputs — no I/O, no runtime imports (code-standards §21).
 */

import type { CipherSuite, HashId } from "@browsercore/contracts";
import { AlertDescription, TlsPskSelectionError } from "../errors.js";
import { ExtensionType, findExtension, parseExtensions } from "../extensions/extensions.js";
import { cipherSuiteToHash } from "../crypto/keySchedule.js";
import type { ServerHello } from "../handshake/handshake.js";

/** Inputs of {@link acceptServerHelloPsk}: the parsed ServerHello plus what we offered. */
export interface PskAcceptanceInput {
    /** The parsed ServerHello carrying (or lacking) the pre_shared_key extension. */
    readonly serverHello: ServerHello;
    /** True when OUR ClientHello offered a PSK identity (solicitation gate). */
    readonly pskOffered: boolean;
    /** The offered ticket's cipher suite; undefined when nothing was offered. */
    readonly ticketCipherSuite: CipherSuite | undefined;
}

/** Outcome of the acceptance rules: the server accepted the offer or declined it. */
export type PskAcceptance = { readonly resumed: true } | { readonly resumed: false };

/**
 * Apply the ServerHello PSK acceptance rules. Returns `{ resumed: true }` when
 * the server selected our identity (drive the PSK key schedule and the resumed
 * flight), `{ resumed: false }` when it declined (drive the full handshake
 * unchanged). Throws {@link TlsPskSelectionError} — carrying the BoringSSL
 * alert for the matched rule — on any violation.
 */
export function acceptServerHelloPsk(input: PskAcceptanceInput): PskAcceptance {
    const { serverHello, pskOffered, ticketCipherSuite } = input;
    if (serverHello.selectedIdentity === undefined) {
        // The server ignored the offer: a full handshake, session discarded
        // (bssl:tls13_client.cc:477-483, :522).
        return { resumed: false };
    }

    // 1. Solicitation: only a response to our own offer can be legal.
    if (!pskOffered) {
        throw new TlsPskSelectionError(
            "unsolicited",
            "server sent pre_shared_key in the ServerHello without a PSK offer on the ClientHello",
            AlertDescription.UNSUPPORTED_EXTENSION,
        );
    }

    const extensions = parseExtensions(serverHello.extensions);
    const pskEntries = extensions.filter((ext) => ext.type === ExtensionType.PRE_SHARED_KEY);

    // 2. Duplicates are forbidden.
    if (pskEntries.length > 1) {
        throw new TlsPskSelectionError(
            "duplicate",
            `server sent ${pskEntries.length} pre_shared_key extensions in the ServerHello`,
            AlertDescription.ILLEGAL_PARAMETER,
        );
    }

    // 3. Position: the selection must be the final extension.
    const last = extensions.at(-1);
    if (last === undefined || last.type !== ExtensionType.PRE_SHARED_KEY) {
        throw new TlsPskSelectionError(
            "not-last",
            "server's pre_shared_key extension is not the last ServerHello extension",
            AlertDescription.ILLEGAL_PARAMETER,
        );
    }

    // 4. Identity: we advertise exactly one identity, so only index 0 is legal.
    if (serverHello.selectedIdentity !== 0) {
        throw new TlsPskSelectionError(
            "unknown-identity",
            `server selected PSK identity ${serverHello.selectedIdentity}, but only identity 0 was offered`,
            AlertDescription.UNKNOWN_PSK_IDENTITY,
        );
    }

    // 5. Forward secrecy: psk_dhe_ke requires the key_share alongside the PSK.
    if (findExtension(extensions, ExtensionType.KEY_SHARE) === undefined) {
        throw new TlsPskSelectionError(
            "missing-key-share",
            "server accepted the PSK without a key_share extension — psk_dhe_ke requires (EC)DHE key agreement",
            AlertDescription.MISSING_EXTENSION,
        );
    }

    // 6. The ticket's PRF hash must equal the selected cipher's (exact-suite
    //    equality is NOT required — BoringSSL compares algorithm_prf).
    const ticketHash: HashId | undefined =
        ticketCipherSuite === undefined ? undefined : cipherSuiteToHash(ticketCipherSuite);
    if (ticketHash === undefined || ticketHash !== cipherSuiteToHash(serverHello.cipherSuite)) {
        throw new TlsPskSelectionError(
            "prf-hash-mismatch",
            `ticket PRF hash (${ticketHash ?? "none"}) does not match the selected cipher's ` +
                `(${cipherSuiteToHash(serverHello.cipherSuite)})`,
            AlertDescription.ILLEGAL_PARAMETER,
        );
    }

    return { resumed: true };
}
