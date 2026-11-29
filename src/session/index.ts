/**
 * Session-resumption surface (RFC 8446 §2.2, §4.2.11) — module barrel.
 *
 * The handshake driver consumes the offer/acceptance flow through this one
 * path: `mayOfferTicket` + `buildPskIdentity` + `buildOfferedClientHello` put
 * the single identity and its binder on the wire; `acceptServerHelloPsk`
 * decides what the ServerHello's `pre_shared_key` means. The individual
 * submodules stay importable for direct users (tests, `buildClientHello`
 * callers); this barrel deliberately holds no logic of its own.
 */

export {
    acceptServerHelloPsk,
    type PskAcceptance,
    type PskAcceptanceInput,
} from "./psk-accept.js";
export {
    buildOfferedClientHello,
    buildPskIdentity,
    mayOfferTicket,
    obfuscatedTicketAge,
} from "./psk-offer.js";
export { buildPskExtensionBody, patchPskBinder } from "./psk-extension.js";
export { binderWireTailLength, computePskBinder, truncateClientHelloForBinder } from "./binder.js";
