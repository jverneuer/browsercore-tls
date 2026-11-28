/**
 * GeneralName / GeneralNames DER parsing (RFC 5280 §4.2.1.6, §4.2.1.10).
 *
 * One strict parser serves both consumers that BoringSSL parses at
 * certificate-parse time (parsed_certificate.cc): the subjectAltName
 * extension (`GeneralNames::Create`) and the nameConstraints subtrees
 * (`ParseGeneralSubtrees` → `ParseGeneralName` with
 * `IP_ADDRESS_AND_NETMASK`). Every structural fault this module THROWS on is
 * one BoringSSL rejects the certificate for at parse time, regardless of the
 * extension's critical flag:
 *
 *   - the value is not a SEQUENCE covering all its bytes, or is an empty
 *     sequence ("GeneralNames is a sequence of 0 elements" /
 *     `kGeneralNamesEmpty`; "The GeneralNames sequence should have at least
 *     1 element");
 *   - a GeneralName tag outside the nine CHOICE arms ("Unknown GeneralName
 *     type" — kUnknownGeneralNameType);
 *   - an rfc822Name / dNSName / uniformResourceIdentifier that is not ASCII
 *     ("rfc822Name is not ASCII" etc.);
 *   - an iPAddress whose octet length is not 4/16 (SAN) or 8/32 with a valid
 *     CIDR netmask (constraints) — "Failed parsing iPAddress";
 *   - a directoryName whose content does not BEGIN with a readable Name
 *     SEQUENCE. Trailing bytes after that SEQUENCE are IGNORED, exactly like
 *     BoringSSL: ParseGeneralName checks `parser.HasMore()` on the outer
 *     parser, which ReadTagAndValue already consumed (general_names.cc
 *     152-157), so junk inside the [4] TLV after the Name never rejects.
 *
 * Only the name forms BoringSSL's name-constraint engine actually uses are
 * retained (rfc822/dNS/directoryName/iPAddress — name_constraints.cc
 * `kSupportedNameTypes`); the remaining CHOICE arms are validated for
 * structure (so a malformed one still rejects the certificate) but not kept.
 */

import { parseOid, readTlv } from "./der.js";
import { TlsHandshakeError } from "../errors.js";

/** DER content-encoding of one GeneralName CHOICE arm (RFC 5280 §4.2.1.6). */
export const GENERAL_NAME_TAGS = {
    otherName: 0xa0,
    rfc822Name: 0x81,
    dNSName: 0x82,
    x400Address: 0xa3,
    directoryName: 0xa4,
    ediPartyName: 0xa5,
    uniformResourceIdentifier: 0x86,
    iPAddress: 0x87,
    registeredID: 0x88,
} as const;

/** Byte sizes of a SAN iPAddress entry (RFC 5280 §4.2.1.6: exactly 4 or 16). */
const IPV4_ADDRESS_SIZE = 4;
const IPV6_ADDRESS_SIZE = 16;

/** True when every byte of `bytes` is ASCII (BoringSSL string_util::IsAscii). */
function isAscii(bytes: Uint8Array): boolean {
    for (const byte of bytes) {
        if (byte > 0x7f) {
            return false;
        }
    }
    return true;
}

function asAsciiText(bytes: Uint8Array, what: string, oid: string): string {
    const textDecoder = new TextDecoder("latin1");
    if (!isAscii(bytes)) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error(`${oid}: ${what} is not ASCII (BoringSSL kDnsNameNotAscii / kRFC822NameNotAscii / kURINotAscii reject the certificate at parse time)`),
        });
    }
    return textDecoder.decode(bytes);
}

/**
 * The parsed GeneralNames value: the four name forms the name-constraint
 * engine and hostname/IP policies consume, plus `presentTags` — the set of
 * CHOICE arms that occurred (BoringSSL `present_name_types`), which decides
 * the critical-unsupported-form rule (`constrained & present & ~supported`).
 */
export interface GeneralNames {
    readonly dnsNames: readonly string[];
    readonly rfc822Names: readonly string[];
    /** iPAddress entries as raw octets (4 bytes IPv4 / 16 bytes IPv6). */
    readonly ipAddresses: readonly Uint8Array[];
    /** directoryName entries as RDNSequence VALUE bytes (outer SEQUENCE tag stripped). */
    readonly directoryNames: readonly Uint8Array[];
    /** UniformResourceIdentifier entries (parsed and validated, not enforced). */
    readonly uris: readonly string[];
    /** The set of GeneralName tag bytes that occurred anywhere in the value. */
    readonly presentTags: ReadonlySet<number>;
}

/**
 * One retained GeneralName arm: the discriminated value kind fixes the value
 * type (strings for the IA5 forms, raw octets for iPAddress, RDNSequence
 * VALUE bytes for directoryName).
 */
export type ParsedGeneralName =
    | { readonly kind: "dns"; readonly value: string }
    | { readonly kind: "rfc822"; readonly value: string }
    | { readonly kind: "uri"; readonly value: string }
    | { readonly kind: "ip"; readonly value: Uint8Array }
    | { readonly kind: "directory"; readonly value: Uint8Array };

/**
 * Parse ONE GeneralName TLV (`tlv` already read at `tag`) inside a GeneralNames
 * or GeneralSubtrees SEQUENCE. Returns the retained form, or undefined for the
 * arms this package keeps only structurally-validated (otherName, x400Address,
 * ediPartyName, registeredID). `ipMode` selects the SAN rule (4/16 bytes) or
 * the name-constraint rule (8/32 bytes = address + CIDR netmask).
 *
 * Throws the typed certificate-phase error on any fault BoringSSL's
 * ParseGeneralName (pki/general_names.cc) rejects the certificate for.
 */
export function parseGeneralName(
    buf: Uint8Array,
    tlv: { tag: number; valueStart: number; end: number },
    ipMode: "address-only" | "address-and-netmask",
    oid: string,
): ParsedGeneralName | undefined {
    const tag = tlv.tag;
    const content = buf.subarray(tlv.valueStart, tlv.end);
    switch (tag) {
        case GENERAL_NAME_TAGS.rfc822Name:
            return { kind: "rfc822", value: asAsciiText(content, "rfc822Name", oid) } as const;
        case GENERAL_NAME_TAGS.dNSName:
            return { kind: "dns", value: asAsciiText(content, "dNSName", oid) } as const;
        case GENERAL_NAME_TAGS.uniformResourceIdentifier:
            return { kind: "uri", value: asAsciiText(content, "uniformResourceIdentifier", oid) } as const;
        case GENERAL_NAME_TAGS.directoryName: {
            // Name is a CHOICE { rdnSequence RDNSequence }, "therefore the
            // SEQUENCE tag is explicit. Remove it, since the name matching
            // functions expect only the value portion" (general_names.cc).
            // BoringSSL then checks `parser.HasMore()` on the OUTER parser —
            // the one ReadTagAndValue already consumed — so it is always
            // false: bytes after the Name SEQUENCE inside the [4] TLV are
            // silently ignored (general_names.cc:152-157; parser.cc
            // ReadTagAndValue = PeekTagAndValue + Advance). Only a missing or
            // non-SEQUENCE Name is the fault.
            const name = readTlv(buf, tlv.valueStart);
            if (name.tag !== 0x30) {
                throw new TlsHandshakeError("certificate", {
                    cause: new Error(`${oid}: directoryName must carry a Name SEQUENCE element`),
                });
            }
            // Keep the RDNSequence VALUE (without the outer SEQUENCE tag) —
            // the same form BoringSSL stores in `directory_names`.
            return { kind: "directory", value: buf.subarray(name.valueStart, name.end) } as const;
        }
        case GENERAL_NAME_TAGS.iPAddress: {
            // RFC 5280 §4.2.1.6: "For IP version 4 … the octet string MUST
            // contain exactly four octets. For IP version 6 … exactly sixteen
            // octets." In name constraints (§4.2.1.10) the value is "eight
            // (8) octets, encoded in the style of RFC 4632 (CIDR) … For IPv6
            // … 32 octets" — the first half the address, the second the
            // netmask, which must be contiguous 1s (IsValidNetmask).
            const expected = ipMode === "address-only"
                ? [IPV4_ADDRESS_SIZE, IPV6_ADDRESS_SIZE]
                : [IPV4_ADDRESS_SIZE * 2, IPV6_ADDRESS_SIZE * 2];
            if (content.length !== expected[0] && content.length !== expected[1]) {
                throw new TlsHandshakeError("certificate", {
                    cause: new Error(
                        `${oid}: iPAddress GeneralName must be ${expected[0]} or ${expected[1]} octets ` +
                            `(got ${content.length}) — BoringSSL kFailedParsingIp rejects the certificate`,
                    ),
                });
            }
            if (ipMode === "address-and-netmask" && !isValidNetmask(content.subarray(content.length / 2))) {
                throw new TlsHandshakeError("certificate", {
                    cause: new Error(
                        `${oid}: iPAddress netmask must be contiguous 1-bits followed by 0-bits ` +
                            "(RFC 4632 CIDR; BoringSSL IsValidNetmask)",
                    ),
                });
            }
            return { kind: "ip", value: content } as const;
        }
        case GENERAL_NAME_TAGS.otherName:
        case GENERAL_NAME_TAGS.x400Address:
        case GENERAL_NAME_TAGS.ediPartyName:
        case GENERAL_NAME_TAGS.registeredID:
            // Structurally validated (an unreadable TLV throws in readTlv
            // before we get here), retained nowhere — these forms are not in
            // BoringSSL's kSupportedNameTypes either.
            return undefined;
        default:
            throw new TlsHandshakeError("certificate", {
                cause: new Error(
                    `${oid}: unknown GeneralName tag 0x${tag.toString(16)} — BoringSSL kUnknownGeneralNameType ` +
                        "rejects the certificate at parse time",
                ),
            });
    }
}

/**
 * Parse the subjectAltName / GeneralNames value (already unwrapped from its
 * extnValue OCTET STRING): SEQUENCE SIZE (1..MAX) OF GeneralName.
 *
 * Mirrors BoringSSL `GeneralNames::Create` (pki/general_names.cc) which
 * ParsedCertificate::Create runs for EVERY subjectAltName, critical or not;
 * a fault throws the typed error and the certificate is rejected.
 */
export function parseGeneralNames(value: Uint8Array, oid: string): GeneralNames {
    const seq = readTlv(value, 0);
    if (seq.tag !== 0x30) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error(`${oid}: expected GeneralNames SEQUENCE, got tag 0x${seq.tag.toString(16)}`),
        });
    }
    // "The GeneralNames sequence should have at least 1 element" — an empty
    // SAN is kGeneralNamesEmpty and rejects the certificate (BoringSSL).
    if (seq.valueStart >= seq.end) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error(`${oid}: GeneralNames is a sequence of 0 elements (kGeneralNamesEmpty)`),
        });
    }
    const dnsNames: string[] = [];
    const rfc822Names: string[] = [];
    const ipAddresses: Uint8Array[] = [];
    const directoryNames: Uint8Array[] = [];
    const uris: string[] = [];
    const presentTags = new Set<number>();
    let o = seq.valueStart;
    while (o < seq.end) {
        const tlv = readTlv(value, o);
        presentTags.add(tlv.tag);
        const parsed = parseGeneralName(value, tlv, "address-only", oid);
        if (parsed !== undefined) {
            switch (parsed.kind) {
                case "dns":
                    dnsNames.push(parsed.value);
                    break;
                case "rfc822":
                    rfc822Names.push(parsed.value);
                    break;
                case "ip":
                    ipAddresses.push(parsed.value);
                    break;
                case "directory":
                    directoryNames.push(parsed.value);
                    break;
                case "uri":
                    uris.push(parsed.value);
                    break;
            }
        }
        o = tlv.end;
    }
    return {
        dnsNames: Object.freeze(dnsNames),
        rfc822Names: Object.freeze(rfc822Names),
        ipAddresses: Object.freeze(ipAddresses),
        directoryNames: Object.freeze(directoryNames),
        uris: Object.freeze(uris),
        presentTags: new Set(presentTags),
    };
}

/**
 * True when `mask` is a valid CIDR netmask (BoringSSL ip_util.h IsValidNetmask):
 * "some number of ones, followed by some number of zeros".
 */
export function isValidNetmask(mask: Uint8Array): boolean {
    let onesDone = false;
    for (const byte of mask) {
        if (onesDone) {
            if (byte !== 0) {
                return false;
            }
            continue;
        }
        // Walk the bits of this byte from the MSB; the first 0 finishes the
        // run of 1s and every following bit (here and in later bytes) must be 0.
        for (let bit = 7; bit >= 0; bit--) {
            const isOne = (byte & (1 << bit)) !== 0;
            if (!isOne) {
                onesDone = true;
            } else if (onesDone) {
                return false;
            }
        }
    }
    return true;
}

/** True when `addr1`/`addr2` are equal under netmask `mask` (IPAddressMatchesWithNetmask). */
export function ipAddressMatchesWithNetmask(addr1: Uint8Array, addr2: Uint8Array, mask: Uint8Array): boolean {
    if (addr1.length !== addr2.length || addr1.length !== mask.length) {
        // "If they're different lengths, they're not in the same family" —
        // an IPv4 range can never contain an IPv6 address and vice versa.
        return false;
    }
    for (let i = 0; i < addr1.length; i++) {
        const a = addr1[i] ?? 0;
        const b = addr2[i] ?? 0;
        const m = mask[i] ?? 0;
        if ((a & m) !== (b & m)) {
            return false;
        }
    }
    return true;
}

/** Dotted-decimal / colon-hex rendering of an iPAddress octet string for diagnostics. */
export function formatIpAddress(bytes: Uint8Array): string {
    if (bytes.length === 4) {
        return Array.from(bytes, (b) => b.toString(10)).join(".");
    }
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join(":");
}

/**
 * OID of the pkcs-9 emailAddress attribute (RFC 2985 §5.3.1) — the subject
 * attribute the rfc822Name constraint applies to when the certificate has no
 * subjectAltName (BoringSSL verify_name_match.cc FindEmailAddressesInName,
 * `kTypeEmailAddressOid`).
 */
export const EMAIL_ADDRESS_ATTRIBUTE_OID = "1.2.840.113549.1.9.1";

/**
 * True when `oid` (dotted) equals `bytes` (a DER-encoded OBJECT IDENTIFIER
 * value, without tag/length). Used to match name attribute types (OIDs) that
 * were parsed with parseOid against raw OIDs read from constraint DNs.
 */
export function dottedOidEqualsDer(oid: string, bytes: Uint8Array): boolean {
    // Re-encode the dotted OID the DER way and compare bytes — the arcs are
    // canonical so two encodings of the same OID are byte-equal.
    const arcs = oid.split(".").map(Number);
    const out: number[] = [];
    for (const [index, arc] of arcs.entries()) {
        if (index === 0) {
            out.push(arc * 40 + (arcs[1] ?? 0));
            continue;
        }
        if (index === 1) {
            continue;
        }
        const enc: number[] = [];
        let v = arc;
        do {
            enc.unshift((v & 0x7f) | (enc.length > 0 ? 0x80 : 0));
            v = Math.floor(v / 128);
        } while (v > 0);
        out.push(...enc);
    }
    if (out.length !== bytes.length) {
        return false;
    }
    return out.every((byte, i) => byte === (bytes[i] ?? -1));
}

/** Read one attribute value as text (AttributeValue ANY → string, like ValueAsString). */
export function attributeValueAsText(buf: Uint8Array, tlv: { valueStart: number; end: number; tag: number }): string | undefined {
    const content = buf.subarray(tlv.valueStart, tlv.end);
    const textDecoder = new TextDecoder("latin1");
    switch (tlv.tag) {
        case 0x0c: // UTF8String
        case 0x13: // PrintableString
        case 0x16: // IA5String
        case 0x1b: // GeneralString (treated as bytes → latin1, like ValueAsString's best effort)
        case 0x1e: { // BMPString (UCS-2 big-endian)
            if (tlv.tag === 0x1e) {
                // BMPString: UTF-16BE → UTF-8.
                return new TextDecoder("utf-16be").decode(content);
            }
            return textDecoder.decode(content);
        }
        default:
            return undefined;
    }
}

/**
 * Render an RDNSequence VALUE (bytes WITHOUT the outer SEQUENCE tag) as a
 * readable "OID=value, OID=value" string for diagnostics — the display form
 * parseName produces for full Name TLVs, kept byte-shape-independent.
 */
export function formatRdnSequence(value: Uint8Array): string {
    const parts: string[] = [];
    let o = 0;
    while (o < value.length) {
        try {
            const set = readTlv(value, o);
            if (set.tag !== 0x31) {
                break;
            }
            let p = set.valueStart;
            const rdnParts: string[] = [];
            while (p < set.end) {
                const atv = readTlv(value, p);
                if (atv.tag !== 0x30) {
                    break;
                }
                const oidTlv = readTlv(value, atv.valueStart);
                const oid = parseOid(value, oidTlv.valueStart, oidTlv.end);
                const valueTlv = readTlv(value, oidTlv.end);
                const text = attributeValueAsText(value, valueTlv);
                rdnParts.push(`${oid}=${text ?? `<tag 0x${valueTlv.tag.toString(16)}>`}`);
                p = atv.end;
            }
            parts.push(rdnParts.join("+"));
            o = set.end;
        } catch {
            // Diagnostics only: an undecodable tail renders as opaque bytes.
            parts.push(`<${value.length - o} unreadable byte(s)>`);
            break;
        }
    }
    return parts.join(", ");
}
