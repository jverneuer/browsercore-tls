/**
 * DirectoryName matching and subject emailAddress extraction (RFC 5280 §7.1,
 * BoringSSL pki/verify_name_match.cc).
 *
 * BoringSSL enforces directoryName name constraints with
 * `VerifyNameInSubtree(name, subtree)` — name_constraints.cc
 * `IsPermittedDirectoryName` — so the matching algorithm here must be its
 * faithful twin or this verifier would differ from Chrome on constrained
 * issuer DNs. Both operands are RDNSequence VALUE bytes (the outer Name
 * SEQUENCE tag stripped — the exact form BoringSSL stores for constraints in
 * general_names.cc and passes as `cert.normalized_subject()`).
 *
 * BoringSSL compares the NORMALIZED re-encoded subjects byte-for-byte
 * (`normalized_subject() == normalized_issuer()`); this module instead runs
 * `VerifyNameMatchInternal`'s per-attribute comparison directly, which is
 * observably equivalent: a normalizable attribute value is trimmed,
 * space-collapsed and case-folded on both sides (NormalizeDirectoryString),
 * non-normalizable types compare binary when their tags are equal and never
 * match across different tags (VerifyValueMatch), and the re-encoded SET OF
 * ordering that CBB_flush_asn1_set_of applies corresponds to the
 * unordered-within-RDN matching of VerifyRdnMatch.
 */

import { parseOid, readTlv } from "./der.js";
import { EMAIL_ADDRESS_ATTRIBUTE_OID, attributeValueAsText, dottedOidEqualsDer } from "./general-names.js";

/**
 * Normalize one directoryString attribute value the way
 * NormalizeDirectoryString(NO_ENFORCEMENT) does: ignore leading spaces,
 * compress internal whitespace runs to one space, drop trailing spaces, fold
 * A-Z to a-z ("it only folds ' '. Rather than case folding using
 * locale-aware handling, it only folds A-Z to a-z").
 */
function normalizeDirectoryString(text: string): string {
    let out = "";
    let pendingSpace = false;
    for (const ch of text) {
        if (ch === " ") {
            // A space survives only when a non-space character follows it.
            pendingSpace = true;
            continue;
        }
        if (pendingSpace && out.length > 0) {
            out += " ";
        }
        pendingSpace = false;
        out += ch >= "A" && ch <= "Z" ? ch.toLowerCase() : ch;
    }
    return out;
}

/** The ASN.1 string types IsNormalizableDirectoryString accepts (verify_name_match.cc 166-184). */
function isNormalizableDirectoryString(tag: number): boolean {
    // PrintableString, UTF8String, IA5String, UniversalString, BMPString.
    // "TeletexString isn't normalized … simply treat it with a binary
    // comparison, as permitted by RFC 3280/5280."
    return tag === 0x13 || tag === 0x0c || tag === 0x16 || tag === 0x18 || tag === 0x1e;
}

/**
 * Convert one AttributeValue TLV into the text NormalizeValue works on.
 * UniversalString is UTF-32BE; BMPString is UTF-16BE (the two encodings
 * ValueAsStringUnsafe decodes besides UTF8/Printable/IA5).
 */
function attributeText(buf: Uint8Array, tlv: { valueStart: number; end: number; tag: number }): string {
    const content = buf.subarray(tlv.valueStart, tlv.end);
    switch (tlv.tag) {
        case 0x13: // PrintableString
        case 0x16: // IA5String
        case 0x0c: // UTF8String
            return new TextDecoder("latin1").decode(content);
        case 0x1e: // BMPString — UTF-16BE
            return new TextDecoder("utf-16be").decode(content);
        case 0x18: { // UniversalString — UTF-32BE
            const chars: number[] = [];
            for (let i = 0; i + 3 < content.length; i += 4) {
                chars.push(
                    ((content[i] ?? 0) << 24) | ((content[i + 1] ?? 0) << 16) | ((content[i + 2] ?? 0) << 8) | (content[i + 3] ?? 0),
                );
            }
            return String.fromCodePoint(...chars);
        }
        default:
            return new TextDecoder("latin1").decode(content);
    }
}

/**
 * VerifyValueMatch (verify_name_match.cc 187-205): two attribute values match
 * when both are normalizable directoryStrings and their normalized texts are
 * equal, or when the tags are equal and the raw bytes are (non-normalizable
 * types: binary comparison; different types: "may be assumed to be unequal").
 */
function attributeValuesMatch(a: { tag: number; text: string; bytes: Uint8Array }, b: { tag: number; text: string; bytes: Uint8Array }): boolean {
    if (isNormalizableDirectoryString(a.tag) && isNormalizableDirectoryString(b.tag)) {
        return normalizeDirectoryString(a.text) === normalizeDirectoryString(b.text);
    }
    if (a.tag !== b.tag) {
        return false;
    }
    if (a.bytes.length !== b.bytes.length) {
        return false;
    }
    return a.bytes.every((byte, i) => byte === (b.bytes[i] ?? -1));
}

interface ParsedRdn {
    /** One AttributeTypeAndValue: dotted OID + value text/bytes. */
    readonly attributes: readonly { readonly oid: string; readonly oidBytes: Uint8Array; readonly tag: number; readonly text: string; readonly bytes: Uint8Array }[];
}

/** Parse one RDNSequence VALUE (no outer tag) into its ordered RDNs. Returns undefined on malformed input. */
function parseRdnSequence(value: Uint8Array): ParsedRdn[] | undefined {
    const rdns: ParsedRdn[] = [];
    let o = 0;
    while (o < value.length) {
        try {
            const set = readTlv(value, o);
            if (set.tag !== 0x31) {
                return undefined;
            }
            const attributes: { readonly oid: string; readonly oidBytes: Uint8Array; readonly tag: number; readonly text: string; readonly bytes: Uint8Array }[] = [];
            let p = set.valueStart;
            while (p < set.end) {
                const atv = readTlv(value, p);
                if (atv.tag !== 0x30) {
                    return undefined;
                }
                const oidTlv = readTlv(value, atv.valueStart);
                if (oidTlv.tag !== 0x06) {
                    return undefined;
                }
                const oidBytes = value.subarray(oidTlv.valueStart, oidTlv.end);
                const oid = parseOid(value, oidTlv.valueStart, oidTlv.end);
                const valueTlv = readTlv(value, oidTlv.end);
                attributes.push({
                    oid,
                    oidBytes,
                    tag: valueTlv.tag,
                    text: attributeText(value, valueTlv),
                    bytes: value.subarray(valueTlv.valueStart, valueTlv.end),
                });
                p = atv.end;
            }
            // SET OF must hold at least one member (RFC 5280 §4.1.2.4).
            if (attributes.length === 0) {
                return undefined;
            }
            rdns.push({ attributes });
            o = set.end;
        } catch {
            // Any DER fault (truncated TLV, bad OID) — the name matches
            // nothing, BoringSSL's outcome on unparsable input.
            return undefined;
        }
    }
    return rdns;
}

/**
 * One RDN of `a` matches an RDN of `b` (VerifyRdnMatch): same number of
 * AttributeTypeAndValues, and every attribute of `a` has a distinct matching
 * attribute of `b` (unordered within the SET; matched members are removed so
 * duplicates cannot double-match).
 */
function rdnsMatch(a: ParsedRdn, b: ParsedRdn): boolean {
    if (a.attributes.length !== b.attributes.length) {
        return false;
    }
    const remaining = [...b.attributes];
    for (const attrA of a.attributes) {
        const index = remaining.findIndex(
            (attrB) =>
                attrA.oid === attrB.oid &&
                attrA.oidBytes.length === attrB.oidBytes.length &&
                attrA.oidBytes.every((byte, i) => byte === attrB.oidBytes[i]) &&
                attributeValuesMatch(attrA, attrB),
        );
        if (index === -1) {
            return false;
        }
        remaining.splice(index, 1);
    }
    return true;
}

/** The three RFC 5280 §7.1 name-matching modes BoringSSL uses. */
export type NameMatchMode = "exact" | "subtree";

/**
 * VerifyNameMatchInternal (verify_name_match.cc 271-317) in "exact" mode:
 * same number of RDNs, matched RDN-by-RDN in order. The normalized-equality
 * test BoringSSL performs for IsSelfIssued (`normalized_subject() ==
 * normalized_issuer()` in verify_certificate_chain.cc:132-134) is this
 * comparison on the two RDNSequence VALUES.
 *
 * Returns false (never throws) on malformed input — an unparsable DN simply
 * matches nothing, which is BoringSSL's outcome too (VerifyNameMatchInternal
 * returns false on any parse failure).
 */
export function nameMatchesExact(aValue: Uint8Array, bValue: Uint8Array): boolean {
    const a = parseRdnSequence(aValue);
    const b = parseRdnSequence(bValue);
    if (a === undefined || b === undefined) {
        return false;
    }
    if (a.length !== b.length) {
        return false;
    }
    return a.every((rdn, i) => rdnsMatch(rdn, b[i] as ParsedRdn));
}

/**
 * VerifyNameInSubtree (verify_name_match.cc 411-415) — the directoryName
 * name-constraint test: `name` is within `subtree`'s subtree when `name` has
 * AT LEAST as many RDNs as `subtree` and the leading RDNs match the subtree's
 * RDNs in order ("If doing a subtree match, the first Name may have more RDNs
 * than the second"). An empty subtree (zero RDNs) therefore contains every
 * name, and the empty name is contained in every subtree.
 */
export function nameInSubtree(nameValue: Uint8Array, subtreeValue: Uint8Array): boolean {
    const name = parseRdnSequence(nameValue);
    const subtree = parseRdnSequence(subtreeValue);
    if (name === undefined || subtree === undefined) {
        return false;
    }
    if (name.length < subtree.length) {
        return false;
    }
    return subtree.every((rdn, i) => rdnsMatch(name[i] as ParsedRdn, rdn));
}

/**
 * Extract the emailAddress-typed attributes from a subject RDNSequence VALUE
 * (FindEmailAddressesInName, verify_name_match.cc 417-446). Returns undefined
 * when the subject cannot be parsed — NameConstraints::IsPermittedCert turns
 * that into kNotPermittedByNameConstraints ("Error parsing
 * |subject_rdn_sequence|"). Only meaningful when the certificate has no
 * subjectAltName: "When constraints are imposed on the rfc822Name name form,
 * but the certificate does not include a subject alternative name, the
 * rfc822Name constraint MUST be applied to the attribute of type emailAddress
 * in the subject distinguished name" (RFC 5280 §4.2.1.10, quoted in
 * name_constraints.cc:495-502).
 */
export function findEmailAddressesInSubject(subjectValue: Uint8Array): readonly string[] | undefined {
    const emails: string[] = [];
    let o = 0;
    while (o < subjectValue.length) {
        let set;
        try {
            set = readTlv(subjectValue, o);
        } catch {
            return undefined;
        }
        if (set.tag !== 0x31) {
            return undefined;
        }
        let p = set.valueStart;
        while (p < set.end) {
            let atv;
            try {
                atv = readTlv(subjectValue, p);
            } catch {
                return undefined;
            }
            if (atv.tag !== 0x30) {
                return undefined;
            }
            const oidTlv = readTlv(subjectValue, atv.valueStart);
            if (oidTlv.tag !== 0x06) {
                return undefined;
            }
            const oidBytes = subjectValue.subarray(oidTlv.valueStart, oidTlv.end);
            if (dottedOidEqualsDer(EMAIL_ADDRESS_ATTRIBUTE_OID, oidBytes)) {
                const valueTlv = readTlv(subjectValue, oidTlv.end);
                const text = attributeValueAsText(subjectValue, valueTlv);
                if (text === undefined) {
                    // ValueAsString failure — FindEmailAddressesInName's
                    // `if (!type_and_value.ValueAsString(&email_address))
                    // { return false; }` error path.
                    return undefined;
                }
                emails.push(text);
            }
            p = atv.end;
        }
        o = set.end;
    }
    return emails;
}
