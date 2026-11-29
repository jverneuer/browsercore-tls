/**
 * Unit tests for the name-constraints engine (RFC 5280 §4.2.1.10 processed
 * EXACTLY as BoringSSL pki/name_constraints.cc processes it — the rules were
 * established line-by-line from that file at the revision Chromium 140 pins,
 * 0a0009998fa180695f3e2071805dc03c9a5f3124).
 *
 * Two layers:
 *   1. parseNameConstraints against hand-built DER — the parse faults
 *      BoringSSL's NameConstraints::Parse rejects the CERTIFICATE for
 *      (critical or not): empty value, both subtrees absent, minimum/maximum
 *      present, bad iPAddress length/netmask, non-ASCII names, unknown tags.
 *   2. The DECISION layer (dnsNameMatches / rfc822NameMatches /
 *      nameConstraintViolation) against directly-constructed NameConstraints
 *      and GeneralNames objects — every matching rule: suffix boundary, case,
 *      wildcard partial/full, trailing/leading dot, empty constraint,
 *      permitted/excluded interplay, IP netmask families, rfc822 forms, the
 *      subject-emailAddress fallback, the critical-unsupported-form rule and
 *      the 2^20 DoS ceiling.
 *
 * These tests FAIL against an independent oracle by construction: each
 * asserted verdict is the quoted BoringSSL rule (see the WHY comments), and
 * the fixture-level chains in name-constraints-chains.test.ts run the same
 * rules through real certificates.
 */

import { describe, it, expect } from "vitest";
import {
    dnsNameMatches,
    nameConstraintViolation,
    parseNameConstraints,
    rfc822NameMatches,
    type GeneralSubtrees,
    type NameConstraints,
} from "../src/certificates/name-constraints.js";
import { findEmailAddressesInSubject, nameInSubtree, nameMatchesExact } from "../src/certificates/name-match.js";
import {
    attributeValueAsText,
    dottedOidEqualsDer,
    formatRdnSequence,
    isValidNetmask,
    parseGeneralNames,
    type GeneralNames,
} from "../src/certificates/general-names.js";
import { TlsHandshakeError } from "../src/errors.js";

// ---------------------------------------------------------------------------
// DER helpers (test-only; kept local so the file is self-contained).
// ---------------------------------------------------------------------------

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
    const total = chunks.reduce((sum, c) => sum + c.length, 0);
    const out = new Uint8Array(total);
    let o = 0;
    for (const c of chunks) {
        out.set(c, o);
        o += c.length;
    }
    return out;
}

function encodeLength(length: number): Uint8Array {
    if (length < 0x80) {
        return new Uint8Array([length]);
    }
    const bytes: number[] = [];
    let remaining = length;
    while (remaining > 0) {
        bytes.unshift(remaining & 0xff);
        remaining >>= 8;
    }
    return new Uint8Array([0x80 | bytes.length, ...bytes]);
}

function wrapTag(tag: number, content: Uint8Array): Uint8Array {
    return concatBytes(new Uint8Array([tag]), encodeLength(content.length), content);
}

function wrapSequence(...parts: Uint8Array[]): Uint8Array {
    return wrapTag(0x30, concatBytes(...parts));
}

function wrapSet(content: Uint8Array): Uint8Array {
    return wrapTag(0x31, content);
}

/**
 * One GeneralSubtree SEQUENCE { base } — `base` is an already-encoded
 * GeneralName TLV. `extra` appends minimum/maximum elements (which must make
 * the parse FAIL — name_constraints.cc:179-181).
 */
function subtree(base: Uint8Array, ...extra: Uint8Array[]): Uint8Array {
    return wrapSequence(base, ...extra);
}

/**
 * Encode a full NameConstraints extnValue: SEQUENCE { [0] permitted?,
 * [1] excluded? }. Per RFC 5280's IMPLICIT tagging the [0]/[1] content IS
 * the GeneralSubtrees SEQUENCE OF GeneralSubtree — the arguments are the
 * already-encoded GeneralSubtree TLVs (openssl's wire form, the form
 * BoringSSL's ParseGeneralSubtrees walks).
 */
function nameConstraintsValue(permitted: Uint8Array[] | undefined, excluded: Uint8Array[] | undefined): Uint8Array {
    const parts: Uint8Array[] = [];
    if (permitted !== undefined) {
        parts.push(wrapTag(0xa0, concatBytes(...permitted)));
    }
    if (excluded !== undefined) {
        parts.push(wrapTag(0xa1, concatBytes(...excluded)));
    }
    return wrapSequence(...parts);
}

function dnsBase(name: string): Uint8Array {
    return wrapTag(0x82, new TextEncoder().encode(name));
}

function ipBase(bytes: number[]): Uint8Array {
    return wrapTag(0x87, new Uint8Array(bytes));
}

// ---------------------------------------------------------------------------
// parseNameConstraints — the parse faults (each rejects the whole
// CERTIFICATE at parse time, critical or not: parsed_certificate.cc
// kFailedParsingNameConstraints).
// ---------------------------------------------------------------------------

describe("parseNameConstraints — parse faults (kFailedParsingNameConstraints)", () => {
    it("parses a permitted/excluded pair of dNSName subtrees", () => {
        const value = nameConstraintsValue(
            [subtree(dnsBase(".example.com"))],
            [subtree(dnsBase("forbidden.example"))],
        );
        const nc = parseNameConstraints(value, true);
        expect(nc.permittedSubtrees.dnsNames).toEqual([".example.com"]);
        expect(nc.excludedSubtrees.dnsNames).toEqual(["forbidden.example"]);
        expect(nc.isCritical).toBe(true);
    });

    it("rejects an EMPTY extnValue (not a SEQUENCE)", () => {
        // BoringSSL: extension_parser.ReadSequence fails on the empty input.
        expect(() => parseNameConstraints(new Uint8Array(0), true)).toThrow(TlsHandshakeError);
    });

    it("rejects trailing data after the NameConstraints SEQUENCE", () => {
        const seq = nameConstraintsValue([subtree(dnsBase("a.example"))], undefined);
        const value = concatBytes(seq, new Uint8Array([0x00]));
        expect(() => parseNameConstraints(value, false)).toThrow(/trailing data/);
    });

    it("rejects when BOTH subtrees are absent (RFC 5280: never an empty sequence)", () => {
        // "Conforming CAs MUST NOT issue certificates where name constraints
        // is an empty sequence. That is, either the permittedSubtrees field
        // or the excludedSubtrees MUST be present."
        const value = wrapSequence();
        expect(() => parseNameConstraints(value, true)).toThrow(/permittedSubtrees or excludedSubtrees/);
    });

    it("rejects an EMPTY permittedSubtrees list (SIZE 1..MAX)", () => {
        // "The GeneralSubtrees sequence should have at least 1 element"
        // (name_constraints.cc:146-148) — the FailsOnEmptyPermitted unittest.
        const value = nameConstraintsValue([], undefined);
        expect(() => parseNameConstraints(value, true)).toThrow(/at least one element/);
    });

    it("rejects an EMPTY excludedSubtrees list", () => {
        const value = nameConstraintsValue(undefined, []);
        expect(() => parseNameConstraints(value, true)).toThrow(/at least one element/);
    });

    it("rejects a minimum [0] present — even the DEFAULT value 0", () => {
        // name_constraints.cc:179-181: `if (subtree_sequence.HasMore())
        // { return false; }` — ANY element after the base fails, including an
        // explicitly-encoded DEFAULT minimum (DER requires DEFAULTs omitted).
        const minimumZero = wrapTag(0x80, new Uint8Array([0x00]));
        const value = nameConstraintsValue([subtree(dnsBase("example.com"), minimumZero)], undefined);
        expect(() => parseNameConstraints(value, true)).toThrow(/minimum\/maximum/);
    });

    it("rejects a nonzero minimum [0]", () => {
        const minimumOne = wrapTag(0x80, new Uint8Array([0x01]));
        const value = nameConstraintsValue(undefined, [subtree(dnsBase("example.com"), minimumOne)]);
        expect(() => parseNameConstraints(value, true)).toThrow(/minimum\/maximum/);
    });

    it("rejects a maximum [1] present", () => {
        const maximum = wrapTag(0x81, new Uint8Array([0x02]));
        const value = nameConstraintsValue([subtree(dnsBase("example.com"), maximum)], undefined);
        expect(() => parseNameConstraints(value, true)).toThrow(/minimum\/maximum/);
    });

    it("rejects an iPAddress base that is not 8 or 32 octets (kFailedParsingIp)", () => {
        // RFC 5280 §4.2.1.10 via general_names.cc: "the iPAddress field of
        // GeneralName MUST contain eight (8) octets … For IPv6 … 32 octets".
        // A bare 4-byte address is the SAN form, NOT the constraint form.
        const value = nameConstraintsValue([subtree(ipBase([192, 0, 2, 0]))], undefined);
        expect(() => parseNameConstraints(value, true)).toThrow(/must be 8 or 32 octets/);
    });

    it("rejects an iPAddress base with a non-CIDR netmask (IsValidNetmask)", () => {
        // 255.0.255.0 is ones-zeros-ones — not a contiguous netmask.
        const value = nameConstraintsValue(
            [subtree(ipBase([192, 0, 2, 0, 255, 0, 255, 0]))],
            undefined,
        );
        expect(() => parseNameConstraints(value, true)).toThrow(/contiguous 1-bits/);
    });

    it("accepts a valid 8-octet IPv4 range and splits address/netmask", () => {
        const value = nameConstraintsValue(
            [subtree(ipBase([192, 0, 2, 0, 255, 255, 255, 0]))],
            undefined,
        );
        const nc = parseNameConstraints(value, false);
        expect(Array.from(nc.permittedSubtrees.ipRanges[0]?.address ?? [])).toEqual([192, 0, 2, 0]);
        expect(Array.from(nc.permittedSubtrees.ipRanges[0]?.netmask ?? [])).toEqual([255, 255, 255, 0]);
        // A NON-critical extension constrains only the supported forms, but
        // iPAddress IS supported — the constraint applies either way.
        expect(nc.constrainedTypes & (1 << 3)).not.toBe(0);
    });

    it("rejects a non-ASCII dNSName base (kDnsNameNotAscii)", () => {
        const value = nameConstraintsValue([subtree(wrapTag(0x82, new Uint8Array([0x80])))], undefined);
        expect(() => parseNameConstraints(value, true)).toThrow(/dNSName is not ASCII/);
    });

    it("rejects an unknown GeneralName tag (kUnknownGeneralNameType)", () => {
        const value = nameConstraintsValue([subtree(wrapTag(0x89, new Uint8Array([0x00])))], undefined);
        expect(() => parseNameConstraints(value, true)).toThrow(/unknown GeneralName tag/);
    });

    it("keeps a uniformResourceIdentifier base as its own unsupported tag, constrained only when critical", () => {
        const uriBase = wrapTag(0x86, new TextEncoder().encode("https://example.com"));
        const criticalValue = nameConstraintsValue([subtree(uriBase)], undefined);
        const critical = parseNameConstraints(criticalValue, true);
        // Critical: the unsupported form counts, as its OWN tag (the per-form
        // general_names.h bit — GENERAL_NAME_UNIFORM_RESOURCE_IDENTIFIER).
        expect(critical.constrainedUnsupportedTags.has(0x86)).toBe(true);
        expect(critical.constrainedTypes).toBe(0);
        const nonCritical = parseNameConstraints(criticalValue, false);
        // Non-critical: `present_name_types & kSupportedNameTypes` drops the
        // unsupported form entirely (name_constraints.cc:341-343).
        expect(nonCritical.constrainedUnsupportedTags.size).toBe(0);
        expect(nonCritical.constrainedTypes).toBe(0);
    });

    it("rejects an unexpected element where [0]/[1] should be", () => {
        const value = wrapSequence(wrapTag(0x02, new Uint8Array([0x00])));
        expect(() => parseNameConstraints(value, true)).toThrow(/unexpected element/);
    });

    it("parses an excluded-only extension (the [0] read is OPTIONAL)", () => {
        // ReadOptionalTag([0]) then ReadOptionalTag([1]): a certificate with
        // ONLY excludedSubtrees starts with [1] and parses.
        const value = nameConstraintsValue(undefined, [subtree(dnsBase("forbidden.example"))]);
        const nc = parseNameConstraints(value, true);
        expect(nc.permittedSubtrees.dnsNames).toEqual([]);
        expect(nc.excludedSubtrees.dnsNames).toEqual(["forbidden.example"]);
    });
});

// ---------------------------------------------------------------------------
// dnsNameMatches — the DNSNameMatches rule table (name_constraints.cc:67-123).
// ---------------------------------------------------------------------------

describe("dnsNameMatches — the DNSNameMatches rule table", () => {
    it("matches everything against the EMPTY constraint", () => {
        // "Everything matches the empty DNS name constraint." (name_
        // constraints.cc:69-72) — for both wildcard modes.
        expect(dnsNameMatches("", "", "full")).toBe(true);
        expect(dnsNameMatches("anything.example", "", "partial")).toBe(true);
        expect(dnsNameMatches("", "", "partial")).toBe(true);
    });

    it("matches the exact name and any left-side label additions", () => {
        // RFC 5280 §4.2.1.10: "Any DNS name that can be constructed by simply
        // adding zero or more labels to the left-hand side … satisfies the
        // name constraint."
        expect(dnsNameMatches("example.com", "example.com", "full")).toBe(true);
        expect(dnsNameMatches("www.host.example.com", "example.com", "full")).toBe(true);
        expect(dnsNameMatches("a.b.example.com", "example.com", "full")).toBe(true);
    });

    it("rejects names that merely END with the constraint's bytes (label boundary)", () => {
        // "Trailing text matches, but not in a subtree (e.g., foobar.com is
        // not a match for bar.com)" — bexample.com is NOT example.com's
        // subtree (name_constraints.cc:116-122).
        expect(dnsNameMatches("bexample.com", "example.com", "full")).toBe(false);
        expect(dnsNameMatches("bexample.com", "example.com", "partial")).toBe(false);
        expect(dnsNameMatches("notexample.com", "example.com", "full")).toBe(false);
    });

    it("matches case-insensitively (EndsWithNoCase)", () => {
        expect(dnsNameMatches("EXAMPLE.COM", "example.com", "full")).toBe(true);
        expect(dnsNameMatches("a.ExAmPlE.CoM", "example.com", "full")).toBe(true);
        expect(dnsNameMatches("a.example.com", "EXAMPLE.COM", "full")).toBe(true);
    });

    it("treats a leading-dot constraint as SUBDOMAINS ONLY", () => {
        // "If dNSName constraint starts with a dot, only subdomains should
        // match. (e.g., foo.bar.com matches constraint .bar.com, but bar.com
        // doesn't.)" (name_constraints.cc:109-114).
        expect(dnsNameMatches("a.example.com", ".example.com", "full")).toBe(true);
        expect(dnsNameMatches("example.com", ".example.com", "full")).toBe(false);
        expect(dnsNameMatches("example.com", ".example.com", "partial")).toBe(false);
    });

    it("strips ONE trailing dot from both name and constraint", () => {
        // "Normalize absolute DNS names by removing the trailing dot, if any"
        // (name_constraints.cc:74-80).
        expect(dnsNameMatches("example.com.", "example.com", "full")).toBe(true);
        expect(dnsNameMatches("example.com", "example.com.", "full")).toBe(true);
        expect(dnsNameMatches("example.com..", "example.com", "full")).toBe(false);
        // A name of just "." normalizes to the empty string → no suffix.
        expect(dnsNameMatches(".", "example.com", "full")).toBe(false);
        expect(dnsNameMatches(".", "", "full")).toBe(true); // empty constraint still matches all
    });

    it("matches wildcard SANs against permitted constraints only when EVERY expansion matches (full)", () => {
        // "*.bar.com should match a constraint of bar.com, but not
        // foo.bar.com" (name_constraints.cc:661-668).
        expect(dnsNameMatches("*.example.com", "example.com", "full")).toBe(true);
        expect(dnsNameMatches("*.example.com", ".example.com", "full")).toBe(true);
        expect(dnsNameMatches("*.foo.example.com", "foo.example.com", "full")).toBe(true);
        // The negative half of the same rule: under FULL matching "*.example.com"
        // does NOT match constraint "foo.example.com" (some expansions
        // a.example.com lie outside foo.example.com) — so a wildcard SAN under
        // a permitted foo.example.com subtree is NOT permitted. Swapping "full"
        // for "partial" here would (wrongly) turn this true.
        expect(dnsNameMatches("*.example.com", "foo.example.com", "full")).toBe(false);
    });

    it("matches wildcard SANs against excluded constraints when ANY expansion matches (partial)", () => {
        // "consider it a match if the constraint would match any expansion of
        // the wildcard. Eg, *.bar.com should match a constraint of
        // foo.bar.com" (name_constraints.cc:646-652).
        expect(dnsNameMatches("*.example.com", "foo.example.com", "partial")).toBe(true);
        // "*.example.com" under excluded "example.com": every expansion
        // "<label>.example.com" is inside the subtree → match.
        expect(dnsNameMatches("*.example.com", "example.com", "partial")).toBe(true);
        expect(dnsNameMatches("*.example.com", "other.example", "partial")).toBe(false);
    });

    it("rejects the empty NAME against any non-empty constraint", () => {
        expect(dnsNameMatches("", "example.com", "full")).toBe(false);
    });
});

// ---------------------------------------------------------------------------
// rfc822NameMatches — the Rfc822NameMatches rule table
// (name_constraints.cc:228-284).
// ---------------------------------------------------------------------------

describe("rfc822NameMatches — the Rfc822NameMatches rule table", () => {
    it("pins a complete mailbox constraint", () => {
        // "root@example.com indicates the root mailbox on the host
        // example.com" (RFC 5280 §4.2.1.10) — identical under both match
        // types when the constraint is structurally VALID.
        expect(rfc822NameMatches("root@example.com", "root@example.com", "permitted", false)).toBe(true);
        expect(rfc822NameMatches("other@example.com", "root@example.com", "permitted", false)).toBe(false);
        expect(rfc822NameMatches("ROOT@example.com", "root@example.com", "permitted", true)).toBe(true);
        expect(rfc822NameMatches("ROOT@example.com", "root@example.com", "permitted", false)).toBe(false);
        expect(rfc822NameMatches("root@example.com", "root@example.com", "excluded", false)).toBe(true);
        expect(rfc822NameMatches("other@example.com", "root@example.com", "excluded", false)).toBe(false);
    });

    it("treats a leading-dot domain constraint as every address in the domain's subdomains", () => {
        // ".example.com indicates all the Internet mail addresses in the
        // domain example.com, but not … on the host example.com".
        expect(rfc822NameMatches("root@a.example.com", ".example.com", "permitted", false)).toBe(true);
        expect(rfc822NameMatches("root@example.com", ".example.com", "permitted", false)).toBe(false);
    });

    it("matches a bare-host constraint against every mailbox at that host", () => {
        // "the constraint example.com is satisfied by any mail address at the
        // host example.com".
        expect(rfc822NameMatches("anyone@example.com", "example.com", "permitted", false)).toBe(true);
        expect(rfc822NameMatches("anyone@mail.example.com", "example.com", "permitted", false)).toBe(false);
    });

    it("fails names with two @s or forbidden local-part characters (either polarity)", () => {
        // IsPermittedRfc822Name: "just fail if @ appears more than once";
        // IsAllowedRfc822LocalPart/Domain: no quotes, no whitespace. The NAME
        // structure check sits in the CALLER (name_constraints.cc:574-582) and
        // has no match-type polarity — it fails under "excluded" too.
        expect(rfc822NameMatches("a@b@example.com", "example.com", "excluded", false)).toBe(false);
        expect(rfc822NameMatches('"quoted"@example.com', "example.com", "excluded", false)).toBe(false);
        expect(rfc822NameMatches("a b@example.com", "example.com", "permitted", false)).toBe(false);
    });
});

// ---------------------------------------------------------------------------
// nameConstraintViolation — the IsPermittedCert decision table.
// ---------------------------------------------------------------------------

/** A GeneralNames with just DNS names (helper for the decision tests). */
function sanWithDns(names: string[]): GeneralNames {
    return {
        dnsNames: Object.freeze(names),
        rfc822Names: Object.freeze([]),
        ipAddresses: Object.freeze([]),
        directoryNames: Object.freeze([]),
        uris: Object.freeze([]),
        presentTags: new Set<number>([0x82]),
    };
}

/** Simple NameConstraints builders. */
function permittedOnly(subtrees: Partial<GeneralSubtrees>): NameConstraints {
    return {
        permittedSubtrees: { dnsNames: [], rfc822Names: [], directoryNames: [], ipRanges: [], unsupportedTags: new Set(), presentTypes: 0, ...subtrees },
        excludedSubtrees: { dnsNames: [], rfc822Names: [], directoryNames: [], ipRanges: [], unsupportedTags: new Set(), presentTypes: 0 },
        constrainedTypes: (subtrees.presentTypes ?? 0) & 0b1111,
        constrainedUnsupportedTags: new Set<number>(),
        isCritical: false,
    };
}

function excludedOnly(subtrees: Partial<GeneralSubtrees>): NameConstraints {
    return {
        permittedSubtrees: { dnsNames: [], rfc822Names: [], directoryNames: [], ipRanges: [], unsupportedTags: new Set(), presentTypes: 0 },
        excludedSubtrees: { dnsNames: [], rfc822Names: [], directoryNames: [], ipRanges: [], unsupportedTags: new Set(), presentTypes: 0, ...subtrees },
        constrainedTypes: (subtrees.presentTypes ?? 0) & 0b1111,
        constrainedUnsupportedTags: new Set<number>(),
        isCritical: false,
    };
}

const EMPTY_SUBJECT = new Uint8Array(0);

describe("nameConstraintViolation — IsPermittedCert decisions", () => {
    it("reports excluded before permitted (excluded subtrees win)", () => {
        const constraints: NameConstraints = {
            permittedSubtrees: { dnsNames: ["a.example.com"], rfc822Names: [], directoryNames: [], ipRanges: [], unsupportedTags: new Set(), presentTypes: 1 << 1 },
            excludedSubtrees: { dnsNames: ["a.example.com"], rfc822Names: [], directoryNames: [], ipRanges: [], unsupportedTags: new Set(), presentTypes: 1 << 1 },
            constrainedTypes: (1 << 1) | (1 << 1),
            constrainedUnsupportedTags: new Set<number>(),
            isCritical: false,
        };
        const verdict = nameConstraintViolation(constraints, sanWithDns(["a.example.com"]), EMPTY_SUBJECT, true, false);
        expect(verdict).toMatchObject({ kind: "excluded", form: "dNSName", name: "a.example.com" });
    });

    it("reports not-permitted when the permitted list has the form but no match", () => {
        const verdict = nameConstraintViolation(
            permittedOnly({ dnsNames: ["a.example.com"], presentTypes: 1 << 1 }),
            sanWithDns(["b.example.com"]),
            EMPTY_SUBJECT,
            true,
            false,
        );
        expect(verdict).toMatchObject({ kind: "not-permitted", form: "dNSName", name: "b.example.com" });
    });

    it("ignores permitted subtrees of a DIFFERENT form (presentTypes gate)", () => {
        // "If permitted subtrees are not constrained, any name that is not
        // excluded is allowed" (name_constraints.cc:655-659) — permitted
        // iPAddress subtrees do not constrain dNSName SANs.
        const verdict = nameConstraintViolation(
            permittedOnly({ ipRanges: [{ address: new Uint8Array([192, 0, 2, 0]), netmask: new Uint8Array([255, 255, 255, 0]) }], presentTypes: 1 << 3 }),
            sanWithDns(["anything.example"]),
            EMPTY_SUBJECT,
            true,
            false,
        );
        expect(verdict).toBeUndefined();
    });

    it("accepts an EMPTY or SAN-less name set under a dNSName constraint (no CN fallback, no empty-SAN rejection)", () => {
        // BoringSSL checks only the names actually present; commonName is
        // never consulted ("this method does not check hostname or IP address
        // in commonName, which is deprecated (crbug.com/308330)" —
        // name_constraints.h:59-60). The spec assumption of an empty-SAN
        // rejection rule matches NO line of name_constraints.cc at the pinned
        // revision — the quoted absence is the ruling.
        const dnsConstraints = permittedOnly({ dnsNames: [".example.com"], presentTypes: 1 << 1 });
        expect(nameConstraintViolation(dnsConstraints, sanWithDns([]), EMPTY_SUBJECT, true, false)).toBeUndefined();
        expect(nameConstraintViolation(dnsConstraints, null, EMPTY_SUBJECT, true, false)).toBeUndefined();
        // A subject DN (non-empty) is only checked against directoryName
        // constraints — a dNSName constraint leaves it alone.
        expect(nameConstraintViolation(dnsConstraints, null, subjectCnOnly("example.com"), true, false)).toBeUndefined();
    });

    it("rejects an iPAddress SAN of one family under permitted ranges of the other only", () => {
        // IPAddressMatchesWithNetmask: "If they're different lengths, they're
        // not in the same family" — an IPv6 SAN under IPv4-only permitted
        // subtrees matches nothing and is NOT permitted.
        const constraints = permittedOnly({
            ipRanges: [{ address: new Uint8Array([192, 0, 2, 0]), netmask: new Uint8Array([255, 255, 255, 0]) }],
            presentTypes: 1 << 3,
        });
        const san: GeneralNames = {
            dnsNames: Object.freeze([]),
            rfc822Names: Object.freeze([]),
            ipAddresses: Object.freeze([new Uint8Array([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01])]),
            directoryNames: Object.freeze([]),
            uris: Object.freeze([]),
            presentTags: new Set<number>([0x87]),
        };
        const verdict = nameConstraintViolation(constraints, san, EMPTY_SUBJECT, true, false);
        expect(verdict).toMatchObject({ kind: "not-permitted", form: "iPAddress" });
    });

    it("rejects a critical constraint on an unsupported form when the SAN carries that form", () => {
        // name_constraints.cc:450-454: constrained & present & ~supported →
        // kNotPermittedByNameConstraints (the RFC's MUST process-or-reject).
        const constraints: NameConstraints = {
            permittedSubtrees: { dnsNames: [], rfc822Names: [], directoryNames: [], ipRanges: [], unsupportedTags: new Set<number>([0x86]), presentTypes: 0 },
            excludedSubtrees: { dnsNames: [], rfc822Names: [], directoryNames: [], ipRanges: [], unsupportedTags: new Set(), presentTypes: 0 },
            constrainedTypes: 0,
            constrainedUnsupportedTags: new Set<number>([0x86]),
            isCritical: true,
        };
        const sanWithUri: GeneralNames = {
            dnsNames: Object.freeze([]),
            rfc822Names: Object.freeze([]),
            ipAddresses: Object.freeze([]),
            directoryNames: Object.freeze([]),
            uris: Object.freeze(["https://a.example.com/x"]),
            presentTags: new Set<number>([0x86]),
        };
        const verdict = nameConstraintViolation(constraints, sanWithUri, EMPTY_SUBJECT, true, false);
        expect(verdict).toMatchObject({ kind: "unsupported-name-form" });
        // A SAN without the unsupported form is untouched.
        expect(nameConstraintViolation(constraints, sanWithDns(["a.example.com"]), EMPTY_SUBJECT, true, false)).toBeUndefined();
    });

    it("intersects unsupported forms PER TAG: a critical URI constraint does not reject an otherName SAN", () => {
        // general_names.h gives every GeneralName CHOICE arm its own bit
        // (OTHER_NAME=1<<0 … URI=1<<6), so name_constraints.cc:450-454's
        // `constrained & present & ~supported` is a per-form intersection: a
        // critical URI constraint binds URI SANs and leaves otherName SANs
        // permitted (Chrome permits; the collapsed-marker version rejected).
        const uriConstrained: NameConstraints = {
            permittedSubtrees: { dnsNames: [], rfc822Names: [], directoryNames: [], ipRanges: [], unsupportedTags: new Set<number>([0x86]), presentTypes: 0 },
            excludedSubtrees: { dnsNames: [], rfc822Names: [], directoryNames: [], ipRanges: [], unsupportedTags: new Set(), presentTypes: 0 },
            constrainedTypes: 0,
            constrainedUnsupportedTags: new Set<number>([0x86]),
            isCritical: true,
        };
        const sanWithOtherName: GeneralNames = {
            dnsNames: Object.freeze([]),
            rfc822Names: Object.freeze([]),
            ipAddresses: Object.freeze([]),
            directoryNames: Object.freeze([]),
            uris: Object.freeze([]),
            presentTags: new Set<number>([0xa0, 0x82]),
        };
        expect(nameConstraintViolation(uriConstrained, sanWithOtherName, EMPTY_SUBJECT, true, false)).toBeUndefined();
        // The reverse pairing behaves identically: a critical otherName
        // constraint does not reject a URI SAN.
        const otherNameConstrained: NameConstraints = {
            ...uriConstrained,
            permittedSubtrees: { ...uriConstrained.permittedSubtrees, unsupportedTags: new Set<number>([0xa0]) },
            constrainedUnsupportedTags: new Set<number>([0xa0]),
        };
        const sanWithUri: GeneralNames = {
            ...sanWithOtherName,
            uris: Object.freeze(["https://a.example.com/x"]),
            presentTags: new Set<number>([0x86]),
        };
        expect(nameConstraintViolation(otherNameConstrained, sanWithUri, EMPTY_SUBJECT, true, false)).toBeUndefined();
        // The SAME-form pairings still reject (both directions).
        expect(nameConstraintViolation(uriConstrained, sanWithUri, EMPTY_SUBJECT, true, false)).toMatchObject({ kind: "unsupported-name-form" });
        const sanWithBoth: GeneralNames = { ...sanWithUri, presentTags: new Set<number>([0xa0, 0x86]) };
        expect(nameConstraintViolation(uriConstrained, sanWithBoth, EMPTY_SUBJECT, true, false)).toMatchObject({ kind: "unsupported-name-form" });
    });

    it("rejects a subject emailAddress under an rfc822Name constraint when NO SAN exists", () => {
        // RFC 5280 §4.2.1.10 legacy rule (name_constraints.cc:493-519): the
        // rfc822Name constraint applies to the subject's emailAddress
        // attributes when there is no subjectAltName.
        const constraints = excludedOnly({ rfc822Names: ["bad@example.com"], presentTypes: 1 });
        const verdict = nameConstraintViolation(constraints, null, subjectWithEmail("bad@example.com"), true, false);
        expect(verdict).toMatchObject({ kind: "excluded", form: "rfc822Name" });
        // WITH a SAN present, the subject email is NOT consulted.
        expect(nameConstraintViolation(constraints, sanWithDns(["a.example.com"]), subjectWithEmail("bad@example.com"), true, false)).toBeUndefined();
    });

    it("checks the subject DN against directoryName constraints even when a SAN is present", () => {
        // name_constraints.cc:533-536 — IsPermittedDirectoryName(subject) runs
        // unless the subject is EMPTY with a SAN (RFC 5280 §4.1.2.6 shape).
        const constraints = excludedOnly({
            directoryNames: [rdnValue("forbidden", "example")],
            presentTypes: 1 << 2,
        });
        const san = sanWithDns(["a.example.com"]);
        const verdict = nameConstraintViolation(constraints, san, subjectDn("forbidden", "example"), true, false);
        expect(verdict).toMatchObject({ kind: "excluded", form: "directoryName" });
        expect(nameConstraintViolation(constraints, san, subjectDn("allowed", "example"), true, false)).toBeUndefined();
        // Empty subject + SAN present → the directoryName check is skipped.
        expect(nameConstraintViolation(constraints, san, EMPTY_SUBJECT, true, false)).toBeUndefined();
    });

    it("skips the whole check for a self-issued non-target certificate", () => {
        // verify_certificate_chain.cc:1176-1178: "If certificate i is
        // self-issued and it is not the final certificate in the path, skip
        // this step for certificate i."
        const constraints = permittedOnly({ dnsNames: [".example.com"], presentTypes: 1 << 1 });
        const verdict = nameConstraintViolation(
            constraints,
            sanWithDns(["forbidden.example"]),
            EMPTY_SUBJECT,
            false, // not the target
            true, // self-issued
        );
        expect(verdict).toBeUndefined();
        // The SAME certificate as the TARGET is still checked.
        const asTarget = nameConstraintViolation(constraints, sanWithDns(["forbidden.example"]), EMPTY_SUBJECT, true, true);
        expect(asTarget).toMatchObject({ kind: "not-permitted" });
    });

    it("fails when the name × constraint combinations exceed the 2^20 DoS ceiling", () => {
        // kMaxChecks = 1048576 (name_constraints.cc:384) — exceeding it is
        // kTooManyNameConstraintChecks, a HIGH-severity error (failed path).
        const bigDnsList = Array.from({ length: 1100 }, (_, i) => `h${i}.example`);
        const constraints: NameConstraints = {
            permittedSubtrees: { dnsNames: bigDnsList, rfc822Names: [], directoryNames: [], ipRanges: [], unsupportedTags: new Set(), presentTypes: 1 << 1 },
            excludedSubtrees: { dnsNames: [], rfc822Names: [], directoryNames: [], ipRanges: [], unsupportedTags: new Set(), presentTypes: 0 },
            constrainedTypes: 1 << 1,
            constrainedUnsupportedTags: new Set<number>(),
            isCritical: false,
        };
        const san = sanWithDns(Array.from({ length: 1000 }, (_, i) => `h${i}.example`));
        const verdict = nameConstraintViolation(constraints, san, EMPTY_SUBJECT, true, false);
        expect(verdict).toEqual({ kind: "too-many-checks" });
    });
});

// ---------------------------------------------------------------------------
// DN-building helpers for the subject-based decision tests.
// ---------------------------------------------------------------------------

/** UTF8String CN attribute → RDNSequence VALUE bytes (outer SEQUENCE stripped). */
function rdnValue(cn: string, domain: string): Uint8Array {
    return subjectDn(cn, domain);
}

function subjectDn(cn: string, domain: string): Uint8Array {
    const encoder = new TextEncoder();
    const atv = (oid: string, text: string): Uint8Array =>
        wrapSequence(wrapTag(0x06, encodeOid(oid)), wrapTag(0x0c, encoder.encode(text)));
    // DC components as IA5String domainComponents.
    const rdn = wrapSet(atv("2.5.4.3", cn));
    const dcRdn = wrapSet(wrapSequence(wrapTag(0x06, encodeOid("0.9.2342.19200300.100.1.25")), wrapTag(0x16, encoder.encode(domain))));
    const fullSequence = wrapSequence(rdn, dcRdn);
    // Strip the outer SEQUENCE header: tag(1) + length byte(s).
    const headerLen = fullSequence.length - (rdn.length + dcRdn.length);
    return fullSequence.subarray(headerLen);
}

function subjectCnOnly(cn: string): Uint8Array {
    const encoder = new TextEncoder();
    const atv = wrapSequence(wrapTag(0x06, encodeOid("2.5.4.3")), wrapTag(0x0c, encoder.encode(cn)));
    const fullSequence = wrapSequence(wrapSet(atv));
    const headerLen = fullSequence.length - atv.length - 2;
    return fullSequence.subarray(headerLen);
}

function subjectWithEmail(email: string): Uint8Array {
    const encoder = new TextEncoder();
    const atv = wrapSequence(wrapTag(0x06, encodeOid("1.2.840.113549.1.9.1")), wrapTag(0x16, encoder.encode(email)));
    const fullSequence = wrapSequence(wrapSet(atv));
    const headerLen = fullSequence.length - atv.length - 2;
    return fullSequence.subarray(headerLen);
}

function wrapOid(oid: string): Uint8Array {
    return wrapTag(0x06, encodeOid(oid));
}

function encodeOid(oid: string): Uint8Array {
    const parts = oid.split(".").map((p) => Number.parseInt(p, 10));
    const first = parts[0]! * 40 + parts[1]!;
    const rest: number[] = [];
    for (const arc of parts.slice(2)) {
        const bytes: number[] = [];
        let value = arc;
        do {
            bytes.unshift((value & 0x7f) | (bytes.length > 0 ? 0x80 : 0));
            value = Math.floor(value / 128);
        } while (value > 0);
        rest.push(...bytes);
    }
    return new Uint8Array([first, ...rest]);
}

// ---------------------------------------------------------------------------
// parseGeneralNames — the SAN-side strict parse feeding the engine.
// ---------------------------------------------------------------------------

describe("parseGeneralNames — directoryName retention", () => {
    it("strips the outer SEQUENCE tag of directoryName entries (BoringSSL's storage form)", () => {
        // general_names.cc: "Name is a CHOICE { rdnSequence RDNSequence },
        // therefore the SEQUENCE tag is explicit. Remove it, since the name
        // matching functions expect only the value portion."
        const cnValue = wrapTag(0x0c, new TextEncoder().encode("example.com"));
        const atv = wrapSequence(wrapTag(0x06, encodeOid("2.5.4.3")), cnValue);
        const rdn = wrapTag(0x31, atv);
        const name = wrapSequence(rdn);
        const sanValue = wrapSequence(wrapTag(0xa4, name));
        const names = parseGeneralNames(sanValue, "2.5.29.17");
        expect(names.directoryNames).toHaveLength(1);
        const stored = names.directoryNames[0];
        expect(Array.from(stored ?? new Uint8Array())).toEqual(Array.from(rdn));
    });
});

// ---------------------------------------------------------------------------
// Branch coverage — the rfc822Name / directoryName / email-subject paths of
// nameConstraintViolation plus the name-match DN comparators (each branch is
// a BoringSSL line; a wrong implementation must fail one of these).
// ---------------------------------------------------------------------------

/** A GeneralNames with just rfc822 entries. */
function sanWithEmail(names: string[]): GeneralNames {
    return {
        dnsNames: Object.freeze([]),
        rfc822Names: Object.freeze(names),
        ipAddresses: Object.freeze([]),
        directoryNames: Object.freeze([]),
        uris: Object.freeze([]),
        presentTags: new Set<number>([0x81]),
    };
}

/** A GeneralNames with just directoryName entries (RDNSequence VALUEs). */
function sanWithDirectory(values: Uint8Array[]): GeneralNames {
    return {
        dnsNames: Object.freeze([]),
        rfc822Names: Object.freeze([]),
        ipAddresses: Object.freeze([]),
        directoryNames: Object.freeze(values),
        uris: Object.freeze([]),
        presentTags: new Set<number>([0xa4]),
    };
}

describe("nameConstraintViolation — SAN rfc822Name checks (name_constraints.cc:461-469, 539-643)", () => {
    const permittedMailbox = permittedOnly({ rfc822Names: ["root@example.com"], presentTypes: 1 });

    it("checks every SAN rfc822Name when rfc822 is constrained", () => {
        expect(
            nameConstraintViolation(permittedMailbox, sanWithEmail(["root@example.com"]), EMPTY_SUBJECT, true, false),
        ).toBeUndefined();
        expect(nameConstraintViolation(permittedMailbox, sanWithEmail(["other@example.com"]), EMPTY_SUBJECT, true, false)).toMatchObject({
            kind: "not-permitted",
            form: "rfc822Name",
        });
    });

    it("rejects a SAN mailbox with two @s (structure check inside IsPermittedRfc822Name)", () => {
        const constraints = excludedOnly({ rfc822Names: ["x@y.example"], presentTypes: 1 });
        expect(nameConstraintViolation(constraints, sanWithEmail(["a@b@example.com"]), EMPTY_SUBJECT, true, false)).toMatchObject({
            kind: "not-permitted",
            form: "rfc822Name",
        });
    });

    it("rejects a SAN mailbox with a quoted local-part (forbidden characters)", () => {
        const constraints = excludedOnly({ rfc822Names: ["x@y.example"], presentTypes: 1 });
        expect(nameConstraintViolation(constraints, sanWithEmail(['"quoted"@example.com']), EMPTY_SUBJECT, true, false)).toMatchObject({
            kind: "not-permitted",
            form: "rfc822Name",
        });
    });

    it("excludes a SAN mailbox matching an excluded subtree", () => {
        const constraints = excludedOnly({ rfc822Names: ["bad@example.com"], presentTypes: 1 });
        expect(nameConstraintViolation(constraints, sanWithEmail(["bad@example.com"]), EMPTY_SUBJECT, true, false)).toMatchObject({
            kind: "excluded",
            form: "rfc822Name",
        });
    });

    it("the subject-email fallback is checked when NO SAN exists (legacy RFC 5280 rule)", () => {
        const constraints = permittedOnly({ rfc822Names: ["good@example.com"], presentTypes: 1 });
        expect(
            nameConstraintViolation(constraints, null, subjectWithEmail("good@example.com"), true, false),
        ).toBeUndefined();
        expect(
            nameConstraintViolation(constraints, null, subjectWithEmail("bad@example.com"), true, false),
        ).toMatchObject({ kind: "not-permitted", form: "rfc822Name" });
    });

    it("an unparsable subject under an rfc822 constraint is its own violation kind", () => {
        // FindEmailAddressesInName returns false on a malformed RDNSequence →
        // name_constraints.cc:422-426 adds kNotPermittedByNameConstraints.
        const constraints = excludedOnly({ rfc822Names: ["x@y.example"], presentTypes: 1 });
        const malformedSubject = new Uint8Array([0x02, 0x01, 0x00]); // an INTEGER, not SETs
        expect(nameConstraintViolation(constraints, null, malformedSubject, true, false)).toEqual({
            kind: "subject-email-unreadable",
        });
    });
});

describe("nameConstraintViolation — SAN directoryName checks (name_constraints.cc:478-483, 673-694)", () => {
    const subtreeDn = subjectDn("constrained", "example");
    const permitted = permittedOnly({ directoryNames: [subtreeDn], presentTypes: 4 });
    const excluded = excludedOnly({ directoryNames: [subtreeDn], presentTypes: 4 });

    it("accepts a SAN directoryName inside the permitted subtree (extra RDNs beyond the constraint)", () => {
        // VerifyNameInSubtree SUBTREE_MATCH: the name may carry MORE RDNs
        // than the constraint (prefix match).
        expect(nameConstraintViolation(permitted, sanWithDirectory([subjectDn("constrained", "example")]), EMPTY_SUBJECT, true, false)).toBeUndefined();
    });

    it("rejects a SAN directoryName outside the permitted subtree (not-permitted, named)", () => {
        const verdict = nameConstraintViolation(permitted, sanWithDirectory([subjectDn("elsewhere", "example")]), EMPTY_SUBJECT, true, false);
        expect(verdict).toMatchObject({ kind: "not-permitted", form: "directoryName" });
    });

    it("excludes a SAN directoryName inside an excluded subtree (excluded, named)", () => {
        const verdict = nameConstraintViolation(excluded, sanWithDirectory([subjectDn("constrained", "example")]), EMPTY_SUBJECT, true, false);
        expect(verdict).toMatchObject({ kind: "excluded", form: "directoryName" });
    });
});

describe("parseNameConstraints — rfc822 / directoryName / unsupported bases (name_constraints.cc ParseGeneralName)", () => {
    it("retains an rfc822Name base in the rfc822 list", () => {
        const value = nameConstraintsValue([subtree(wrapTag(0x81, new TextEncoder().encode("root@example.com")))], undefined);
        const nc = parseNameConstraints(value, false);
        expect(nc.permittedSubtrees.rfc822Names).toEqual(["root@example.com"]);
        expect((nc.constrainedTypes & CONSTRAINABLE_RFC822) !== 0).toBe(true);
    });

    it("retains a directoryName base with its outer SEQUENCE tag stripped", () => {
        // general_names.cc: "Remove it, since the name matching functions
        // expect only the value portion."
        const cnValue = wrapTag(0x0c, new TextEncoder().encode("ca.example"));
        const atv = wrapSequence(wrapTag(0x06, encodeOid("2.5.4.3")), cnValue);
        const rdn = wrapTag(0x31, atv);
        const name = wrapSequence(rdn);
        const value = nameConstraintsValue([subtree(wrapTag(0xa4, name))], undefined);
        const nc = parseNameConstraints(value, false);
        expect(nc.permittedSubtrees.directoryNames).toHaveLength(1);
        expect(Array.from(nc.permittedSubtrees.directoryNames[0] ?? new Uint8Array())).toEqual(Array.from(rdn));
        expect((nc.constrainedTypes & CONSTRAINABLE_DIRECTORY) !== 0).toBe(true);
    });

    it("accepts an otherName base as an unsupported form (critical marker)", () => {
        // otherName [0] EXPLICIT — a GeneralName CHOICE arm that parses but
        // is not in kSupportedNameTypes.
        const value = nameConstraintsValue([subtree(wrapTag(0xa0, wrapSequence(wrapOid("1.2.3.4.5.6.7.8"), wrapUtf8("x"))))], undefined);
        const critical = parseNameConstraints(value, true);
        expect(critical.constrainedUnsupportedTags.has(0xa0)).toBe(true);
    });
});

// The CONSTRAINABLE bit values (mirrors of the module's private constants).
const CONSTRAINABLE_RFC822 = 1;
const CONSTRAINABLE_DIRECTORY = 4;

function wrapUtf8(text: string): Uint8Array {
    return wrapTag(0x0c, new TextEncoder().encode(text));
}

function wrapInteger(content: Uint8Array): Uint8Array {
    return wrapTag(0x02, content);
}

describe("name-match — the RFC 5280 §7.1 DN comparators (verify_name_match.cc)", () => {
    /** AttributeTypeAndValue with a chosen value tag. */
    function atv(oid: string, tag: number, content: Uint8Array): Uint8Array {
        return wrapSequence(wrapTag(0x06, encodeOid(oid)), wrapTag(tag, content));
    }
    function dn(...rdns: Uint8Array[]): Uint8Array {
        const fullSequence = wrapSequence(...rdns);
        // Strip the outer SEQUENCE header (single length byte at these sizes).
        const headerLen = fullSequence.length - rdns.reduce((sum, r) => sum + r.length, 0);
        return fullSequence.subarray(headerLen);
    }
    const rdn = (...atvs: Uint8Array[]): Uint8Array => wrapTag(0x31, concatBytes(...atvs));
    const encoder = new TextEncoder();

    it("matches identical DNs exactly", () => {
        const a = dn(rdn(atv("2.5.4.3", 0x0c, encoder.encode("ca.example"))));
        expect(nameMatchesExact(a, a)).toBe(true);
    });

    it("matches across PrintableString and UTF8String encodings of the same text (normalizable)", () => {
        // VerifyValueMatch: both normalizable → normalized text comparison;
        // encoding differences do not matter.
        const printable = dn(rdn(atv("2.5.4.3", 0x13, encoder.encode("ca.example"))));
        const utf8 = dn(rdn(atv("2.5.4.3", 0x0c, encoder.encode("ca.example"))));
        expect(nameMatchesExact(printable, utf8)).toBe(true);
    });

    it("folds case and collapses whitespace runs (NormalizeDirectoryString)", () => {
        const spaced = dn(rdn(atv("2.5.4.3", 0x0c, encoder.encode("  John   D  Smith "))));
        const clean = dn(rdn(atv("2.5.4.3", 0x0c, encoder.encode("john d smith"))));
        expect(nameMatchesExact(spaced, clean)).toBe(true);
    });

    it("compares non-normalizable types binary when tags are equal, never across tags", () => {
        // VerifyValueMatch: "Attributes encoded with different types may be
        // assumed to be unequal"; same tag → binary comparison.
        const teletex1 = dn(rdn(atv("2.5.4.3", 0x14, new Uint8Array([0x61, 0x62]))));
        const teletex2 = dn(rdn(atv("2.5.4.3", 0x14, new Uint8Array([0x61, 0x62]))));
        const teletex3 = dn(rdn(atv("2.5.4.3", 0x14, new Uint8Array([0x61, 0x63]))));
        expect(nameMatchesExact(teletex1, teletex2)).toBe(true);
        expect(nameMatchesExact(teletex1, teletex3)).toBe(false);
        const utf8Ab = dn(rdn(atv("2.5.4.3", 0x0c, encoder.encode("ab"))));
        expect(nameMatchesExact(teletex1, utf8Ab)).toBe(false);
    });

    it("decodes BMPString (UTF-16BE) and UniversalString (UTF-32BE) attribute values", () => {
        // ValueAsStringUnsafe decodes both; "AB" in each encoding.
        const bmp = dn(rdn(atv("2.5.4.3", 0x1e, new Uint8Array([0x00, 0x41, 0x00, 0x42]))));
        const universal = dn(rdn(atv("2.5.4.3", 0x18, new Uint8Array([0, 0, 0, 0x41, 0, 0, 0, 0x42]))));
        const utf8 = dn(rdn(atv("2.5.4.3", 0x0c, encoder.encode("AB"))));
        expect(nameMatchesExact(bmp, utf8)).toBe(true);
        expect(nameMatchesExact(universal, utf8)).toBe(true);
    });

    it("requires the same number of RDNs for an exact match", () => {
        const one = dn(rdn(atv("2.5.4.3", 0x0c, encoder.encode("a"))));
        const two = dn(rdn(atv("2.5.4.3", 0x0c, encoder.encode("a"))), rdn(atv("2.5.4.10", 0x0c, encoder.encode("b"))));
        expect(nameMatchesExact(one, two)).toBe(false);
    });

    it("matches RDN attributes UNORDERED within the SET but never double-matches duplicates", () => {
        // VerifyRdnMatch: linear search + erase — {O+A, O+B} matches {O+B, O+A}
        // but {O+A, O+A} does not match {O+A, O+B}.
        const attrO = (v: string): Uint8Array => atv("2.5.4.3", 0x0c, encoder.encode(v));
        const attrP = (v: string): Uint8Array => atv("2.5.4.10", 0x0c, encoder.encode(v));
        const ab = dn(rdn(attrO("a"), attrP("b")));
        const ba = dn(rdn(attrP("b"), attrO("a")));
        expect(nameMatchesExact(ab, ba)).toBe(true);
        const aa = dn(rdn(attrO("a"), attrO("a")));
        const abDup = dn(rdn(attrO("a"), attrP("b")));
        expect(nameMatchesExact(aa, abDup)).toBe(false);
    });

    it("subtree matching requires name RDNs >= subtree RDNs (prefix, in order)", () => {
        const cnRdn = rdn(atv("2.5.4.3", 0x0c, encoder.encode("ca.example")));
        const dcRdn = rdn(atv("0.9.2342.19200300.100.1.25", 0x16, encoder.encode("example")));
        const subtree = dn(cnRdn);
        const within = dn(cnRdn, dcRdn);
        const outside = dn(dcRdn);
        expect(nameInSubtree(within, subtree)).toBe(true);
        expect(nameInSubtree(outside, subtree)).toBe(false);
        // The empty subtree (zero RDNs) contains every name.
        expect(nameInSubtree(within, dn())).toBe(true);
    });

    it("treats a malformed DN as matching nothing", () => {
        // parseRdnSequence returns undefined: a non-SET element, an ATV that
        // is not a SEQUENCE, an ATV without an OID, or an EMPTY SET.
        const notSet = new Uint8Array([0x02, 0x01, 0x00]);
        expect(nameMatchesExact(notSet, notSet)).toBe(false);
        const badAtv = wrapTag(0x31, wrapTag(0x02, new Uint8Array([0x00])));
        const badDn = (() => {
            const seq = wrapSequence(badAtv);
            return seq.subarray(2);
        })();
        expect(nameInSubtree(badDn, badDn)).toBe(false);
        const noOid = wrapTag(0x31, wrapSequence(wrapTag(0x02, new Uint8Array([0x00]))));
        const noOidDn = (() => {
            const seq = wrapSequence(noOid);
            return seq.subarray(2);
        })();
        expect(nameMatchesExact(noOidDn, noOidDn)).toBe(false);
        const emptySet = wrapTag(0x31, new Uint8Array(0));
        const emptySetDn = (() => {
            const seq = wrapSequence(emptySet);
            return seq.subarray(2);
        })();
        expect(nameMatchesExact(emptySetDn, emptySetDn)).toBe(false);
    });

    it("findEmailAddressesInSubject returns undefined for a non-string emailAddress value", () => {
        // ValueAsString failure — the BOOLEAN value cannot become a string.
        const atv = wrapSequence(wrapTag(0x06, encodeOid("1.2.840.113549.1.9.1")), wrapTag(0x01, new Uint8Array([0xff])));
        const seq = wrapSequence(wrapTag(0x31, atv));
        const subject = seq.subarray(2);
        expect(findEmailAddressesInSubject(subject)).toBeUndefined();
    });
});

// ---------------------------------------------------------------------------
// Final branch coverage — the remaining BoringSSL branches in
// general-names.ts helpers, the rfc822 constraint-shape checks and the
// name-match malformed-input paths.
// ---------------------------------------------------------------------------

describe("general-names helpers", () => {
    it("accepts a directoryName with trailing junk after the Name SEQUENCE (BoringSSL ignores the tail)", () => {
        // general_names.cc:152-157 checks `parser.HasMore()` on the OUTER
        // parser — the one ReadTagAndValue already fully consumed
        // (parser.cc:61-67) — so bytes after the Name SEQUENCE inside the [4]
        // TLV are silently ignored (probe P3: Chrome accepts
        // `[4] SEQ(RDN) 02 01 01`).
        const rdn = wrapTag(0x31, wrapSequence(wrapTag(0x06, encodeOid("2.5.4.3")), wrapTag(0x0c, new TextEncoder().encode("example.com"))));
        const name = wrapSequence(rdn);
        const junk = concatBytes(name, wrapInteger(new Uint8Array([0x01])));
        const san = wrapSequence(wrapTag(0xa4, junk));
        const names = parseGeneralNames(san, "2.5.29.17");
        // The retained RDNSequence is the Name SEQUENCE's value, tail dropped.
        expect(names.directoryNames).toHaveLength(1);
        expect(Array.from(names.directoryNames[0] ?? new Uint8Array())).toEqual(Array.from(rdn));
    });

    it("rejects a directoryName whose content does not begin with a SEQUENCE", () => {
        // The fault BoringSSL keeps: `!name_parser.ReadTag(CBS_ASN1_SEQUENCE,
        // &name_value)` — the [4] value must START with the Name SEQUENCE.
        const notASequence = wrapInteger(new Uint8Array([0x01]));
        const san = wrapSequence(wrapTag(0xa4, notASequence));
        expect(() => parseGeneralNames(san, "2.5.29.17")).toThrow(/Name SEQUENCE/);
    });

    it("isValidNetmask: all-zero mask is valid, non-contiguous bytes are not", () => {
        // IsValidNetmask: "some number of ones, followed by some number of
        // zeros" — a zero mask (a /0 route) is still ones-then-zeros.
        expect(isValidNetmask(new Uint8Array([0, 0, 0, 0]))).toBe(true);
        expect(isValidNetmask(new Uint8Array([255, 255, 0, 0]))).toBe(true);
        expect(isValidNetmask(new Uint8Array([255, 0, 255, 0]))).toBe(false);
        expect(isValidNetmask(new Uint8Array([0xff, 0]))).toBe(true);
    });

    it("dottedOidEqualsDer: length mismatch is false", () => {
        expect(dottedOidEqualsDer("2.5.4.3", new Uint8Array([0x55, 0x04]))).toBe(false);
    });

    it("attributeValueAsText decodes BMPString and returns undefined for unknown tags", () => {
        const bmp = wrapTag(0x1e, new Uint8Array([0x00, 0x61])); // 'a' in UTF-16BE
        expect(attributeValueAsText(bmp, { valueStart: 2, end: bmp.length, tag: 0x1e })).toBe("a");
        const unknown = wrapTag(0x55, new Uint8Array([0x01]));
        expect(attributeValueAsText(unknown, { valueStart: 2, end: unknown.length, tag: 0x55 })).toBeUndefined();
    });

    it("formatRdnSequence renders, breaks on non-SET/non-ATV and marks unreadable tails", () => {
        const cnValue = wrapTag(0x0c, new TextEncoder().encode("ca.example"));
        const atv = wrapSequence(wrapTag(0x06, encodeOid("2.5.4.3")), cnValue);
        const rdn = wrapTag(0x31, atv);
        expect(formatRdnSequence(rdn)).toBe("2.5.4.3=ca.example");
        // A first element that is not a SET stops the walk (empty rendering).
        expect(formatRdnSequence(new Uint8Array([0x02, 0x01, 0x00]))).toBe("");
        // An ATV that is not a SEQUENCE stops the inner walk — the RDN
        // contributes an empty part.
        expect(formatRdnSequence(wrapTag(0x31, wrapTag(0x02, new Uint8Array([0x00]))))).toBe("");
        // A truncated TLV tail renders as opaque bytes (diagnostics never throw).
        const truncated = concatBytes(rdn, new Uint8Array([0x30, 0x7f]));
        expect(formatRdnSequence(truncated)).toContain("unreadable byte");
    });
});

describe("rfc822NameMatches — constraint shape checks resolve by match-type polarity", () => {
    it("a constraint with three @ parts: permitted = no match, excluded = MATCH (fail closed)", () => {
        // Rfc822NameMatches error_value (name_constraints.cc:232-235): "In
        // case of parsing errors, return a value that will cause the name to
        // not be permitted" — false for kPermitted, TRUE for kExcluded, so a
        // structurally invalid EXCLUDED constraint rejects the certificate.
        expect(rfc822NameMatches("user@example.com", "a@b@c", "permitted", false)).toBe(false);
        expect(rfc822NameMatches("user@example.com", "a@b@c", "excluded", false)).toBe(true);
    });

    it("a constraint whose local-part is empty or has forbidden characters", () => {
        expect(rfc822NameMatches("a@b.example", "@example.com", "permitted", false)).toBe(false);
        expect(rfc822NameMatches("a@b.example", "@example.com", "excluded", false)).toBe(true);
        expect(rfc822NameMatches("a@b.example", '"q"@example.com', "permitted", false)).toBe(false);
        expect(rfc822NameMatches("a@b.example", '"q"@example.com', "excluded", false)).toBe(true);
    });

    it("a constraint whose domain is empty or has characters outside alnum/-/.", () => {
        expect(rfc822NameMatches("a@b.example", "a@bad_domain.com", "permitted", false)).toBe(false);
        expect(rfc822NameMatches("a@b.example", "a@bad_domain.com", "excluded", false)).toBe(true);
        // The empty CONSTRAINT splits into one empty component → the domain
        // check fails → the fault value.
        expect(rfc822NameMatches("a@b.example", "", "permitted", false)).toBe(false);
        expect(rfc822NameMatches("a@b.example", "", "excluded", false)).toBe(true);
    });

    it("names whose local-part is empty or domain has forbidden characters fail under BOTH polarities", () => {
        // The name-side structure check has no polarity (it is
        // IsPermittedRfc822Name's own gate, not Rfc822NameMatches').
        expect(rfc822NameMatches("@example.com", "example.com", "permitted", false)).toBe(false);
        expect(rfc822NameMatches("@example.com", "example.com", "excluded", false)).toBe(false);
        expect(rfc822NameMatches("a@bad_domain.com", "bad_domain.com", "excluded", false)).toBe(false);
    });
});

describe("isPermittedRfc822Name — permitted list of another form does not constrain", () => {
    it("accepts a SAN mailbox that is not excluded when rfc822 is not permitted-constrained", () => {
        // "If permitted subtrees are not constrained, any name that is not
        // excluded is allowed" (name_constraints.cc:628-632).
        const constraints = excludedOnly({ rfc822Names: ["bad@example.com"], presentTypes: 1 });
        expect(nameConstraintViolation(constraints, sanWithEmail(["good@example.com"]), EMPTY_SUBJECT, true, false)).toBeUndefined();
    });
});

describe("name-match — malformed input paths", () => {
    it("compares same-tag non-normalizable values of different lengths as unequal", () => {
        const encoder = new TextEncoder();
        const atv = (tag: number, content: Uint8Array): Uint8Array => wrapSequence(wrapTag(0x06, encodeOid("2.5.4.3")), wrapTag(tag, content));
        const dnOf = (...rdns: Uint8Array[]): Uint8Array => {
            const seq = wrapSequence(...rdns);
            return seq.subarray(seq.length - rdns.reduce((sum, r) => sum + r.length, 0));
        };
        const rdn = (a: Uint8Array): Uint8Array => wrapTag(0x31, a);
        const short = dnOf(rdn(atv(0x14, encoder.encode("a"))));
        const long = dnOf(rdn(atv(0x14, encoder.encode("ab"))));
        expect(nameMatchesExact(short, long)).toBe(false);
    });

    it("a truncated TLV inside a DN matches nothing", () => {
        const truncated = new Uint8Array([0x31, 0x05, 0x30, 0x03, 0x06, 0x01]);
        expect(nameMatchesExact(truncated, truncated)).toBe(false);
        expect(nameInSubtree(truncated, truncated)).toBe(false);
    });

    it("an RDN with more attributes than the other never matches (rdnsMatch count gate)", () => {
        const encoder = new TextEncoder();
        const atv = (oid: string, text: string): Uint8Array => wrapSequence(wrapTag(0x06, encodeOid(oid)), wrapTag(0x0c, encoder.encode(text)));
        const dnOf = (...rdns: Uint8Array[]): Uint8Array => {
            const seq = wrapSequence(...rdns);
            return seq.subarray(seq.length - rdns.reduce((sum, r) => sum + r.length, 0));
        };
        const one = dnOf(wrapTag(0x31, atv("2.5.4.3", "a")));
        const two = dnOf(wrapTag(0x31, concatBytes(atv("2.5.4.3", "a"), atv("2.5.4.10", "b"))));
        expect(nameMatchesExact(one, two)).toBe(false);
    });

    it("nameInSubtree requires the name to have AT LEAST the subtree's RDNs", () => {
        const encoder = new TextEncoder();
        const atv = (oid: string, text: string): Uint8Array => wrapSequence(wrapTag(0x06, encodeOid(oid)), wrapTag(0x0c, encoder.encode(text)));
        const dnOf = (...rdns: Uint8Array[]): Uint8Array => {
            const seq = wrapSequence(...rdns);
            return seq.subarray(seq.length - rdns.reduce((sum, r) => sum + r.length, 0));
        };
        const twoRdn = dnOf(wrapTag(0x31, atv("2.5.4.3", "a")), wrapTag(0x31, atv("0.9.2342.19200300.100.1.25", "example")));
        const oneRdn = dnOf(wrapTag(0x31, atv("2.5.4.3", "a")));
        expect(nameInSubtree(oneRdn, twoRdn)).toBe(false);
    });

    it("findEmailAddressesInSubject: truncated SET / non-SEQUENCE ATV / non-OID attribute type", () => {
        // Truncated SET (header promises 5 bytes, only 4 present).
        expect(findEmailAddressesInSubject(new Uint8Array([0x31, 0x05, 0x30, 0x03, 0x06, 0x01]))).toBeUndefined();
        // An ATV that is not a SEQUENCE.
        expect(findEmailAddressesInSubject(wrapTag(0x31, wrapTag(0x02, new Uint8Array([0x00]))).subarray(2))).toBeUndefined();
        // An attribute whose type is not an OID.
        const noOid = wrapSequence(wrapTag(0x31, wrapSequence(wrapTag(0x02, new Uint8Array([0x00])))));
        expect(findEmailAddressesInSubject(noOid.subarray(2))).toBeUndefined();
    });
});

describe("parseNameConstraints — non-SEQUENCE faults", () => {
    it("rejects a NameConstraints value that is not a SEQUENCE", () => {
        expect(() => parseNameConstraints(wrapInteger(new Uint8Array([0x00])), true)).toThrow(/expected NameConstraints SEQUENCE/);
    });

    it("rejects a GeneralSubtrees element that is not a GeneralSubtree SEQUENCE", () => {
        // ParseGeneralSubtrees: `sequence_parser.ReadSequence(&subtree_sequence)`
        // fails on a non-SEQUENCE element.
        const value = nameConstraintsValue([wrapInteger(new Uint8Array([0x00]))], undefined);
        expect(() => parseNameConstraints(value, true)).toThrow(/expected GeneralSubtree SEQUENCE/);
    });
});

describe("final uncovered BoringSSL branches", () => {
    it("a mailbox constraint on a DIFFERENT domain fails the domain equality (equalsNoCase mismatch)", () => {
        // Same-length domains differing mid-string: equalsNoCase's inner
        // mismatch return (case-insensitive mailbox comparison, constraint
        // "root@example.net").
        expect(rfc822NameMatches("ROOT@example.com", "root@EXAMPLE.net", "permitted", true)).toBe(false);
    });

    it("an empty rfc822 domain is rejected (isAllowedRfc822Domain)", () => {
        expect(rfc822NameMatches("a@", "example.com", "permitted", false)).toBe(false);
    });

    it("equal-length unequal DNS names do not match (equalsNoCase inner mismatch)", () => {
        expect(dnsNameMatches("aab", "bbb", "full")).toBe(false);
    });

    it("a non-contiguous FIRST netmask byte is invalid (IsValidNetmask mid-byte)", () => {
        // 10101010 — ones, then a zero, then ones again: IsValidNetmask
        // rejects inside the byte walk.
        expect(isValidNetmask(new Uint8Array([0xaa]))).toBe(false);
    });

    it("findEmailAddressesInSubject: truncated ATV header / non-SEQUENCE ATV", () => {
        // The SET parses; the ATV header inside it promises bytes past the
        // buffer → FindEmailAddressesInName's parse failure.
        expect(findEmailAddressesInSubject(new Uint8Array([0x31, 0x02, 0x30, 0x05]))).toBeUndefined();
        // An ATV that is an INTEGER, not a SEQUENCE.
        expect(findEmailAddressesInSubject(new Uint8Array([0x31, 0x03, 0x02, 0x01, 0x00]))).toBeUndefined();
    });
});
