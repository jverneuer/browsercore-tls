/**
 * nameConstraints processing (RFC 5280 §4.2.1.10), byte-for-byte the behavior
 * of BoringSSL pki/name_constraints.cc at the revision Chromium 140 pins
 * (0a0009998fa180695f3e2071805dc03c9a5f3124 — the file this module is a line-
 * by-line twin of). Chrome never runs a different name-constraint engine for
 * TLS server authentication: cert_verify_proc_builtin.cc just passes
 * KeyPurpose::SERVER_AUTH to the CertPathBuilder and the pki verifier does
 * the rest.
 *
 * Parse (NameConstraints::Parse):
 *   - the extnValue content is ONE SEQUENCE { permittedSubtrees [0] EXPLICIT
 *     GeneralSubtrees OPTIONAL, excludedSubtrees [1] EXPLICIT GeneralSubtrees
 *     OPTIONAL } with no trailing data;
 *   - both subtrees absent is a parse failure — RFC 5280: "Conforming CAs
 *     MUST NOT issue certificates where name constraints is an empty
 *     sequence" (name_constraints.cc:360-366);
 *   - each GeneralSubtrees SEQUENCE must hold ≥ 1 GeneralSubtree, and each
 *     GeneralSubtree is { base GeneralName } with NOTHING after the base:
 *     `if (subtree_sequence.HasMore()) { return false; }` (name_constraints.cc
 *     179-181) rejects an explicit minimum [0] (even minimum=0 — the RFC's
 *     "the minimum MUST be zero" is implemented as "the field must be
 *     omitted, as DEFAULT requires in DER") and a maximum [1] alike;
 *   - an iPAddress base must be 8 or 32 octets with a contiguous-ones netmask
 *     (general_names.cc: RFC 5280 §4.2.1.10 "MUST contain eight (8) octets,
 *     encoded in the style of RFC 4632 (CIDR) … 32 octets"); a dNSName /
 *     rfc822Name base must be ASCII; an unknown tag or a non-ASCII string is
 *     a parse failure (kUnknownGeneralNameType / kFailedParsingGeneralName →
 *     kFailedParsingNameConstraints → ParsedCertificate::Create returns
 *     nullptr) REGARDLESS of the critical flag;
 *   - a constraint in a form the engine does not process (otherName,
 *     x400Address, ediPartyName, uniformResourceIdentifier, registeredID)
 *     PARSES fine and only matters when the extension is critical: Parse
 *     computes `constrained_name_types_ |= present_name_types & (is_critical
 *     ? GENERAL_NAME_ALL_TYPES : kSupportedNameTypes)` (name_constraints.cc
 *     341-343, 356-358), and IsPermittedCert rejects a certificate whose SAN
 *     carries a name of such an unsupported-but-critically-constrained type
 *     (name_constraints.cc:450-454) — the RFC 5280 "MUST either process the
 *     constraint or reject the certificate" branch. The mask is a per-FORM
 *     bitfield (general_names.h gives every GeneralName CHOICE arm its own
 *     bit), so the check intersects forms independently: a critical URI
 *     constraint binds URI SANs and leaves otherName SANs untouched. NON-
 *     critical constraints on unsupported forms are dropped entirely.
 *
 * Enforcement (IsPermittedCert), on every certificate BELOW the constraint
 * holder (never the holder itself — verify_certificate_chain.cc accumulates
 * `name_constraints_list_` in PrepareForNextCertificate and applies it to the
 * NEXT certificates: "Name constraints (RFC 5280 section 6.1.3 step b & c)…
 * If certificate i is self-issued and it is not the final certificate in the
 * path, skip this step for certificate i"; the root is exempt because the
 * loop `continue`s after ProcessRootCertificate — "Don't do any other checks
 * for root certificates" — but its constraints DO apply below it when anchor
 * constraint enforcement is on, which Chromium's net/cert/
 * cert_verify_proc_builtin.cc switches on for explicitly-supplied constrained
 * anchors (`WithEnforceAnchorConstraints` over
 * `additional_trust_anchors_with_constraints`)):
 *   - a DoS guard caps name × constraint combinations at 2^20
 *     (kMaxChecks = 1048576) — exceeding it is a HIGH-severity error, i.e. a
 *     failed verification, exactly like kNotPermittedByNameConstraints;
 *   - the subject's emailAddress attributes are constrained like
 *     rfc822Name SANs ONLY when the certificate has NO subjectAltName (RFC
 *     5280 §4.2.1.10 legacy rule, name_constraints.cc:419-427, 493-519);
 *   - every SAN name is checked against its form's constraints: excluded
 *     subtrees first (a match = excluded), then — only when at least one
 *     permitted subtree of THAT form exists (`present_name_types` gate, e.g.
 *     name_constraints.cc:657 "If permitted subtrees are not constrained, any
 *     name that is not excluded is allowed") — the permitted match;
 *   - an rfc822Name CONSTRAINT that is itself structurally invalid (more
 *     than one "@", a local-part or domain with forbidden characters, an
 *     empty domain) resolves by Rfc822NameMatches' match-type polarity:
 *     "In case of parsing errors, return a value that will cause the name to
 *     not be permitted" — error_value is FALSE for a permitted-subtree
 *     constraint (the fault does not match) and TRUE for an excluded one
 *     (the fault MATCHES, so the certificate is REJECTED — fail closed,
 *     name_constraints.cc:232-235);
 *   - a dNSName SAN is matched case-insensitively with suffix semantics
 *     (DNSNameMatches): the empty constraint matches everything, a trailing
 *     dot is stripped from BOTH sides (once), a leading-dot constraint
 *     matches subdomains ONLY ("foo.bar.com matches constraint .bar.com, but
 *     bar.com doesn't" — name_constraints.cc:109-114), the label boundary is
 *     enforced ("foobar.com is not a match for bar.com" — 120-122), and
 *     wildcards are literal strings with one special case: "*.bar.com" is
 *     EXCLUDED by constraint "foo.bar.com" (any expansion could hit it —
 *     WILDCARD_PARTIAL_MATCH, 646-652) and PERMITTED only by a constraint
 *     that would match every expansion ("*.bar.com should match a constraint
 *     of bar.com, but not foo.bar.com" — WILDCARD_FULL_MATCH, 661-668);
 *   - the subject DN (and SAN directoryNames) are matched as DNs: subtree =
 *     prefix-of-RDNs-in-order with per-attribute normalization
 *     (VerifyNameInSubtree / verify_name_match.cc) — via name-match.ts;
 *   - iPAddress SANs match constraint ranges by netmask; a family with no
 *     range of its own is simply never matched, so an IPv6 SAN under
 *     IPv4-only permitted subtrees is NOT permitted (IPAddressMatchesWith
 *     Netmask returns false for differing lengths — "If they're different
 *     lengths, they're not in the same family");
 *   - the subject DN is checked against directoryName constraints even when a
 *     SAN is present, UNLESS the subject is empty (RFC 5280 §4.1.2.6
 *     empty-subject-with-SAN shape: name_constraints.cc:529-531 "only needs
 *     to avoid the IsPermittedDirectoryName check against an empty subject in
 *     such a case");
 *   - commonName is NEVER checked: "Note that this method does not check
 *     hostname or IP address in commonName, which is deprecated
 *     (crbug.com/308330)" (name_constraints.h:59-60) — and a certificate with
 *     an empty or SAN-less name set is NOT rejected for that reason alone
 *     (every check in IsPermittedCert iterates the names actually present).
 */

import { readTlv } from "./der.js";
import { TlsHandshakeError } from "../errors.js";
import {
    GENERAL_NAME_TAGS,
    formatIpAddress,
    formatRdnSequence,
    ipAddressMatchesWithNetmask,
    parseGeneralName,
    type GeneralNames,
} from "./general-names.js";
import { findEmailAddressesInSubject, nameInSubtree } from "./name-match.js";

/** The bit for each constrained GeneralName form (kSupportedNameTypes layout). */
const CONSTRAINABLE = {
    rfc822: 1,
    dns: 2,
    directory: 4,
    ip: 8,
} as const;

/** The forms BoringSSL fully supports (name_constraints.cc:46-48). */
const SUPPORTED_NAME_TYPES = CONSTRAINABLE.rfc822 | CONSTRAINABLE.dns | CONSTRAINABLE.directory | CONSTRAINABLE.ip;

/** IsPermittedCert's DoS ceiling (name_constraints.cc:384): 1 << 20 combinations. */
const MAX_NAME_CONSTRAINT_CHECKS = 1048576;

/**
 * The parsed subtrees of one nameConstraints side: the four processed forms
 * plus `presentTypes` — which SUPPORTED forms OCCURRED (BoringSSL
 * `present_name_types`), the gate that decides whether the permitted list
 * constrains a form at all — and `unsupportedTags`, the unsupported-form
 * bases that occurred (the per-form intersection side of the
 * critical-unsupported-form rule).
 */
export interface GeneralSubtrees {
    readonly dnsNames: readonly string[];
    readonly rfc822Names: readonly string[];
    /** RDNSequence VALUE bytes (outer SEQUENCE tag stripped), like BoringSSL stores. */
    readonly directoryNames: readonly Uint8Array[];
    /** {address, netmask} pairs, each half 4 or 16 bytes. */
    readonly ipRanges: readonly { readonly address: Uint8Array; readonly netmask: Uint8Array }[];
    /** GeneralName tag bytes of unsupported-form bases (otherName/x400/ediParty/registeredID/URI). */
    readonly unsupportedTags: ReadonlySet<number>;
    /** Bitmask of the CONSTRAINABLE (supported) forms that occurred. */
    readonly presentTypes: number;
}

const EMPTY_SUBTREES: GeneralSubtrees = {
    dnsNames: Object.freeze([]),
    rfc822Names: Object.freeze([]),
    directoryNames: Object.freeze([]),
    ipRanges: Object.freeze([]),
    unsupportedTags: new Set<number>(),
    presentTypes: 0,
};

/**
 * The parsed nameConstraints of one certificate: both subtree sets, the
 * constrained-type mask for the four SUPPORTED forms (BoringSSL
 * `constrained_name_types_`), and — only when the extension is critical —
 * the unsupported-form tags it constrains. The unsupported set is per-FORM
 * tag, never a collapsed marker: the SAN-side check intersects tags
 * independently, exactly the general_names.h bitfield semantics behind
 * name_constraints.cc:450-454 (a critical URI constraint must not reject an
 * otherName SAN).
 */
export interface NameConstraints {
    readonly permittedSubtrees: GeneralSubtrees;
    readonly excludedSubtrees: GeneralSubtrees;
    readonly constrainedTypes: number;
    /** Unsupported-form tags constrained critically (empty when non-critical). */
    readonly constrainedUnsupportedTags: ReadonlySet<number>;
    readonly isCritical: boolean;
}

/**
 * Parse the nameConstraints extnValue content (unwrapped OCTET STRING) — the
 * NameConstraints::Parse twin. Throws the typed certificate-phase error on
 * any fault: BoringSSL runs this for EVERY nameConstraints extension in
 * ParsedCertificate::Create and `kFailedParsingNameConstraints` rejects the
 * certificate ("Failed parsing name constraints"), critical or not.
 */
export function parseNameConstraints(value: Uint8Array, isCritical: boolean): NameConstraints {
    // NameConstraints ::= SEQUENCE { permittedSubtrees [0] OPTIONAL,
    //                                 excludedSubtrees [1] OPTIONAL }
    const seq = readTlv(value, 0);
    if (seq.tag !== 0x30) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error("nameConstraints: expected NameConstraints SEQUENCE"),
        });
    }
    // "By definition the input was a single NameConstraints sequence, so
    // there shouldn't be unconsumed data" (extension_parser.HasMore()).
    if (seq.end !== value.length) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error("nameConstraints: trailing data after the NameConstraints SEQUENCE"),
        });
    }
    let o = seq.valueStart;
    let permitted: GeneralSubtrees | undefined;
    let excluded: GeneralSubtrees | undefined;
    // ReadOptionalTag([0]) then ReadOptionalTag([1]) — each side is OPTIONAL
    // and an excluded-only extension starts with [1].
    if (o < seq.end) {
        const tag = readTlv(value, o);
        if (tag.tag === 0xa0) {
            permitted = parseGeneralSubtrees(value.subarray(tag.valueStart, tag.end));
            o = tag.end;
        }
    }
    if (o < seq.end) {
        const tag = readTlv(value, o);
        if (tag.tag === 0xa1) {
            excluded = parseGeneralSubtrees(value.subarray(tag.valueStart, tag.end));
            o = tag.end;
        }
    }
    if (o !== seq.end) {
        // sequence_parser.HasMore() after both optional reads — an element
        // that is neither [0] nor [1] (or an extra one) is the fault.
        throw new TlsHandshakeError("certificate", {
            cause: new Error("nameConstraints: unexpected element (only [0] permittedSubtrees and [1] excludedSubtrees are allowed)"),
        });
    }
    // RFC 5280 §4.2.1.10 via name_constraints.cc:360-366: at least one side
    // MUST be present.
    if (permitted === undefined && excluded === undefined) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error(
                "nameConstraints: empty sequence — RFC 5280 §4.2.1.10 requires permittedSubtrees or excludedSubtrees to be present",
            ),
        });
    }
    const permittedSubtrees = permitted ?? EMPTY_SUBTREES;
    const excludedSubtrees = excluded ?? EMPTY_SUBTREES;
    // Parse's constrained-type computation: the four supported forms
    // constrain through the match functions regardless of criticality;
    // unsupported forms count ONLY when the extension is critical, and as
    // their own tags (name_constraints.cc:341-343, 356-358 —
    // `present_name_types & (is_critical ? GENERAL_NAME_ALL_TYPES :
    // kSupportedNameTypes)` over the per-form general_names.h bits).
    const constrainedTypes = (permittedSubtrees.presentTypes | excludedSubtrees.presentTypes) & SUPPORTED_NAME_TYPES;
    const constrainedUnsupportedTags = isCritical
        ? new Set([...permittedSubtrees.unsupportedTags, ...excludedSubtrees.unsupportedTags])
        : new Set<number>();
    return { permittedSubtrees, excludedSubtrees, constrainedTypes, constrainedUnsupportedTags, isCritical };
}

/**
 * Parse one GeneralSubtrees value — the CONTENT of the [0]/[1] element, which
 * per RFC 5280's IMPLICIT-tagged `[0] GeneralSubtrees` IS the
 * `GeneralSubtrees ::= SEQUENCE SIZE (1..MAX) OF GeneralSubtree` (openssl's
 * wire form, and exactly what BoringSSL's ParseGeneralSubtrees walks:
 * ReadOptionalTag hands it the [0] content and
 * `sequence_parser.ReadSequence(&subtree_sequence)` reads each GeneralSubtree
 * SEQUENCE from it). Each GeneralSubtree is SEQUENCE { base GeneralName }
 * with NO minimum/maximum/trailing element.
 */
function parseGeneralSubtrees(value: Uint8Array): GeneralSubtrees {
    // "The GeneralSubtrees sequence should have at least 1 element" — an
    // empty [0]/[1] is a parse failure (name_constraints.cc:146-148,
    // `if (!sequence_parser.HasMore()) { return false; }`).
    if (value.length === 0) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error("nameConstraints: GeneralSubtrees must have at least one element"),
        });
    }
    const dnsNames: string[] = [];
    const rfc822Names: string[] = [];
    const directoryNames: Uint8Array[] = [];
    const ipRanges: { address: Uint8Array; netmask: Uint8Array }[] = [];
    const unsupportedTags = new Set<number>();
    let presentTypes = 0;
    let o = 0;
    while (o < value.length) {
        const subtree = readTlv(value, o);
        if (subtree.tag !== 0x30) {
            throw new TlsHandshakeError("certificate", {
                cause: new Error("nameConstraints: expected GeneralSubtree SEQUENCE"),
            });
        }
        let p = subtree.valueStart;
        const base = readTlv(value, p);
        p = base.end;
        // "the minimum and maximum fields appear uncommon enough that
        // implementing that isn't useful": ANY element after the base — an
        // explicit minimum [0] (even the DEFAULT value 0) or a maximum [1] —
        // fails the parse (name_constraints.cc:179-181).
        if (p !== subtree.end) {
            throw new TlsHandshakeError("certificate", {
                cause: new Error(
                    "nameConstraints: GeneralSubtree carries minimum/maximum — RFC 5280 §4.2.1.10 requires minimum omitted (DEFAULT 0) and maximum absent",
                ),
            });
        }
        const parsed = parseGeneralName(value, base, "address-and-netmask", "nameConstraints");
        if (parsed === undefined) {
            // An unprocessed name form (otherName/x400/ediParty/registeredID);
            // remember the tag for the critical-unsupported-form rule.
            unsupportedTags.add(base.tag);
        } else {
            switch (parsed.kind) {
                case "dns":
                    dnsNames.push(parsed.value);
                    presentTypes |= CONSTRAINABLE.dns;
                    break;
                case "rfc822":
                    rfc822Names.push(parsed.value);
                    presentTypes |= CONSTRAINABLE.rfc822;
                    break;
                case "ip": {
                    const half = parsed.value.length / 2;
                    ipRanges.push({ address: parsed.value.subarray(0, half), netmask: parsed.value.subarray(half) });
                    presentTypes |= CONSTRAINABLE.ip;
                    break;
                }
                case "directory":
                    directoryNames.push(parsed.value);
                    presentTypes |= CONSTRAINABLE.directory;
                    break;
                case "uri":
                    // uniformResourceIdentifier parses (validated ASCII) but
                    // is not a processed form — kSupportedNameTypes omits it.
                    unsupportedTags.add(GENERAL_NAME_TAGS.uniformResourceIdentifier);
                    break;
            }
        }
        o = subtree.end;
    }
    return {
        dnsNames: Object.freeze(dnsNames),
        rfc822Names: Object.freeze(rfc822Names),
        directoryNames: Object.freeze(directoryNames),
        ipRanges: Object.freeze(ipRanges),
        unsupportedTags: new Set(unsupportedTags),
        presentTypes,
    };
}

// ---------------------------------------------------------------------------
// DNS matching — DNSNameMatches (name_constraints.cc:67-123), verbatim rules.
// ---------------------------------------------------------------------------

/**
 * WildcardMatchType (name_constraints.cc:54): excluded subtrees use
 * PARTIAL ("*.bar.com" matches constraint "foo.bar.com" — any expansion of
 * the wildcard could land in the excluded subtree); permitted subtrees use
 * FULL ("*.bar.com" matches "bar.com" but not "foo.bar.com" — the constraint
 * must hold for EVERY expansion).
 */
type WildcardMatchType = "partial" | "full";

/**
 * ASCII case-insensitive suffix test (string_util::EndsWithNoCase). Byte-wise
 * comparison: names and constraints are ASCII-validated at parse time
 * (kDnsNameNotAscii / kRFC822NameNotAscii), so code points are bytes here.
 */
function endsWithNoCase(name: string, suffix: string): boolean {
    if (name.length < suffix.length) {
        return false;
    }
    const offset = name.length - suffix.length;
    for (let i = 0; i < suffix.length; i++) {
        if (asciiLower(name.codePointAt(offset + i) ?? -1) !== asciiLower(suffix.codePointAt(i) ?? -1)) {
            return false;
        }
    }
    return true;
}

/** ASCII case-insensitive equality (string_util::IsEqualNoCase). */
function equalsNoCase(a: string, b: string): boolean {
    if (a.length !== b.length) {
        return false;
    }
    for (let i = 0; i < a.length; i++) {
        if (asciiLower(a.codePointAt(i) ?? -1) !== asciiLower(b.codePointAt(i) ?? -1)) {
            return false;
        }
    }
    return true;
}

function asciiLower(code: number): number {
    return code >= 65 && code <= 90 ? code + 32 : code;
}

/**
 * DNSNameMatches: does `name` fall in the subtree of `dnsConstraint`?
 *
 * RFC 5280 §4.2.1.10 (quoted in the BoringSSL source): "DNS name restrictions
 * are expressed as host.example.com. Any DNS name that can be constructed by
 * simply adding zero or more labels to the left-hand side of the name
 * satisfies the name constraint. For example, www.host.example.com would
 * satisfy the constraint but host1.example.com would not."
 *
 * Rule by rule (name_constraints.cc:69-122):
 *   - the EMPTY constraint matches everything ("Everything matches the empty
 *     DNS name constraint");
 *   - ONE trailing dot is stripped from name and constraint alike
 *     ("Normalize absolute DNS names by removing the trailing dot, if any");
 *   - wildcard partial-match: a name "*.<domain>" matches a constraint whose
 *     own part after the first dot equals <domain> (exclusions only);
 *   - the suffix test is case-insensitive; equal length = exact match;
 *   - a constraint with a LEADING dot strips it and then only subdomains
 *     match ("foo.bar.com matches constraint .bar.com, but bar.com doesn't");
 *   - otherwise the character before the matched suffix must be a label
 *     boundary dot ("Trailing text matches, but not in a subtree (e.g.,
 *     foobar.com is not a match for bar.com)").
 */
export function dnsNameMatches(name: string, dnsConstraint: string, wildcardMatching: WildcardMatchType): boolean {
    // Everything matches the empty DNS name constraint.
    if (dnsConstraint.length === 0) {
        return true;
    }
    // Normalize absolute DNS names by removing the trailing dot, if any (one
    // dot only — a name of just "." normalizes to the empty string, which
    // then fails every non-empty constraint's suffix test).
    let namePart = name;
    if (namePart.length > 0 && namePart.endsWith(".")) {
        namePart = namePart.slice(0, -1);
    }
    let constraintPart = dnsConstraint;
    if (constraintPart.length > 0 && constraintPart.endsWith(".")) {
        constraintPart = constraintPart.slice(0, -1);
    }
    // Wildcard partial-match handling ("*.bar.com" matching name constraint
    // "foo.bar.com"). Only when the name starts "*." and the constraint has a
    // dot: the wildcard's domain must equal the constraint's domain part.
    if (wildcardMatching === "partial" && namePart.length > 2 && namePart.startsWith("*.")) {
        const dotPos = constraintPart.indexOf(".");
        if (dotPos !== -1) {
            const constraintDomain = constraintPart.slice(dotPos + 1);
            const wildcardDomain = namePart.slice(2);
            if (equalsNoCase(wildcardDomain, constraintDomain)) {
                return true;
            }
        }
    }
    if (!endsWithNoCase(namePart, constraintPart)) {
        return false;
    }
    // Exact match.
    if (namePart.length === constraintPart.length) {
        return true;
    }
    // If dNSName constraint starts with a dot, only subdomains should match.
    if (constraintPart.startsWith(".")) {
        constraintPart = constraintPart.slice(1);
    }
    // Subtree match: the character before the suffix must be a dot.
    if (namePart.length > constraintPart.length && namePart[namePart.length - constraintPart.length - 1] === ".") {
        return true;
    }
    // Trailing text matches, but not in a subtree (e.g., "foobar.com" is not
    // a match for "bar.com").
    return false;
}

// ---------------------------------------------------------------------------
// rfc822 matching — Rfc822NameMatches (name_constraints.cc:228-284).
// ---------------------------------------------------------------------------

/**
 * Which subtree side a constraint sits on — BoringSSL's Rfc822NameMatchType
 * (name_constraints.cc:227). The polarity decides STRUCTURAL FAULTS of the
 * CONSTRAINT: "In case of parsing errors, return a value that will cause the
 * name to not be permitted" — the fault value is FALSE for a permitted
 * constraint (the fault does not match) and TRUE for an excluded one (the
 * fault MATCHES, so the certificate is rejected — fail closed,
 * name_constraints.cc:232-235).
 */
export type Rfc822NameMatchType = "permitted" | "excluded";

/**
 * RFC 5280 §4.2.1.10 mailbox matching: constraint "root@example.com" pins one
 * mailbox; ".example.com" matches every address whose domain ends with
 * ".example.com"; "example.com" matches every address at that host
 * (domain equality). Names with a local-part that uses characters outside the
 * unquoted atext set or more than one "@" never match (IsPermittedRfc822Name's
 * own structure check); CONSTRAINTS with such faults, more than one "@", or a
 * domain with characters outside alnum/-/. resolve to the match-type's fault
 * value (IsAllowedRfc822LocalPart / IsAllowedRfc822Domain: "we don't
 * implement [RFC 2821 mailbox parsing] either, but do something a bit more
 * fail-safe by rejecting any addresses that contain characters that are not
 * allowed in the non-quoted formats").
 */
export function rfc822NameMatches(
    name: string,
    rfc822Constraint: string,
    matchType: Rfc822NameMatchType,
    caseInsensitiveLocalPart: boolean,
): boolean {
    const nameComponents = name.split("@");
    if (nameComponents.length !== 2) {
        // IsPermittedRfc822Name: "just fail if @ appears more than once" (or
        // zero times).
        return false;
    }
    const localPart = nameComponents[0] ?? "";
    const domain = nameComponents[1] ?? "";
    if (!isAllowedRfc822LocalPart(localPart) || !isAllowedRfc822Domain(domain)) {
        return false;
    }
    // "In case of parsing errors, return a value that will cause the name to
    // not be permitted" (name_constraints.cc:232-235): an excluded fault
    // matches — the certificate is rejected; a permitted fault does not.
    const errorValue = matchType === "excluded";
    const constraintComponents = rfc822Constraint.split("@");
    let constraintLocalPart = "";
    let constraintDomain: string;
    if (constraintComponents.length === 1) {
        constraintDomain = constraintComponents[0] ?? "";
    } else if (constraintComponents.length === 2) {
        constraintLocalPart = constraintComponents[0] ?? "";
        if (!isAllowedRfc822LocalPart(constraintLocalPart)) {
            return errorValue;
        }
        constraintDomain = constraintComponents[1] ?? "";
    } else {
        // "If we did the full parsing then it is possible for a @ to be in a
        // quoted local-part of the name, but we don't do that, so just error
        // if @ appears more than once" (name_constraints.cc:244-248).
        return errorValue;
    }
    if (!isAllowedRfc822Domain(constraintDomain)) {
        return errorValue;
    }
    if (constraintLocalPart.length > 0) {
        return (caseInsensitiveLocalPart ? equalsNoCase(localPart, constraintLocalPart) : localPart === constraintLocalPart) &&
            equalsNoCase(domain, constraintDomain);
    }
    if (constraintDomain.length > 0 && constraintDomain.startsWith(".")) {
        return endsWithNoCase(domain, constraintDomain);
    }
    return equalsNoCase(domain, constraintDomain);
}

function isAlphaDigit(c: string): boolean {
    return (c >= "0" && c <= "9") || (c >= "a" && c <= "z") || (c >= "A" && c <= "Z");
}

function isAllowedRfc822LocalPart(localPart: string): boolean {
    if (localPart.length === 0) {
        return false;
    }
    const allowed = "!#$%&'*+-/=?^_`{|}~.";
    for (const c of localPart) {
        if (!isAlphaDigit(c) && !allowed.includes(c)) {
            return false;
        }
    }
    return true;
}

function isAllowedRfc822Domain(domain: string): boolean {
    if (domain.length === 0) {
        return false;
    }
    for (const c of domain) {
        if (!isAlphaDigit(c) && c !== "-" && c !== ".") {
            return false;
        }
    }
    return true;
}

// ---------------------------------------------------------------------------
// IsPermittedCert — the per-certificate enforcement decision.
// ---------------------------------------------------------------------------

/**
 * The discriminated outcome of checking one certificate against one
 * constraint holder (BoringSSL adds kNotPermittedByNameConstraints or
 * kTooManyNameConstraintChecks, both SEVERITY_HIGH): everything else
 * resolves to permitted.
 */
export type NameConstraintViolation =
    | { readonly kind: "excluded"; readonly form: string; readonly name: string }
    | { readonly kind: "not-permitted"; readonly form: string; readonly name: string }
    | { readonly kind: "unsupported-name-form"; readonly form: string }
    | { readonly kind: "subject-email-unreadable" }
    | { readonly kind: "too-many-checks" };

/**
 * The excluded / not-permitted outcomes that name an offending name — the
 * shape the SAN/subject checkers return, so the caller can render the name.
 */
type NamedNameConstraintViolation = Extract<NameConstraintViolation, { readonly kind: "excluded" | "not-permitted" }>;

/** Human-readable form labels for diagnostics (the RFC 5280 CHOICE arm names). */
const FORM_LABELS = {
    rfc822: "rfc822Name",
    dns: "dNSName",
    directory: "directoryName",
    ip: "iPAddress",
    unsupported: "unsupported name form",
} as const;

/**
 * IsPermittedCert (name_constraints.cc:375-537): is `subject` — its SANs
 * (`san`, null when the extension is absent) and its subject DN (RDNSequence
 * VALUE bytes) — permitted by `constraints`? `subjectIsTarget` mirrors
 * BoringSSL's `is_target_cert` in the caller's self-issued exemption
 * ("(!IsSelfIssued(cert) || is_target_cert)"): a self-issued NON-target
 * certificate skips the check entirely.
 *
 * Returns undefined (permitted) or the discriminated violation.
 */
export function nameConstraintViolation(
    constraints: NameConstraints,
    san: GeneralNames | null,
    subjectValue: Uint8Array,
    subjectIsTarget: boolean,
    isSelfIssued: boolean,
): NameConstraintViolation | undefined {
    // RFC 5280 §6.1.3 step b & c via verify_certificate_chain.cc:1177-1178:
    // "If certificate i is self-issued and it is not the final certificate in
    // the path, skip this step for certificate i."
    if (isSelfIssued && !subjectIsTarget) {
        return undefined;
    }

    // DoS guard (name_constraints.cc:384-416): constraint × name combinations
    // above 2^20 fail (kTooManyNameConstraintChecks, SEVERITY_HIGH). The
    // SAN-less branch counts the raw subject bytes instead of names.
    let nameCount: number;
    let constraintCount: number;
    if (san === null) {
        // SAN-less branch counts the raw subject bytes instead of names
        // (name_constraints.cc:405-409).
        constraintCount =
            constraints.excludedSubtrees.directoryNames.length + constraints.permittedSubtrees.directoryNames.length;
        nameCount = subjectValue.length;
    } else {
        nameCount =
            san.rfc822Names.length + san.dnsNames.length + san.directoryNames.length + san.ipAddresses.length;
        constraintCount =
            constraints.excludedSubtrees.rfc822Names.length +
            constraints.permittedSubtrees.rfc822Names.length +
            constraints.excludedSubtrees.dnsNames.length +
            constraints.permittedSubtrees.dnsNames.length +
            constraints.excludedSubtrees.directoryNames.length +
            constraints.permittedSubtrees.directoryNames.length +
            constraints.excludedSubtrees.ipRanges.length +
            constraints.permittedSubtrees.ipRanges.length;
    }
    if (constraintCount * nameCount > MAX_NAME_CONSTRAINT_CHECKS) {
        return { kind: "too-many-checks" };
    }

    // The subject emailAddress fallback applies ONLY when there is no SAN
    // extension at all (name_constraints.cc:419-427).
    let subjectEmails: readonly string[] = [];
    if (san === null && (constraints.constrainedTypes & CONSTRAINABLE.rfc822) !== 0) {
        const found = findEmailAddressesInSubject(subjectValue);
        if (found === undefined) {
            // "Error parsing |subject_rdn_sequence|" → kNotPermittedByName
            // Constraints.
            return { kind: "subject-email-unreadable" };
        }
        subjectEmails = found;
    }

    if (san !== null) {
        // Unsupported-but-critically-constrained forms: any SAN of such a
        // type rejects ("the application MUST either process the constraint
        // or reject the certificate" — name_constraints.cc:450-454). The
        // intersection is PER FORM (general_names.h gives every CHOICE arm
        // its own bit, so `constrained_name_types() & present_name_types &
        // ~kSupportedNameTypes` binds each form independently): a critical
        // URI constraint must not reject an otherName SAN.
        for (const tag of san.presentTags) {
            if (constraints.constrainedUnsupportedTags.has(tag)) {
                return {
                    kind: "unsupported-name-form",
                    form: `${FORM_LABELS.unsupported} (tag 0x${tag.toString(16)})`,
                };
            }
        }

        if ((constraints.constrainedTypes & CONSTRAINABLE.rfc822) !== 0) {
            // SAN rfc822Names are matched with the case-SENSITIVE local-part
            // (IsPermittedRfc822Name's case_insensitive_exclude_localpart =
            // false); the subject fallback below uses case-insensitive.
            for (const rfc822Name of san.rfc822Names) {
                const verdict = isPermittedRfc822Name(constraints, rfc822Name, false);
                if (verdict !== undefined) {
                    return verdict;
                }
            }
        }
        for (const dnsName of san.dnsNames) {
            const verdict = isPermittedDnsName(constraints, dnsName);
            if (verdict !== undefined) {
                return verdict;
            }
        }
        for (const directoryName of san.directoryNames) {
            const verdict = isPermittedDirectoryName(constraints, directoryName);
            if (verdict !== undefined) {
                return { ...verdict, name: formatRdnSequence(directoryName) };
            }
        }
        for (const ipAddress of san.ipAddresses) {
            const verdict = isPermittedIp(constraints, ipAddress);
            if (verdict !== undefined) {
                return { ...verdict, name: formatIpAddress(ipAddress) };
            }
        }
    }

    // The legacy subject-emailAddress check (name_constraints.cc:493-519),
    // matched with a case-INSENSITIVE local-part for exclusions ("this
    // implementation will do case-insensitive match for excluded names from
    // the subject to avoid potentially allowing something that wasn't
    // expected" — IsPermittedRfc822Name's case_insensitive_exclude flag).
    for (const rfc822Name of subjectEmails) {
        const verdict = isPermittedRfc822Name(constraints, rfc822Name, true);
        if (verdict !== undefined) {
            return verdict;
        }
    }

    // Subject DN vs directoryName constraints — skipped for the RFC 5280
    // §4.1.2.6 empty-subject-with-SAN shape (name_constraints.cc:529-531).
    if (san !== null && subjectValue.length === 0) {
        return undefined;
    }
    const subjectVerdict = isPermittedDirectoryName(constraints, subjectValue);
    if (subjectVerdict !== undefined) {
        return { ...subjectVerdict, name: formatRdnSequence(subjectValue) };
    }
    return undefined;
}

/** IsPermittedRfc822Name (name_constraints.cc:539-643). */
function isPermittedRfc822Name(constraints: NameConstraints, name: string, caseInsensitiveLocalPart: boolean): NamedNameConstraintViolation | undefined {
    // Structural sanity of the NAME itself (the constraint's structure is
    // checked inside rfc822NameMatches): a name with two @s or forbidden
    // characters fails ("in case of parsing errors, return a value that will
    // cause the name to not be permitted").
    const components = name.split("@");
    if (components.length !== 2) {
        return { kind: "not-permitted", form: FORM_LABELS.rfc822, name };
    }
    if (!isAllowedRfc822LocalPart(components[0] ?? "") || !isAllowedRfc822Domain(components[1] ?? "")) {
        return { kind: "not-permitted", form: FORM_LABELS.rfc822, name };
    }
    for (const excludedName of constraints.excludedSubtrees.rfc822Names) {
        if (rfc822NameMatches(name, excludedName, "excluded", caseInsensitiveLocalPart)) {
            return { kind: "excluded", form: FORM_LABELS.rfc822, name };
        }
    }
    // "If permitted subtrees are not constrained, any name that is not
    // excluded is allowed."
    if ((constraints.permittedSubtrees.presentTypes & CONSTRAINABLE.rfc822) === 0) {
        return undefined;
    }
    for (const permittedName of constraints.permittedSubtrees.rfc822Names) {
        // The PERMITTED call passes /*case_insenitive_local_part=*/false
        // (name_constraints.cc:634-640): the mailbox-pinning comparison is
        // exact, whichever operand supplied the flag.
        if (rfc822NameMatches(name, permittedName, "permitted", false)) {
            return undefined;
        }
    }
    return { kind: "not-permitted", form: FORM_LABELS.rfc822, name };
}

/** IsPermittedDNSName (name_constraints.cc:645-671). */
function isPermittedDnsName(constraints: NameConstraints, name: string): NamedNameConstraintViolation | undefined {
    for (const excludedName of constraints.excludedSubtrees.dnsNames) {
        // "consider it a match if the constraint would match any expansion of
        // the wildcard" — WILDCARD_PARTIAL_MATCH.
        if (dnsNameMatches(name, excludedName, "partial")) {
            return { kind: "excluded", form: FORM_LABELS.dns, name };
        }
    }
    if ((constraints.permittedSubtrees.presentTypes & CONSTRAINABLE.dns) === 0) {
        return undefined;
    }
    for (const permittedName of constraints.permittedSubtrees.dnsNames) {
        // "consider it a match only if the constraint would match all
        // expansions of the wildcard" — WILDCARD_FULL_MATCH.
        if (dnsNameMatches(name, permittedName, "full")) {
            return undefined;
        }
    }
    return { kind: "not-permitted", form: FORM_LABELS.dns, name };
}

/** IsPermittedDirectoryName (name_constraints.cc:673-694). */
function isPermittedDirectoryName(constraints: NameConstraints, nameValue: Uint8Array): NamedNameConstraintViolation | undefined {
    for (const excludedName of constraints.excludedSubtrees.directoryNames) {
        if (nameInSubtree(nameValue, excludedName)) {
            return { kind: "excluded", form: FORM_LABELS.directory, name: "" };
        }
    }
    if ((constraints.permittedSubtrees.presentTypes & CONSTRAINABLE.directory) === 0) {
        return undefined;
    }
    for (const permittedName of constraints.permittedSubtrees.directoryNames) {
        if (nameInSubtree(nameValue, permittedName)) {
            return undefined;
        }
    }
    return { kind: "not-permitted", form: FORM_LABELS.directory, name: "" };
}

/** IsPermittedIP (name_constraints.cc:696-718). */
function isPermittedIp(constraints: NameConstraints, ip: Uint8Array): NamedNameConstraintViolation | undefined {
    for (const excludedIp of constraints.excludedSubtrees.ipRanges) {
        if (ipAddressMatchesWithNetmask(ip, excludedIp.address, excludedIp.netmask)) {
            return { kind: "excluded", form: FORM_LABELS.ip, name: formatIpAddress(ip) };
        }
    }
    if ((constraints.permittedSubtrees.presentTypes & CONSTRAINABLE.ip) === 0) {
        return undefined;
    }
    for (const permittedIp of constraints.permittedSubtrees.ipRanges) {
        if (ipAddressMatchesWithNetmask(ip, permittedIp.address, permittedIp.netmask)) {
            return undefined;
        }
    }
    return { kind: "not-permitted", form: FORM_LABELS.ip, name: formatIpAddress(ip) };
}
