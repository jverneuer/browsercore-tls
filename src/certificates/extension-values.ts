/**
 * Extension VALUE parsing at certificate-parse time (Part B parity).
 *
 * BoringSSL's ParsedCertificate::Initialize (pki/parsed_certificate.cc at the
 * revision Chromium 140 pins, 0a0009998fa180695f3e2071805dc03c9a5f3124) parses
 * the VALUE of every extension below — critical or NOT — and rejects the whole
 * certificate when the parse fails (`errors->AddError(kFailedParsing…);
 * return nullptr;`). This module carries the strict value parsers for the
 * extensions whose values this package previously ignored when non-critical;
 * the reviewers' finding was exactly that gap: the package accepted
 * certificates Chrome rejects because their NON-critical extension values
 * were malformed.
 *
 * The complete BoringSSL parse-time value set (parsed_certificate.cc:154-288):
 *   basicConstraints, keyUsage, extendedKeyUsage, subjectAltName,
 *   nameConstraints, authorityInfoAccess, certificatePolicies,
 *   policyConstraints, policyMappings, inhibitAnyPolicy,
 *   subjectKeyIdentifier, authorityKeyIdentifier. The first five already have
 *   strict parsers (cert-extensions.ts / general-names.ts /
 *   name-constraints.ts); THIS module owns the rest:
 *
 *   - authorityInfoAccess — ParseAuthorityInfoAccessURIs: SEQUENCE SIZE
 *     (1..MAX) OF AccessDescription { accessMethod OID, accessLocation
 *     GeneralName }, nothing trailing; a URI accessLocation must be ASCII.
 *   - certificatePolicies — ParseCertificatePoliciesExtensionOids with
 *     fail_parsing_unknown_qualifier_oids = FALSE (the parse-time call):
 *     structure must be exact (≥1 PolicyInformation, each { policyIdentifier
 *     OID, qualifiers SEQUENCE(1..MAX) OF PolicyQualifierInfo { qualifierId
 *     OID, qualifier ANY } } optional-but-nonempty-when-present, no trailing
 *     data, no duplicate policy OID) but ANY qualifier OID is tolerated
 *     EXCEPT under the anyPolicy identifier — "When qualifiers are used with
 *     the special policy anyPolicy, they MUST be limited to the qualifiers
 *     identified in this section" (RFC 5280 §4.2.1.4): id-qt-cps or
 *     id-qt-unotice only. (The spec assumption that unknown qualifier OIDs
 *     fail at parse time is BoringSSL's CRITICAL-handling mode, not its
 *     parse-time mode; critical acceptance is decided separately by
 *     extension-policy.ts.)
 *   - policyConstraints — ParsePolicyConstraints: SEQUENCE with at least one
 *     of requireExplicitPolicy [0] / inhibitPolicyMapping [1], each an
 *     implicitly-tagged INTEGER that must decode as a uint8 (ParseUint8:
 *     minimal, non-negative), nothing trailing — RFC 5280: "Conforming CAs
 *     MUST NOT issue certificates where policy constraints is an empty
 *     sequence".
 *   - policyMappings — ParsePolicyMappings: SEQUENCE SIZE (1..MAX) OF
 *     SEQUENCE { issuerDomainPolicy OID, subjectDomainPolicy OID }, nothing
 *     trailing.
 *   - inhibitAnyPolicy — ParseInhibitAnyPolicy: exactly one INTEGER decoding
 *     as uint8 (SkipCerts ::= INTEGER (0..MAX)), nothing trailing.
 *   - subjectKeyIdentifier — ParseSubjectKeyIdentifier: exactly one OCTET
 *     STRING.
 *   - authorityKeyIdentifier — ParseAuthorityKeyIdentifier: SEQUENCE {
 *     keyIdentifier [0] OCTET STRING OPTIONAL, authorityCertIssuer [1]
 *     GeneralNames OPTIONAL, authorityCertSerialNumber [2] INTEGER OPTIONAL }
 *     where "authorityCertIssuer and authorityCertSerialNumber MUST both be
 *     present or both be absent", nothing trailing (an empty SEQUENCE is
 *     tolerated — BoringSSL's TODO notes RFC 5280 doesn't forbid it).
 *
 * cRLDistributionPoints (2.5.29.31) is deliberately NOT parsed: at the
 * pinned revision `ParseCrlDistributionPoints` has NO caller in
 * ParsedCertificate::Create (parsed_certificate.h carries no crl field; the
 * function is exported for Chromium's revocation layer, which tolerates
 * malformed values) — parsing it here would reject certificates Chrome
 * accepts.
 */

import { parseOid, readTlv } from "./der.js";
import { TlsMalformedExtensionError } from "../errors.js";
import {
    ANY_POLICY_OID,
    AUTHORITY_INFO_ACCESS_OID,
    AUTHORITY_KEY_IDENTIFIER_OID,
    CERTIFICATE_POLICIES_OID,
    CRL_DISTRIBUTION_POINTS_OID,
    CPS_QUALIFIER_OID,
    INHIBIT_ANY_POLICY_OID,
    NAME_CONSTRAINTS_OID,
    POLICY_CONSTRAINTS_OID,
    POLICY_MAPPINGS_OID,
    SUBJECT_KEY_IDENTIFIER_OID,
    USER_NOTICE_QUALIFIER_OID,
} from "./extension-policy.js";

// ONE-definition plumbing (code-standards §22): certificates.ts reaches the
// extension OIDs through THIS module (whose whole job is extension-value
// parsing) instead of adding another direct dependency on extension-policy.
export {
    ANY_POLICY_OID,
    AUTHORITY_INFO_ACCESS_OID,
    AUTHORITY_KEY_IDENTIFIER_OID,
    CERTIFICATE_POLICIES_OID,
    CRL_DISTRIBUTION_POINTS_OID,
    CPS_QUALIFIER_OID,
    INHIBIT_ANY_POLICY_OID,
    NAME_CONSTRAINTS_OID,
    POLICY_CONSTRAINTS_OID,
    POLICY_MAPPINGS_OID,
    SUBJECT_KEY_IDENTIFIER_OID,
    USER_NOTICE_QUALIFIER_OID,
};

/**
 * Throw the typed malformed-extension error. One helper so every rejection in
 * this module names the extension OID uniformly (TlsMalformedExtensionError).
 */
function malformed(oid: string, detail: string): never {
    throw new TlsMalformedExtensionError(oid, detail);
}

/**
 * der::ParseUint8 (parse_values.h): an INTEGER whose value fits in one
 * unsigned byte with the minimal encoding — exactly one content byte (a
 * second byte 0x00 would be non-minimal padding; a two-byte value overflows;
 * a high-bit-set first byte is negative).
 */
function parseUint8Content(oid: string, what: string, content: Uint8Array): number {
    if (content.length !== 1) {
        malformed(oid, `${what} must be an INTEGER that fits one unsigned byte (got ${content.length} content byte(s))`);
    }
    const value = content[0] ?? 0;
    if ((value & 0x80) !== 0) {
        malformed(oid, `${what} must be a non-negative INTEGER (0..255); the first content byte's high bit makes it negative`);
    }
    return value;
}

// ---------------------------------------------------------------------------
// authorityInfoAccess (1.3.6.1.5.5.7.1.1) — kFailedParsingAia.
// ---------------------------------------------------------------------------

/** id-ad-ocsp (RFC 5280 §4.2.2.1). */
export const AD_OCSP_OID = "1.3.6.1.5.5.7.48.1";
/** id-ad-caIssuers (RFC 5280 §4.2.2.1). */
export const AD_CA_ISSUERS_OID = "1.3.6.1.5.5.7.48.2";

/**
 * ParseAuthorityInfoAccessURIs twin: SEQUENCE SIZE (1..MAX) OF
 * AccessDescription { accessMethod OBJECT IDENTIFIER, accessLocation
 * GeneralName } — each AccessDescription exactly two elements; a
 * uniformResourceIdentifier [6] location must be ASCII; other GeneralName
 * forms parse structurally (their GeneralName tag must be one of the nine
 * CHOICE arms — anything else is the kUnknownGeneralNameType fault).
 */
export function parseAuthorityInfoAccess(value: Uint8Array, oid: string): void {
    const seq = readTlv(value, 0);
    if (seq.tag !== 0x30) {
        malformed(oid, "expected AuthorityInfoAccessSyntax SEQUENCE");
    }
    // "SEQUENCE SIZE (1..MAX)": an empty AIA sequence is a parse failure.
    if (seq.valueStart >= seq.end) {
        malformed(oid, "AuthorityInfoAccessSyntax must contain at least one AccessDescription");
    }
    let o = seq.valueStart;
    while (o < seq.end) {
        const accessDescription = readTlv(value, o);
        if (accessDescription.tag !== 0x30) {
            malformed(oid, "expected AccessDescription SEQUENCE");
        }
        let p = accessDescription.valueStart;
        const methodTlv = readTlv(value, p);
        if (methodTlv.tag !== 0x06) {
            malformed(oid, "accessMethod must be an OBJECT IDENTIFIER");
        }
        parseOid(value, methodTlv.valueStart, methodTlv.end);
        p = methodTlv.end;
        const location = readTlv(value, p);
        p = location.end;
        if (p !== accessDescription.end) {
            // ParseAuthorityInfoAccess: `if (access_description_sequence_parser.HasMore())
            // { return false; }` — the CHOICE leaves no room for more elements.
            malformed(oid, "AccessDescription has trailing data after accessLocation");
        }
        // The accessLocation is a GeneralName: validate the structural rule
        // (ASCII for the IA5String forms; unknown tags are the
        // kUnknownGeneralNameType fault) without retaining the value — AIA
        // fetching is out of scope, only the parse parity is in it.
        if (location.tag === 0x86) {
            for (const byte of value.subarray(location.valueStart, location.end)) {
                if (byte > 0x7f) {
                    malformed(oid, "uniformResourceIdentifier accessLocation is not ASCII (kURINotAscii)");
                }
            }
        } else if (
            location.tag !== 0xa0 && location.tag !== 0x81 && location.tag !== 0x82 &&
            location.tag !== 0xa3 && location.tag !== 0xa4 && location.tag !== 0xa5 &&
            location.tag !== 0x87 && location.tag !== 0x88
        ) {
            malformed(oid, `unknown GeneralName accessLocation tag 0x${location.tag.toString(16)} (kUnknownGeneralNameType)`);
        }
        o = accessDescription.end;
    }
}

// ---------------------------------------------------------------------------
// certificatePolicies (2.5.29.32) — kFailedParsingPolicies.
// ---------------------------------------------------------------------------

/**
 * ParseCertificatePoliciesExtensionOids(value,
 * fail_parsing_unknown_qualifier_oids = false) twin — see the module comment
 * for the exact fault list. Unknown qualifier OIDs are tolerated EXCEPT under
 * anyPolicy (kUnknownPolicyQualifierOid fires there even in parse mode,
 * certificate_policies.cc: `fail_parsing_unknown_qualifier_oids ||
 * policy_oid == der::Input(kAnyPolicyOid)`).
 */
export function parseCertificatePolicies(value: Uint8Array, oid: string): void {
    const seq = readTlv(value, 0);
    if (seq.tag !== 0x30) {
        malformed(oid, "expected certificatePolicies SEQUENCE");
    }
    if (seq.end !== value.length) {
        malformed(oid, "trailing data after the certificatePolicies SEQUENCE");
    }
    if (seq.valueStart >= seq.end) {
        // kPoliciesEmptySequence.
        malformed(oid, "certificatePolicies is an empty SEQUENCE (kPoliciesEmptySequence)");
    }
    const policyOids: string[] = [];
    let o = seq.valueStart;
    while (o < seq.end) {
        const policyInformation = readTlv(value, o);
        if (policyInformation.tag !== 0x30) {
            malformed(oid, "expected PolicyInformation SEQUENCE");
        }
        let p = policyInformation.valueStart;
        const policyOidTlv = readTlv(value, p);
        if (policyOidTlv.tag !== 0x06) {
            malformed(oid, "policyIdentifier must be an OBJECT IDENTIFIER");
        }
        const policyOid = parseOid(value, policyOidTlv.valueStart, policyOidTlv.end);
        policyOids.push(policyOid);
        p = policyOidTlv.end;
        if (p < policyInformation.end) {
            const qualifiers = readTlv(value, p);
            p = qualifiers.end;
            if (qualifiers.tag !== 0x30) {
                malformed(oid, "policyQualifiers must be a SEQUENCE");
            }
            if (policyInformation.end !== p) {
                // kPolicyInformationTrailingData.
                malformed(oid, "PolicyInformation has trailing data after the policyQualifiers SEQUENCE");
            }
            if (qualifiers.valueStart >= qualifiers.end) {
                // kPolicyQualifiersEmptySequence.
                malformed(oid, "the policyQualifiers SEQUENCE is empty (kPolicyQualifiersEmptySequence)");
            }
            const restrictToKnownQualifiers = policyOid === ANY_POLICY_OID;
            let q = qualifiers.valueStart;
            while (q < qualifiers.end) {
                const qualifierInfo = readTlv(value, q);
                if (qualifierInfo.tag !== 0x30) {
                    malformed(oid, "expected PolicyQualifierInfo SEQUENCE");
                }
                let qi = qualifierInfo.valueStart;
                const qualifierOidTlv = readTlv(value, qi);
                if (qualifierOidTlv.tag !== 0x06) {
                    malformed(oid, "policyQualifierId must be an OBJECT IDENTIFIER");
                }
                const qualifierOid = parseOid(value, qualifierOidTlv.valueStart, qualifierOidTlv.end);
                qi = qualifierOidTlv.end;
                if (restrictToKnownQualifiers && qualifierOid !== CPS_QUALIFIER_OID && qualifierOid !== USER_NOTICE_QUALIFIER_OID) {
                    malformed(oid, `unknown policy qualifier OID ${qualifierOid} under anyPolicy (kUnknownPolicyQualifierOid)`);
                }
                const qualifierTlv = readTlv(value, qi);
                qi = qualifierTlv.end;
                if (qi !== qualifierInfo.end) {
                    // kPolicyQualifierInfoTrailingData.
                    malformed(oid, "PolicyQualifierInfo has trailing data after the qualifier");
                }
                q = qualifierInfo.end;
            }
        }
        o = policyInformation.end;
    }
    // kPoliciesDuplicateOid: "A certificate policy OID MUST NOT appear more
    // than once in a certificate policies extension."
    const sorted = [...policyOids].sort();
    for (let i = 1; i < sorted.length; i++) {
        if (sorted[i] === sorted[i - 1]) {
            malformed(oid, `duplicate policy OID ${sorted[i]} (kPoliciesDuplicateOid)`);
        }
    }
}

// ---------------------------------------------------------------------------
// policyConstraints (2.5.29.36) — kFailedParsingPolicyConstraints.
// ---------------------------------------------------------------------------

/**
 * ParsePolicyConstraints twin: SEQUENCE { requireExplicitPolicy [0] IMPLICIT
 * INTEGER OPTIONAL, inhibitPolicyMapping [1] IMPLICIT INTEGER OPTIONAL } with
 * at least one field present (RFC 5280: "Conforming CAs MUST NOT issue
 * certificates where policy constraints is an empty sequence"), each field a
 * uint8 (ParseUint8), nothing trailing. The fields are read POSITIONALLY —
 * ReadOptionalTag([0]) then ReadOptionalTag([1]) then HasMore() — so a
 * repeated or out-of-order field is a fault.
 */
export function parsePolicyConstraints(value: Uint8Array, oid: string): void {
    const seq = readTlv(value, 0);
    if (seq.tag !== 0x30) {
        malformed(oid, "expected PolicyConstraints SEQUENCE");
    }
    if (seq.end !== value.length) {
        malformed(oid, "trailing data after the PolicyConstraints SEQUENCE");
    }
    if (seq.valueStart >= seq.end) {
        // RFC 5280 §4.2.1.5 via ParsePolicyConstraints: "if
        // (!sequence_parser.HasMore()) { return false; }" — an empty sequence
        // is the kFailedParsingPolicyConstraints fault.
        malformed(oid, "PolicyConstraints is an empty SEQUENCE — RFC 5280 §4.2.1.5 requires requireExplicitPolicy or inhibitPolicyMapping");
    }
    let o = seq.valueStart;
    let sawRequire = false;
    let sawInhibit = false;
    if (o < seq.end) {
        const field = readTlv(value, o);
        if (field.tag === 0x80) {
            parseUint8Content(oid, "requireExplicitPolicy", value.subarray(field.valueStart, field.end));
            sawRequire = true;
            o = field.end;
        }
    }
    if (o < seq.end) {
        const field = readTlv(value, o);
        if (field.tag === 0x81) {
            parseUint8Content(oid, "inhibitPolicyMapping", value.subarray(field.valueStart, field.end));
            sawInhibit = true;
            o = field.end;
        }
    }
    if (!sawRequire && !sawInhibit) {
        malformed(oid, "expected requireExplicitPolicy [0] or inhibitPolicyMapping [1] as the first element");
    }
    if (o !== seq.end) {
        // sequence_parser.HasMore() / unexpected extra element.
        malformed(oid, "unexpected element after the PolicyConstraints fields");
    }
}

// ---------------------------------------------------------------------------
// policyMappings (2.5.29.33) — kFailedParsingPolicyMappings.
// ---------------------------------------------------------------------------

/**
 * ParsePolicyMappings twin: SEQUENCE SIZE (1..MAX) OF SEQUENCE {
 * issuerDomainPolicy CertPolicyId, subjectDomainPolicy CertPolicyId } — each
 * mapping exactly two OIDs, at least one mapping, nothing trailing.
 */
export function parsePolicyMappings(value: Uint8Array, oid: string): void {
    const seq = readTlv(value, 0);
    if (seq.tag !== 0x30) {
        malformed(oid, "expected PolicyMappings SEQUENCE");
    }
    if (seq.end !== value.length) {
        malformed(oid, "trailing data after the PolicyMappings SEQUENCE");
    }
    if (seq.valueStart >= seq.end) {
        // "Must be at least 1 mapping."
        malformed(oid, "PolicyMappings must contain at least one mapping");
    }
    let o = seq.valueStart;
    while (o < seq.end) {
        const mapping = readTlv(value, o);
        if (mapping.tag !== 0x30) {
            malformed(oid, "expected issuerDomainPolicy/subjectDomainPolicy SEQUENCE");
        }
        let p = mapping.valueStart;
        const issuerPolicy = readTlv(value, p);
        if (issuerPolicy.tag !== 0x06) {
            malformed(oid, "issuerDomainPolicy must be an OBJECT IDENTIFIER");
        }
        parseOid(value, issuerPolicy.valueStart, issuerPolicy.end);
        p = issuerPolicy.end;
        if (p >= mapping.end) {
            // The mapping SEQUENCE ended after issuerDomainPolicy — BoringSSL's
            // mapping_parser.ReadTag(subject) fails on the truncation
            // (kFailedParsingPolicyMappings); name the missing field.
            malformed(oid, "subjectDomainPolicy must be an OBJECT IDENTIFIER");
        }
        const subjectPolicy = readTlv(value, p);
        if (subjectPolicy.tag !== 0x06) {
            malformed(oid, "subjectDomainPolicy must be an OBJECT IDENTIFIER");
        }
        parseOid(value, subjectPolicy.valueStart, subjectPolicy.end);
        p = subjectPolicy.end;
        if (p !== mapping.end) {
            malformed(oid, "policy mapping has trailing data after subjectDomainPolicy");
        }
        o = mapping.end;
    }
}

// ---------------------------------------------------------------------------
// inhibitAnyPolicy (2.5.29.54) — kFailedParsingInhibitAnyPolicy.
// ---------------------------------------------------------------------------

/**
 * ParseInhibitAnyPolicy twin: exactly one INTEGER (SkipCerts ::= INTEGER
 * (0..MAX)) decoding as uint8 — the whole value IS the INTEGER, so a
 * SEQUENCE wrapper or any trailing element is the fault.
 */
export function parseInhibitAnyPolicy(value: Uint8Array, oid: string): void {
    const integer = readTlv(value, 0);
    if (integer.tag !== 0x02) {
        malformed(oid, `expected SkipCerts INTEGER, got tag 0x${integer.tag.toString(16)}`);
    }
    if (integer.end !== value.length) {
        malformed(oid, "trailing data after the SkipCerts INTEGER");
    }
    parseUint8Content(oid, "SkipCerts", value.subarray(integer.valueStart, integer.end));
}

// ---------------------------------------------------------------------------
// subjectKeyIdentifier (2.5.29.14) — kFailedParsingSubjectKeyIdentifier.
// ---------------------------------------------------------------------------

/**
 * ParseSubjectKeyIdentifier twin: exactly one OCTET STRING (KeyIdentifier ::=
 * OCTET STRING), nothing trailing.
 */
export function parseSubjectKeyIdentifier(value: Uint8Array, oid: string): void {
    const octetString = readTlv(value, 0);
    if (octetString.tag !== 0x04) {
        malformed(oid, `expected KeyIdentifier OCTET STRING, got tag 0x${octetString.tag.toString(16)}`);
    }
    if (octetString.end !== value.length) {
        malformed(oid, "trailing data after the KeyIdentifier OCTET STRING");
    }
}

// ---------------------------------------------------------------------------
// authorityKeyIdentifier (2.5.29.35) — kFailedParsingAuthorityKeyIdentifier.
// ---------------------------------------------------------------------------

/**
 * ParseAuthorityKeyIdentifier twin: SEQUENCE { keyIdentifier [0] OCTET STRING
 * OPTIONAL, authorityCertIssuer [1] GeneralNames OPTIONAL,
 * authorityCertSerialNumber [2] INTEGER OPTIONAL } where [1] and [2] are
 * both-present-or-both-absent ("authorityCertIssuer and
 * authorityCertSerialNumber MUST both be present or both be absent"), nothing
 * trailing. An EMPTY SEQUENCE is tolerated (BoringSSL's TODO: "Should having
 * an empty AuthorityKeyIdentifier SEQUENCE be an error? RFC 5280 doesn't
 * explicitly say it" — the parse succeeds there, so it succeeds here).
 */
export function parseAuthorityKeyIdentifier(value: Uint8Array, oid: string): void {
    const seq = readTlv(value, 0);
    if (seq.tag !== 0x30) {
        malformed(oid, "expected AuthorityKeyIdentifier SEQUENCE");
    }
    if (seq.end !== value.length) {
        malformed(oid, "trailing data after the AuthorityKeyIdentifier SEQUENCE");
    }
    // The three optional fields are read POSITIONALLY (ReadOptionalTag for
    // [0], then [1], then [2], then HasMore()), so order matters and extras
    // are faults. The [2] serial content is taken as an opaque value (der::Input)
    // by BoringSSL — only the tag is checked here.
    let o = seq.valueStart;
    let sawIssuer = false;
    let sawSerial = false;
    if (o < seq.end) {
        const field = readTlv(value, o);
        if (field.tag === 0x80) {
            o = field.end;
        }
    }
    if (o < seq.end) {
        const field = readTlv(value, o);
        if (field.tag === 0xa1) {
            sawIssuer = true;
            o = field.end;
        }
    }
    if (o < seq.end) {
        const field = readTlv(value, o);
        if (field.tag === 0x82) {
            sawSerial = true;
            o = field.end;
        }
    }
    if (o !== seq.end) {
        malformed(oid, "unexpected element in AuthorityKeyIdentifier (fields must be [0], [1], [2] in order)");
    }
    // "authorityCertIssuer and authorityCertSerialNumber MUST both be present
    // or both be absent" (RFC 5280 §4.2.1.1; the != of the two has_value()
    // tests in BoringSSL).
    if (sawIssuer !== sawSerial) {
        malformed(oid, "authorityCertIssuer [1] and authorityCertSerialNumber [2] must both be present or both absent");
    }
}
