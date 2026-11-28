/**
 * Part B parity tests — the extensions whose VALUES BoringSSL parses at
 * certificate-parse time and whose malformedness REJECTS the certificate even
 * when the extension is NON-critical (the reviewer's finding: this package
 * used to ignore those values and was LOOSER than Chrome).
 *
 * The exact BoringSSL set (parsed_certificate.cc:154-288 at the revision
 * Chromium 140 pins, 0a0009998fa180695f3e2071805dc03c9a5f3124):
 * basicConstraints, keyUsage, extendedKeyUsage, subjectAltName,
 * nameConstraints, authorityInfoAccess, certificatePolicies, policy
 * Constraints, policyMappings, inhibitAnyPolicy, subjectKeyIdentifier,
 * authorityKeyIdentifier. The first five have dedicated test files; THIS file
 * drives the remaining seven end-to-end through parseCertificateDetails with
 * hand-built certificates (each value tested VALID and critical + NON-critical
 * accepted, and each documented malformation rejected with the typed
 * TlsMalformedExtensionError naming the extension).
 *
 * cRLDistributionPoints is deliberately NOT parsed: ParseCrlDistribution
 * Points has NO caller in ParsedCertificate::Create at the pinned revision
 * (parsed_certificate.h carries no crl field — the spec's claim that
 * "parse_certificate.cc ≈246" is in the parse path is wrong), so a malformed
 * NON-critical cRLDistributionPoints value must be ACCEPTED — the final test
 * pins that Chrome-exact tolerance.
 *
 * Mutation target: skipping the parseAuthorityInfoAccess call in
 * certificates.ts must fail the AIA reject tests below.
 */

import { describe, it, expect } from "vitest";
import { generateKeyPairSync, createSign } from "node:crypto";
import { parseCertificateDetails } from "../src/certificates/certificates.js";
import { TlsMalformedExtensionError } from "../src/errors.js";
import {
    AUTHORITY_INFO_ACCESS_OID,
    AUTHORITY_KEY_IDENTIFIER_OID,
    CRL_DISTRIBUTION_POINTS_OID,
    CERTIFICATE_POLICIES_OID,
    INHIBIT_ANY_POLICY_OID,
    POLICY_CONSTRAINTS_OID,
    POLICY_MAPPINGS_OID,
    SUBJECT_KEY_IDENTIFIER_OID,
} from "../src/certificates/extension-policy.js";

// ---------------------------------------------------------------------------
// DER helpers (same scaffolding as certificates.parse.test.ts, kept local).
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

function wrapOid(oid: string): Uint8Array {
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
    return wrapTag(0x06, new Uint8Array([first, ...rest]));
}

function wrapUtf8String(value: Uint8Array): Uint8Array {
    return wrapTag(0x0c, value);
}

function wrapNull(): Uint8Array {
    return new Uint8Array([0x05, 0x00]);
}

function wrapInteger(value: Uint8Array): Uint8Array {
    const needsPad = value.length > 0 && (value[0]! & 0x80) !== 0;
    const body = needsPad ? concatBytes(new Uint8Array([0x00]), value) : value;
    return wrapTag(0x02, body);
}

function wrapGeneralizedTime(text: string): Uint8Array {
    return wrapTag(0x18, new TextEncoder().encode(text));
}

function wrapBitString(content: Uint8Array): Uint8Array {
    return wrapTag(0x03, concatBytes(new Uint8Array([0x00]), content));
}

function ia5(text: string): Uint8Array {
    return wrapTag(0x16, new TextEncoder().encode(text));
}

/**
 * One Extension SEQUENCE { OID, critical BOOLEAN TRUE?, OCTET STRING{value} }.
 */
function extension(oid: string, value: Uint8Array, critical: boolean): Uint8Array {
    const parts = [wrapOid(oid)];
    if (critical) {
        parts.push(wrapTag(0x01, new Uint8Array([0xff])));
    }
    parts.push(wrapTag(0x04, value));
    return wrapSequence(...parts);
}

/**
 * Build a self-signed certificate whose extension block is exactly
 * `extensions` (the caller supplies the SAN so hostname-independent parses
 * stay realistic; BoringSSL's parse order — basicConstraints, keyUsage, EKU,
 * SAN, then the Part B extensions — is driven by the extensions array order
 * being irrelevant: the parser processes known OIDs in ITS fixed order).
 */
function makeCert(extensions: Uint8Array[]): Uint8Array {
    const { publicKey, privateKey } = generateKeyPairSync("ec", {
        namedCurve: "P-256",
        publicKeyEncoding: { type: "spki", format: "der" },
        privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    const encoder = new TextEncoder();
    const cnAtv = wrapSequence(wrapOid("2.5.4.3"), wrapUtf8String(encoder.encode("example.com")));
    const subject = wrapSequence(wrapTag(0x31, cnAtv));
    const sigAlg = wrapSequence(wrapOid("1.2.840.10045.4.3.2"), wrapNull());
    const validity = wrapSequence(wrapGeneralizedTime("20240101000000Z"), wrapGeneralizedTime("21240101000000Z"));
    const serial = wrapInteger(new Uint8Array([0x01]));
    const spki = new Uint8Array(publicKey);
    const sanDns = wrapTag(0x82, encoder.encode("example.com"));
    const san = extension("2.5.29.17", wrapSequence(sanDns), false);
    const extensionsBlock = wrapTag(0xa3, wrapSequence(...extensions, san));
    const tbs = wrapSequence(serial, sigAlg, subject, validity, subject, spki, extensionsBlock);
    const signer = createSign("SHA256");
    signer.update(Buffer.from(tbs));
    const signature = new Uint8Array(signer.sign({ key: privateKey, dsaEncoding: "der" }));
    return wrapSequence(concatBytes(tbs, sigAlg, wrapBitString(signature)));
}

// ---------------------------------------------------------------------------
// authorityInfoAccess (1.3.6.1.5.5.7.1.1) — ParseAuthorityInfoAccessURIs.
// ---------------------------------------------------------------------------

describe("authorityInfoAccess value parity (kFailedParsingAia)", () => {
    /** AccessDescription SEQUENCE { method OID, location GeneralName }. */
    const aia = (...descriptions: Uint8Array[]): Uint8Array => wrapSequence(...descriptions);
    const ocspDesc = (): Uint8Array => wrapSequence(wrapOid("1.3.6.1.5.5.7.48.1"), wrapTag(0x86, new TextEncoder().encode("http://ocsp.example")));
    const caIssuersDesc = (): Uint8Array => wrapSequence(wrapOid("1.3.6.1.5.5.7.48.2"), wrapTag(0x86, new TextEncoder().encode("http://ca.example/cert")));

    it("accepts a valid value, critical and non-critical", () => {
        const value = aia(ocspDesc(), caIssuersDesc());
        for (const critical of [false, true]) {
            const cert = makeCert([extension(AUTHORITY_INFO_ACCESS_OID, value, critical)]);
            const parsed = parseCertificateDetails(cert);
            expect(parsed.extensions.some((e) => e.oid === AUTHORITY_INFO_ACCESS_OID)).toBe(true);
        }
    });

    it("rejects an empty AccessDescription list (SEQUENCE SIZE 1..MAX)", () => {
        // ParseAuthorityInfoAccess: `if (!sequence_parser.HasMore())
        // { return false; }`.
        const cert = makeCert([extension(AUTHORITY_INFO_ACCESS_OID, wrapSequence(), false)]);
        expect(() => parseCertificateDetails(cert)).toThrow(TlsMalformedExtensionError);
        try {
            parseCertificateDetails(makeCert([extension(AUTHORITY_INFO_ACCESS_OID, wrapSequence(), false)]));
        } catch (e) {
            expect((e as TlsMalformedExtensionError).extensionOid).toBe(AUTHORITY_INFO_ACCESS_OID);
        }
    });

    it("rejects an AccessDescription with trailing data after accessLocation", () => {
        const bad = wrapSequence(wrapOid("1.3.6.1.5.5.7.48.1"), ia5("http://ocsp.example"), wrapNull());
        const cert = makeCert([extension(AUTHORITY_INFO_ACCESS_OID, aia(bad), false)]);
        expect(() => parseCertificateDetails(cert)).toThrow(/trailing data after accessLocation/);
    });

    it("rejects a non-ASCII uniformResourceIdentifier location (kURINotAscii)", () => {
        const bad = wrapSequence(wrapOid("1.3.6.1.5.5.7.48.1"), wrapTag(0x86, new Uint8Array([0x68, 0x80])));
        const cert = makeCert([extension(AUTHORITY_INFO_ACCESS_OID, aia(bad), false)]);
        expect(() => parseCertificateDetails(cert)).toThrow(/not ASCII/);
    });

    it("accepts an accessLocation of ANY well-formed tag (ReadRawTLV — not just the nine GeneralName arms)", () => {
        // ParseAuthorityInfoAccess reads the location with ReadRawTLV
        // (parse_certificate.cc:813) and ParseAuthorityInfoAccessURIs only
        // inspects [6] — an unknown tag such as [9] 0x99 is accepted and
        // never retained (probe P5: Chrome accepts, the collapsed
        // GeneralName-arm check rejected).
        const other = wrapSequence(wrapOid("1.3.6.1.5.5.7.48.1"), wrapTag(0x99, new Uint8Array([0x00])));
        const constructed = wrapSequence(wrapOid("1.3.6.1.5.5.7.48.2"), wrapTag(0xa4, wrapSequence(wrapTag(0x31, new Uint8Array(0)))));
        const cert = makeCert([extension(AUTHORITY_INFO_ACCESS_OID, aia(other, constructed), true)]);
        const parsed = parseCertificateDetails(cert);
        expect(parsed.extensions.some((e) => e.oid === AUTHORITY_INFO_ACCESS_OID)).toBe(true);
    });

    it("rejects an AccessDescription whose accessMethod is not an OID", () => {
        const bad = wrapSequence(wrapInteger(new Uint8Array([0x01])), ia5("http://ocsp.example"));
        const cert = makeCert([extension(AUTHORITY_INFO_ACCESS_OID, aia(bad), false)]);
        expect(() => parseCertificateDetails(cert)).toThrow(/accessMethod must be an OBJECT IDENTIFIER/);
    });
});

// ---------------------------------------------------------------------------
// certificatePolicies (2.5.29.32) — ParseCertificatePoliciesExtensionOids
// with fail_parsing_unknown_qualifier_oids = FALSE (the parse-time mode):
// unknown qualifier OIDs are TOLERATED except under anyPolicy.
// ---------------------------------------------------------------------------

describe("certificatePolicies value parity (kFailedParsingPolicies)", () => {
    const policy = (oid: string, qualifiers?: Uint8Array): Uint8Array =>
        qualifiers === undefined ? wrapSequence(wrapOid(oid)) : wrapSequence(wrapOid(oid), qualifiers);
    const cpsQualifier = (): Uint8Array => wrapSequence(wrapSequence(wrapOid("1.3.6.1.5.5.7.2.1"), ia5("https://cps.example")));

    it("accepts a valid value with an UNKNOWN qualifier OID (parse-time tolerance), critical and non-critical", () => {
        // The parse-time call is `fail_parsing_unknown_qualifier_oids=false`
        // — an unknown qualifier OID is NOT a parse fault (the spec's
        // assumption to the contrary is BoringSSL's CRITICAL-handling mode).
        const value = wrapSequence(policy("1.2.3.4.5.6.7.8", wrapSequence(wrapSequence(wrapOid("1.2.3.4.5.6.7.99"), ia5("opaque")))));
        for (const critical of [false, true]) {
            const cert = makeCert([extension(CERTIFICATE_POLICIES_OID, value, critical)]);
            expect(() => parseCertificateDetails(cert)).not.toThrow();
        }
    });

    it("accepts qualifiers under anyPolicy only for CPS/userNotice", () => {
        const ok = wrapSequence(policy("2.5.29.32.0", wrapSequence(wrapSequence(wrapOid("1.3.6.1.5.5.7.2.1"), ia5("https://cps.example")))));
        expect(() => parseCertificateDetails(makeCert([extension(CERTIFICATE_POLICIES_OID, ok, false)]))).not.toThrow();
        // Unknown qualifier under anyPolicy: kUnknownPolicyQualifierOid even
        // at parse time (certificate_policies.cc: `fail_parsing_unknown_
        // qualifier_oids || policy_oid == der::Input(kAnyPolicyOid)`).
        const bad = wrapSequence(policy("2.5.29.32.0", wrapSequence(wrapSequence(wrapOid("1.2.3.4.5.6.7.99"), ia5("opaque")))));
        expect(() => parseCertificateDetails(makeCert([extension(CERTIFICATE_POLICIES_OID, bad, false)]))).toThrow(/anyPolicy/);
    });

    it("rejects an empty certificatePolicies SEQUENCE (kPoliciesEmptySequence)", () => {
        const cert = makeCert([extension(CERTIFICATE_POLICIES_OID, wrapSequence(), false)]);
        expect(() => parseCertificateDetails(cert)).toThrow(/empty SEQUENCE/);
    });

    it("rejects duplicate policy OIDs (kPoliciesDuplicateOid)", () => {
        const value = wrapSequence(policy("1.2.3.4.5.6.7.8", cpsQualifier()), policy("1.2.3.4.5.6.7.8"));
        const cert = makeCert([extension(CERTIFICATE_POLICIES_OID, value, false)]);
        expect(() => parseCertificateDetails(cert)).toThrow(/duplicate policy OID/);
    });

    it("rejects an empty qualifiers SEQUENCE (kPolicyQualifiersEmptySequence)", () => {
        const value = wrapSequence(policy("1.2.3.4.5.6.7.8", wrapSequence()));
        const cert = makeCert([extension(CERTIFICATE_POLICIES_OID, value, false)]);
        expect(() => parseCertificateDetails(cert)).toThrow(/policyQualifiers SEQUENCE is empty/);
    });

    it("rejects trailing data after the qualifiers SEQUENCE (kPolicyInformationTrailingData)", () => {
        const policyInformation = wrapSequence(concatBytes(wrapOid("1.2.3.4.5.6.7.8"), wrapSequence(cpsQualifier()), wrapNull()));
        const value = wrapSequence(policyInformation);
        const cert = makeCert([extension(CERTIFICATE_POLICIES_OID, value, false)]);
        expect(() => parseCertificateDetails(cert)).toThrow(/PolicyInformation has trailing data/);
    });
});

// ---------------------------------------------------------------------------
// policyConstraints (2.5.29.36) — ParsePolicyConstraints.
// ---------------------------------------------------------------------------

describe("policyConstraints value parity (kFailedParsingPolicyConstraints)", () => {
    it("accepts requireExplicitPolicy and/or inhibitPolicyMapping, critical and non-critical", () => {
        const value = wrapSequence(wrapTag(0x80, new Uint8Array([0x00])), wrapTag(0x81, new Uint8Array([0x03])));
        for (const critical of [false, true]) {
            expect(() => parseCertificateDetails(makeCert([extension(POLICY_CONSTRAINTS_OID, value, critical)]))).not.toThrow();
        }
        const single = wrapSequence(wrapTag(0x80, new Uint8Array([0x05])));
        expect(() => parseCertificateDetails(makeCert([extension(POLICY_CONSTRAINTS_OID, single, false)]))).not.toThrow();
    });

    it("rejects an EMPTY PolicyConstraints SEQUENCE (RFC 5280 §4.2.1.5)", () => {
        // "Conforming CAs MUST NOT issue certificates where policy
        // constraints is an empty sequence."
        const cert = makeCert([extension(POLICY_CONSTRAINTS_OID, wrapSequence(), false)]);
        expect(() => parseCertificateDetails(cert)).toThrow(/empty SEQUENCE/);
    });

    it("rejects a field value above 255 (der::ParseUint8)", () => {
        const value = wrapSequence(wrapTag(0x80, wrapInteger(new Uint8Array([0x01, 0x00]))));
        const cert = makeCert([extension(POLICY_CONSTRAINTS_OID, value, false)]);
        expect(() => parseCertificateDetails(cert)).toThrow(/one unsigned byte/);
    });

    it("rejects an out-of-order or repeated field (positional ReadOptionalTag)", () => {
        // inhibitPolicyMapping [1] BEFORE requireExplicitPolicy [0]: the
        // first ReadOptionalTag([0]) sees no match and the second
        // ReadOptionalTag([1]) consumes it — then HasMore() finds the [0]
        // element: fault.
        const value = wrapSequence(wrapTag(0x81, new Uint8Array([0x01])), wrapTag(0x80, new Uint8Array([0x02])));
        const cert = makeCert([extension(POLICY_CONSTRAINTS_OID, value, false)]);
        expect(() => parseCertificateDetails(cert)).toThrow(/unexpected element after the PolicyConstraints fields/);
    });
});

// ---------------------------------------------------------------------------
// policyMappings (2.5.29.33) — ParsePolicyMappings.
// ---------------------------------------------------------------------------

describe("policyMappings value parity (kFailedParsingPolicyMappings)", () => {
    const mapping = (from: string, to: string): Uint8Array => wrapSequence(wrapOid(from), wrapOid(to));

    it("accepts a valid mapping list, critical and non-critical", () => {
        const value = wrapSequence(mapping("1.2.3.4.5.6.7.8", "2.4.6.8.10.12.14.16"));
        for (const critical of [false, true]) {
            expect(() => parseCertificateDetails(makeCert([extension(POLICY_MAPPINGS_OID, value, critical)]))).not.toThrow();
        }
    });

    it("rejects an empty mapping list (Must be at least 1 mapping)", () => {
        const cert = makeCert([extension(POLICY_MAPPINGS_OID, wrapSequence(), false)]);
        expect(() => parseCertificateDetails(cert)).toThrow(/at least one mapping/);
    });

    it("rejects a mapping whose subjectDomainPolicy is missing", () => {
        const value = wrapSequence(wrapSequence(wrapOid("1.2.3.4.5.6.7.8")));
        const cert = makeCert([extension(POLICY_MAPPINGS_OID, value, false)]);
        expect(() => parseCertificateDetails(cert)).toThrow(/subjectDomainPolicy must be an OBJECT IDENTIFIER/);
    });
});

// ---------------------------------------------------------------------------
// inhibitAnyPolicy (2.5.29.54) — ParseInhibitAnyPolicy.
// ---------------------------------------------------------------------------

describe("inhibitAnyPolicy value parity (kFailedParsingInhibitAnyPolicy)", () => {
    it("accepts a single uint8 INTEGER, critical and non-critical", () => {
        for (const critical of [false, true]) {
            expect(() => parseCertificateDetails(makeCert([extension(INHIBIT_ANY_POLICY_OID, wrapInteger(new Uint8Array([0x00])), critical)]))).not.toThrow();
        }
    });

    it("rejects a SEQUENCE wrapper (SkipCerts IS the INTEGER)", () => {
        const cert = makeCert([extension(INHIBIT_ANY_POLICY_OID, wrapSequence(wrapInteger(new Uint8Array([0x00]))), false)]);
        expect(() => parseCertificateDetails(cert)).toThrow(/expected SkipCerts INTEGER/);
    });

    it("rejects a negative or over-long SkipCerts (der::ParseUint8)", () => {
        const negative = makeCert([extension(INHIBIT_ANY_POLICY_OID, wrapTag(0x02, new Uint8Array([0x80])), false)]);
        expect(() => parseCertificateDetails(negative)).toThrow(/non-negative/);
        const overLong = makeCert([extension(INHIBIT_ANY_POLICY_OID, wrapInteger(new Uint8Array([0x01, 0x00])), false)]);
        expect(() => parseCertificateDetails(overLong)).toThrow(/one unsigned byte/);
    });
});

// ---------------------------------------------------------------------------
// subjectKeyIdentifier (2.5.29.14) — ParseSubjectKeyIdentifier.
// ---------------------------------------------------------------------------

describe("subjectKeyIdentifier value parity (kFailedParsingSubjectKeyIdentifier)", () => {
    it("accepts an OCTET STRING value, critical and non-critical", () => {
        for (const critical of [false, true]) {
            expect(() => parseCertificateDetails(makeCert([extension(SUBJECT_KEY_IDENTIFIER_OID, wrapTag(0x04, new Uint8Array([1, 2, 3, 4])), critical)]))).not.toThrow();
        }
    });

    it("rejects a non-OCTET-STRING value", () => {
        const cert = makeCert([extension(SUBJECT_KEY_IDENTIFIER_OID, wrapInteger(new Uint8Array([0x01])), false)]);
        expect(() => parseCertificateDetails(cert)).toThrow(/expected KeyIdentifier OCTET STRING/);
    });
});

// ---------------------------------------------------------------------------
// authorityKeyIdentifier (2.5.29.35) — ParseAuthorityKeyIdentifier.
// ---------------------------------------------------------------------------

describe("authorityKeyIdentifier value parity (kFailedParsingAuthorityKeyIdentifier)", () => {
    it("accepts keyIdentifier only, and issuer+serial together, critical and non-critical", () => {
        const keyIdOnly = wrapSequence(wrapTag(0x80, new Uint8Array([1, 2, 3])));
        for (const critical of [false, true]) {
            expect(() => parseCertificateDetails(makeCert([extension(AUTHORITY_KEY_IDENTIFIER_OID, keyIdOnly, critical)]))).not.toThrow();
        }
        // RFC 5280 §4.2.1.1: "[1] and [2] MUST both be present or both
        // absent".
        const issuerAndSerial = wrapSequence(
            wrapTag(0x80, new Uint8Array([1, 2, 3])),
            wrapTag(0xa1, wrapSequence(wrapTag(0x86, new TextEncoder().encode("issuer.example")))),
            wrapTag(0x82, new Uint8Array([0x05])),
        );
        expect(() => parseCertificateDetails(makeCert([extension(AUTHORITY_KEY_IDENTIFIER_OID, issuerAndSerial, false)]))).not.toThrow();
    });

    it("tolerates an EMPTY SEQUENCE (BoringSSL's explicit TODO keeps it legal)", () => {
        const cert = makeCert([extension(AUTHORITY_KEY_IDENTIFIER_OID, wrapSequence(), false)]);
        expect(() => parseCertificateDetails(cert)).not.toThrow();
    });

    it("rejects issuer WITHOUT serial (the both-present-or-both-absent rule)", () => {
        const value = wrapSequence(wrapTag(0xa1, wrapSequence(wrapTag(0x86, new TextEncoder().encode("issuer.example")))));
        const cert = makeCert([extension(AUTHORITY_KEY_IDENTIFIER_OID, value, false)]);
        expect(() => parseCertificateDetails(cert)).toThrow(/both be present or both absent/);
    });

    it("rejects unexpected element tags inside the SEQUENCE", () => {
        const value = wrapSequence(wrapInteger(new Uint8Array([0x01])));
        const cert = makeCert([extension(AUTHORITY_KEY_IDENTIFIER_OID, value, false)]);
        expect(() => parseCertificateDetails(cert)).toThrow(/unexpected element/);
    });
});

// ---------------------------------------------------------------------------
// cRLDistributionPoints (2.5.29.31) — deliberately NOT parsed at parse time.
// ---------------------------------------------------------------------------

describe("cRLDistributionPoints is NOT parsed at parse time (Chrome-exact tolerance)", () => {
    it("accepts a malformed value when the extension is non-critical", () => {
        // ParseCrlDistributionPoints exists (parse_certificate.cc:909) but
        // has NO caller in ParsedCertificate::Create at the pinned revision —
        // parsed_certificate.h carries no crl field. A malformed value
        // therefore does NOT reject the certificate in Chrome, and must not
        // here (an empty distribution-point list, malformed even by
        // ParseCrlDistributionPoints's own rules).
        const malformed = wrapSequence();
        const cert = makeCert([extension(CRL_DISTRIBUTION_POINTS_OID, malformed, false)]);
        const parsed = parseCertificateDetails(cert);
        expect(parsed.extensions.some((e) => e.oid === CRL_DISTRIBUTION_POINTS_OID)).toBe(true);
    });

    it("still rejects the extension when marked CRITICAL (unhandled critical, not a value fault)", () => {
        // Criticality is governed by the recognized-critical table
        // (extension-policy.ts) — cRLDistributionPoints is not in BoringSSL's
        // IsHandledCriticalExtension set, so a critical one fails the PATH
        // with unsupported-critical-extension (already covered by
        // certificate-extension-policy.test.ts). At PARSE time the malformed
        // value itself is still not a fault.
        const malformed = wrapSequence();
        const cert = makeCert([extension(CRL_DISTRIBUTION_POINTS_OID, malformed, true)]);
        const parsed = parseCertificateDetails(cert);
        expect(parsed.extensions.some((e) => e.oid === CRL_DISTRIBUTION_POINTS_OID && e.critical)).toBe(true);
    });
});

// ---------------------------------------------------------------------------
// Remaining structural faults of each parser — every branch is one BoringSSL
// parse failure that rejects the certificate (kFailedParsing…); a wrong
// implementation that skips a value parse fails the matching reject test.
// ---------------------------------------------------------------------------

describe("extension value parser — remaining structural faults", () => {
    it("AIA: value not a SEQUENCE / AccessDescription not a SEQUENCE", () => {
        const notSeq = wrapInteger(new Uint8Array([0x00]));
        expect(() => parseCertificateDetails(makeCert([extension(AUTHORITY_INFO_ACCESS_OID, notSeq, false)])))
            .toThrow(/expected AuthorityInfoAccessSyntax SEQUENCE/);
        const badEntry = wrapSequence(wrapSequence(wrapOid("1.3.6.1.5.5.7.48.1"), wrapTag(0x86, new TextEncoder().encode("http://o"))), wrapInteger(new Uint8Array([0x01])));
        expect(() => parseCertificateDetails(makeCert([extension(AUTHORITY_INFO_ACCESS_OID, badEntry, false)])))
            .toThrow(/expected AccessDescription SEQUENCE/);
    });

    it("certificatePolicies: value not a SEQUENCE / trailing data / entry faults", () => {
        const notSeq = wrapInteger(new Uint8Array([0x00]));
        expect(() => parseCertificateDetails(makeCert([extension(CERTIFICATE_POLICIES_OID, notSeq, false)])))
            .toThrow(/expected certificatePolicies SEQUENCE/);
        const withTail = concatBytes(wrapSequence(wrapSequence(wrapOid("1.2.3.4.5.6.7.8"))), wrapNull());
        expect(() => parseCertificateDetails(makeCert([extension(CERTIFICATE_POLICIES_OID, withTail, false)])))
            .toThrow(/trailing data after the certificatePolicies/);
        const entryNotSeq = wrapSequence(wrapInteger(new Uint8Array([0x01])));
        expect(() => parseCertificateDetails(makeCert([extension(CERTIFICATE_POLICIES_OID, entryNotSeq, false)])))
            .toThrow(/expected PolicyInformation SEQUENCE/);
        const noOid = wrapSequence(wrapSequence(wrapInteger(new Uint8Array([0x01]))));
        expect(() => parseCertificateDetails(makeCert([extension(CERTIFICATE_POLICIES_OID, noOid, false)])))
            .toThrow(/policyIdentifier must be an OBJECT IDENTIFIER/);
        const qualifiersNotSeq = wrapSequence(wrapSequence(concatBytes(wrapOid("1.2.3.4.5.6.7.8"), wrapInteger(new Uint8Array([0x01])))));
        expect(() => parseCertificateDetails(makeCert([extension(CERTIFICATE_POLICIES_OID, qualifiersNotSeq, false)])))
            .toThrow(/policyQualifiers must be a SEQUENCE/);
        const qualifierInfoNotSeq = wrapSequence(wrapSequence(concatBytes(wrapOid("1.2.3.4.5.6.7.8"), wrapSequence(wrapInteger(new Uint8Array([0x01]))))));
        expect(() => parseCertificateDetails(makeCert([extension(CERTIFICATE_POLICIES_OID, qualifierInfoNotSeq, false)])))
            .toThrow(/expected PolicyQualifierInfo SEQUENCE/);
        const qualifierNoOid = wrapSequence(wrapSequence(concatBytes(wrapOid("1.2.3.4.5.6.7.8"), wrapSequence(wrapSequence(wrapInteger(new Uint8Array([0x01])))))));
        expect(() => parseCertificateDetails(makeCert([extension(CERTIFICATE_POLICIES_OID, qualifierNoOid, false)])))
            .toThrow(/policyQualifierId must be an OBJECT IDENTIFIER/);
        // PolicyQualifierInfo { qualifierOid, qualifier, EXTRA } — the
        // trailing NULL inside the PolicyQualifierInfo is the fault.
        const qualifierWithTail = wrapSequence(wrapSequence(concatBytes(
            wrapOid("1.2.3.4.5.6.7.8"),
            wrapSequence(concatBytes(
                wrapSequence(concatBytes(wrapOid("1.3.6.1.5.5.7.2.1"), ia5("https://cps.example"), wrapNull())),
            )),
        )));
        expect(() => parseCertificateDetails(makeCert([extension(CERTIFICATE_POLICIES_OID, qualifierWithTail, false)])))
            .toThrow(/PolicyQualifierInfo has trailing data/);
    });

    it("policyConstraints: value not a SEQUENCE / trailing data / wrong first element", () => {
        expect(() => parseCertificateDetails(makeCert([extension(POLICY_CONSTRAINTS_OID, wrapInteger(new Uint8Array([0x00])), false)])))
            .toThrow(/expected PolicyConstraints SEQUENCE/);
        const withTail = concatBytes(wrapSequence(wrapTag(0x80, new Uint8Array([0x00]))), wrapNull());
        expect(() => parseCertificateDetails(makeCert([extension(POLICY_CONSTRAINTS_OID, withTail, false)])))
            .toThrow(/trailing data after the PolicyConstraints/);
        const wrongTag = wrapSequence(wrapInteger(new Uint8Array([0x01])));
        expect(() => parseCertificateDetails(makeCert([extension(POLICY_CONSTRAINTS_OID, wrongTag, false)])))
            .toThrow(/expected requireExplicitPolicy \[0\] or inhibitPolicyMapping \[1\]/);
    });

    it("policyMappings: value not a SEQUENCE / trailing data / mapping faults", () => {
        expect(() => parseCertificateDetails(makeCert([extension(POLICY_MAPPINGS_OID, wrapInteger(new Uint8Array([0x00])), false)])))
            .toThrow(/expected PolicyMappings SEQUENCE/);
        const withTail = concatBytes(wrapSequence(wrapSequence(wrapOid("1.2.3.4.5.6.7.8"), wrapOid("2.4.6.8"))), wrapNull());
        expect(() => parseCertificateDetails(makeCert([extension(POLICY_MAPPINGS_OID, withTail, false)])))
            .toThrow(/trailing data after the PolicyMappings/);
        const mappingNotSeq = wrapSequence(wrapInteger(new Uint8Array([0x01])));
        expect(() => parseCertificateDetails(makeCert([extension(POLICY_MAPPINGS_OID, mappingNotSeq, false)])))
            .toThrow(/expected issuerDomainPolicy\/subjectDomainPolicy SEQUENCE/);
        const issuerNotOid = wrapSequence(wrapSequence(wrapInteger(new Uint8Array([0x01])), wrapOid("2.4.6.8")));
        expect(() => parseCertificateDetails(makeCert([extension(POLICY_MAPPINGS_OID, issuerNotOid, false)])))
            .toThrow(/issuerDomainPolicy must be an OBJECT IDENTIFIER/);
        const subjectNotOid = wrapSequence(wrapSequence(concatBytes(wrapOid("1.2.3.4.5.6.7.8"), wrapInteger(new Uint8Array([0x01])))));
        expect(() => parseCertificateDetails(makeCert([extension(POLICY_MAPPINGS_OID, subjectNotOid, false)])))
            .toThrow(/subjectDomainPolicy must be an OBJECT IDENTIFIER/);
        const mappingWithTail = wrapSequence(wrapSequence(concatBytes(wrapOid("1.2.3.4.5.6.7.8"), wrapOid("2.4.6.8"), wrapNull())));
        expect(() => parseCertificateDetails(makeCert([extension(POLICY_MAPPINGS_OID, mappingWithTail, false)])))
            .toThrow(/trailing data after subjectDomainPolicy/);
    });

    it("inhibitAnyPolicy: trailing data after the SkipCerts INTEGER", () => {
        const withTail = concatBytes(wrapInteger(new Uint8Array([0x00])), wrapNull());
        expect(() => parseCertificateDetails(makeCert([extension(INHIBIT_ANY_POLICY_OID, withTail, false)])))
            .toThrow(/trailing data after the SkipCerts/);
    });

    it("subjectKeyIdentifier: trailing data after the OCTET STRING", () => {
        const withTail = concatBytes(wrapTag(0x04, new Uint8Array([0x01])), wrapNull());
        expect(() => parseCertificateDetails(makeCert([extension(SUBJECT_KEY_IDENTIFIER_OID, withTail, false)])))
            .toThrow(/trailing data after the KeyIdentifier/);
    });

    it("authorityKeyIdentifier: value not a SEQUENCE / trailing data", () => {
        expect(() => parseCertificateDetails(makeCert([extension(AUTHORITY_KEY_IDENTIFIER_OID, wrapInteger(new Uint8Array([0x00])), false)])))
            .toThrow(/expected AuthorityKeyIdentifier SEQUENCE/);
        const withTail = concatBytes(wrapSequence(wrapTag(0x80, new Uint8Array([0x01]))), wrapNull());
        expect(() => parseCertificateDetails(makeCert([extension(AUTHORITY_KEY_IDENTIFIER_OID, withTail, false)])))
            .toThrow(/trailing data after the AuthorityKeyIdentifier/);
    });
});
