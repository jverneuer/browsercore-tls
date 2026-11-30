/**
 * Extension-policy conformance tests: unrecognized critical extensions are
 * rejected and extendedKeyUsage is enforced EXACTLY as Chrome 140 enforces it
 * (RFC 5280 §4.2 + BoringSSL pki verify_certificate_chain.cc at the revision
 * Chromium 140 pins, boringssl 0a0009998fa180695f3e2071805dc03c9a5f3124, run
 * by cert_verify_proc_builtin.cc with KeyPurpose::SERVER_AUTH).
 *
 * Three layers:
 *   1. The pure deciders (extension-policy.ts) against hand-built DER — the
 *      recognized-critical-OID table, the strict critical-certificatePolicies
 *      parse, the SERVER_AUTH EKU rule.
 *   2. The structure parser (cert-extensions.ts): the ordered extension
 *      inventory on ParsedCertificate and the structural faults BoringSSL
 *      rejects at parse time (explicit critical=FALSE, duplicate OIDs, empty
 *      Extensions block, malformed EKU).
 *   3. END-TO-END chain validation through validateCertificateChain with REAL
 *      certificates from tests/fixtures/certs (throwaway keys; every fixture
 *      is openssl-verified inside generate.sh, with the openssl/Chrome
 *      divergences pinned there) — real signatures through the test crypto
 *      provider.
 *
 * Failure assertions check the TYPED reason AND that the message names the OID
 * and the offending certificate, not just "throws".
 */

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { createSign, generateKeyPairSync } from "node:crypto";
import { validateCertificateChain, validateCertificateChainForPolicy } from "../src/connection/handshake-messages.js";
import { resolveCertificatePolicy } from "../src/certificates/certificate-policy.js";
import { parseCertificateDetails } from "../src/certificates/certificates.js";
import { parseExtensionsBlock, parseExtendedKeyUsage } from "../src/certificates/cert-extensions.js";
import {
    criticalCertificatePoliciesProcessable,
    isCriticalExtensionHandled,
    serverAuthEkuAcceptable,
    BASIC_CONSTRAINTS_OID,
    CERTIFICATE_POLICIES_OID,
    CLIENT_AUTH_EKU_OID,
    EXTENDED_KEY_USAGE_OID,
    INHIBIT_ANY_POLICY_OID,
    KEY_USAGE_OID,
    MS_APPLICATION_POLICIES_OID,
    NAME_CONSTRAINTS_OID,
    POLICY_CONSTRAINTS_OID,
    POLICY_MAPPINGS_OID,
    SERVER_AUTH_EKU_OID,
    SUBJECT_ALT_NAME_OID,
    ANY_EKU_OID,
    ANY_POLICY_OID,
    CPS_QUALIFIER_OID,
    USER_NOTICE_QUALIFIER_OID,
} from "../src/certificates/extension-policy.js";
import {
    checkPathCriticalExtensions,
    checkPathServerAuthEku,
    buildCertificatePath,
    type TrustAnchor,
} from "../src/certificates/certificate-path.js";
import { pemToDer } from "../src/certificates/pem.js";
import { TlsCertificateError, TlsMalformedExtensionError } from "../src/errors.js";
import { createTestCryptoProvider } from "./test-helpers.js";

const crypto = createTestCryptoProvider();

const FIXTURES = fileURLToPath(new URL("./fixtures/certs/", import.meta.url));
const fixtureDer = (pair: string, file: string): Uint8Array =>
    pemToDer(readFileSync(`${FIXTURES}${pair}/${file}`, "utf8"));

// A fixed epoch inside every fixture's 100-year validity window.
const NOW = Math.floor(Date.UTC(2050, 0, 1) / 1000);

/** The private-arc OID the unknown-critical fixtures carry (never processed by anyone). */
const UNKNOWN_CRIT_OID = "1.2.3.4.5.6.7.8";

// ---------------------------------------------------------------------------
// Minimal ASN.1 encoding helpers (test-only; kept local per the other test
// files' convention so each file's scaffolding is independent).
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

function wrapSequence(content: Uint8Array): Uint8Array {
    return wrapTag(0x30, content);
}

function wrapSequenceOf(...parts: Uint8Array[]): Uint8Array {
    return wrapSequence(concatBytes(...parts));
}

function wrapSetOf(...parts: Uint8Array[]): Uint8Array {
    return wrapTag(0x31, concatBytes(...parts));
}

function wrapUtf8String(value: Uint8Array): Uint8Array {
    return wrapTag(0x0c, value);
}

function wrapNull(): Uint8Array {
    return new Uint8Array([0x05, 0x00]);
}

function wrapInteger(value: Uint8Array): Uint8Array {
    return wrapTag(0x02, value);
}

function wrapGeneralizedTime(text: string): Uint8Array {
    return wrapTag(0x18, new TextEncoder().encode(text));
}

function wrapBitString(content: Uint8Array): Uint8Array {
    return wrapTag(0x03, concatBytes(new Uint8Array([0x00]), content));
}

function wrapOid(oid: string): Uint8Array {
    const parts = oid.split(".").map((p) => Number.parseInt(p, 10));
    const first = (parts[0] ?? 0) * 40 + (parts[1] ?? 0);
    const rest: number[] = [];
    for (const arc of parts.slice(2)) {
        const bytes: number[] = [];
        let value = arc ?? 0;
        do {
            bytes.unshift((value & 0x7f) | (bytes.length > 0 ? 0x80 : 0));
            value >>= 7;
        } while (value > 0);
        rest.push(...bytes);
    }
    return wrapTag(0x06, new Uint8Array([first, ...rest]));
}

/** One Extension { OID, critical?, OCTET STRING{value} } element. */
function extWith(oid: string, value: Uint8Array, critical = false): Uint8Array {
    const body = critical
        ? concatBytes(wrapOid(oid), wrapTag(0x01, new Uint8Array([0xff])), wrapTag(0x04, value))
        : concatBytes(wrapOid(oid), wrapTag(0x04, value));
    return wrapSequence(body);
}

/** One PolicyInformation { OID, qualifiers? } element for the policies parser. */
function policyInformation(oid: string, qualifiers?: Uint8Array): Uint8Array {
    const body = qualifiers === undefined ? wrapOid(oid) : concatBytes(wrapOid(oid), qualifiers);
    return wrapSequence(body);
}

/** One PolicyQualifierInfo { OID, ANY } element. */
function qualifierInfo(oid: string, qualifier: Uint8Array): Uint8Array {
    return wrapSequence(concatBytes(wrapOid(oid), qualifier));
}

/** A certificatePolicies extension value from PolicyInformation elements. */
function policiesValue(...policyElements: Uint8Array[]): Uint8Array {
    return wrapSequence(concatBytes(...policyElements));
}

// ---------------------------------------------------------------------------
// 1. The pure deciders.
// ---------------------------------------------------------------------------

describe("criticalCertificatePoliciesProcessable (BoringSSL ParseCertificatePoliciesExtensionOids, strict qualifiers)", () => {
    it("accepts a single policy without qualifiers", () => {
        expect(criticalCertificatePoliciesProcessable(policiesValue(policyInformation("1.2.3.4")))).toBe(true);
    });

    it("accepts a CPS qualifier (id-qt-cps)", () => {
        const qualifiers = wrapSequence(qualifierInfo(CPS_QUALIFIER_OID, wrapTag(0x16, new TextEncoder().encode("https://cps.example"))));
        expect(criticalCertificatePoliciesProcessable(policiesValue(policyInformation("1.2.3.4", qualifiers)))).toBe(true);
    });

    it("accepts a userNotice qualifier (id-qt-unotice)", () => {
        const qualifiers = wrapSequence(qualifierInfo(USER_NOTICE_QUALIFIER_OID, wrapSequence(new Uint8Array(0))));
        expect(criticalCertificatePoliciesProcessable(policiesValue(policyInformation("1.2.3.4", qualifiers)))).toBe(true);
    });

    it("rejects an unknown qualifier OID (kUnknownPolicyQualifierOid)", () => {
        const qualifiers = wrapSequence(qualifierInfo("1.2.3.9", wrapTag(0x16, new TextEncoder().encode("https://x"))));
        expect(criticalCertificatePoliciesProcessable(policiesValue(policyInformation("1.2.3.4", qualifiers)))).toBe(false);
    });

    it("rejects an empty policies SEQUENCE (kPoliciesEmptySequence)", () => {
        expect(criticalCertificatePoliciesProcessable(wrapSequence(new Uint8Array(0)))).toBe(false);
    });

    it("rejects an empty qualifiers SEQUENCE (kPolicyQualifiersEmptySequence)", () => {
        const qualifiers = wrapSequence(new Uint8Array(0));
        expect(criticalCertificatePoliciesProcessable(policiesValue(policyInformation("1.2.3.4", qualifiers)))).toBe(false);
    });

    it("rejects duplicate policy OIDs (kPoliciesDuplicateOid)", () => {
        expect(criticalCertificatePoliciesProcessable(policiesValue(policyInformation("1.2.3.4"), policyInformation("1.2.3.4")))).toBe(false);
    });

    it("rejects trailing data after the policies SEQUENCE", () => {
        const valid = policiesValue(policyInformation("1.2.3.4"));
        expect(criticalCertificatePoliciesProcessable(concatBytes(valid, new Uint8Array([0x00])))).toBe(false);
    });

    it("rejects a value that is not a SEQUENCE", () => {
        expect(criticalCertificatePoliciesProcessable(wrapTag(0x02, new Uint8Array([0x00])))).toBe(false);
    });

    it("rejects a PolicyInformation whose first element is not an OID", () => {
        expect(criticalCertificatePoliciesProcessable(policiesValue(wrapSequence(new Uint8Array([0x05, 0x00]))))).toBe(false);
    });

    it("rejects trailing data inside a PolicyInformation (kPolicyInformationTrailingData)", () => {
        const qualifiers = wrapSequence(qualifierInfo(CPS_QUALIFIER_OID, wrapTag(0x16, new TextEncoder().encode("https://a"))));
        const withTrailing = wrapSequence(concatBytes(wrapOid("1.2.3.4"), qualifiers, wrapNull()));
        expect(criticalCertificatePoliciesProcessable(policiesValue(withTrailing))).toBe(false);
    });

    it("rejects a PolicyQualifierInfo that is not a SEQUENCE", () => {
        const qualifiers = wrapSequence(wrapInteger(new Uint8Array([0x00])));
        expect(criticalCertificatePoliciesProcessable(policiesValue(policyInformation("1.2.3.4", qualifiers)))).toBe(false);
    });

    it("rejects a PolicyQualifierInfo whose first element is not an OID", () => {
        const qualifiers = wrapSequence(wrapSequence(wrapNull()));
        expect(criticalCertificatePoliciesProcessable(policiesValue(policyInformation("1.2.3.4", qualifiers)))).toBe(false);
    });

    it("rejects trailing data inside a PolicyQualifierInfo (kPolicyQualifierInfoTrailingData)", () => {
        const qualifierWithTrailing = wrapSequence(
            concatBytes(wrapOid(CPS_QUALIFIER_OID), wrapTag(0x16, new TextEncoder().encode("https://a")), wrapNull()),
        );
        const qualifiers = wrapSequence(qualifierWithTrailing);
        expect(criticalCertificatePoliciesProcessable(policiesValue(policyInformation("1.2.3.4", qualifiers)))).toBe(false);
    });

    it("rejects a PolicyInformation element that overruns its parent SEQUENCE", () => {
        // A PolicyInformation claiming more bytes than its parent holds: the
        // parent's element bounds, not the buffer's, decide (readTlv would
        // happily read within the buffer). Hand-crafted: a wrapper SEQUENCE
        // holding ONE PolicyInformation whose length is forged to 0x7f, far
        // past the wrapper's end.
        const forged = wrapSequence(concatBytes(new Uint8Array([0x30, 0x7f]), wrapOid("1.2")));
        expect(criticalCertificatePoliciesProcessable(forged)).toBe(false);
    });

    it("handles several distinct policies with qualifiers", () => {
        const cps = wrapSequence(qualifierInfo(CPS_QUALIFIER_OID, wrapTag(0x16, new TextEncoder().encode("https://a"))));
        expect(
            criticalCertificatePoliciesProcessable(
                policiesValue(policyInformation("1.2.3.4"), policyInformation("2.4.6.8", cps)),
            ),
        ).toBe(true);
    });
});

describe("isCriticalExtensionHandled (BoringSSL IsHandledCriticalExtension + VerifyNoUnconsumedCriticalExtensions)", () => {
    const notValue = new Uint8Array([0x05, 0x00]); // a NULL extnValue — contents are irrelevant for the static set

    it("handles every OID of the recognized set when critical", () => {
        const recognized = [
            BASIC_CONSTRAINTS_OID,
            KEY_USAGE_OID,
            EXTENDED_KEY_USAGE_OID,
            SUBJECT_ALT_NAME_OID,
            POLICY_MAPPINGS_OID,
            POLICY_CONSTRAINTS_OID,
            INHIBIT_ANY_POLICY_OID,
            // nameConstraints joined the recognized set when its constraints
            // became PROCESSED — BoringSSL marks it handled BECAUSE it
            // processes them (`if (extension.oid ==
            // der::Input(kNameConstraintsOid)) { return true; }`).
            NAME_CONSTRAINTS_OID,
        ];
        for (const oid of recognized) {
            expect(isCriticalExtensionHandled(oid, notValue, false)).toBe(true);
        }
    });

    it("rejects critical extensions Chrome also rejects: cRLDistributionPoints, AIA, SCT list, CT poison, Netscape cert type", () => {
        // None of these appear in BoringSSL's IsHandledCriticalExtension or its
        // exemption branches (allow_precertificate=false, SERVER_AUTH purpose):
        expect(isCriticalExtensionHandled("2.5.29.31", notValue, false)).toBe(false); // cRLDistributionPoints
        expect(isCriticalExtensionHandled("1.3.6.1.5.5.7.1.1", notValue, false)).toBe(false); // authorityInfoAccess
        expect(isCriticalExtensionHandled("1.3.6.1.4.1.11129.2.4.2", notValue, false)).toBe(false); // embedded SCT list
        expect(isCriticalExtensionHandled("1.3.6.1.4.1.11129.2.4.3", notValue, false)).toBe(false); // CT poison (precert)
        expect(isCriticalExtensionHandled("2.16.840.1.113730.1.1", notValue, false)).toBe(false); // Netscape cert type
        expect(isCriticalExtensionHandled("2.23.146.2.1.4", notValue, false)).toBe(false); // RCS MLS participant info (RCS purpose only)
    });

    it("ignores a critical MSApplicationPolicies only when an EKU extension is present", () => {
        expect(isCriticalExtensionHandled(MS_APPLICATION_POLICIES_OID, notValue, true)).toBe(true);
        expect(isCriticalExtensionHandled(MS_APPLICATION_POLICIES_OID, notValue, false)).toBe(false);
    });

    it("decides critical certificatePolicies by the strict qualifier parse", () => {
        const cps = wrapSequence(qualifierInfo(CPS_QUALIFIER_OID, wrapTag(0x16, new TextEncoder().encode("https://a"))));
        const unknown = wrapSequence(qualifierInfo("1.2.3.9", wrapTag(0x16, new TextEncoder().encode("https://b"))));
        expect(isCriticalExtensionHandled(CERTIFICATE_POLICIES_OID, policiesValue(policyInformation(ANY_POLICY_OID, cps)), true)).toBe(true);
        expect(isCriticalExtensionHandled(CERTIFICATE_POLICIES_OID, policiesValue(policyInformation("1.2.3.4", unknown)), true)).toBe(false);
    });

    it("rejects any unrecognized OID", () => {
        expect(isCriticalExtensionHandled(UNKNOWN_CRIT_OID, notValue, false)).toBe(false);
    });
});

describe("serverAuthEkuAcceptable (BoringSSL VerifyExtendedKeyUsage, KeyPurpose::SERVER_AUTH legacy-compatible)", () => {
    it("accepts serverAuth, anyEKU, and combinations", () => {
        expect(serverAuthEkuAcceptable([SERVER_AUTH_EKU_OID])).toBe(true);
        expect(serverAuthEkuAcceptable([ANY_EKU_OID])).toBe(true);
        expect(serverAuthEkuAcceptable([SERVER_AUTH_EKU_OID, ANY_EKU_OID])).toBe(true);
        expect(serverAuthEkuAcceptable([SERVER_AUTH_EKU_OID, CLIENT_AUTH_EKU_OID])).toBe(true);
        expect(serverAuthEkuAcceptable([CLIENT_AUTH_EKU_OID, SERVER_AUTH_EKU_OID])).toBe(true);
    });

    it("rejects clientAuth-only, an empty list, and unrelated purposes", () => {
        expect(serverAuthEkuAcceptable([CLIENT_AUTH_EKU_OID])).toBe(false);
        expect(serverAuthEkuAcceptable([])).toBe(false);
        expect(serverAuthEkuAcceptable(["1.3.6.1.5.5.7.3.3"])).toBe(false); // codeSigning
        expect(serverAuthEkuAcceptable([CLIENT_AUTH_EKU_OID, "1.3.6.1.5.5.7.3.8"])).toBe(false); // + timeStamping
    });
});

// ---------------------------------------------------------------------------
// 2. The structure parser and the parsed inventory.
// ---------------------------------------------------------------------------

describe("parseExtensionsBlock — the ordered inventory and structural faults", () => {
    it("returns the ordered { oid, critical, value } records with critical DEFAULT FALSE", () => {
        const block = wrapSequence(
            concatBytes(
                extWith(SUBJECT_ALT_NAME_OID, new Uint8Array([0x01])),
                extWith(KEY_USAGE_OID, new Uint8Array([0x02]), true),
            ),
        );
        const extensions = parseExtensionsBlock(block, 0, block.length);
        expect(extensions).toHaveLength(2);
        expect(extensions[0]?.oid).toBe(SUBJECT_ALT_NAME_OID);
        expect(extensions[0]?.critical).toBe(false);
        expect(extensions[0]?.value).toEqual(new Uint8Array([0x01]));
        expect(extensions[1]?.oid).toBe(KEY_USAGE_OID);
        expect(extensions[1]?.critical).toBe(true);
    });

    it("rejects an explicit critical=FALSE — DER requires DEFAULT values be omitted (BoringSSL ParseExtension)", () => {
        const badCritical = wrapSequence(
            concatBytes(wrapOid(SUBJECT_ALT_NAME_OID), wrapTag(0x01, new Uint8Array([0x00])), wrapTag(0x04, new Uint8Array([0x01]))),
        );
        const block = wrapSequence(badCritical);
        expect(() => parseExtensionsBlock(block, 0, block.length)).toThrow(/critical BOOLEAN must be a single 0xFF byte/);
    });

    it("rejects a non-canonical critical BOOLEAN byte (X.690 §11.1: TRUE is 0xFF)", () => {
        const badCritical = wrapSequence(
            concatBytes(wrapOid(SUBJECT_ALT_NAME_OID), wrapTag(0x01, new Uint8Array([0x01])), wrapTag(0x04, new Uint8Array([0x01]))),
        );
        const block = wrapSequence(badCritical);
        expect(() => parseExtensionsBlock(block, 0, block.length)).toThrow(/critical BOOLEAN must be a single 0xFF byte/);
    });

    it("rejects duplicate extension OIDs (RFC 5280 §4.2; BoringSSL ParseExtensions)", () => {
        const block = wrapSequence(concatBytes(extWith(SUBJECT_ALT_NAME_OID, new Uint8Array([0x01])), extWith(SUBJECT_ALT_NAME_OID, new Uint8Array([0x02]))));
        expect(() => parseExtensionsBlock(block, 0, block.length)).toThrow(/duplicate extension OID/);
    });

    it("rejects an EMPTY extensions block (BoringSSL: at least 1 element required)", () => {
        const block = wrapSequence(new Uint8Array(0));
        expect(() => parseExtensionsBlock(block, 0, block.length)).toThrow(/empty extensions SEQUENCE/);
    });

    it("rejects trailing data inside an Extension element (no extension point)", () => {
        const trailing = wrapSequence(
            concatBytes(wrapOid(SUBJECT_ALT_NAME_OID), wrapTag(0x04, new Uint8Array([0x01])), wrapTag(0x05, new Uint8Array(0))),
        );
        const block = wrapSequence(trailing);
        expect(() => parseExtensionsBlock(block, 0, block.length)).toThrow(/unexpected trailing data after extnValue/);
    });
});

describe("parseExtendedKeyUsage (RFC 5280 §4.2.1.12 SEQUENCE OF KeyPurposeId)", () => {
    it("parses the OIDs in order, including anyExtendedKeyUsage", () => {
        const value = wrapSequence(concatBytes(wrapOid(SERVER_AUTH_EKU_OID), wrapOid(ANY_EKU_OID)));
        expect(parseExtendedKeyUsage(value)).toEqual([SERVER_AUTH_EKU_OID, ANY_EKU_OID]);
    });

    it("parses the empty SEQUENCE to an empty list (present, permitting nothing)", () => {
        expect(parseExtendedKeyUsage(wrapSequence(new Uint8Array(0)))).toEqual([]);
    });

    it("throws the typed malformed-extension error for a non-OID element (BoringSSL kFailedParsingEku)", () => {
        const value = wrapSequence(concatBytes(wrapOid(SERVER_AUTH_EKU_OID), wrapTag(0x02, new Uint8Array([0x00]))));
        expect(() => parseExtendedKeyUsage(value)).toThrow(TlsMalformedExtensionError);
        try {
            parseExtendedKeyUsage(value);
        } catch (e) {
            expect((e as TlsMalformedExtensionError).extensionOid).toBe(EXTENDED_KEY_USAGE_OID);
            expect((e as TlsMalformedExtensionError).message).toMatch(/KeyPurposeId OBJECT IDENTIFIER/);
        }
    });

    it("throws when the value is not a SEQUENCE", () => {
        expect(() => parseExtendedKeyUsage(wrapTag(0x02, new Uint8Array([0x00])))).toThrow(/extendedKeyUsage SEQUENCE/);
    });
});

describe("ParsedCertificate extension inventory (real fixture)", () => {
    it("carries the ordered inventory with critical flags and the parsed EKU", () => {
        const cert = parseCertificateDetails(fixtureDer("unknown-critical", "leaf.pem"));
        const unknown = cert.extensions.find((ext) => ext.oid === UNKNOWN_CRIT_OID);
        expect(unknown).toBeDefined();
        expect(unknown?.critical).toBe(true);
        // Order is wire order: basicConstraints (non-critical) comes first,
        // keyUsage (critical) second.
        expect(cert.extensions[0]?.oid).toBe("2.5.29.19");
        expect(cert.extensions[0]?.critical).toBe(false);
        expect(cert.extensions[1]?.oid).toBe(KEY_USAGE_OID);
        expect(cert.extensions[1]?.critical).toBe(true);
        // The EKU is parsed into dotted OIDs (serverAuth on this leaf).
        expect(cert.extendedKeyUsagePresent).toBe(true);
        expect(cert.extendedKeyUsage).toEqual([SERVER_AUTH_EKU_OID]);
    });

    it("records an absent EKU as present=false with an empty list (eku/leaf-noeku)", () => {
        const cert = parseCertificateDetails(fixtureDer("eku", "leaf-noeku.pem"));
        expect(cert.extendedKeyUsagePresent).toBe(false);
        expect(cert.extendedKeyUsage).toEqual([]);
        expect(cert.extensions.some((ext) => ext.oid === EXTENDED_KEY_USAGE_OID)).toBe(false);
    });
});

// ---------------------------------------------------------------------------
// 3. End-to-end chain validation over REAL fixtures.
// ---------------------------------------------------------------------------

/** Certificate message body: context(0) + 24-bit list of {cert, exts(0)}. */
function buildCertMessageBody(certs: Uint8Array[]): Uint8Array {
    const entries: Uint8Array[] = [];
    let entriesLen = 0;
    for (const cert of certs) {
        const entry = new Uint8Array(3 + cert.length + 2);
        entry[0] = (cert.length >> 16) & 0xff;
        entry[1] = (cert.length >> 8) & 0xff;
        entry[2] = cert.length & 0xff;
        entry.set(cert, 3);
        entries.push(entry);
        entriesLen += entry.length;
    }
    const body = new Uint8Array(4 + entriesLen);
    body[0] = 0x00; // empty certificate_request_context
    body[1] = (entriesLen >> 16) & 0xff;
    body[2] = (entriesLen >> 8) & 0xff;
    body[3] = entriesLen & 0xff;
    let o = 4;
    for (const entry of entries) {
        body.set(entry, o);
        o += entry.length;
    }
    return body;
}

describe("unrecognized critical extensions are rejected (RFC 5280 §4.2)", () => {
    it("rejects an unknown critical extension on the LEAF, naming the OID and the leaf", async () => {
        await expect(
            validateCertificateChain(
                buildCertMessageBody([fixtureDer("unknown-critical", "leaf.pem")]),
                "example.com",
                [fixtureDer("unknown-critical", "ca.pem")],
                NOW,
                crypto,
            ),
        ).rejects.toMatchObject({
            reason: "unsupported-critical-extension",
            cause: {
                message: expect.stringMatching(
                    /certificate at index 0 .* unrecognized critical extension \(OID 1\.2\.3\.4\.5\.6\.7\.8\)/,
                ),
            },
        });
    });

    it("rejects an unknown critical extension on an INTERMEDIATE, naming the OID and the intermediate", async () => {
        await expect(
            validateCertificateChain(
                buildCertMessageBody([
                    fixtureDer("unknown-critical", "leaf-under-int.pem"),
                    fixtureDer("unknown-critical", "intermediate.pem"),
                ]),
                "example.com",
                [fixtureDer("unknown-critical", "ca.pem")],
                NOW,
                crypto,
            ),
        ).rejects.toMatchObject({
            reason: "unsupported-critical-extension",
            cause: {
                message: expect.stringMatching(
                    /certificate at index 1 .* unrecognized critical extension \(OID 1\.2\.3\.4\.5\.6\.7\.8\)/,
                ),
            },
        });
    });

    it("accepts the SAME extension NON-critical", async () => {
        const chain = await validateCertificateChain(
            buildCertMessageBody([fixtureDer("unknown-critical", "leaf-noncritical.pem")]),
            "example.com",
            [fixtureDer("unknown-critical", "ca.pem")],
            NOW,
            crypto,
        );
        expect(chain.leaf.extensions.some((ext) => ext.oid === UNKNOWN_CRIT_OID && ext.critical)).toBe(false);
        expect(chain.leaf.extensions.some((ext) => ext.oid === UNKNOWN_CRIT_OID && !ext.critical)).toBe(true);
    });

    it("accepts a critical nameConstraints whose constraints are PROCESSED (name-constraints subset)", async () => {
        // openssl PROCESSES name constraints and accepts this fixture
        // (generate.sh asserts that); so does this verifier now — the
        // extension is recognized-critical (BoringSSL's IsHandledCritical
        // Extension branch returns true for kNameConstraintsOid BECAUSE the
        // constraints are processed), its value parsed at certificate-parse
        // time, and its constraints enforced on the certificates BELOW the
        // carrier. Here the constrained certificate IS the leaf: nothing
        // follows it, so the constraints bind nobody — and the leaf's own
        // SAN (example.com) is not checked against them (the carrier is
        // exempt from its own constraints). The chain verifies.
        const chain = await validateCertificateChain(
            buildCertMessageBody([fixtureDer("nameconstraints-critical", "leaf.pem")]),
            "example.com",
            [fixtureDer("nameconstraints-critical", "ca.pem")],
            NOW,
            crypto,
        );
        const ncExtension = chain.leaf.extensions.find((ext) => ext.oid === NAME_CONSTRAINTS_OID);
        expect(ncExtension?.critical).toBe(true);
    });
});

describe("every recognized-critical family is accepted (BoringSSL IsHandledCriticalExtension)", () => {
    // One case per fixture directory; each leaf marks exactly its family's
    // extension critical (see generate.sh for the openssl-verify verdicts,
    // including the ms-application-policies divergence).
    const families = [
        "basic-constraints",
        "key-usage",
        "ext-key-usage",
        "subject-alt-name",
        "certificate-policies",
        "policy-mappings",
        "policy-constraints",
        "inhibit-any-policy",
        "ms-application-policies",
    ] as const;

    it.each(families)("accepts a critical %s extension on the leaf", async (family) => {
        const chain = await validateCertificateChain(
            buildCertMessageBody([fixtureDer(`recognized-critical/${family}`, "leaf.pem")]),
            "example.com",
            [fixtureDer(`recognized-critical/${family}`, "ca.pem")],
            NOW,
            crypto,
        );
        // The extension really is present and critical — the acceptance is the
        // policy's decision, not the extension silently going missing.
        const critical = chain.leaf.extensions.filter((ext) => ext.critical).map((ext) => ext.oid);
        expect(critical.length).toBeGreaterThanOrEqual(1);
    });

    it("rejects a critical certificatePolicies carrying an unknown qualifier OID", async () => {
        // openssl cannot emit a policy qualifier it does not know, so this
        // shape is built (and REALLY SIGNED) in-test: ECDSA P-256 root +
        // root-signed leaf, real signatures verified through the test crypto
        // provider. The strict qualifier rule is BoringSSL's
        // ParseCertificatePoliciesExtensionOids(fail_parsing_unknown_qualifier_oids=true):
        // an unknown qualifier OID means the critical certificatePolicies is
        // NOT handled → RFC 5280 §4.2 rejection.
        const { rootDer, leafDer } = makeCaSignedLeafWithExtensions([
            extWith(KEY_USAGE_OID, wrapBitString(new Uint8Array([0xa0])), true), // digitalSignature|keyEncipherment
            extWith(EXTENDED_KEY_USAGE_OID, wrapSequence(wrapOid(SERVER_AUTH_EKU_OID))),
            extWith(
                CERTIFICATE_POLICIES_OID,
                policiesValue(
                    policyInformation(
                        "1.2.3.4",
                        wrapSequence(qualifierInfo("1.2.3.9", wrapTag(0x16, new TextEncoder().encode("https://x")))),
                    ),
                ),
                true, // critical
            ),
        ]);
        await expect(
            validateCertificateChain(
                buildCertMessageBody([leafDer]),
                "example.com",
                [rootDer],
                NOW,
                crypto,
            ),
        ).rejects.toMatchObject({
            reason: "unsupported-critical-extension",
            cause: { message: expect.stringMatching(/OID 2\.5\.29\.32/) },
        });
    });
});

// ---------------------------------------------------------------------------
// In-test REAL certificate builder (ECDSA P-256, real signatures) for shapes
// openssl cannot emit. Same recipe as tests/certificates.parse.test.ts, plus
// an issuer mode so a root-signed (NON-self-signed) leaf can be produced — a
// pinned self-signed certificate would be anchor-exempt and could not prove
// the extension policy at all.
// ---------------------------------------------------------------------------

interface BuiltCertificatePair {
    /** Self-signed CA certificate DER (use as the trust anchor). */
    readonly rootDer: Uint8Array;
    /** Leaf certificate DER, signed by the root key. */
    readonly leafDer: Uint8Array;
}

function ecdsaKey(): { readonly spki: Uint8Array; readonly pkcs8Pem: string } {
    const { publicKey, privateKey } = generateKeyPairSync("ec", {
        namedCurve: "P-256",
        publicKeyEncoding: { type: "spki", format: "der" },
        privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    return { spki: new Uint8Array(publicKey), pkcs8Pem: privateKey };
}

function ecdsaSign(pkcs8Pem: string, tbsBytes: Uint8Array): Uint8Array {
    const signer = createSign("SHA256");
    signer.update(Buffer.from(tbsBytes));
    return new Uint8Array(signer.sign({ key: pkcs8Pem, dsaEncoding: "der" }));
}

/** One Name = SEQUENCE OF RDN { CN=<cn> } (the only DN shape these tests need). */
function encodeName(cn: string): Uint8Array {
    const cnAtv = wrapSequenceOf(wrapOid("2.5.4.3"), wrapUtf8String(new TextEncoder().encode(cn)));
    return wrapSequenceOf(wrapSetOf(cnAtv));
}

/**
 * Encode a TBSCertificate: v3, serial 1, ecdsa-with-SHA256, `subject` ==
 * `issuer` for the self-signed root, subject≠issuer for the leaf.
 */
function encodeTbs(
    subjectCn: string,
    issuerName: Uint8Array,
    spki: Uint8Array,
    extensionElements: Uint8Array[],
    sans: readonly string[] = [],
): Uint8Array {
    const sigAlg = wrapSequenceOf(wrapOid("1.2.840.10045.4.3.2"), wrapNull());
    const validity = wrapSequenceOf(
        wrapGeneralizedTime("20240101000000Z"),
        wrapGeneralizedTime("21240101000000Z"),
    );
    // Optional SAN dNSName per entry — the default mode's Chromium-parity
    // matcher reads SAN dNSNames only.
    const sanElements = sans.map((san) => extWith(
        "2.5.29.17",
        wrapSequence(wrapTag(0x82, new TextEncoder().encode(san))),
    ));
    const extensionsWrapper = wrapTag(0xa3, wrapSequence(concatBytes(...extensionElements, ...sanElements)));
    return wrapSequenceOf(
        wrapTag(0xa0, wrapInteger(new Uint8Array([0x02]))), // [0] version v3
        wrapInteger(new Uint8Array([0x01])), // serialNumber
        sigAlg, // signature
        issuerName, // issuer
        validity,
        encodeName(subjectCn), // subject
        spki,
        extensionsWrapper,
    );
}

function encodeCertificate(tbsBytes: Uint8Array, signatureDer: Uint8Array): Uint8Array {
    const sigAlg = wrapSequenceOf(wrapOid("1.2.840.10045.4.3.2"), wrapNull());
    return wrapSequence(concatBytes(tbsBytes, sigAlg, wrapBitString(signatureDer)));
}

/**
 * Build a root (self-signed CA: critical basicConstraints cA=TRUE + critical
 * keyUsage keyCertSign) and a root-signed leaf carrying exactly
 * `extensionElements`. Real throwaway ECDSA keys, real signatures — the
 * signature path verifies through the test crypto provider like any fixture.
 */
function makeCaSignedLeafWithExtensions(extensionElements: Uint8Array[]): BuiltCertificatePair {
    const rootKey = ecdsaKey();
    const rootName = encodeName("extension-policy-test-root.example");
    const rootExtensions = [
        extWith("2.5.29.19", wrapSequence(wrapTag(0x01, new Uint8Array([0xff]))), true), // basicConstraints cA=TRUE critical
        extWith(KEY_USAGE_OID, wrapBitString(new Uint8Array([0x06])), true), // keyCertSign critical
    ];
    const rootTbs = encodeTbs("extension-policy-test-root.example", rootName, rootKey.spki, rootExtensions);
    const rootDer = encodeCertificate(rootTbs, ecdsaSign(rootKey.pkcs8Pem, rootTbs));

    const leafKey = ecdsaKey();
    const leafTbs = encodeTbs("example.com", rootName, leafKey.spki, extensionElements, ["example.com"]);
    const leafDer = encodeCertificate(leafTbs, ecdsaSign(rootKey.pkcs8Pem, leafTbs));
    return { rootDer, leafDer };
}

/** A single SELF-SIGNED certificate carrying exactly `extensionElements` —
 * the pinned-anchor-exemption material (identity match requires self-signed). */
function makeSelfSignedWithExtensions(extensionElements: Uint8Array[], sans: readonly string[] = []): Uint8Array {
    const key = ecdsaKey();
    const name = encodeName("extension-policy-test-self.example");
    const tbs = encodeTbs("extension-policy-test-self.example", name, key.spki, extensionElements, sans);
    return encodeCertificate(tbs, ecdsaSign(key.pkcs8Pem, tbs));
}

describe("the trust anchor is exempt (Chrome checks no extensions on a trust anchor)", () => {
    it("accepts a chain whose ANCHOR in issuer position carries an unknown critical extension", async () => {
        // openssl rejects this chain (it polices the root, error 34 at depth 1
        // — pinned in generate.sh); Chrome exempts the anchor, and so does this
        // verifier.
        const chain = await validateCertificateChain(
            buildCertMessageBody([
                fixtureDer("anchor-critical", "leaf.pem"),
                fixtureDer("anchor-critical", "intermediate.pem"),
            ]),
            "example.com",
            [fixtureDer("anchor-critical", "ca.pem")],
            NOW,
            crypto,
        );
        expect(chain.intermediates).toHaveLength(1);
    });

    it("accepts a PINNED certificate carrying an unknown critical extension (the anchor IS the chain)", async () => {
        // The critical-extension certificate, sent as the WHOLE chain and used
        // as its own anchor: the pinned identity match ends the path, and the
        // anchor position is exempt. Built in-test so the certificate carries a
        // SAN (the default mode's matcher reads SAN dNSNames only).
        const root = makeSelfSignedWithExtensions(
            [extWith(UNKNOWN_CRIT_OID, wrapSequence(wrapOid("1.2.3.4.5.6.7.8")), true)],
            ["extension-policy-test-self.example"],
        );
        const chain = await validateCertificateChain(
            buildCertMessageBody([root]),
            "extension-policy-test-self.example",
            [root],
            NOW,
            crypto,
        );
        expect(chain.leaf.selfSigned).toBe(true);
        expect(chain.leaf.extensions.some((ext) => ext.oid === UNKNOWN_CRIT_OID && ext.critical)).toBe(true);
    });

    it("STILL rejects the same critical extension on the intermediate UNDER an exempt anchor", async () => {
        // The exemption is positional (the anchor only), not a global off
        // switch: a critical unknown OID one level below still fails.
        await expect(
            validateCertificateChain(
                buildCertMessageBody([
                    fixtureDer("unknown-critical", "leaf-under-int.pem"),
                    fixtureDer("unknown-critical", "intermediate.pem"),
                ]),
                "example.com",
                [fixtureDer("unknown-critical", "ca.pem")],
                NOW,
                crypto,
            ),
        ).rejects.toMatchObject({ reason: "unsupported-critical-extension" });
    });
});

describe("hostname-only mode is unchanged (no trust anchors — no chain validation at all)", () => {
    it("skips the extension policy in none mode (nothing is validated)", async () => {
        // "none" performs no checks at all: the critical extension is PARSED
        // (it rides the parsed chain) but the extension policy never runs.
        const nonePolicy = resolveCertificatePolicy({ certificateVerification: "none" });
        const chain = await validateCertificateChainForPolicy(
            buildCertMessageBody([fixtureDer("unknown-critical", "leaf.pem")]),
            "example.com",
            nonePolicy,
            NOW,
            crypto,
        );
        expect(chain.leaf.extensions.some((ext) => ext.oid === UNKNOWN_CRIT_OID && ext.critical)).toBe(true);
    });

    it("skips the extension policy in none mode for a chain with the extension on every entry", async () => {
        const nonePolicy = resolveCertificatePolicy({ certificateVerification: "none" });
        const chain = await validateCertificateChainForPolicy(
            buildCertMessageBody([
                fixtureDer("unknown-critical", "leaf-under-int.pem"),
                fixtureDer("unknown-critical", "intermediate.pem"),
            ]),
            "example.com",
            nonePolicy,
            NOW,
            crypto,
        );
        expect(chain.intermediates).toHaveLength(1);
    });
});

describe("extendedKeyUsage is enforced exactly as Chrome 140 enforces it (KeyPurpose::SERVER_AUTH)", () => {
    it("accepts a leaf EKU of serverAuth", async () => {
        const chain = await validateCertificateChain(
            buildCertMessageBody([fixtureDer("eku", "leaf.pem"), fixtureDer("eku", "intermediate.pem")]),
            "example.com",
            [fixtureDer("eku", "ca.pem")],
            NOW,
            crypto,
        );
        expect(chain.leaf.extendedKeyUsage).toEqual([SERVER_AUTH_EKU_OID]);
    });

    it("accepts a leaf EKU of anyExtendedKeyUsage", async () => {
        const chain = await validateCertificateChain(
            buildCertMessageBody([fixtureDer("eku", "leaf-anyeku.pem"), fixtureDer("eku", "intermediate.pem")]),
            "example.com",
            [fixtureDer("eku", "ca.pem")],
            NOW,
            crypto,
        );
        expect(chain.leaf.extendedKeyUsage).toEqual([ANY_EKU_OID]);
    });

    it("accepts a leaf EKU of serverAuth + clientAuth", async () => {
        const chain = await validateCertificateChain(
            buildCertMessageBody([
                fixtureDer("eku", "leaf-serverauth-clientauth.pem"),
                fixtureDer("eku", "intermediate.pem"),
            ]),
            "example.com",
            [fixtureDer("eku", "ca.pem")],
            NOW,
            crypto,
        );
        expect(chain.leaf.extendedKeyUsage).toEqual([SERVER_AUTH_EKU_OID, CLIENT_AUTH_EKU_OID]);
    });

    it("rejects a leaf EKU of clientAuth only (kEkuLacksServerAuth), naming the leaf", async () => {
        await expect(
            validateCertificateChain(
                buildCertMessageBody([fixtureDer("eku", "leaf-clientauth.pem"), fixtureDer("eku", "intermediate.pem")]),
                "example.com",
                [fixtureDer("eku", "ca.pem")],
                NOW,
                crypto,
            ),
        ).rejects.toMatchObject({
            reason: "missing-server-auth-eku",
            cause: {
                message: expect.stringMatching(
                    /certificate at index 0 .* extendedKeyUsage extension without id-kp-serverAuth/,
                ),
            },
        });
    });

    it("rejects an EMPTY EKU sequence (present, permitting nothing)", async () => {
        const cert = parseCertificateDetails(fixtureDer("eku", "leaf-empty.pem"));
        expect(cert.extendedKeyUsagePresent).toBe(true);
        expect(cert.extendedKeyUsage).toEqual([]);
        await expect(
            validateCertificateChain(
                buildCertMessageBody([fixtureDer("eku", "leaf-empty.pem"), fixtureDer("eku", "intermediate.pem")]),
                "example.com",
                [fixtureDer("eku", "ca.pem")],
                NOW,
                crypto,
            ),
        ).rejects.toMatchObject({
            reason: "missing-server-auth-eku",
            cause: { message: expect.stringMatching(/certificate at index 0/) },
        });
    });

    it("accepts a leaf WITHOUT an EKU extension (kEkuNotPresent warning only)", async () => {
        const cert = parseCertificateDetails(fixtureDer("eku", "leaf-noeku.pem"));
        expect(cert.extendedKeyUsagePresent).toBe(false);
        const chain = await validateCertificateChain(
            buildCertMessageBody([fixtureDer("eku", "leaf-noeku.pem"), fixtureDer("eku", "intermediate.pem")]),
            "example.com",
            [fixtureDer("eku", "ca.pem")],
            NOW,
            crypto,
        );
        expect(chain.leaf.extendedKeyUsagePresent).toBe(false);
    });

    it("accepts an INTERMEDIATE without EKU (the noEKU case permits everything)", async () => {
        const intermediate = parseCertificateDetails(fixtureDer("eku", "intermediate.pem"));
        expect(intermediate.extendedKeyUsagePresent).toBe(false);
        // The decider only runs when the extension is PRESENT: an empty OID
        // list would NOT be acceptable ("permits nothing") — it is the absence
        // of the extension that permits.
        expect(serverAuthEkuAcceptable(intermediate.extendedKeyUsage)).toBe(false);
        expect(serverAuthEkuAcceptable([SERVER_AUTH_EKU_OID])).toBe(true);
    });

    it("rejects an INTERMEDIATE with clientAuth-only EKU (the error applies to every path certificate)", async () => {
        // Chrome: the SERVER_AUTH "Legacy compatible" branch adds kEkuLacksServerAuth
        // for the target AND every issuer; openssl's plain verify does not check
        // purposes and accepts this chain (pinned in generate.sh).
        await expect(
            validateCertificateChain(
                buildCertMessageBody([
                    fixtureDer("eku", "int-clientauth-leaf.pem"),
                    fixtureDer("eku", "int-clientauth.pem"),
                ]),
                "example.com",
                [fixtureDer("eku", "ca.pem")],
                NOW,
                crypto,
            ),
        ).rejects.toMatchObject({
            reason: "missing-server-auth-eku",
            cause: {
                message: expect.stringMatching(/certificate at index 1 .* extendedKeyUsage extension without id-kp-serverAuth/),
            },
        });
    });
});

describe("the throwing wrappers surface the same failures as TlsCertificateError", () => {
    it("checkPathCriticalExtensions throws unsupported-critical-extension naming the OID", () => {
        const leaf = parseCertificateDetails(fixtureDer("unknown-critical", "leaf.pem"));
        const anchor = parseCertificateDetails(fixtureDer("unknown-critical", "ca.pem"));
        expect(() => checkPathCriticalExtensions([leaf], anchor)).toThrow(TlsCertificateError);
        expect(() => checkPathCriticalExtensions([leaf], anchor)).toThrow(/OID 1\.2\.3\.4\.5\.6\.7\.8/);
    });

    it("checkPathCriticalExtensions exempts the anchor on the path (pinned position)", () => {
        const root = parseCertificateDetails(fixtureDer("anchor-critical", "ca.pem"));
        expect(() => checkPathCriticalExtensions([root], root)).not.toThrow();
    });

    it("checkPathServerAuthEku throws missing-server-auth-eku naming the certificate", () => {
        const leaf = parseCertificateDetails(fixtureDer("eku", "leaf-clientauth.pem"));
        const intermediate = parseCertificateDetails(fixtureDer("eku", "intermediate.pem"));
        const anchor = parseCertificateDetails(fixtureDer("eku", "ca.pem"));
        expect(() => checkPathServerAuthEku([leaf, intermediate], anchor)).toThrow(TlsCertificateError);
        expect(() => checkPathServerAuthEku([leaf, intermediate], anchor)).toThrow(/index 0/);
        expect(() => checkPathServerAuthEku([leaf], anchor)).toThrow(/index 0/);
    });

    it("checkPathServerAuthEku passes a no-EKU chain and exempts the anchor", () => {
        const noEkuLeaf = parseCertificateDetails(fixtureDer("eku", "leaf-noeku.pem"));
        const intermediate = parseCertificateDetails(fixtureDer("eku", "intermediate.pem"));
        const anchor = parseCertificateDetails(fixtureDer("eku", "ca.pem"));
        expect(() => checkPathServerAuthEku([noEkuLeaf, intermediate], anchor)).not.toThrow();
        // The anchor position is exempt even with a clientAuth-only EKU on it.
        // The pinned identity match requires a SELF-SIGNED certificate
        // (subject DN + SPKI equal to the anchor's), so this shape is built
        // in-test: a self-signed leaf carrying clientAuth-only EKU. As an
        // ANCHOR it is exempt; the same certificate as a non-anchor leaf is
        // rejected.
        const selfSignedClientAuth = parseCertificateDetails(
            makeSelfSignedWithExtensions([
                extWith(EXTENDED_KEY_USAGE_OID, wrapSequence(wrapOid(CLIENT_AUTH_EKU_OID))),
            ]),
        );
        expect(selfSignedClientAuth.selfSigned).toBe(true);
        expect(selfSignedClientAuth.extendedKeyUsage).toEqual([CLIENT_AUTH_EKU_OID]);
        expect(() => checkPathServerAuthEku([selfSignedClientAuth], selfSignedClientAuth)).not.toThrow();
        const otherAnchor = parseCertificateDetails(fixtureDer("eku", "ca.pem"));
        expect(() => checkPathServerAuthEku([selfSignedClientAuth], otherAnchor)).toThrow(/extendedKeyUsage extension without id-kp-serverAuth/);
    });
});

describe("the checks participate in path building (deepest-failure reporting)", () => {
    it("reports the unsupported-critical-extension failure through buildCertificatePath's result", () => {
        const chain = {
            leaf: parseCertificateDetails(fixtureDer("unknown-critical", "leaf.pem")),
            intermediates: [parseCertificateDetails(fixtureDer("unknown-critical", "intermediate.pem"))],
        };
        const anchors: readonly TrustAnchor[] = [parseCertificateDetails(fixtureDer("unknown-critical", "ca.pem"))];
        const result = buildCertificatePath(chain, anchors, crypto, NOW);
        expect(result.kind).toBe("unanchored");
        if (result.kind === "unanchored") {
            expect(result.reason).toBe("unsupported-critical-extension");
            expect(result.certificateIndex).toBe(0);
        }
    });
});
