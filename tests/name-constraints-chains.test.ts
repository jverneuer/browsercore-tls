/**
 * Name-constraints chain tests, end to end through validateCertificateChain
 * with REAL certificates from tests/fixtures/certs/name-constraints
 * (throwaway keys; every pairing's openssl verdict is pinned inside
 * generate.sh — see its NC-VERDICT records for the openssl/Chrome
 * divergence list).
 *
 * Every asserted verdict is BoringSSL pki/name_constraints.cc at the revision
 * Chromium 140 pins (0a0009998fa180695f3e2071805dc03c9a5f3124), driven from
 * verify_certificate_chain.cc's `IsPermittedCert` loop. The four cases where
 * openssl's rules differ from Chrome's are asserted with Chrome's outcome and
 * the divergence documented at the assert.
 *
 * The hostname-only mode (empty anchors) MUST be byte-for-byte unchanged: the
 * same constrained chains pass with no anchors because no path validation
 * runs at all.
 */

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { validateCertificateChain, validateCertificateChainForPolicy } from "../src/connection/handshake-messages.js";
import { resolveCertificatePolicy } from "../src/certificates/certificate-policy.js";
import { buildCertificatePath } from "../src/certificates/certificate-path.js";
import { parseCertificateDetails } from "../src/certificates/certificates.js";
import type { CertificateChain } from "../src/certificates/certificates.js";
import { pemToDer } from "../src/certificates/pem.js";
import { TlsCertificateError } from "../src/errors.js";
import { createTestCryptoProvider } from "./test-helpers.js";

const crypto = createTestCryptoProvider();

const FIXTURES = fileURLToPath(new URL("./fixtures/certs/name-constraints/", import.meta.url));
const fixtureDer = (file: string): Uint8Array => pemToDer(readFileSync(`${FIXTURES}${file}`, "utf8"));

// A fixed epoch inside every fixture's 100-year validity window.
const NOW = Math.floor(Date.UTC(2050, 0, 1) / 1000);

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

/**
 * Full chain validation: leaf + intermediate(s) + anchor DER. The server
 * name is the leaf's own SAN (the hostname check runs FIRST, before any
 * path validation, so a violating leaf must present a name its certificate
 * actually carries for the name-constraint failure to be the reported one).
 */
async function verify(leaf: string, intermediates: string[], anchor: string, serverName: string): Promise<void> {
    await validateCertificateChain(
        buildCertMessageBody([fixtureDer(leaf), ...intermediates.map(fixtureDer)]),
        serverName,
        [fixtureDer(anchor)],
        NOW,
        crypto,
    );
}

async function expectNameConstraintViolation(leaf: string, intermediates: string[], anchor: string, serverName: string, expected: RegExp): Promise<void> {
    await expect(
        validateCertificateChain(
            buildCertMessageBody([fixtureDer(leaf), ...intermediates.map(fixtureDer)]),
            serverName,
            [fixtureDer(anchor)],
            NOW,
            crypto,
        ),
    ).rejects.toMatchObject({
        phase: "certificate",
        reason: "name-constraint-violation",
        cause: { message: expect.stringMatching(expected) },
    });
}

describe("dNSName permitted subtrees (int-permitted-dot: permitted;DNS:.example.com)", () => {
    it("accepts a.example.com (a subdomain of the permitted subtree)", async () => {
        await verify("leaf-a-dot.pem", ["int-permitted-dot.pem"], "ca.pem", "a.example.com");
    });

    it("accepts a.b.example.com (multi-label subdomain)", async () => {
        await verify("leaf-ab-dot.pem", ["int-permitted-dot.pem"], "ca.pem", "a.b.example.com");
    });

    it("rejects EXAMPLE.COM under the leading-dot constraint (an 11-byte name cannot end with the 12-byte .example.com)", async () => {
        // Agreement with openssl: the leading-dot subtree form needs the name
        // STRICTLY LONGER than the constraint (the size-equal exact-match
        // test at name_constraints.cc:106-108 runs against the UNSTRIPPED
        // constraint, and the boundary test needs name.size() >
        // constraint.size() after the leading dot is stripped). Case
        // does not matter here.
        await expectNameConstraintViolation(
            "leaf-upper-dot.pem",
            ["int-permitted-dot.pem"],
            "ca.pem",
            "example.com",
            /dNSName "EXAMPLE\.COM" matches no permittedSubtrees entry/,
        );
    });

    it("rejects a trailing-dot SAN under the leading-dot constraint (11 vs 12 bytes)", async () => {
        // Agreement with openssl: BoringSSL strips the SAN's trailing dot
        // (name_constraints.cc:74-80) but "example.com" still cannot end
        // with ".example.com". The ACCEPT material is the bare constraint.
        await expectNameConstraintViolation(
            "leaf-trailing-dot.pem",
            ["int-permitted-dot.pem"],
            "ca.pem",
            "example.com.",
            /dNSName "example\.com\." matches no permittedSubtrees entry/,
        );
    });

    it("accepts *.example.com (every expansion is within the subtree — full match)", async () => {
        await verify("leaf-wild-dot.pem", ["int-permitted-dot.pem"], "ca.pem", "a.example.com");
    });

    it("rejects example.com itself (a leading-dot constraint permits SUBDOMAINS ONLY)", async () => {
        // "foo.bar.com matches constraint .bar.com, but bar.com doesn't"
        // (name_constraints.cc:109-114); openssl agrees (generate.sh pins
        // openssl=fail — agreement).
        await expectNameConstraintViolation(
            "leaf-example-dot.pem",
            ["int-permitted-dot.pem"],
            "ca.pem",
            "example.com",
            /dNSName "example\.com" matches no permittedSubtrees entry/,
        );
    });

    it("rejects bexample.com (the label boundary: notexample.com is not example.com)", async () => {
        // "Trailing text matches, but not in a subtree (e.g., foobar.com is
        // not a match for bar.com)" (name_constraints.cc:120-122); openssl
        // agrees.
        await expectNameConstraintViolation(
            "leaf-bexample-dot.pem",
            ["int-permitted-dot.pem"],
            "ca.pem",
            "bexample.com",
            /dNSName "bexample\.com" matches no permittedSubtrees entry/,
        );
    });

    it("accepts a SAN with ONLY an iPAddress entry under the dNSName constraint", async () => {
        // DIVERGENCE (generate.sh pins openssl=fail): every BoringSSL check
        // iterates the names actually PRESENT — no DNS SAN means no DNS
        // check. Chrome accepts. The reference is the IP literal the leaf's
        // iPAddress SAN carries (the hostname check matches iPAddress SANs
        // against IP references in the default mode, so the name-constraint
        // verdict stays the reported one).
        await verify("leaf-ip-only-dot.pem", ["int-permitted-dot.pem"], "ca.pem", "192.0.2.5");
    });

    it("accepts a leaf with NO subjectAltName under the dNSName constraint (no CN fallback)", async () => {
        // DIVERGENCE (generate.sh pins openssl=fail): "Note that this method
        // does not check hostname or IP address in commonName, which is
        // deprecated (crbug.com/308330)" (name_constraints.h:59-60) —
        // BoringSSL has NO CN fallback under name constraints. Chrome
        // accepts. The pin drives the PATH BUILDER directly: the default
        // mode's hostname matcher (SANs only) cannot match a SAN-less leaf,
        // and the constraint verdict is path-level, not hostname-level.
        const chain: CertificateChain = {
            leaf: parseCertificateDetails(fixtureDer("leaf-no-san-dot.pem")),
            intermediates: [parseCertificateDetails(fixtureDer("int-permitted-dot.pem"))],
        };
        const built = buildCertificatePath(
            chain,
            [parseCertificateDetails(fixtureDer("ca.pem"))],
            crypto,
            NOW,
        );
        expect(built.kind).toBe("anchored");
    });

    it("exempts the constrained intermediate's OWN SAN (forbidden.example) from its own constraints", async () => {
        // int-permitted-dot carries SAN DNS:forbidden.example — a violation
        // of its own permitted subtree. BoringSSL applies constraints to the
        // certificates BELOW the carrier (name_constraints_list_ is consumed
        // by the NEXT certificates' processing), so the chain verifies; the
        // hostname check uses a.example.com (the leaf), not the
        // intermediate's SAN.
        await verify("leaf-a-dot.pem", ["int-permitted-dot.pem"], "ca.pem", "a.example.com");
    });
});

describe("dNSName permitted subtrees (int-permitted-bare: permitted;DNS:example.com)", () => {
    it("accepts example.com itself (zero labels added)", async () => {
        await verify("leaf-example-bare.pem", ["int-permitted-bare.pem"], "ca.pem", "example.com");
    });

    it("rejects bexample.com (boundary)", async () => {
        await expectNameConstraintViolation(
            "leaf-bexample-bare.pem",
            ["int-permitted-bare.pem"],
            "ca.pem",
            "bexample.com",
            /matches no permittedSubtrees entry/,
        );
    });

    it("accepts *.example.com (full wildcard match against the bare constraint)", async () => {
        await verify("leaf-wild-bare.pem", ["int-permitted-bare.pem"], "ca.pem", "a.example.com");
    });

    it("accepts EXAMPLE.COM under the BARE constraint (case-insensitive exact match)", async () => {
        // EndsWithNoCase + the equal-size exact-match test
        // (name_constraints.cc:101, 106-108); openssl 3.x agrees.
        await verify("leaf-upper-bare.pem", ["int-permitted-bare.pem"], "ca.pem", "example.com");
    });

    it("accepts a trailing-dot SAN under the BARE constraint (one dot stripped, then exact)", async () => {
        // DIVERGENCE (generate.sh pins openssl=fail): BoringSSL strips ONE
        // trailing dot from the name (name_constraints.cc:74-80) and the
        // 11-byte result is the EXACT match of "example.com" — Chrome
        // accepts; openssl compares the raw 12 bytes and rejects.
        await verify("leaf-trailing-bare.pem", ["int-permitted-bare.pem"], "ca.pem", "example.com.");
    });
});

describe("dNSName excluded subtrees", () => {
    it("rejects example.com under excluded;DNS:example.com (excluded wins)", async () => {
        await expectNameConstraintViolation(
            "leaf-example-excluded-bare.pem",
            ["int-excluded-bare.pem"],
            "ca.pem",
            "example.com",
            /dNSName "example\.com" matches an excludedSubtrees entry/,
        );
    });

    it("accepts bexample.com under excluded;DNS:example.com (boundary — openssl agrees)", async () => {
        await verify("leaf-bexample-excluded-bare.pem", ["int-excluded-bare.pem"], "ca.pem", "bexample.com");
    });

    it("rejects a.example.com under excluded;DNS:.example.com (it IS a subdomain)", async () => {
        // Agreement: openssl also rejects (generate.sh pins openssl=fail).
        await expectNameConstraintViolation(
            "leaf-a-excluded-dot.pem",
            ["int-excluded-dot.pem"],
            "ca.pem",
            "a.example.com",
            /dNSName "a\.example\.com" matches an excludedSubtrees entry/,
        );
    });

    it("accepts example.com under excluded;DNS:.example.com (leading dot = subdomains only)", async () => {
        // Agreement with openssl (generate.sh pins openssl=pass).
        await verify("leaf-example-excluded-dot.pem", ["int-excluded-dot.pem"], "ca.pem", "example.com");
    });

    it("rejects *.example.com under excluded;DNS:foo.example.com (WILDCARD_PARTIAL_MATCH)", async () => {
        // DIVERGENCE (generate.sh pins openssl=pass): "consider it a match if
        // the constraint would match ANY expansion of the wildcard"
        // (name_constraints.cc:646-652) — some expansion of *.example.com is
        // foo.example.com. Chrome rejects; openssl ignores wildcards.
        await expectNameConstraintViolation(
            "leaf-wild-excluded-foo.pem",
            ["int-excluded-foo.pem"],
            "ca.pem",
            "a.example.com",
            /dNSName "\*\.example\.com" matches an excludedSubtrees entry/,
        );
    });

    it("accepts a.example.com under excluded;DNS:foo.example.com (excluded elsewhere)", async () => {
        await verify("leaf-a-excluded-foo.pem", ["int-excluded-foo.pem"], "ca.pem", "a.example.com");
    });

    it("carries the discriminated BoringSSL outcome in the error's details.nameConstraint", async () => {
        // errors.ts's CertificateFailureReason contract: the thrown
        // TlsCertificateError's `details.nameConstraint` is the discriminated
        // outcome object (kind + form + name) so callers match on it without
        // parsing the message text.
        const error = await verifyChainFailure("leaf-example-excluded-bare.pem", ["int-excluded-bare.pem"], "ca.pem", "example.com");
        expect(error.details).toEqual({
            nameConstraint: { kind: "excluded", form: "dNSName", name: "example.com" },
        });
    });
});

/**
 * Run a chain expected to fail path validation and return the thrown
 * {@link TlsCertificateError} (for assertions on reason/details beyond the
 * message).
 */
async function verifyChainFailure(leaf: string, intermediates: string[], anchor: string, serverName: string): Promise<TlsCertificateError> {
    try {
        await verify(leaf, intermediates, anchor, serverName);
    } catch (e) {
        if (e instanceof TlsCertificateError) {
            return e;
        }
        throw new Error(`expected TlsCertificateError, got ${String(e)}`);
    }
    throw new Error(`expected the chain ${leaf} to be rejected`);
}

describe("rfc822 excluded subtrees", () => {
    it("rejects an email SAN under an EXCLUDED rfc822 constraint that is structurally invalid (a@b@c — the fault MATCHES)", async () => {
        // Rfc822NameMatches error_value polarity (name_constraints.cc:232-235):
        // the excluded base "a@b@c" has THREE @-components, a structural fault
        // — and for kExcluded the fault value is TRUE, i.e. the fault MATCHES
        // and the certificate is REJECTED (fail closed). A fault-tolerant
        // reading ("a malformed constraint cannot be enforced") would accept
        // this chain; Chrome rejects it. DIVERGENCE (NC-VERDICT: openssl=pass):
        // openssl cannot enforce the malformed constraint either but fails
        // OPEN, so it verifies the chain.
        await expectNameConstraintViolation(
            "leaf-rfc822-san.pem",
            ["int-excluded-rfc822-bad.pem"],
            "ca.pem",
            "a.example.com",
            /rfc822Name "user@example\.com" matches an excludedSubtrees entry/,
        );
    });

    it("parses the structurally invalid constraint itself (RFC 822 ASCII parses fine at parse time)", async () => {
        // The "a@b@c" base is ASCII, so it PARSES like any rfc822Name base
        // (name_constraints.cc:124-132) — the fault lives entirely in the
        // MATCH, which the rejection test above pins through full chain
        // validation.
        const carrier = parseCertificateDetails(fixtureDer("int-excluded-rfc822-bad.pem"));
        expect(carrier.nameConstraints).toBeDefined();
    });
});

describe("wildcard under a permitted subtree uses WILDCARD_FULL_MATCH", () => {
    it("rejects *.example.com under permitted;DNS:foo.example.com (not every expansion is inside)", async () => {
        // IsPermittedDNSName's permitted loop (name_constraints.cc:661-668):
        // "*.bar.com should match a constraint of bar.com, but not
        // foo.bar.com" — "*.example.com" matches NO permitted entry, so the
        // wildcard SAN is not permitted. (The excluded loop's
        // WILDCARD_PARTIAL_MATCH would match the same pairing — the polarity
        // of the wildcard mode is what this pins.)
        await expectNameConstraintViolation(
            "leaf-wild-foo-permitted.pem",
            ["int-permitted-foo.pem"],
            "ca.pem",
            "a.example.com",
            /dNSName "\*\.example\.com" matches no permittedSubtrees entry/,
        );
    });
});

describe("multiple permitted subtrees (int-permitted-multi)", () => {
    it("accepts a.example.com (first subtree)", async () => {
        await verify("leaf-a-multi.pem", ["int-permitted-multi.pem"], "ca.pem", "a.example.com");
    });

    it("rejects c.example.com (matches neither subtree)", async () => {
        await expectNameConstraintViolation(
            "leaf-c-multi.pem",
            ["int-permitted-multi.pem"],
            "ca.pem",
            "c.example.com",
            /dNSName "c\.example\.com" matches no permittedSubtrees entry/,
        );
    });
});

describe("iPAddress constraints (permitted;IP:192.0.2.0/255.255.255.0, excluded variant)", () => {
    it("accepts an IPv4 SAN inside the permitted range (with a DNS SAN outside the constrained form)", async () => {
        await verify("leaf-ip192-permitted-ip.pem", ["int-permitted-ip.pem"], "ca.pem", "a.example.com");
    });

    it("rejects an IPv4 SAN outside the permitted range (not-permitted)", async () => {
        await expectNameConstraintViolation(
            "leaf-ip198-permitted-ip.pem",
            ["int-permitted-ip.pem"],
            "ca.pem",
            "a.example.com",
            /iPAddress "198\.51\.100\.5" matches no permittedSubtrees entry/,
        );
    });

    it("rejects an IPv6 SAN under IPv4-only permitted subtrees (no range of its family)", async () => {
        // IPAddressMatchesWithNetmask: differing lengths never match — an
        // IPv4-only permitted list constrains IPv6 SANs to nothing.
        await expectNameConstraintViolation(
            "leaf-ip6-permitted-ip.pem",
            ["int-permitted-ip.pem"],
            "ca.pem",
            "a.example.com",
            /iPAddress .* matches no permittedSubtrees entry/,
        );
    });

    it("rejects an IPv4 SAN matching an excluded range (excluded)", async () => {
        await expectNameConstraintViolation(
            "leaf-ip192-excluded-ip.pem",
            ["int-excluded-ip.pem"],
            "ca.pem",
            "a.example.com",
            /iPAddress "192\.0\.2\.5" matches an excludedSubtrees entry/,
        );
    });

    it("accepts an IPv6 SAN under an IPv4-only EXCLUDED range (families never match)", async () => {
        await verify("leaf-ip6-excluded-ip.pem", ["int-excluded-ip.pem"], "ca.pem", "a.example.com");
    });
});

describe("non-critical nameConstraints is processed identically", () => {
    it("accepts a compliant leaf under a NON-critical permitted constraint", async () => {
        await verify("leaf-a-noncrit.pem", ["int-permitted-noncrit.pem"], "ca.pem", "a.example.com");
    });

    it("rejects a violating leaf even though the extension is NON-critical", async () => {
        await expectNameConstraintViolation(
            "leaf-example-noncrit.pem",
            ["int-permitted-noncrit.pem"],
            "ca.pem",
            "example.com",
            /matches no permittedSubtrees entry/,
        );
    });
});

describe("critical constraints on an unsupported name form (int-permitted-uri)", () => {
    it("rejects a leaf carrying a uniformResourceIdentifier SAN (MUST process or reject)", async () => {
        // name_constraints.cc:450-454 — constrained (critical) unsupported
        // form ∩ SAN present form → kNotPermittedByNameConstraints. openssl
        // agrees (generate.sh pins openssl=fail).
        await expectNameConstraintViolation(
            "leaf-uri-under-uri-crit.pem",
            ["int-permitted-uri.pem"],
            "ca.pem",
            "a.example.com",
            /unsupported name form/,
        );
    });

    it("accepts a DNS-only leaf under the same critical URI constraint", async () => {
        // No SAN of the unsupported form → the constraint binds nobody.
        await verify("leaf-dns-under-uri-crit.pem", ["int-permitted-uri.pem"], "ca.pem", "a.example.com");
    });
});

describe("constraints in a ROOT trust anchor", () => {
    it("apply below the anchor: accepts a.example.com", async () => {
        await verify("leaf-a-under-root.pem", [], "root-permitted-dot.pem", "a.example.com");
    });

    it("apply below the anchor: rejects example.com (permitted;DNS:.example.com)", async () => {
        await expectNameConstraintViolation(
            "leaf-example-under-root.pem",
            [],
            "root-permitted-dot.pem",
            "example.com",
            /violates the name constraints of the trust anchor/,
        );
    });

    it("apply below the anchor: excluded;DNS:example.com rejects example.com", async () => {
        await expectNameConstraintViolation(
            "leaf-example-under-root-excluded.pem",
            [],
            "root-excluded-bare.pem",
            "example.com",
            /matches an excludedSubtrees entry/,
        );
    });

    it("leave the anchor's OWN SAN unconstrained (the carrier is exempt)", async () => {
        // root-permitted-dot carries SAN DNS:sub.forbidden.example — outside
        // its own permitted subtree — yet the chain verifies: "Don't do any
        // other checks for root certificates" (BoringSSL's verification loop).
        await verify("leaf-a-under-root.pem", [], "root-permitted-dot.pem", "a.example.com");
    });
});

describe("self-issued intermediate (verify_certificate_chain.cc:1176-1178)", () => {
    it("skips the constraint check for the self-issued intermediate (its SAN violates the root's constraint)", async () => {
        // int-self-issued has subject DN == the root's DN (self-issued:
        // IsSelfIssued = normalized subject == normalized issuer) and SAN
        // DNS:bad.example — violating root-permitted-dot's permitted subtree.
        // "If certificate i is self-issued and it is not the final
        // certificate in the path, skip this step for certificate i" — and
        // the COMPLIANT leaf below it verifies.
        await verify("leaf-a-under-self-issued.pem", ["int-self-issued.pem"], "ca.pem", "a.example.com");
    });
});

describe("with verification off the constraints are parsed but never enforced", () => {
    it("accepts the constrained chains whose path validation would reject", async () => {
        // "none" performs no validation: the nameConstraints extension is
        // parsed (a malformed VALUE would still be a parse error) but never
        // ENFORCED. The enforcing side is pinned by the rejecting tests above.
        const nonePolicy = resolveCertificatePolicy({ certificateVerification: "none" });
        const cases: readonly { readonly leaf: string; readonly serverName: string }[] = [
            { leaf: "leaf-example-dot.pem", serverName: "example.com" }, // violates int-permitted-dot when anchors exist
            { leaf: "leaf-example-excluded-bare.pem", serverName: "example.com" }, // excluded violation when anchors exist
            { leaf: "leaf-ip198-permitted-ip.pem", serverName: "a.example.com" }, // iPAddress violation when anchors exist
        ];
        for (const { leaf, serverName } of cases) {
            const chain = await validateCertificateChainForPolicy(
                buildCertMessageBody([fixtureDer(leaf), fixtureDer("int-permitted-dot.pem")]),
                serverName,
                nonePolicy,
                NOW,
                crypto,
            );
            expect(chain.intermediates).toHaveLength(1);
        }
    });
});
