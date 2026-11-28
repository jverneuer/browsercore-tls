/**
 * Unit tests for the pure path builder and its checks
 * (src/certificates/certificate-path.ts, RFC 5280 §6.1).
 *
 * Complements tests/certificate-chain-validation.test.ts (end to end through
 * validateCertificateChain): here the builder and each check function are
 * exercised directly, including the discriminated result shape, the exact
 * candidate selection rules (anchors first, all anchors tried, never reuse a
 * certificate), and the parser fields the builder consumes (DN byte spans,
 * keyUsage presence/keyCertSign, pathLenConstraint). Real certificates come
 * from tests/fixtures/certs (see its README; throwaway keys).
 */

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import tls from "node:tls";
import {
    buildCertificatePath,
    checkPathCaConstraints,
    checkPathLengthConstraints,
    checkPathValidityWindow,
    describeUnanchored,
    MAX_PATH_INTERMEDIATES,
    type CertificateChain,
    type ParsedCertificate,
    type TrustAnchor,
} from "../src/certificates/certificate-path.js";
import { parseCertificateDetails } from "../src/certificates/certificates.js";
import { pemToDer } from "../src/certificates/pem.js";
import type { CertificatePathFailureReason } from "../src/certificates/certificate-path.js";
import { TlsCertificateError } from "../src/errors.js";
import { createTestCryptoProvider } from "./test-helpers.js";

const crypto = createTestCryptoProvider();

const FIXTURES = fileURLToPath(new URL("./fixtures/certs/", import.meta.url));
const parsed = (pair: string, file: string): ParsedCertificate =>
    parseCertificateDetails(pemToDer(readFileSync(`${FIXTURES}${pair}/${file}`, "utf8")));

const NOW = Math.floor(Date.UTC(2050, 0, 1) / 1000);

/** Chain + anchor for the standard root → intermediate → leaf fixture. */
function sha256Chain(): { readonly chain: CertificateChain; readonly anchors: readonly TrustAnchor[] } {
    return {
        chain: {
            leaf: parsed("rsa-pkcs1-sha256", "chain-leaf.pem"),
            intermediates: [parsed("rsa-pkcs1-sha256", "intermediate.pem")],
        },
        anchors: [parsed("rsa-pkcs1-sha256", "ca.pem")],
    };
}

describe("parseCertificateDetails — the fields path building consumes", () => {
    it("carries the DN byte spans; equal for self-signed, distinct for issued", () => {
        const ca = parsed("rsa-pkcs1-sha256", "ca.pem");
        const leaf = parsed("rsa-pkcs1-sha256", "chain-leaf.pem");
        const intermediate = parsed("rsa-pkcs1-sha256", "intermediate.pem");
        expect(ca.selfSigned).toBe(true);
        expect(Buffer.from(ca.subjectDn).equals(Buffer.from(ca.issuerDn))).toBe(true);
        expect(leaf.selfSigned).toBe(false);
        expect(Buffer.from(leaf.subjectDn).equals(Buffer.from(leaf.issuerDn))).toBe(false);
        // The candidate-filter invariant the builder relies on: the leaf's
        // issuer DN bytes EQUAL the intermediate's subject DN bytes (real
        // openssl output, byte-identical issuer encoding).
        expect(Buffer.from(leaf.issuerDn).equals(Buffer.from(intermediate.subjectDn))).toBe(true);
    });

    it("parses keyUsage presence, the keyCertSign bit, and pathLenConstraint", () => {
        const intermediate = parsed("rsa-pkcs1-sha256", "intermediate.pem");
        // Chain intermediates carry keyUsage (keyCertSign, cRLSign) and
        // pathlen:0 (the .chain-int extension file in the generator).
        expect(intermediate.keyUsagePresent).toBe(true);
        expect(intermediate.keyUsageKeyCertSign).toBe(true);
        expect(intermediate.pathLenConstraint).toBe(0);
        expect(intermediate.isCa).toBe(true);
        // The pair leaf carries keyUsage (digitalSignature, keyEncipherment)
        // WITHOUT keyCertSign, and no basicConstraints at all.
        const leaf = parsed("rsa-pkcs1-sha256", "leaf.pem");
        expect(leaf.keyUsagePresent).toBe(true);
        expect(leaf.keyUsageKeyCertSign).toBe(false);
        expect(leaf.pathLenConstraint).toBeNull();
        expect(leaf.isCa).toBe(false);
        // The pair root has keyCertSign but NO pathlen constraint.
        const ca = parsed("rsa-pkcs1-sha256", "ca.pem");
        expect(ca.keyUsageKeyCertSign).toBe(true);
        expect(ca.pathLenConstraint).toBeNull();
    });

    it("reports a real-world root without keyUsage as present:false only when absent", () => {
        // Node's trust store contains roots both with and without keyUsage;
        // at least one variant must exist for the checker's presence branch to
        // be exercised against real data (pinned to the invariant, not to the
        // store's exact composition — see the corpus note in
        // certificate-signature-algorithms.test.ts).
        let withKeyUsage = 0;
        let withoutKeyUsage = 0;
        for (const pem of tls.rootCertificates) {
            const cert = parseCertificateDetails(pemToDer(pem));
            if (cert.keyUsagePresent) {
                withKeyUsage++;
            } else {
                withoutKeyUsage++;
            }
        }
        expect(withKeyUsage).toBeGreaterThan(0);
        expect(withoutKeyUsage).toBeGreaterThan(0);
    });
});

describe("buildCertificatePath", () => {
    it("returns an anchored result: path from the leaf to the top intermediate plus the anchor", () => {
        const { chain, anchors } = sha256Chain();
        const result = buildCertificatePath(chain, anchors, crypto);
        expect(result.kind).toBe("anchored");
        if (result.kind !== "anchored") {
            return;
        }
        expect(result.path).toHaveLength(2);
        expect(result.path[0]).toBe(chain.leaf);
        expect(result.path[1]).toBe(chain.intermediates[0]);
        // The anchor is the exact object supplied — never re-parsed, never a
        // server-sent certificate.
        expect(result.anchor).toBe(anchors[0]);
    });

    it("returns the bare leaf as the path for a leaf issued directly by an anchor", () => {
        const chain: CertificateChain = { leaf: parsed("ed25519", "leaf.pem"), intermediates: [] };
        const anchor = parsed("ed25519", "ca.pem");
        const result = buildCertificatePath(chain, [anchor], crypto);
        expect(result).toEqual({ kind: "anchored", path: [chain.leaf], anchor });
    });

    it("anchors a self-signed leaf pinned as its own anchor", () => {
        const pinned = parsed("pinned", "cert.pem");
        const result = buildCertificatePath({ leaf: pinned, intermediates: [] }, [pinned], crypto);
        expect(result).toEqual({ kind: "anchored", path: [pinned], anchor: pinned });
    });

    it("reports unanchored no-issuer naming the certificate whose issuer is missing", () => {
        const { chain } = sha256Chain();
        const unrelated = parsed("unrelated-ca", "ca.pem");
        const result = buildCertificatePath(chain, [unrelated], crypto);
        expect(result.kind).toBe("unanchored");
        if (result.kind !== "unanchored") {
            return;
        }
        expect(result.reason).toBe("no-issuer");
        expect(result.certificate).toBe(chain.intermediates[0]);
        expect(result.certificateIndex).toBe(1);
        expect(result.candidateCount).toBe(0);
        expect(describeUnanchored(result)).toMatch(/no issuer found for certificate at index 1/);
    });

    it("reports unanchored bad-signature when DN matches but no key verifies", () => {
        // The pair CAs share one subject DN ("fixture-ca.example") across
        // families: the sha384 pair CA matches the chain intermediate's ISSUER
        // DN by name, but its key did not sign it — a DN-matching candidate
        // whose signature fails is bad-signature, not no-issuer.
        const chain = {
            leaf: parsed("rsa-pkcs1-sha256", "chain-leaf.pem"),
            intermediates: [parsed("rsa-pkcs1-sha256", "intermediate.pem")],
        };
        const decoyAnchor = parsed("rsa-pkcs1-sha384", "ca.pem"); // same subject DN, different key
        const result = buildCertificatePath(chain, [decoyAnchor], crypto);
        expect(result.kind).toBe("unanchored");
        if (result.kind !== "unanchored") {
            return;
        }
        // leaf → intermediate builds; at the top intermediate the decoy
        // anchor's DN matches but its key fails and no candidate remains.
        expect(result.reason).toBe("bad-signature");
        expect(result.certificate).toBe(chain.intermediates[0]);
        expect(result.certificateIndex).toBe(1);
        expect(result.candidateCount).toBe(1);
        expect(describeUnanchored(result)).toMatch(/matched 1 candidate issuer\(s\) by name/);
        // Same shape with the bare pair leaf: the leaf's issuer DN matches the
        // decoy anchor's DN, the key does not verify — bad-signature at index 0.
        const bareLeafChain: CertificateChain = {
            leaf: parsed("rsa-pkcs1-sha256", "leaf.pem"),
            intermediates: [],
        };
        const badSig = buildCertificatePath(bareLeafChain, [decoyAnchor], crypto);
        expect(badSig.kind).toBe("unanchored");
        if (badSig.kind !== "unanchored") {
            return;
        }
        expect(badSig.reason).toBe("bad-signature");
        expect(badSig.certificate).toBe(bareLeafChain.leaf);
        expect(badSig.candidateCount).toBe(1);
        expect(describeUnanchored(badSig)).toMatch(/signature verification failed/);
    });

    it("tries every same-DN anchor until one verifies", () => {
        // Two anchors with the SAME subject DN but different keys; only the
        // second one's key verifies the leaf. The builder must not give up on
        // the first DN match.
        const chain: CertificateChain = { leaf: parsed("rsa-pkcs1-sha256", "leaf.pem"), intermediates: [] };
        const decoy = parsed("rsa-pkcs1-sha384", "ca.pem"); // same DN, different key
        const real = parsed("rsa-pkcs1-sha256", "ca.pem");
        const result = buildCertificatePath(chain, [decoy, real], crypto);
        expect(result).toEqual({ kind: "anchored", path: [chain.leaf], anchor: real });
    });

    it("prefers anchors over server-sent certificates at every step", () => {
        // Root included in the message AND in the anchors: reaching the anchor
        // ends the path, so the sent root is never consumed as an intermediate.
        const chain: CertificateChain = {
            leaf: parsed("rsa-pkcs1-sha256", "chain-leaf.pem"),
            intermediates: [parsed("rsa-pkcs1-sha256", "intermediate.pem"), parsed("rsa-pkcs1-sha256", "ca.pem")],
        };
        const anchor = parsed("rsa-pkcs1-sha256", "ca.pem");
        const result = buildCertificatePath(chain, [anchor], crypto);
        expect(result.kind).toBe("anchored");
        if (result.kind !== "anchored") {
            return;
        }
        expect(result.path).toHaveLength(2);
    });

    it("never uses a certificate twice, so a two-certificate cycle terminates", () => {
        const chain: CertificateChain = {
            leaf: parsed("cycle", "leaf.pem"),
            intermediates: [parsed("cycle", "a.pem"), parsed("cycle", "b.pem")],
        };
        const unrelated = parsed("unrelated-ca", "ca.pem");
        const result = buildCertificatePath(chain, [unrelated], crypto);
        expect(result.kind).toBe("unanchored");
        if (result.kind !== "unanchored") {
            return;
        }
        // leaf → a → b; b's issuer (A) has no remaining certificate or anchor.
        expect(result.reason).toBe("no-issuer");
        expect(result.certificateIndex).toBe(2);
    });

    it("treats a rejected signature algorithm as unverifiable during building", () => {
        // The sha1 pair: the leaf carries a rejected signature algorithm, so
        // no scheme can verify it — a DN-matching anchor still counts as
        // dn-matched-unverified (bad-signature), and the provider is never
        // asked. Policy enforcement itself stays in validateCertificateChain's
        // sweep; the builder merely cannot proceed.
        const leaf = parsed("sha1", "leaf.pem");
        const anchor = parsed("sha1", "ca.pem"); // same subject DN, different level
        expect(leaf.signatureAlgorithm.kind).toBe("rejected");
        const result = buildCertificatePath({ leaf, intermediates: [] }, [anchor], crypto);
        expect(result.kind).toBe("unanchored");
        if (result.kind !== "unanchored") {
            return;
        }
        expect(result.reason).toBe("bad-signature");
        expect(result.candidateCount).toBe(1);
    });

    it("counts a DN-matching server-sent candidate whose signature cannot verify", () => {
        // Sent root variant: leaf (rejected algorithm) + its CA certificate
        // sent by the server, with an unrelated anchor. The CA candidate
        // matches by DN but the leaf's signature is unverifiable — the
        // intermediate search's dn-matched-unverified outcome drives the
        // bad-signature reason.
        const chain: CertificateChain = {
            leaf: parsed("sha1", "leaf.pem"),
            intermediates: [parsed("sha1", "ca.pem")],
        };
        const unrelated = parsed("unrelated-ca", "ca.pem");
        const result = buildCertificatePath(chain, [unrelated], crypto);
        expect(result.kind).toBe("unanchored");
        if (result.kind !== "unanchored") {
            return;
        }
        expect(result.reason).toBe("bad-signature");
        expect(result.certificate).toBe(chain.leaf);
        expect(result.candidateCount).toBe(1);
    });

    it("reports too-long when a chain exceeds the 8-intermediate limit", () => {
        const intermediates: ParsedCertificate[] = [];
        for (const i of [1, 2, 3, 4, 5, 6, 7, 8, 9]) {
            intermediates.push(parsed("long-chain", `i${i}.pem`));
        }
        const chain: CertificateChain = { leaf: parsed("long-chain", "leaf.pem"), intermediates };
        const anchor = parsed("long-chain", "ca.pem");
        const result = buildCertificatePath(chain, [anchor], crypto);
        expect(result.kind).toBe("unanchored");
        if (result.kind !== "unanchored") {
            return;
        }
        expect(result.reason).toBe("too-long");
        expect(result.certificateIndex).toBe(MAX_PATH_INTERMEDIATES + 1);
        expect(describeUnanchored(result)).toMatch(/exceeds the maximum of 8 intermediates/);
    });

    it("builds through the cross-signed sub-root consuming both variants", () => {
        const chain: CertificateChain = {
            leaf: parsed("cross-signed", "leaf.pem"),
            intermediates: [
                parsed("cross-signed", "intermediate.pem"),
                parsed("cross-signed", "subroot-self.pem"),
                parsed("cross-signed", "subroot-cross.pem"),
            ],
        };
        const anchor = parsed("cross-signed", "anchor.pem");
        const result = buildCertificatePath(chain, [anchor], crypto);
        expect(result.kind).toBe("anchored");
        if (result.kind !== "anchored") {
            return;
        }
        expect(result.path).toHaveLength(4);
        expect(result.anchor).toBe(anchor);
    });
});

describe("describeUnanchored exhaustiveness", () => {
    it("throws on a reason outside the union (defensive default branch)", () => {
        // Same sanctioned negative-test pattern as the bogus CipherSuite in
        // cipher-encoding-regression.test.ts: feed a runtime value the types
        // forbid and assert the exhaustiveness guard fires instead of
        // silently producing a wrong message.
        const forged = {
            kind: "unanchored",
            reason: "bogus" as unknown as CertificatePathFailureReason,
            certificate: parsed("pinned", "cert.pem"),
            certificateIndex: 0,
            candidateCount: 0,
        } as const;
        expect(() => describeUnanchored(forged)).toThrowError(/Unexpected value/);
    });
});

describe("checkPathValidityWindow", () => {
    it("accepts the leaf and intermediates inside their window", () => {
        const { chain, anchors } = sha256Chain();
        const built = buildCertificatePath(chain, anchors, crypto);
        expect(built.kind).toBe("anchored");
        if (built.kind !== "anchored") {
            return;
        }
        expect(() => checkPathValidityWindow(built.path, NOW)).not.toThrow();
    });

    it("rejects an expired certificate with reason expired, naming it", () => {
        const expiredIntermediate = parsed("expired-intermediate", "intermediate.pem");
        const leaf = parsed("expired-intermediate", "leaf.pem");
        expect(() => checkPathValidityWindow([leaf, expiredIntermediate], NOW)).toThrowError(TlsCertificateError);
        try {
            checkPathValidityWindow([leaf, expiredIntermediate], NOW);
        } catch (e) {
            const err = e as TlsCertificateError;
            expect(err.reason).toBe("expired");
            expect(err.phase).toBe("certificate");
            expect(err.cause?.message).toMatch(/certificate at index 1 .*expired/);
        }
    });

    it("rejects a not-yet-valid certificate with reason not-yet-valid", () => {
        // The 2050 checkpoint sits before the fixture's notBefore only if we
        // use a pre-2024 time — use 2020 against the chain leaf (valid 100
        // years from fixture generation in 2026).
        const leaf = parsed("rsa-pkcs1-sha256", "chain-leaf.pem");
        expect(() => checkPathValidityWindow([leaf], Math.floor(Date.UTC(2020, 0, 1) / 1000)))
            .toThrowError(TlsCertificateError);
        try {
            checkPathValidityWindow([leaf], Math.floor(Date.UTC(2020, 0, 1) / 1000));
        } catch (e) {
            const err = e as TlsCertificateError;
            expect(err.reason).toBe("not-yet-valid");
            expect(err.cause?.message).toMatch(/certificate at index 0 .*not yet valid/);
        }
    });
});

describe("checkPathCaConstraints", () => {
    it("accepts a proper intermediate and skips the leaf", () => {
        const intermediate = parsed("rsa-pkcs1-sha256", "intermediate.pem");
        const leaf = parsed("rsa-pkcs1-sha256", "chain-leaf.pem");
        // The leaf carries keyUsage WITHOUT keyCertSign — legal at index 0.
        expect(() => checkPathCaConstraints([leaf, intermediate])).not.toThrow();
    });

    it("rejects an intermediate without basicConstraints cA (not-a-ca)", () => {
        const badIntermediate = parsed("no-ca-intermediate", "intermediate.pem");
        const leaf = parsed("no-ca-intermediate", "leaf.pem");
        expect(() => checkPathCaConstraints([leaf, badIntermediate])).toThrowError(TlsCertificateError);
        try {
            checkPathCaConstraints([leaf, badIntermediate]);
        } catch (e) {
            const err = e as TlsCertificateError;
            expect(err.reason).toBe("not-a-ca");
            expect(err.cause?.message).toMatch(/index 1 .*missing basicConstraints cA/);
        }
    });

    it("rejects an intermediate whose keyUsage lacks keyCertSign (missing-key-cert-sign)", () => {
        const badIntermediate = parsed("no-keycertsign", "intermediate.pem");
        const leaf = parsed("no-keycertsign", "leaf.pem");
        expect(badIntermediate.isCa).toBe(true);
        expect(badIntermediate.keyUsagePresent).toBe(true);
        expect(badIntermediate.keyUsageKeyCertSign).toBe(false);
        try {
            checkPathCaConstraints([leaf, badIntermediate]);
            expect.fail("should have thrown");
        } catch (e) {
            const err = e as TlsCertificateError;
            expect(err.reason).toBe("missing-key-cert-sign");
            expect(err.cause?.message).toMatch(/index 1 .*without the keyCertSign bit/);
        }
    });

    it("tolerates an intermediate whose keyUsage extension is absent", () => {
        // Real data: at least one Node trust-store root carries no keyUsage
        // extension — used as the intermediate so the tolerated branch is
        // exercised against a real certificate, not a hand-built one.
        const noKeyUsageRoot = tls.rootCertificates
            .map((pem) => parseCertificateDetails(pemToDer(pem)))
            .find((cert) => !cert.keyUsagePresent && cert.isCa);
        expect(noKeyUsageRoot).toBeDefined();
        const leaf = parsed("pinned", "cert.pem");
        expect(() => checkPathCaConstraints([leaf, noKeyUsageRoot as ParsedCertificate])).not.toThrow();
    });
});

describe("checkPathLengthConstraints", () => {
    it("accepts a pathLenConstraint that is satisfied (pathlen:0 above a leaf)", () => {
        const intermediate = parsed("rsa-pkcs1-sha256", "intermediate.pem"); // pathlen:0
        const leaf = parsed("rsa-pkcs1-sha256", "chain-leaf.pem");
        const anchor = parsed("rsa-pkcs1-sha256", "ca.pem"); // no constraint
        expect(() => checkPathLengthConstraints([leaf, intermediate], anchor)).not.toThrow();
    });

    it("rejects when the ANCHOR's pathLenConstraint is exceeded (path-too-long)", () => {
        const intermediate = parsed("pathlen-violated", "intermediate.pem");
        const leaf = parsed("pathlen-violated", "leaf.pem");
        const anchor = parsed("pathlen-violated", "ca.pem"); // pathlen:0
        expect(anchor.pathLenConstraint).toBe(0);
        try {
            checkPathLengthConstraints([leaf, intermediate], anchor);
            expect.fail("should have thrown");
        } catch (e) {
            const err = e as TlsCertificateError;
            expect(err.reason).toBe("path-too-long");
            expect(err.cause?.message).toMatch(/trust anchor .*1 non-self-issued intermediate/);
        }
    });

    it("rejects when an INTERMEDIATE's pathLenConstraint is exceeded", () => {
        // path = [leaf, i1, i2(pathlen:0)]: the constrained issuer at index 2
        // has ONE non-self-issued intermediate (i1) below it — RFC 5280
        // §4.2.1.9 forbids any, so the violation is reported at index 2. The
        // certificates are real (this check never verifies signatures; that
        // already happened during building).
        const constrained = parsed("rsa-pkcs1-sha256", "intermediate.pem"); // pathlen:0
        const below = parsed("long-chain", "i9.pem"); // non-self-issued CA
        const leaf = parsed("rsa-pkcs1-sha256", "chain-leaf.pem");
        const anchor = parsed("rsa-pkcs1-sha256", "ca.pem");
        try {
            checkPathLengthConstraints([leaf, below, constrained], anchor);
            expect.fail("should have thrown");
        } catch (e) {
            const err = e as TlsCertificateError;
            expect(err.reason).toBe("path-too-long");
            expect(err.cause?.message).toMatch(/certificate index 2 .*exceed the limit of 0/);
        }
    });

    it("does not count self-issued intermediates toward a constraint", () => {
        // RFC 5280 §4.2.1.9 counts only NON-self-issued intermediates. The
        // pinned certificate is self-signed (subject DN bytes equal issuer DN
        // bytes — exactly the RFC's self-issued test), so the same path shape
        // that violates the constraint with a non-self-issued certificate
        // below it stays legal with a self-issued one.
        const leaf = parsed("rsa-pkcs1-sha256", "chain-leaf.pem");
        const selfIssued = parsed("pinned", "cert.pem");
        const nonSelfIssued = parsed("long-chain", "i9.pem");
        const constrained = parsed("rsa-pkcs1-sha256", "intermediate.pem"); // pathlen:0
        const anchor = parsed("rsa-pkcs1-sha256", "ca.pem");
        expect(selfIssued.selfSigned).toBe(true);
        expect(() => checkPathLengthConstraints([leaf, selfIssued, constrained], anchor)).not.toThrow();
        expect(() => checkPathLengthConstraints([leaf, nonSelfIssued, constrained], anchor))
            .toThrowError(TlsCertificateError);
    });
});
