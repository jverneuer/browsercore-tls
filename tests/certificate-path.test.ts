/**
 * Unit tests for the pure path builder and its checks
 * (src/certificates/certificate-path.ts, RFC 5280 §6.1).
 *
 * Complements tests/certificate-chain-validation.test.ts (end to end through
 * validateCertificateChain): here the builder and each check function are
 * exercised directly, including the pinned-anchor identity match, the
 * backtracking search (order independence, dead ends, verification economy),
 * and the parser fields the builder consumes (DN byte spans, keyUsage
 * presence/keyCertSign, pathLenConstraint). Real certificates come from
 * tests/fixtures/certs (see its README; throwaway keys); the unsupported-
 * algorithm pinned leaf is hand-built DER because openssl cannot sign with an
 * unknown OID.
 */

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import tls from "node:tls";
import type { CryptoProvider } from "@browsercore/contracts";
import {
    buildCertificatePath,
    checkPathCaConstraints,
    checkPathLengthConstraints,
    checkPathValidityWindow,
    MAX_PATH_INTERMEDIATES,
    type CertificateChain,
    type CertificatePathFailureReason,
    type ParsedCertificate,
    type TrustAnchor,
} from "../src/certificates/certificate-path.js";
import { parseCertificateDetails, verifyChain } from "../src/certificates/certificates.js";
import { pemToDer } from "../src/certificates/pem.js";
import { TlsCertificateError, TlsHandshakeError } from "../src/errors.js";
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

/** Backtrack-fixture chain: leaf ← K ← (one of the three C variants) ← anchor. */
function backtrackChain(sent: readonly string[]): CertificateChain {
    return {
        leaf: parsed("backtrack", "leaf.pem"),
        intermediates: sent.map((file) => parsed("backtrack", file)),
    };
}
const backtrackAnchor = (): TrustAnchor => parsed("backtrack", "anchor.pem");

/** A provider that counts signature verifications (the search-economy probe). */
function countingProvider(): { readonly provider: CryptoProvider; readonly count: () => number } {
    let calls = 0;
    return {
        provider: {
            ...crypto,
            verifySignature: (scheme, publicKey, signature, data) => {
                calls++;
                return crypto.verifySignature(scheme, publicKey, signature, data);
            },
        },
        count: () => calls,
    };
}

// ---------------------------------------------------------------------------
// Minimal DER scaffolding for the hand-built pinned leaf with an unsupported
// signature-algorithm OID (openssl cannot produce that) and for the malformed
// pathLen probes. Same style as the helpers in
// certificate-signature-algorithms.test.ts; signature values are inert because
// these certificates are never signature-verified.
// ---------------------------------------------------------------------------

function derConcat(...chunks: Uint8Array[]): Uint8Array {
    const total = chunks.reduce((sum, c) => sum + c.length, 0);
    const out = new Uint8Array(total);
    let o = 0;
    for (const c of chunks) {
        out.set(c, o);
        o += c.length;
    }
    return out;
}
function derWrap(tag: number, content: Uint8Array): Uint8Array {
    const len = content.length;
    const lenBytes = len < 0x80
        ? new Uint8Array([len])
        : len < 0x100
            ? new Uint8Array([0x81, len])
            : new Uint8Array([0x82, (len >> 8) & 0xff, len & 0xff]);
    return derConcat(new Uint8Array([tag]), lenBytes, content);
}
function derOid(dotted: string): Uint8Array {
    const parts = dotted.split(".").map((p) => Number.parseInt(p, 10));
    const first = parts[0]! * 40 + parts[1]!;
    const rest: number[] = [];
    for (const arc of parts.slice(2)) {
        let value = arc;
        const bytes: number[] = [];
        do {
            bytes.unshift((value & 0x7f) | (bytes.length === 0 ? 0 : 0x80));
            value >>= 7;
        } while (value > 0);
        rest.push(...bytes);
    }
    return derWrap(0x06, new Uint8Array([first, ...rest]));
}
function derName(cn: string): Uint8Array {
    const atv = derWrap(0x30, derConcat(derOid("2.5.4.3"), derWrap(0x0c, new TextEncoder().encode(cn))));
    return derWrap(0x30, derWrap(0x31, atv));
}
function derValidity(): Uint8Array {
    const time = (text: string): Uint8Array => derWrap(0x18, new TextEncoder().encode(text));
    return derWrap(0x30, derConcat(time("20240101000000Z"), time("21340101000000Z")));
}
const DER_SPKI_STANDIN = derWrap(0x30, derConcat(
    derOid("1.2.840.10045.2.1"),
    derOid("1.2.840.10045.3.1.7"),
    derWrap(0x03, new Uint8Array(66).fill(0xab)),
));

/** Self-signed (subject == issuer) certificate with an unknown-OID signature. */
function handBuiltUnknownPinned(commonName: string): ParsedCertificate {
    const algorithm = derWrap(0x30, derOid("1.2.3.4.5"));
    const name = derName(commonName);
    const tbs = derWrap(0x30, derConcat(
        derWrap(0x02, new Uint8Array([0x01])),
        algorithm,
        name,
        derValidity(),
        name,
        DER_SPKI_STANDIN,
    ));
    const cert = derWrap(0x30, derConcat(
        tbs,
        algorithm,
        derWrap(0x03, new Uint8Array(65).fill(0x42)),
    ));
    return parseCertificateDetails(cert);
}

/**
 * Hand-built CA certificate (keyUsage with keyCertSign + basicConstraints
 * cA:TRUE, version v3 with an extensions [3] block) whose BasicConstraints
 * extnValue is REPLACED by `basicConstraintsValue` — the delivery vehicle for
 * the malformed-pathLen probes.
 */
function handBuiltCaWithBasicConstraints(basicConstraintsValue: Uint8Array): Uint8Array {
    const algorithm = derWrap(0x30, derConcat(derOid("1.2.840.10045.4.3.2"), derWrap(0x05, new Uint8Array(0))));
    const name = derName("malformed.example");
    const keyUsageValue = derWrap(0x03, new Uint8Array([0x00, 0b10000100]));
    const keyUsage = derWrap(0x30, derConcat(
        derOid("2.5.29.15"),
        derWrap(0x04, keyUsageValue),
    ));
    const basicConstraints = derWrap(0x30, derConcat(
        derOid("2.5.29.19"),
        derWrap(0x01, new Uint8Array([0xff])),
        derWrap(0x04, basicConstraintsValue),
    ));
    const extensions = derWrap(0xa3, derWrap(0x30, derConcat(keyUsage, basicConstraints)));
    const tbs = derWrap(0x30, derConcat(
        derWrap(0xa0, derWrap(0x02, new Uint8Array([0x02]))),
        derWrap(0x02, new Uint8Array([0x09])),
        algorithm,
        name,
        derValidity(),
        name,
        DER_SPKI_STANDIN,
        extensions,
    ));
    const signature = new Uint8Array(64).fill(0x42);
    return derWrap(0x30, derConcat(tbs, algorithm, derWrap(0x03, derConcat(new Uint8Array([0x00]), signature))));
}

// ---------------------------------------------------------------------------
// parseCertificateDetails — the fields path building consumes.
// ---------------------------------------------------------------------------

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

    it("reports a CA certificate without keyUsage as present:false", () => {
        // The committed no-keyusage fixture (basicConstraints cA=TRUE, NO
        // keyUsage extension) pins the parser's presence branch against real
        // data: absent extension → keyUsagePresent false, every bit false.
        const noKeyUsageCa = parsed("no-keyusage", "ca.pem");
        expect(noKeyUsageCa.isCa).toBe(true);
        expect(noKeyUsageCa.keyUsagePresent).toBe(false);
        expect(noKeyUsageCa.keyUsageKeyCertSign).toBe(false);
        // A fixture WITH keyUsage pins the other polarity of the same branch.
        const keyUsageCa = parsed("rsa-pkcs1-sha256", "ca.pem");
        expect(keyUsageCa.keyUsagePresent).toBe(true);
        expect(keyUsageCa.keyUsageKeyCertSign).toBe(true);
    });

    it("parses every Node trust-store root, reporting booleans for the keyUsage fields", () => {
        // The environment's trust store is not part of the fixture set; its
        // composition differs between Node builds. Only invariants hold for
        // ANY store: every root parses, and the keyUsage fields are booleans.
        for (const pem of tls.rootCertificates) {
            const cert = parseCertificateDetails(pemToDer(pem));
            expect(typeof cert.keyUsagePresent).toBe("boolean");
            expect(typeof cert.keyUsageKeyCertSign).toBe("boolean");
        }
    });

    it("throws a typed error for a negative pathLenConstraint INTEGER", () => {
        // 02 01 80 — one content byte with the high bit set: a negative
        // two's-complement INTEGER can never be a pathLenConstraint (RFC 5280
        // §4.2.1.9 requires non-negative). Before the sign check this decoded
        // as 128 — silently UNLIMITING the constrained CA.
        const inner = derWrap(0x30, derWrap(0x02, new Uint8Array([0x80])));
        expect(() => parseCertificateDetails(handBuiltCaWithBasicConstraints(inner)))
            .toThrowError(/negative INTEGER/);
        try {
            parseCertificateDetails(handBuiltCaWithBasicConstraints(inner));
        } catch (e) {
            expect(e).toBeInstanceOf(TlsHandshakeError);
            expect((e as TlsHandshakeError).phase).toBe("certificate");
        }
    });

    it("throws a typed error for a non-minimal pathLenConstraint INTEGER", () => {
        // 02 02 00 05 — a redundant 0x00 pad byte DER does not require
        // (BoringSSL rejects the same encodings in PSS parameters).
        const inner = derWrap(0x30, derWrap(0x02, new Uint8Array([0x00, 0x05])));
        expect(() => parseCertificateDetails(handBuiltCaWithBasicConstraints(inner)))
            .toThrowError(/not minimally encoded/);
    });
});

// ---------------------------------------------------------------------------
// buildCertificatePath — pinned identity anchoring (finding 1).
// ---------------------------------------------------------------------------

describe("buildCertificatePath — anchored results", () => {
    it("returns an anchored result: path from the leaf to the top intermediate plus the anchor", () => {
        const { chain, anchors } = sha256Chain();
        const result = buildCertificatePath(chain, anchors, crypto, NOW);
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
        const result = buildCertificatePath(chain, [anchor], crypto, NOW);
        expect(result).toEqual({ kind: "anchored", path: [chain.leaf], anchor });
    });

    it("anchors a self-signed leaf pinned as its own anchor — without verifying its signature", () => {
        const pinned = parsed("pinned", "cert.pem");
        const result = buildCertificatePath({ leaf: pinned, intermediates: [] }, [pinned], crypto, NOW);
        expect(result).toEqual({ kind: "anchored", path: [pinned], anchor: pinned });
    });

    it("anchors a pinned leaf whose self-signature is SHA-1 (a rejected algorithm)", () => {
        // The pinned identity match compares DN and SPKI bytes; the pinned
        // certificate's own signature algorithm plays no role (old pins are
        // commonly SHA-1 self-signed). Regression for the first review
        // finding: signatureVerifies returns false for rejected algorithms,
        // which used to reject exactly this shape.
        const pinned = parsed("pinned-sha1", "cert.pem");
        expect(pinned.selfSigned).toBe(true);
        expect(pinned.signatureAlgorithm.kind).toBe("rejected");
        const result = buildCertificatePath({ leaf: pinned, intermediates: [] }, [pinned], crypto, NOW);
        expect(result).toEqual({ kind: "anchored", path: [pinned], anchor: pinned });
    });

    it("anchors a pinned leaf with an unsupported (unknown-OID) signature algorithm", () => {
        const pinned = handBuiltUnknownPinned("pinned-unknown.example.com");
        expect(pinned.selfSigned).toBe(true);
        expect(pinned.signatureAlgorithm).toEqual({ kind: "rejected", reason: "unknown", oid: "1.2.3.4.5" });
        const result = buildCertificatePath({ leaf: pinned, intermediates: [] }, [pinned], crypto, NOW);
        expect(result.kind).toBe("anchored");
    });

    it("verifies a SHA-1-signed pinned leaf end to end through verifyChain", async () => {
        const pinned = parsed("pinned-sha1", "cert.pem");
        await expect(
            verifyChain({ leaf: pinned, intermediates: [] }, [pinned], "example.com", NOW, crypto),
        ).resolves.toBeUndefined();
    });

    it("does NOT anchor a self-signed leaf that only shares the anchor's subject DN", () => {
        // pinned/decoy.pem: same subject DN, different key — a name collision.
        // The only legitimate issuer of a self-signed certificate is itself,
        // and it is not the anchor, so this fails with no-issuer.
        const leaf = parsed("pinned", "cert.pem");
        const decoy = parsed("pinned", "decoy.pem");
        expect(leaf.selfSigned).toBe(true);
        expect(Buffer.from(leaf.subjectDn).equals(Buffer.from(decoy.subjectDn))).toBe(true);
        expect(Buffer.from(leaf.subjectPublicKeyInfo).equals(Buffer.from(decoy.subjectPublicKeyInfo))).toBe(false);
        const result = buildCertificatePath({ leaf, intermediates: [] }, [decoy], crypto, NOW);
        expect(result.kind).toBe("unanchored");
        if (result.kind !== "unanchored") {
            return;
        }
        expect(result.reason).toBe("no-issuer");
        expect(result.certificate).toBe(leaf);
        expect(result.certificateIndex).toBe(0);
    });

    it("tries every same-DN anchor until one verifies", () => {
        // Two anchors with the SAME subject DN but different keys; only the
        // second one's key verifies the leaf. The builder must not give up on
        // the first DN match.
        const chain: CertificateChain = { leaf: parsed("rsa-pkcs1-sha256", "leaf.pem"), intermediates: [] };
        const decoy = parsed("rsa-pkcs1-sha384", "ca.pem"); // same DN, different key
        const real = parsed("rsa-pkcs1-sha256", "ca.pem");
        const result = buildCertificatePath(chain, [decoy, real], crypto, NOW);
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
        const result = buildCertificatePath(chain, [anchor], crypto, NOW);
        expect(result.kind).toBe("anchored");
        if (result.kind !== "anchored") {
            return;
        }
        expect(result.path).toHaveLength(2);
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
        const result = buildCertificatePath(chain, [anchor], crypto, NOW);
        expect(result.kind).toBe("anchored");
        if (result.kind !== "anchored") {
            return;
        }
        expect(result.path).toHaveLength(4);
        expect(result.anchor).toBe(anchor);
    });
});

// ---------------------------------------------------------------------------
// buildCertificatePath — backtracking (order independence).
// ---------------------------------------------------------------------------

describe("buildCertificatePath — backtracking (order independence)", () => {
    // The backtrack fixture: leaf ← K ← C(key) ← anchor, where the C key has
    // THREE certificates sharing subject DN and key: c-self-plen (self-signed,
    // pathlen:0 — the path through it violates the constraint because K sits
    // below it), c-x-signed (issuer X never sent — a genuine dead end), and
    // c-cross (cross-signed by the anchor, no pathlen — the route that yields
    // the first FULLY VALID path).

    it("finds the fully valid path when the constrained variant comes first", () => {
        const chain = backtrackChain(["k.pem", "c-self-plen.pem", "c-cross.pem"]);
        const anchor = backtrackAnchor();
        const result = buildCertificatePath(chain, [anchor], crypto, NOW);
        expect(result.kind).toBe("anchored");
        if (result.kind !== "anchored") {
            return;
        }
        // The constrained variant was abandoned and the cross-signed variant
        // used instead: the path is [leaf, K, c-cross] — the cross-signed
        // variant at wire index 2.
        expect(result.path).toHaveLength(3);
        expect(result.path[1]).toBe(chain.intermediates[0]);
        expect(result.path[2]).toBe(chain.intermediates[2]);
        expect(result.anchor).toBe(anchor);
    });

    it("finds the same path when the variants are sent in the other order", () => {
        const chain = backtrackChain(["k.pem", "c-cross.pem", "c-self-plen.pem"]);
        const result = buildCertificatePath(chain, [backtrackAnchor()], crypto, NOW);
        expect(result.kind).toBe("anchored");
        if (result.kind !== "anchored") {
            return;
        }
        expect(result.path).toHaveLength(3);
        expect(result.path[1]).toBe(chain.intermediates[0]);
        expect(result.path[2]).toBe(chain.intermediates[1]);
    });

    it("backtracks through two dead ends to the third candidate (three-level case)", () => {
        // Wire order: c-x-signed (dead end — issuer X never sent), then
        // c-self-plen (completes but violates its pathlen:0 with K below),
        // then c-cross (the first FULLY VALID path).
        const chain = backtrackChain(["k.pem", "c-x-signed.pem", "c-self-plen.pem", "c-cross.pem"]);
        const result = buildCertificatePath(chain, [backtrackAnchor()], crypto, NOW);
        expect(result.kind).toBe("anchored");
        if (result.kind !== "anchored") {
            return;
        }
        expect(result.path).toHaveLength(3);
        expect(result.path[1]).toBe(chain.intermediates[0]);
        expect(result.path[2]).toBe(chain.intermediates[3]);
    });

    it("bounds signature verifications by (candidates × path length) — and counts them", () => {
        // Deterministic economy for the three-level case above: 8 verifications
        // (leaf→K; K→c-x then a childless dead end; K→c-plen; c-plen→c-x — a
        // DN match against the SELF-SIGNED variant's issuer DN — then a
        // childless dead end; c-plen→c-cross; c-cross→anchor completing a path
        // that fails the pathlen:0 check; K→c-cross; c-cross→anchor, valid).
        // Any growth means a pair is being verified twice — the builder must
        // never do that.
        const chain = backtrackChain(["k.pem", "c-x-signed.pem", "c-self-plen.pem", "c-cross.pem"]);
        const { provider, count } = countingProvider();
        const result = buildCertificatePath(chain, [backtrackAnchor()], provider, NOW);
        expect(result.kind).toBe("anchored");
        // Hard bound: 4 server-sent candidates × a path length of 5.
        expect(count()).toBeLessThanOrEqual(4 * (MAX_PATH_INTERMEDIATES + 1));
        // Exact deterministic count for this crafted case.
        expect(count()).toBe(8);
    });

    it("reports the deepest failure when every candidate is exhausted", () => {
        // Without c-cross, every route fails: K→c-x dead-ends at depth 3;
        // K→c-plen→c-x dead-ends at depth 4 — the DEEPEST attempt is reported,
        // naming c-x at wire index 3.
        const chain = backtrackChain(["k.pem", "c-x-signed.pem", "c-self-plen.pem"]);
        const result = buildCertificatePath(chain, [backtrackAnchor()], crypto, NOW);
        expect(result.kind).toBe("unanchored");
        if (result.kind !== "unanchored") {
            return;
        }
        expect(result.reason).toBe("no-issuer");
        expect(result.certificate).toBe(chain.intermediates[1]);
        expect(result.certificateIndex).toBe(3);
        expect(result.candidateCount).toBe(0);
        expect(result.message).toMatch(/no issuer found for certificate at index 3/);
    });
});

// ---------------------------------------------------------------------------
// buildCertificatePath — search-level failures.
// ---------------------------------------------------------------------------

describe("buildCertificatePath — search-level failures", () => {
    it("reports unanchored no-issuer naming the certificate whose issuer is missing", () => {
        const { chain } = sha256Chain();
        const unrelated = parsed("unrelated-ca", "ca.pem");
        const result = buildCertificatePath(chain, [unrelated], crypto, NOW);
        expect(result.kind).toBe("unanchored");
        if (result.kind !== "unanchored") {
            return;
        }
        expect(result.reason).toBe("no-issuer");
        expect(result.certificate).toBe(chain.intermediates[0]);
        expect(result.certificateIndex).toBe(1);
        expect(result.candidateCount).toBe(0);
        expect(result.message).toMatch(/no issuer found for certificate at index 1/);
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
        const result = buildCertificatePath(chain, [decoyAnchor], crypto, NOW);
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
        expect(result.message).toMatch(/matched 1 candidate issuer\(s\) by name/);
        // Same shape with the bare pair leaf: the leaf's issuer DN matches the
        // decoy anchor's DN, the key does not verify — bad-signature at index 0.
        const bareLeafChain: CertificateChain = {
            leaf: parsed("rsa-pkcs1-sha256", "leaf.pem"),
            intermediates: [],
        };
        const badSig = buildCertificatePath(bareLeafChain, [decoyAnchor], crypto, NOW);
        expect(badSig.kind).toBe("unanchored");
        if (badSig.kind !== "unanchored") {
            return;
        }
        expect(badSig.reason).toBe("bad-signature");
        expect(badSig.certificate).toBe(bareLeafChain.leaf);
        expect(badSig.candidateCount).toBe(1);
        expect(badSig.message).toMatch(/signature verification failed/);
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
        const result = buildCertificatePath({ leaf, intermediates: [] }, [anchor], crypto, NOW);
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
        const result = buildCertificatePath(chain, [unrelated], crypto, NOW);
        expect(result.kind).toBe("unanchored");
        if (result.kind !== "unanchored") {
            return;
        }
        expect(result.reason).toBe("bad-signature");
        expect(result.certificate).toBe(chain.leaf);
        expect(result.candidateCount).toBe(1);
    });

    it("reports too-long (path-too-long) when a chain exceeds the 8-intermediate limit", () => {
        const intermediates: ParsedCertificate[] = [];
        for (const i of [1, 2, 3, 4, 5, 6, 7, 8, 9]) {
            intermediates.push(parsed("long-chain", `i${i}.pem`));
        }
        const chain: CertificateChain = { leaf: parsed("long-chain", "leaf.pem"), intermediates };
        const anchor = parsed("long-chain", "ca.pem");
        const result = buildCertificatePath(chain, [anchor], crypto, NOW);
        expect(result.kind).toBe("unanchored");
        if (result.kind !== "unanchored") {
            return;
        }
        expect(result.reason).toBe("path-too-long");
        expect(result.certificateIndex).toBe(MAX_PATH_INTERMEDIATES + 1);
        expect(result.message).toMatch(/exceeds the maximum of 8 intermediates/);
    });

    it("never uses a certificate twice, so a two-certificate cycle terminates", () => {
        const chain: CertificateChain = {
            leaf: parsed("cycle", "leaf.pem"),
            intermediates: [parsed("cycle", "a.pem"), parsed("cycle", "b.pem")],
        };
        const unrelated = parsed("unrelated-ca", "ca.pem");
        const result = buildCertificatePath(chain, [unrelated], crypto, NOW);
        expect(result.kind).toBe("unanchored");
        if (result.kind !== "unanchored") {
            return;
        }
        // leaf → a → b; b's issuer (A) has no remaining certificate or anchor.
        expect(result.reason).toBe("no-issuer");
        expect(result.certificateIndex).toBe(2);
    });
});

// ---------------------------------------------------------------------------
// The path checks, directly (each wraps its non-throwing core).
// ---------------------------------------------------------------------------

describe("checkPathValidityWindow", () => {
    it("accepts the leaf and intermediates inside their window", () => {
        const { chain, anchors } = sha256Chain();
        const built = buildCertificatePath(chain, anchors, crypto, NOW);
        expect(built.kind).toBe("anchored");
        if (built.kind !== "anchored") {
            return;
        }
        expect(() => checkPathValidityWindow(built.path, NOW)).not.toThrow();
    });

    it("never checks the anchor, and always checks every wire certificate", () => {
        // The expired-anchor fixture: root expired in 2021, intermediate and
        // leaf fully valid. The anchor acts as the ISSUER and is never part
        // of the built path, so its expiry is never checked — while every
        // wire certificate is, unconditionally (BoringSSL checks the target's
        // validity even for a directly trusted leaf).
        const expiredAnchor = parsed("expired-anchor", "ca.pem");
        const intermediate = parsed("expired-anchor", "intermediate.pem");
        const leaf = parsed("expired-anchor", "leaf.pem");
        expect(expiredAnchor.notAfter).toBeLessThan(NOW);
        // The anchor is long expired, but it is not a path certificate: no throw.
        expect(() => checkPathValidityWindow([leaf, intermediate], NOW)).not.toThrow();
        // An expired INTERMEDIATE (a wire certificate) still fails.
        const expiredIntermediate = parsed("expired-intermediate", "intermediate.pem");
        const validLeaf = parsed("expired-intermediate", "leaf.pem");
        expect(() => checkPathValidityWindow([validLeaf, expiredIntermediate], NOW)).toThrowError(TlsCertificateError);
    });

    it("checks a PINNED leaf's validity: an expired pinned leaf fails with expired", () => {
        // A pinned leaf is anchored WITHOUT a signature check, but it came
        // from the wire — its validity window applies. Regression for the
        // object-identity shortcut: the outcome must not depend on whether
        // the pinned match reused the same parsed object or a second parse.
        const expiredPinned = parsed("expired-anchor", "ca.pem"); // expired 2021, self-signed CA
        expect(expiredPinned.selfSigned).toBe(true);
        // Same parsed object as leaf and anchor:
        expect(() => checkPathValidityWindow([expiredPinned], NOW)).toThrowError(TlsCertificateError);
        // Two separate parses of the same DER: identical outcome.
        const leafAgain = parseCertificateDetails(pemToDer(readFileSync(`${FIXTURES}expired-anchor/ca.pem`, "utf8")));
        expect(() => checkPathValidityWindow([leafAgain], NOW)).toThrowError(TlsCertificateError);
        try {
            checkPathValidityWindow([expiredPinned], NOW);
        } catch (e) {
            const err = e as TlsCertificateError;
            expect(err.reason).toBe("expired");
        }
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
        // 2020 sits before the fixture's notBefore (fixtures are generated in
        // 2026 with 100-year validity).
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

    it("checks a wire certificate at the top of the path like any intermediate", () => {
        // A self-signed certificate that arrives ON THE WIRE and matches an
        // anchor by DN+SPKI sits in INTERMEDIATE position when it is above the
        // leaf — no object-identity exemption (the anchor exemption belongs to
        // the anchor POSITION: the parsed anchor object, which is never part
        // of the built path). The pinned cert carries leaf extensions (no
        // basicConstraints), so a chain [leaf, pinnedWire] fails not-a-ca
        // regardless of any anchor it may equal.
        const leaf = parsed("pinned", "cert.pem");
        const pinnedWire = parseCertificateDetails(pemToDer(readFileSync(`${FIXTURES}pinned/cert.pem`, "utf8")));
        expect(pinnedWire.isCa).toBe(false);
        expect(() => checkPathCaConstraints([leaf, pinnedWire])).toThrowError(TlsCertificateError);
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
        // The committed no-keyusage CA is the intermediate, so the tolerated
        // branch is exercised against a real certificate. The environment's
        // trust store is not part of the fixture set; its composition differs
        // between Node builds.
        const noKeyUsageCa = parsed("no-keyusage", "ca.pem");
        expect(noKeyUsageCa.keyUsagePresent).toBe(false);
        expect(noKeyUsageCa.isCa).toBe(true);
        const leaf = parsed("no-keyusage", "leaf.pem");
        expect(() => checkPathCaConstraints([leaf, noKeyUsageCa])).not.toThrow();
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

    it("exempts a pinned anchor at the top of the path from being counted", () => {
        // A pinned self-signed certificate terminates the path and IS the
        // anchor — it must not be counted as an intermediate below itself.
        const pinned = parsed("pinned", "cert.pem"); // self-signed
        const leaf = parsed("pinned", "cert.pem");
        expect(() => checkPathLengthConstraints([leaf], pinned)).not.toThrow();
    });
});

describe("pinned outcomes are object-identity independent", () => {
    // The pinned identity match must behave identically whether the SAME
    // parsed object is used as leaf and anchor or two separate parses of the
    // same DER — no object-identity shortcut may leak into the outcome. A
    // valid pinned leaf anchors with ZERO signature verifications (identity,
    // not a verified edge); an expired pinned leaf fails with `expired`
    // because wire certificates are always validity-checked.
    it("anchors a valid pinned leaf with zero verifications, both identity shapes", () => {
        const pinned = parsed("pinned", "cert.pem");
        const pinnedAgain = parseCertificateDetails(pemToDer(readFileSync(`${FIXTURES}pinned/cert.pem`, "utf8")));
        for (const anchor of [pinned, pinnedAgain]) {
            const { provider, count } = countingProvider();
            const result = buildCertificatePath({ leaf: pinned, intermediates: [] }, [anchor], provider, NOW);
            expect(result.kind).toBe("anchored");
            if (result.kind === "anchored") {
                expect(result.path).toHaveLength(1);
                expect(result.path[0]).toBe(pinned);
            }
            expect(count()).toBe(0);
        }
    });

    it("fails an expired pinned leaf with expired, both identity shapes", () => {
        // expired-anchor/ca.pem: self-signed, expired 2021.
        const expired = parsed("expired-anchor", "ca.pem");
        const expiredAgain = parseCertificateDetails(pemToDer(readFileSync(`${FIXTURES}expired-anchor/ca.pem`, "utf8")));
        for (const anchor of [expired, expiredAgain]) {
            const result = buildCertificatePath({ leaf: expired, intermediates: [] }, [anchor], crypto, NOW);
            expect(result.kind).toBe("unanchored");
            if (result.kind !== "unanchored") {
                return;
            }
            expect(result.reason).toBe("expired");
            expect(result.certificateIndex).toBe(0);
        }
    });
});

describe("certificate reason vocabulary", () => {
    it("keeps the builder reasons aligned with the certificate failure reasons", () => {
        // Compile-time guard disguised as a runtime one: every builder reason
        // must be a valid certificate failure reason except "no-anchors",
        // which verifyChain raises before building.
        const reasons: readonly CertificatePathFailureReason[] = [
            "no-issuer",
            "bad-signature",
            "expired",
            "not-yet-valid",
            "not-a-ca",
            "missing-key-cert-sign",
            "path-too-long",
        ];
        expect(reasons).not.toContain("no-anchors");
    });
});
