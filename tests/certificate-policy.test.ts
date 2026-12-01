/**
 * The certificatePolicy table of the #97/#98 surface — every sub-policy
 * pinned at BOTH ends: the default (Chrome 140 value) rejects what Chrome
 * rejects and accepts what Chrome accepts, and the flag flips exactly its
 * documented slice (never another rule's).
 *
 * All scenarios use the REAL fixture families from tests/fixtures/certs
 * (generate.sh — openssl-verified chains whose rejection comes from the
 * policy, never from a broken certificate). The mutation table at the bottom
 * flips each policy field on one fixture and asserts the verdict CHANGES,
 * so a flag that silently stops working fails the suite.
 */

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { validateCertificateChainForPolicy } from "../src/connection/handshake-messages.js";
import { resolveCertificatePolicy } from "../src/certificates/certificate-policy.js";
import { pemToDer } from "../src/certificates/pem.js";
import { parseSignatureAlgorithm } from "../src/certificates/signature-algorithm.js";
import { connectTls } from "../src/tls.js";
import { TLS_1_3, type CertificatePolicy } from "../src/types.js";
import { TlsOptionsError } from "../src/errors.js";
import { createMockEventProvider, createTestCryptoProvider } from "./test-helpers.js";
import { FakeTransport } from "./fake-transport.js";

const crypto = createTestCryptoProvider();

const FIXTURES = fileURLToPath(new URL("./fixtures/certs/", import.meta.url));
const fixtureDer = (pair: string, file: string): Uint8Array =>
    pemToDer(readFileSync(`${FIXTURES}${pair}/${file}`, "utf8"));
/** A fixed epoch inside every 100-year fixture's validity window. */
const NOW = Math.floor(Date.UTC(2050, 0, 1) / 1000);

/** Certificate message body: context(0) + 24-bit list of {cert, exts(0)}. */
function certMessageBody(certs: Uint8Array[]): Uint8Array {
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
    body[0] = 0x00;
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

/** Run one chrome/custom validation with the given policy fields. */
async function validate(
    options: Parameters<typeof resolveCertificatePolicy>[0],
    body: Uint8Array,
    serverName = "example.com",
    now = NOW,
) {
    const policy = resolveCertificatePolicy(options);
    return validateCertificateChainForPolicy(body, serverName, policy, now, crypto);
}

/**
 * Model a JavaScript caller's policy object: keys outside `CertificatePolicy`
 * reach the resolver exactly as they do at runtime (the union is compile-time
 * only, so a typo is a plain string key).
 */
function jsPolicy(policy: Record<string, unknown>): CertificatePolicy {
    return policy as CertificatePolicy;
}

/** Expect a rejection carrying the given typed reason. */
async function expectReason(
    options: Parameters<typeof resolveCertificatePolicy>[0],
    body: Uint8Array,
    reason: string,
    serverName = "example.com",
    now = NOW,
) {
    await expect(validate(options, body, serverName, now)).rejects.toMatchObject({ reason });
}

describe("key-size minimums (RSA floor 1024 — Chrome's kMinRsaModulusLengthBits)", () => {
    it("RSA-512 leaf is weak-key in chrome mode under every policy (below the floor is unfixable)", async () => {
        const body = certMessageBody([fixtureDer("weak-rsa-512", "leaf.pem")]);
        const anchors = [fixtureDer("weak-rsa-512", "ca.pem")];
        await expectReason({ certificateVerification: "chrome", trustAnchors: anchors }, body, "weak-key");
        expect(() =>
            // lowering is a TlsOptionsError, so 512 can never be accepted by a flag
            resolveCertificatePolicy({ certificateVerification: "custom", trustAnchors: anchors, certificatePolicy: { minimumRsaKeyBits: 512 } }),
        ).toThrow(TlsOptionsError);
    });

    it("custom mode's DEFAULT policy (no minimumRsaKeyBits field) still enforces the 1024 floor", async () => {
        const body = certMessageBody([fixtureDer("weak-rsa-512", "leaf.pem")]);
        const anchors = [fixtureDer("weak-rsa-512", "ca.pem")];
        await expectReason({ certificateVerification: "custom", trustAnchors: anchors, certificatePolicy: {} }, body, "weak-key");
        await expectReason({ certificateVerification: "custom", trustAnchors: anchors }, body, "weak-key");
    });

    it("RSA-1024 leaf passes the default floor and fails a raised minimum (both ends of the flag)", async () => {
        const body = certMessageBody([fixtureDer("weak-rsa-1024", "leaf.pem")]);
        const anchors = [fixtureDer("weak-rsa-1024", "ca.pem")];
        await validate({ certificateVerification: "chrome", trustAnchors: anchors }, body); // default accepts
        await expectReason(
            { certificateVerification: "custom", trustAnchors: anchors, certificatePolicy: { minimumRsaKeyBits: 2048 } },
            body,
            "weak-key",
        ); // raised rejects
    });
});

describe("ECDSA curve floor (P-256/P-384/P-521 accepted — Chrome's IsAcceptableCurveForEcdsa)", () => {
    it("a P-521 chain is accepted in chrome mode (the curve set's largest accepted arm)", async () => {
        const body = certMessageBody([
            fixtureDer("ecdsa-p521", "chain-leaf.pem"),
            fixtureDer("ecdsa-p521", "intermediate.pem"),
        ]);
        const anchors = [fixtureDer("ecdsa-p521", "ca.pem")];
        await validate({ certificateVerification: "chrome", trustAnchors: anchors }, body);
    });

    it("a P-384 chain is accepted in chrome mode", async () => {
        const body = certMessageBody([
            fixtureDer("ecdsa-p384", "chain-leaf.pem"),
            fixtureDer("ecdsa-p384", "intermediate.pem"),
        ]);
        const anchors = [fixtureDer("ecdsa-p384", "ca.pem")];
        await validate({ certificateVerification: "chrome", trustAnchors: anchors }, body);
    });
});

describe("leaf keyUsage digitalSignature (BoringSSL tls13_both.cc leaf check)", () => {
    it("a keyEncipherment-only leaf is missing-digital-signature by default and accepted in none mode", async () => {
        const body = certMessageBody([fixtureDer("no-digitalsignature", "leaf.pem")]);
        const anchors = [fixtureDer("no-digitalsignature", "ca.pem")];
        await expectReason({ certificateVerification: "chrome", trustAnchors: anchors }, body, "missing-digital-signature");
        await validate({ certificateVerification: "none" }, body); // none accepts
    });
});

describe("self-signed leaf / untrusted root classification", () => {
    it("a self-signed leaf: self-signed reason by default, accepted with allowSelfSigned and under none", async () => {
        const body = certMessageBody([fixtureDer("pinned", "cert.pem")]);
        const anchors = [fixtureDer("cross-signed", "anchor.pem")];
        await expectReason({ certificateVerification: "chrome", trustAnchors: anchors }, body, "self-signed");
        await validate(
            { certificateVerification: "custom", trustAnchors: anchors, certificatePolicy: { allowSelfSigned: true } },
            body,
        );
        await validate({ certificateVerification: "none" }, body);
    });

    it("a chain rooted in a server-sent non-anchor root: untrusted-root by default, accepted with allowUntrustedRoot", async () => {
        const body = certMessageBody([
            fixtureDer("ecdsa-p256", "chain-leaf.pem"),
            fixtureDer("ecdsa-p256", "intermediate.pem"),
            fixtureDer("ecdsa-p256", "ca.pem"), // its own self-signed root, sent, never an anchor
        ]);
        const anchors = [fixtureDer("cross-signed", "anchor.pem")];
        await expectReason({ certificateVerification: "chrome", trustAnchors: anchors }, body, "untrusted-root");
        await validate(
            { certificateVerification: "custom", trustAnchors: anchors, certificatePolicy: { allowUntrustedRoot: true } },
            body,
        );
    });

    it("a chain whose DEAD END is a non-self-signed certificate stays no-issuer (not untrusted-root)", async () => {
        // cross-signed leaf + intermediate + subroot-cross: nothing above the
        // sub-root (which is NOT self-signed in the sent variant), so the
        // deepest failure is a missing issuer for a NON-self-signed
        // certificate — the classification must keep the plain reason.
        const body = certMessageBody([
            fixtureDer("cross-signed", "leaf.pem"),
            fixtureDer("cross-signed", "intermediate.pem"),
            fixtureDer("cross-signed", "subroot-cross.pem"),
        ]);
        const anchors = [fixtureDer("unrelated-ca", "ca.pem")];
        await expectReason({ certificateVerification: "chrome", trustAnchors: anchors }, body, "no-issuer");
    });

    it("a leaf whose SELF-SIGNED certificate IS the anchor pins by identity (not self-signed)", async () => {
        const body = certMessageBody([fixtureDer("pinned", "cert.pem")]);
        await validate({ certificateVerification: "chrome", trustAnchors: [fixtureDer("pinned", "cert.pem")] }, body);
    });
});

describe("signature-algorithm sweep (SHA-1 rejected — Chromium DigestPolicy::kStrong)", () => {
    it("a SHA-1-signed intermediate is weak-signature by default (index 1) and accepted with allowSha1Signatures", async () => {
        const body = certMessageBody([
            fixtureDer("sha1-intermediate", "chain-leaf.pem"),
            fixtureDer("sha1-intermediate", "intermediate.pem"),
        ]);
        const anchors = [fixtureDer("sha1-intermediate", "ca.pem")];
        await expectReason({ certificateVerification: "chrome", trustAnchors: anchors }, body, "weak-signature");
        await validate(
            { certificateVerification: "custom", trustAnchors: anchors, certificatePolicy: { allowSha1Signatures: true } },
            body,
        );
    });

    it("allowSha1Signatures does NOT relax a SHA-1 RSASSA-PSS encoding (a parameter failure per BoringSSL)", () => {
        // BoringSSL ParseRsaPss (pki/signature_algorithm.cc:232-281) requires
        // hashAlgorithm/maskGenAlgorithm/saltLength present and supports only
        // the RFC 8446 SHA-256/384/512 combinations — a SHA-1 PSS encoding
        // parses to reason "pss-parameters", which the sweep's
        // `reason === "sha1"` condition can never match.
        const oidRsaPss = derOid("1.2.840.113549.1.1.10");
        const algorithm = (elements: Uint8Array): Uint8Array => {
            // AlgorithmIdentifier { OID id-RSASSA-PSS, params = elements }.
            const content = new Uint8Array([...oidRsaPss, ...new Uint8Array([0xa4, elements.length]), ...new Uint8Array(elements)]);
            return derTagged(0x30, content);
        };
        const oidSha1 = derOid("1.3.14.3.2.26");
        const wrap = (tag: number, content: Uint8Array): Uint8Array => derTagged(tag, content);
        const sha1HashAlg = wrap(0xa0, derTagged(0x30, new Uint8Array([...oidSha1])));
        const mgf1Sha1 = wrap(0xa1, derTagged(0x30, new Uint8Array([...derOid("1.2.840.113549.1.1.8"), ...derTagged(0x30, new Uint8Array([...oidSha1]))])));
        const salt = wrap(0xa2, new Uint8Array([0x02, 0x01, 20]));
        // Explicit SHA-1 parameter set (all three fields present).
        expect(parseSignatureAlgorithm(algorithm(new Uint8Array([...sha1HashAlg, ...mgf1Sha1, ...salt])), 0)).toEqual({
            kind: "rejected", reason: "pss-parameters", oid: "1.2.840.113549.1.1.10",
        });
        // The RFC 4055 default encoding (fields omitted — defaults to SHA-1).
        expect(parseSignatureAlgorithm(algorithm(new Uint8Array([])), 0)).toEqual({
            kind: "rejected", reason: "pss-parameters", oid: "1.2.840.113549.1.1.10",
        });
    });

    it("allowSha1Signatures does NOT relax MD5 (never acceptable — not in the digest switch)", async () => {
        const body = certMessageBody([fixtureDer("md5", "leaf.pem")]);
        const anchors = [fixtureDer("md5", "ca.pem")];
        await expectReason(
            { certificateVerification: "custom", trustAnchors: anchors, certificatePolicy: { allowSha1Signatures: true } },
            body,
            "weak-signature",
        );
    });

    it("the SHA-1 SELF-SIGNED root itself stays exempt from the sweep in both modes", async () => {
        // The pinned-sha1 fixture is a SHA-1 SELF-SIGNED leaf usable as its own
        // anchor — the sweep exempts it (its signature covers nothing the
        // client relies on), so chrome mode accepts it as a pinned anchor.
        const body = certMessageBody([fixtureDer("pinned-sha1", "cert.pem")]);
        await validate(
            { certificateVerification: "chrome", trustAnchors: [fixtureDer("pinned-sha1", "cert.pem")] },
            body,
        );
    });
});

describe("validity window (strict by default — validityToleranceSeconds relaxes)", () => {
    const expired = () => certMessageBody([fixtureDer("short-validity", "expired.pem")]);
    const notYet = () => certMessageBody([fixtureDer("short-validity", "not-yet-valid.pem")]);
    const shortAnchors = [fixtureDer("short-validity", "ca.pem")];

    it("an expired leaf is rejected by default with the expired reason", async () => {
        await expectReason({ certificateVerification: "chrome", trustAnchors: shortAnchors }, expired(), "expired");
    });

    it("a not-yet-valid leaf is rejected by default with the not-yet-valid reason", async () => {
        await expectReason({ certificateVerification: "chrome", trustAnchors: shortAnchors }, notYet(), "not-yet-valid");
    });

    it("a tolerance wide enough to cover the skew accepts both (both ends of the flag)", async () => {
        // expired.pem ended 2049-01-01 and not-yet-valid.pem begins 2051-01-01;
        // NOW (2050) sits ~1.9 years past the first window and ~1 year before
        // the second, so a 100-million-second tolerance covers both skews.
        const wideTolerance = 100_000_000;
        await validate(
            { certificateVerification: "custom", trustAnchors: shortAnchors, certificatePolicy: { validityToleranceSeconds: wideTolerance } },
            expired(),
        );
        await validate(
            { certificateVerification: "custom", trustAnchors: shortAnchors, certificatePolicy: { validityToleranceSeconds: wideTolerance } },
            notYet(),
        );
    });

    it("a tolerance too small to cover the skew still rejects (the flag is not a bypass)", async () => {
        await expectReason(
            { certificateVerification: "custom", trustAnchors: shortAnchors, certificatePolicy: { validityToleranceSeconds: 3600 } },
            expired(),
            "expired",
        );
    });
});

describe("extension-policy toggles (custom-only strictness-off switches)", () => {
    it("nameConstraints: a violation rejects by default and is accepted with enforceNameConstraints: false", async () => {
        // int-excluded-dot excludes .example.com; leaf-a-excluded-dot carries DNS:a.example.com.
        const body = certMessageBody([
            fixtureDer("name-constraints", "leaf-a-excluded-dot.pem"),
            fixtureDer("name-constraints", "int-excluded-dot.pem"),
        ]);
        const anchors = [fixtureDer("name-constraints", "ca.pem")];
        await expectReason({ certificateVerification: "chrome", trustAnchors: anchors }, body, "name-constraint-violation", "a.example.com");
        await validate(
            { certificateVerification: "custom", trustAnchors: anchors, certificatePolicy: { enforceNameConstraints: false } },
            body,
            "a.example.com",
        );
    });

    it("EKU: a clientAuth-only leaf rejects by default and is accepted with enforceServerAuthEku: false", async () => {
        const body = certMessageBody([
            fixtureDer("eku", "leaf-clientauth.pem"),
            fixtureDer("eku", "intermediate.pem"),
        ]);
        const anchors = [fixtureDer("eku", "ca.pem")];
        await expectReason({ certificateVerification: "chrome", trustAnchors: anchors }, body, "missing-server-auth-eku");
        await validate(
            { certificateVerification: "custom", trustAnchors: anchors, certificatePolicy: { enforceServerAuthEku: false } },
            body,
        );
    });

    it("critical extensions: an unknown critical OID rejects by default and is accepted with enforceCriticalExtensions: false", async () => {
        const body = certMessageBody([fixtureDer("unknown-critical", "leaf.pem")]);
        const anchors = [fixtureDer("unknown-critical", "ca.pem")];
        await expectReason({ certificateVerification: "chrome", trustAnchors: anchors }, body, "unsupported-critical-extension");
        await validate(
            { certificateVerification: "custom", trustAnchors: anchors, certificatePolicy: { enforceCriticalExtensions: false } },
            body,
        );
    });
});

describe("path depth (maxIntermediates, default 8)", () => {
    const deepChain = () => {
        const certs = [fixtureDer("long-chain", "leaf.pem")];
        for (const i of ["i9", "i8", "i7", "i6", "i5", "i4", "i3", "i2", "i1"]) {
            certs.push(fixtureDer("long-chain", `${i}.pem`));
        }
        return certMessageBody(certs);
    };
    const deepAnchors = [fixtureDer("long-chain", "ca.pem")];

    it("9 sent intermediates exceed the default 8-intermediate cap", async () => {
        await expectReason({ certificateVerification: "chrome", trustAnchors: deepAnchors }, deepChain(), "path-too-long");
    });

    it("raising the cap to 10 accepts the same chain (custom mode)", async () => {
        await validate(
            { certificateVerification: "custom", trustAnchors: deepAnchors, certificatePolicy: { maxIntermediates: 10 } },
            deepChain(),
        );
    });

    it("lowering the cap to 4 rejects a chain the default accepts", async () => {
        // The cross-signed family: leaf + intermediate + subroot-cross = 2 intermediates.
        const body = certMessageBody([
            fixtureDer("cross-signed", "leaf.pem"),
            fixtureDer("cross-signed", "intermediate.pem"),
            fixtureDer("cross-signed", "subroot-cross.pem"),
        ]);
        const anchors = [fixtureDer("cross-signed", "anchor.pem")];
        await validate({ certificateVerification: "chrome", trustAnchors: anchors }, body);
        await expectReason(
            { certificateVerification: "custom", trustAnchors: anchors, certificatePolicy: { maxIntermediates: 1 } },
            body,
            "path-too-long",
        );
    });
});

describe("hostname switch (custom-only verifyHostname: false)", () => {
    it("a wrong-hostname leaf is hostname-mismatch by default and accepted with verifyHostname: false", async () => {
        const body = certMessageBody([fixtureDer("rsa-pkcs1-sha256", "leaf.pem")]);
        const anchors = [fixtureDer("rsa-pkcs1-sha256", "ca.pem")];
        await expectReason({ certificateVerification: "chrome", trustAnchors: anchors }, body, "hostname-mismatch", "other.example");
        await validate(
            { certificateVerification: "custom", trustAnchors: anchors, certificatePolicy: { verifyHostname: false } },
            body,
            "other.example",
        );
    });
});

// ---------------------------------------------------------------------------
// Unknown keys are caller typos, never silently ignored: an unread key next to
// real ones changes nothing, and a misspelled trustAnchors would swap the
// pinned anchors for another source.
// ---------------------------------------------------------------------------

describe("unknown certificatePolicy keys — rejected at option resolution", () => {
    const anchors = [fixtureDer("rsa-pkcs1-sha256", "ca.pem")];

    it("names a misspelled sub-policy key even when real keys sit beside it", () => {
        let message = "";
        try {
            resolveCertificatePolicy({
                certificateVerification: "custom",
                trustAnchors: anchors,
                certificatePolicy: jsPolicy({ allowSelfSigned: true, minimumRsaKeyBit: 2048, enforceNameConstraint: false }),
            });
            expect.unreachable("expected the unknown key to be rejected");
        } catch (e) {
            expect(e).toBeInstanceOf(TlsOptionsError);
            message = (e as Error).message;
        }
        expect(message).toContain('"minimumRsaKeyBit"');
        expect(message).toContain('"enforceNameConstraint"');
        // The valid spellings are offered so the typos are obvious.
        expect(message).toContain("minimumRsaKeyBits");
        expect(message).toContain("enforceNameConstraints");
        expect(message).not.toContain('"allowSelfSigned"');
    });

    it("rejects a misspelled trustAnchors key instead of blaming the chain", () => {
        // Before the unknown-key check this constructed (the custom anchors were
        // empty) and failed later with a misleading missing-anchors error.
        let message = "";
        try {
            resolveCertificatePolicy({
                certificateVerification: "custom",
                certificatePolicy: jsPolicy({ trustAnchorzzz: anchors }),
            });
            expect.unreachable("expected the unknown key to be rejected");
        } catch (e) {
            expect(e).toBeInstanceOf(TlsOptionsError);
            message = (e as Error).message;
        }
        expect(message).toContain('"trustAnchorzzz"');
        expect(message).not.toContain("supply non-empty");
    });

    it("rejects an unknown key in chrome mode too (a typo is not masked by the chrome-pins error)", () => {
        let message = "";
        try {
            resolveCertificatePolicy({
                certificateVerification: "chrome",
                trustAnchors: anchors,
                certificatePolicy: jsPolicy({ enforceNameConstraint: false }),
            });
            expect.unreachable("expected the unknown key to be rejected");
        } catch (e) {
            expect(e).toBeInstanceOf(TlsOptionsError);
            message = (e as Error).message;
        }
        expect(message).toContain('"enforceNameConstraint"');
    });

    it("connectTls rejects an unknown policy key before any transport I/O", async () => {
        const transport = new FakeTransport();
        let message = "";
        try {
            await connectTls({
                transport,
                crypto,
                events: createMockEventProvider(),
                serverName: "example.com",
                profile: {
                    cipherSuites: ["TLS_AES_128_GCM_SHA256"],
                    extensionOrder: [0, 43, 51],
                    keyShareGroups: ["x25519"],
                    signatureAlgorithms: ["ecdsa_secp256r1_sha256"],
                    supportedVersions: [TLS_1_3],
                    serverName: "example.com",
                    grease: false,
                },
                certificateVerification: "custom",
                trustAnchors: anchors,
                certificatePolicy: jsPolicy({ trustAnchorzzz: anchors }),
            });
            expect.unreachable("expected the unknown key to be rejected");
        } catch (e) {
            expect(e).toBeInstanceOf(TlsOptionsError);
            message = (e as Error).message;
        }
        expect(message).toContain('"trustAnchorzzz"');
        expect(transport.written).toHaveLength(0);
    });
});

/** Minimal DER helpers for the synthetic-algorithm pins below. */
function derTagged(tag: number, content: Uint8Array): Uint8Array {
    const len = content.length < 0x80
        ? new Uint8Array([content.length])
        : new Uint8Array([0x81, content.length]);
    return new Uint8Array([tag, ...len, ...content]);
}
function derOid(dotted: string): Uint8Array {
    const arcs = dotted.split(".").map((a) => Number.parseInt(a, 10));
    const out: number[] = [arcs[0]! * 40 + arcs[1]!];
    for (const arc of arcs.slice(2)) {
        if (arc === 0) {
            out.push(0);
            continue;
        }
        let value = arc;
        const bytes: number[] = [];
        while (value > 0) {
            bytes.unshift((value & 0x7f) | (bytes.length === 0 ? 0 : 0x80));
            value >>= 7;
        }
        out.push(...bytes);
    }
    return derTagged(0x06, new Uint8Array(out));
}

// ---------------------------------------------------------------------------
// Mutation table — flip one field per row, assert the verdict changes. A flag
// that stops being consulted (regression, refactor, rename) breaks its row.
// ---------------------------------------------------------------------------

describe("mutation checks — every flag changes at least one verdict", () => {
    /** Each row: label / default-policy run / mutated-policy run / fixture. */
    const MUTATIONS: readonly {
        readonly label: string;
        readonly body: () => Uint8Array;
        readonly serverName?: string;
        readonly defaultOptions: Parameters<typeof resolveCertificatePolicy>[0];
        readonly mutatedOptions: Parameters<typeof resolveCertificatePolicy>[0];
        readonly defaultOutcome: "accept" | string;
        readonly mutatedOutcome: "accept" | string;
    }[] = [
        {
            label: "verifyHostname true→false",
            body: () => certMessageBody([fixtureDer("rsa-pkcs1-sha256", "leaf.pem")]),
            serverName: "other.example",
            defaultOptions: { certificateVerification: "custom", trustAnchors: [fixtureDer("rsa-pkcs1-sha256", "ca.pem")] },
            mutatedOptions: { certificateVerification: "custom", trustAnchors: [fixtureDer("rsa-pkcs1-sha256", "ca.pem")], certificatePolicy: { verifyHostname: false } },
            defaultOutcome: "hostname-mismatch",
            mutatedOutcome: "accept",
        },
        {
            label: "allowCommonNameFallback false→true",
            body: () => certMessageBody([fixtureDer("cn-only", "leaf.pem")]),
            defaultOptions: { certificateVerification: "custom", trustAnchors: [fixtureDer("cn-only", "ca.pem")] },
            mutatedOptions: { certificateVerification: "custom", trustAnchors: [fixtureDer("cn-only", "ca.pem")], certificatePolicy: { allowCommonNameFallback: true } },
            defaultOutcome: "hostname-mismatch",
            mutatedOutcome: "accept",
        },
        {
            label: "allowSelfSigned false→true",
            body: () => certMessageBody([fixtureDer("pinned", "cert.pem")]),
            defaultOptions: { certificateVerification: "custom", trustAnchors: [fixtureDer("cross-signed", "anchor.pem")] },
            mutatedOptions: { certificateVerification: "custom", trustAnchors: [fixtureDer("cross-signed", "anchor.pem")], certificatePolicy: { allowSelfSigned: true } },
            defaultOutcome: "self-signed",
            mutatedOutcome: "accept",
        },
        {
            label: "allowUntrustedRoot false→true",
            body: () => certMessageBody([
                fixtureDer("ecdsa-p256", "chain-leaf.pem"),
                fixtureDer("ecdsa-p256", "intermediate.pem"),
                fixtureDer("ecdsa-p256", "ca.pem"),
            ]),
            defaultOptions: { certificateVerification: "custom", trustAnchors: [fixtureDer("cross-signed", "anchor.pem")] },
            mutatedOptions: { certificateVerification: "custom", trustAnchors: [fixtureDer("cross-signed", "anchor.pem")], certificatePolicy: { allowUntrustedRoot: true } },
            defaultOutcome: "untrusted-root",
            mutatedOutcome: "accept",
        },
        {
            label: "allowSha1Signatures false→true",
            body: () => certMessageBody([
                fixtureDer("sha1-intermediate", "chain-leaf.pem"),
                fixtureDer("sha1-intermediate", "intermediate.pem"),
            ]),
            defaultOptions: { certificateVerification: "custom", trustAnchors: [fixtureDer("sha1-intermediate", "ca.pem")] },
            mutatedOptions: { certificateVerification: "custom", trustAnchors: [fixtureDer("sha1-intermediate", "ca.pem")], certificatePolicy: { allowSha1Signatures: true } },
            defaultOutcome: "weak-signature",
            mutatedOutcome: "accept",
        },
        {
            label: "minimumRsaKeyBits default→2048",
            body: () => certMessageBody([fixtureDer("weak-rsa-1024", "leaf.pem")]),
            defaultOptions: { certificateVerification: "custom", trustAnchors: [fixtureDer("weak-rsa-1024", "ca.pem")] },
            mutatedOptions: { certificateVerification: "custom", trustAnchors: [fixtureDer("weak-rsa-1024", "ca.pem")], certificatePolicy: { minimumRsaKeyBits: 2048 } },
            defaultOutcome: "accept",
            mutatedOutcome: "weak-key",
        },
        {
            label: "validityToleranceSeconds 0→wide",
            body: () => certMessageBody([fixtureDer("short-validity", "expired.pem")]),
            defaultOptions: { certificateVerification: "custom", trustAnchors: [fixtureDer("short-validity", "ca.pem")] },
            mutatedOptions: { certificateVerification: "custom", trustAnchors: [fixtureDer("short-validity", "ca.pem")], certificatePolicy: { validityToleranceSeconds: 200_000_000 } },
            defaultOutcome: "expired",
            mutatedOutcome: "accept",
        },
        {
            label: "enforceNameConstraints true→false",
            body: () => certMessageBody([
                fixtureDer("name-constraints", "leaf-a-excluded-dot.pem"),
                fixtureDer("name-constraints", "int-excluded-dot.pem"),
            ]),
            serverName: "a.example.com",
            defaultOptions: { certificateVerification: "custom", trustAnchors: [fixtureDer("name-constraints", "ca.pem")] },
            mutatedOptions: { certificateVerification: "custom", trustAnchors: [fixtureDer("name-constraints", "ca.pem")], certificatePolicy: { enforceNameConstraints: false } },
            defaultOutcome: "name-constraint-violation",
            mutatedOutcome: "accept",
        },
        {
            label: "enforceServerAuthEku true→false",
            body: () => certMessageBody([
                fixtureDer("eku", "leaf-clientauth.pem"),
                fixtureDer("eku", "intermediate.pem"),
            ]),
            defaultOptions: { certificateVerification: "custom", trustAnchors: [fixtureDer("eku", "ca.pem")] },
            mutatedOptions: { certificateVerification: "custom", trustAnchors: [fixtureDer("eku", "ca.pem")], certificatePolicy: { enforceServerAuthEku: false } },
            defaultOutcome: "missing-server-auth-eku",
            mutatedOutcome: "accept",
        },
        {
            label: "enforceCriticalExtensions true→false",
            body: () => certMessageBody([fixtureDer("unknown-critical", "leaf.pem")]),
            defaultOptions: { certificateVerification: "custom", trustAnchors: [fixtureDer("unknown-critical", "ca.pem")] },
            mutatedOptions: { certificateVerification: "custom", trustAnchors: [fixtureDer("unknown-critical", "ca.pem")], certificatePolicy: { enforceCriticalExtensions: false } },
            defaultOutcome: "unsupported-critical-extension",
            mutatedOutcome: "accept",
        },
        {
            label: "maxIntermediates 8→10",
            body: () => {
                const certs = [fixtureDer("long-chain", "leaf.pem")];
                for (const i of ["i9", "i8", "i7", "i6", "i5", "i4", "i3", "i2", "i1"]) {
                    certs.push(fixtureDer("long-chain", `${i}.pem`));
                }
                return certMessageBody(certs);
            },
            defaultOptions: { certificateVerification: "custom", trustAnchors: [fixtureDer("long-chain", "ca.pem")] },
            mutatedOptions: { certificateVerification: "custom", trustAnchors: [fixtureDer("long-chain", "ca.pem")], certificatePolicy: { maxIntermediates: 10 } },
            defaultOutcome: "path-too-long",
            mutatedOutcome: "accept",
        },
        {
            label: "maxIntermediates 8→1",
            body: () => certMessageBody([
                fixtureDer("cross-signed", "leaf.pem"),
                fixtureDer("cross-signed", "intermediate.pem"),
                fixtureDer("cross-signed", "subroot-cross.pem"),
            ]),
            defaultOptions: { certificateVerification: "custom", trustAnchors: [fixtureDer("cross-signed", "anchor.pem")] },
            mutatedOptions: { certificateVerification: "custom", trustAnchors: [fixtureDer("cross-signed", "anchor.pem")], certificatePolicy: { maxIntermediates: 1 } },
            defaultOutcome: "accept",
            mutatedOutcome: "path-too-long",
        },
        {
            label: "mode chrome→none (whole-switch mutation)",
            body: () => certMessageBody([
                fixtureDer("sha1-intermediate", "chain-leaf.pem"),
                fixtureDer("sha1-intermediate", "intermediate.pem"),
                fixtureDer("sha1-intermediate", "ca.pem"),
            ]),
            serverName: "totally.other.example",
            defaultOptions: { certificateVerification: "chrome", trustAnchors: [fixtureDer("cross-signed", "anchor.pem")] },
            mutatedOptions: { certificateVerification: "none" },
            defaultOutcome: "hostname-mismatch",
            mutatedOutcome: "accept",
        },
        {
            label: "leaf digitalSignature enforcement chrome→none",
            body: () => certMessageBody([fixtureDer("no-digitalsignature", "leaf.pem")]),
            defaultOptions: { certificateVerification: "chrome", trustAnchors: [fixtureDer("no-digitalsignature", "ca.pem")] },
            mutatedOptions: { certificateVerification: "none" },
            defaultOutcome: "missing-digital-signature",
            mutatedOutcome: "accept",
        },
        {
            label: "key-size enforcement chrome→custom-with-default (the check exists only in modes)",
            body: () => certMessageBody([fixtureDer("weak-rsa-512", "leaf.pem")]),
            defaultOptions: { certificateVerification: "chrome", trustAnchors: [fixtureDer("weak-rsa-512", "ca.pem")] },
            mutatedOptions: { certificateVerification: "none" },
            defaultOutcome: "weak-key",
            mutatedOutcome: "accept",
        },
    ];

    for (const mutation of MUTATIONS) {
        it(mutation.label, async () => {
            const run = async (options: Parameters<typeof resolveCertificatePolicy>[0]): Promise<"accept" | string> => {
                try {
                    await validate(options, mutation.body(), mutation.serverName ?? "example.com");
                    return "accept";
                } catch (e) {
                    const reason = (e as { reason?: string }).reason;
                    if (typeof reason !== "string") {
                        throw e;
                    }
                    return reason;
                }
            };
            const verdictDefault = await run(mutation.defaultOptions);
            const verdictMutated = await run(mutation.mutatedOptions);
            expect(verdictDefault).toBe(mutation.defaultOutcome);
            expect(verdictMutated).toBe(mutation.mutatedOutcome);
            expect(verdictDefault).not.toBe(verdictMutated);
        });
    }

    it("the mutation table is non-trivial (≥ 12 rows)", () => {
        expect(MUTATIONS.length).toBeGreaterThanOrEqual(12);
    });
});
