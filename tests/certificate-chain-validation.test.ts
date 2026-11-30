/**
 * Certificate path building and validation, end to end through
 * validateCertificateChain (RFC 8446 §4.4.2 → RFC 5280 §6.1).
 *
 * Every scenario uses REAL certificates from tests/fixtures/certs (see its
 * README; regenerate with its generate.sh — throwaway keys only): real
 * signatures verified through the test crypto provider, real DN bytes, real
 * validity windows. Failure assertions check the TYPED reason (and that the
 * message names the offending certificate), not just "throws".
 *
 * NOTE: this file deliberately imports ONLY symbols that predate the path
 * builder (validateCertificateChain, validateHostname, pemToDer, test
 * helpers). Stashing the builder implementation must leave this file loadable
 * so the proof tests below fail on their ASSERTIONS — old behavior rejects
 * root-omitted/out-of-order/extra-certificate chains — rather than failing at
 * import time.
 */

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { validateCertificateChain } from "../src/connection/handshake-messages.js";
import { resolveCertificatePolicy } from "../src/certificates/certificate-policy.js";
import { TlsOptionsError } from "../src/errors.js";
import { pemToDer } from "../src/certificates/pem.js";
import { createTestCryptoProvider } from "./test-helpers.js";

const crypto = createTestCryptoProvider();

const FIXTURES = fileURLToPath(new URL("./fixtures/certs/", import.meta.url));
const fixtureDer = (pair: string, file: string): Uint8Array =>
    pemToDer(readFileSync(`${FIXTURES}${pair}/${file}`, "utf8"));

// A fixed epoch inside every fixture's 100-year validity window (and past the
// expired-intermediate fixture's 2021 notAfter).
const NOW = Math.floor(Date.UTC(2050, 0, 1) / 1000);

/** Certificate message body: context(0) + 24-bit list of {cert, exts(0)}. */
function buildCertMessageBody(certs: Uint8Array[]): Uint8Array {
    const entries: Uint8Array[] = [];
    let entriesLen = 0;
    for (const cert of certs) {
        // One entry: 3-byte length prefix + cert + 2-byte zero extension length.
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

describe("validateCertificateChain — path building (trust anchors supplied)", () => {
    it("verifies a root-omitted chain (the normal server case)", async () => {
        // Server sends leaf + intermediate; the root arrives only as an anchor.
        const chain = await validateCertificateChain(
            buildCertMessageBody([
                fixtureDer("rsa-pkcs1-sha256", "chain-leaf.pem"),
                fixtureDer("rsa-pkcs1-sha256", "intermediate.pem"),
            ]),
            "example.com",
            [fixtureDer("rsa-pkcs1-sha256", "ca.pem")],
            NOW,
            crypto,
        );
        expect(chain.leaf.subjectAltNames).toEqual(["example.com"]);
        expect(chain.intermediates).toHaveLength(1);
    });

    it("verifies a chain whose root certificate is sent", async () => {
        const chain = await validateCertificateChain(
            buildCertMessageBody([
                fixtureDer("ecdsa-p256", "chain-leaf.pem"),
                fixtureDer("ecdsa-p256", "intermediate.pem"),
                fixtureDer("ecdsa-p256", "ca.pem"),
            ]),
            "example.com",
            [fixtureDer("ecdsa-p256", "ca.pem")],
            NOW,
            crypto,
        );
        // The sent root is a valid intermediate on the path; it anchors at
        // itself (its SPKI is the anchor's SPKI, its signature self-verifies).
        expect(chain.intermediates).toHaveLength(2);
    });

    it("builds the path when the intermediates arrive out of order", async () => {
        // Cross-signed fixture, scrambled wire order: the leaf's issuing
        // intermediate comes AFTER the sub-root certificates it needs above it.
        const chain = await validateCertificateChain(
            buildCertMessageBody([
                fixtureDer("cross-signed", "leaf.pem"),
                fixtureDer("cross-signed", "subroot-cross.pem"),
                fixtureDer("cross-signed", "intermediate.pem"),
                fixtureDer("cross-signed", "subroot-self.pem"),
            ]),
            "example.com",
            [fixtureDer("cross-signed", "anchor.pem")],
            NOW,
            crypto,
        );
        expect(chain.intermediates).toHaveLength(3);
    });

    it("ignores an extra unrelated certificate sent after the chain", async () => {
        const chain = await validateCertificateChain(
            buildCertMessageBody([
                fixtureDer("rsa-pkcs1-sha256", "chain-leaf.pem"),
                fixtureDer("rsa-pkcs1-sha256", "intermediate.pem"),
                fixtureDer("unrelated-ca", "ca.pem"),
            ]),
            "example.com",
            [fixtureDer("rsa-pkcs1-sha256", "ca.pem")],
            NOW,
            crypto,
        );
        expect(chain.intermediates).toHaveLength(2);
    });

    it("ignores an extra unrelated certificate sent between chain entries", async () => {
        const chain = await validateCertificateChain(
            buildCertMessageBody([
                fixtureDer("ecdsa-p384", "chain-leaf.pem"),
                fixtureDer("unrelated-ca", "ca.pem"),
                fixtureDer("ecdsa-p384", "intermediate.pem"),
            ]),
            "example.com",
            [fixtureDer("ecdsa-p384", "ca.pem")],
            NOW,
            crypto,
        );
        expect(chain.intermediates).toHaveLength(2);
    });

    it("anchors a cross-signed intermediate: both sub-root certificates are consumed", async () => {
        // The sub-root key has TWO certificates (same subject DN, same key):
        // self-signed and cross-signed by the anchor. The server sends both;
        // the path uses the self-signed variant under the intermediate and the
        // cross-signed variant as its own successor, then anchors at the
        // cross-signing root.
        const chain = await validateCertificateChain(
            buildCertMessageBody([
                fixtureDer("cross-signed", "leaf.pem"),
                fixtureDer("cross-signed", "intermediate.pem"),
                fixtureDer("cross-signed", "subroot-self.pem"),
                fixtureDer("cross-signed", "subroot-cross.pem"),
            ]),
            "example.com",
            [fixtureDer("cross-signed", "anchor.pem")],
            NOW,
            crypto,
        );
        expect(chain.intermediates).toHaveLength(3);
    });

    it("fails with untrusted-root when the cross-signed variant is missing", async () => {
        // Without subroot-cross, the top certificate's issuer DN matches no
        // anchor and no remaining candidate — the error NAMES that certificate,
        // classified as untrusted-root: the chain ends in a self-signed
        // certificate the caller never anchored.
        await expect(
            validateCertificateChain(
                buildCertMessageBody([
                    fixtureDer("cross-signed", "leaf.pem"),
                    fixtureDer("cross-signed", "intermediate.pem"),
                    fixtureDer("cross-signed", "subroot-self.pem"),
                ]),
                "example.com",
                [fixtureDer("cross-signed", "anchor.pem")],
                NOW,
                crypto,
            ),
        ).rejects.toMatchObject({
            phase: "certificate",
            reason: "untrusted-root",
            cause: {
                message: expect.stringMatching(
                    /certificate at index 2 \(issuer DN "2\.5\.4\.3=cross-sub\.example"\) is self-signed/,
                ),
            },
        });
    });

    it("fails with no-issuer naming the top certificate for a wrong anchor", async () => {
        // The anchor has an unrelated subject DN: leaf → intermediate builds,
        // then the intermediate's issuer is missing.
        await expect(
            validateCertificateChain(
                buildCertMessageBody([
                    fixtureDer("rsa-pkcs1-sha256", "chain-leaf.pem"),
                    fixtureDer("rsa-pkcs1-sha256", "intermediate.pem"),
                ]),
                "example.com",
                [fixtureDer("unrelated-ca", "ca.pem")],
                NOW,
                crypto,
            ),
        ).rejects.toMatchObject({
            reason: "no-issuer",
            cause: {
                message: expect.stringMatching(
                    /no issuer found for certificate at index 1 \(issuer DN "2\.5\.4\.3=fixture-ca\.example"\)/,
                ),
            },
        });
    });

    it("fails with expired naming the expired intermediate", async () => {
        // Root and leaf are on 100-year validity; the intermediate is
        // hardcoded 2020..2021 in the fixture.
        await expect(
            validateCertificateChain(
                buildCertMessageBody([
                    fixtureDer("expired-intermediate", "leaf.pem"),
                    fixtureDer("expired-intermediate", "intermediate.pem"),
                ]),
                "example.com",
                [fixtureDer("expired-intermediate", "ca.pem")],
                NOW,
                crypto,
            ),
        ).rejects.toMatchObject({
            reason: "expired",
            cause: { message: expect.stringMatching(/certificate at index 1 .*expired/) },
        });
    });

    it("fails with not-a-ca when the intermediate lacks basicConstraints", async () => {
        // Real signatures — the path BUILDS and the cA check on the built path
        // is what rejects.
        await expect(
            validateCertificateChain(
                buildCertMessageBody([
                    fixtureDer("no-ca-intermediate", "leaf.pem"),
                    fixtureDer("no-ca-intermediate", "intermediate.pem"),
                ]),
                "example.com",
                [fixtureDer("no-ca-intermediate", "ca.pem")],
                NOW,
                crypto,
            ),
        ).rejects.toMatchObject({
            reason: "not-a-ca",
            cause: { message: expect.stringMatching(/index 1 .*missing basicConstraints cA/) },
        });
    });

    it("fails with missing-key-cert-sign when keyUsage lacks the keyCertSign bit", async () => {
        // The intermediate HAS cA=TRUE but its keyUsage (critical,
        // digitalSignature, cRLSign) does not assert keyCertSign.
        await expect(
            validateCertificateChain(
                buildCertMessageBody([
                    fixtureDer("no-keycertsign", "leaf.pem"),
                    fixtureDer("no-keycertsign", "intermediate.pem"),
                ]),
                "example.com",
                [fixtureDer("no-keycertsign", "ca.pem")],
                NOW,
                crypto,
            ),
        ).rejects.toMatchObject({
            reason: "missing-key-cert-sign",
            cause: { message: expect.stringMatching(/index 1 .*keyCertSign/) },
        });
    });

    it("fails with path-too-long when the root's pathLenConstraint is violated", async () => {
        // The fixture root carries pathlen:0 above a real intermediate;
        // openssl rejects the same chain inside the generator.
        await expect(
            validateCertificateChain(
                buildCertMessageBody([
                    fixtureDer("pathlen-violated", "leaf.pem"),
                    fixtureDer("pathlen-violated", "intermediate.pem"),
                ]),
                "example.com",
                [fixtureDer("pathlen-violated", "ca.pem")],
                NOW,
                crypto,
            ),
        ).rejects.toMatchObject({
            reason: "path-too-long",
            cause: { message: expect.stringMatching(/trust anchor .*1 non-self-issued/) },
        });
    });

    it("verifies a leaf issued directly by the anchor", async () => {
        const chain = await validateCertificateChain(
            buildCertMessageBody([fixtureDer("ed25519", "leaf.pem")]),
            "example.com",
            [fixtureDer("ed25519", "ca.pem")],
            NOW,
            crypto,
        );
        expect(chain.intermediates).toHaveLength(0);
    });

    it("verifies a self-signed leaf that is itself the anchor (pinning)", async () => {
        const chain = await validateCertificateChain(
            buildCertMessageBody([fixtureDer("pinned", "cert.pem")]),
            "example.com",
            [fixtureDer("pinned", "cert.pem")],
            NOW,
            crypto,
        );
        expect(chain.leaf.selfSigned).toBe(true);
    });

    it("fails with the typed self-signed reason for a self-signed leaf that is NOT an anchor", async () => {
        await expect(
            validateCertificateChain(
                buildCertMessageBody([fixtureDer("pinned", "cert.pem")]),
                "example.com",
                [fixtureDer("unrelated-ca", "ca.pem")],
                NOW,
                crypto,
            ),
        ).rejects.toMatchObject({
            reason: "self-signed",
            cause: { message: expect.stringMatching(/self-signed and not a trust anchor/) },
        });
    });

    it("terminates on a two-certificate signing cycle and fails with no-issuer", async () => {
        // cycle/a.pem is signed by B's key, cycle/b.pem by A's key — real
        // mutual signatures. Neither DN is anchored, so the builder consumes
        // both and stops (a certificate is never used twice).
        await expect(
            validateCertificateChain(
                buildCertMessageBody([
                    fixtureDer("cycle", "leaf.pem"),
                    fixtureDer("cycle", "a.pem"),
                    fixtureDer("cycle", "b.pem"),
                ]),
                "example.com",
                [fixtureDer("unrelated-ca", "ca.pem")],
                NOW,
                crypto,
            ),
        ).rejects.toMatchObject({
            reason: "no-issuer",
            cause: { message: expect.stringMatching(/index 2/) },
        });
    });

    it("fails with path-too-long for a chain exceeding the 8-intermediate limit", async () => {
        // long-chain has root + NINE intermediates + leaf (openssl accepts it;
        // the limit is this client's policy cap).
        const sent = [fixtureDer("long-chain", "leaf.pem")];
        for (const i of [1, 2, 3, 4, 5, 6, 7, 8, 9]) {
            sent.push(fixtureDer("long-chain", `i${i}.pem`));
        }
        await expect(
            validateCertificateChain(
                buildCertMessageBody(sent),
                "example.com",
                [fixtureDer("long-chain", "ca.pem")],
                NOW,
                crypto,
            ),
        ).rejects.toMatchObject({
            reason: "path-too-long",
            cause: { message: expect.stringMatching(/exceeds the maximum of 8 intermediates/) },
        });
    });

    it("verifies SHA-384-RSA and RSA-PSS chains end to end", async () => {
        const cases: readonly { pair: string; scheme: string }[] = [
            { pair: "rsa-pkcs1-sha384", scheme: "rsa_pkcs1_sha384" },
            { pair: "rsa-pss-sha384", scheme: "rsa_pss_rsae_sha384" },
        ];
        for (const { pair, scheme } of cases) {
            const chain = await validateCertificateChain(
                buildCertMessageBody([
                    fixtureDer(pair, "chain-leaf.pem"),
                    fixtureDer(pair, "intermediate.pem"),
                ]),
                "example.com",
                [fixtureDer(pair, "ca.pem")],
                NOW,
                crypto,
            );
            expect(chain.leaf.signatureAlgorithm).toEqual({ kind: "supported", scheme });
            expect(chain.intermediates[0]!.signatureAlgorithm).toEqual({ kind: "supported", scheme });
        }
    });

    it("still fails on hostname mismatch before any chain validation", async () => {
        // A fully valid chain, but the server name does not match the leaf:
        // the hostname error wins (it is checked first, in every mode).
        await expect(
            validateCertificateChain(
                buildCertMessageBody([
                    fixtureDer("rsa-pkcs1-sha256", "chain-leaf.pem"),
                    fixtureDer("rsa-pkcs1-sha256", "intermediate.pem"),
                ]),
                "other.example",
                [fixtureDer("rsa-pkcs1-sha256", "ca.pem")],
                NOW,
                crypto,
            ),
        ).rejects.toMatchObject({
            cause: { message: expect.stringMatching(/hostname "other\.example" does not match/) },
        });
    });

    it("respects a satisfied pathLenConstraint (pathlen:0 intermediate above a leaf)", async () => {
        // The chain fixtures' intermediate carries pathlen:0 with only the
        // chain leaf below it — the constraint is SATISFIED, so the path must
        // verify (pathLen checking must not reject legitimate chains).
        const chain = await validateCertificateChain(
            buildCertMessageBody([
                fixtureDer("rsa-pkcs1-sha512", "chain-leaf.pem"),
                fixtureDer("rsa-pkcs1-sha512", "intermediate.pem"),
            ]),
            "example.com",
            [fixtureDer("rsa-pkcs1-sha512", "ca.pem")],
            NOW,
            crypto,
        );
        expect(chain.intermediates[0]!.pathLenConstraint).toBe(0);
    });

    it("anchors a pinned leaf with a SHA-1 self-signature (identity match, no verification)", async () => {
        // A certificate that IS the anchor is matched by identity (subject DN
        // + SPKI bytes); no signature is verified on it, so the pinned leaf's
        // own rejected signature algorithm does not matter. The policy sweep
        // exempts self-signed certificates for the same reason.
        const chain = await validateCertificateChain(
            buildCertMessageBody([fixtureDer("pinned-sha1", "cert.pem")]),
            "example.com",
            [fixtureDer("pinned-sha1", "cert.pem")],
            NOW,
            crypto,
        );
        expect(chain.leaf.selfSigned).toBe(true);
        expect(chain.leaf.signatureAlgorithm).toEqual({ kind: "rejected", reason: "sha1", oid: "1.2.840.113549.1.1.5" });
    });

    it("does NOT anchor a self-signed leaf that only shares the anchor's subject DN", async () => {
        // pinned/decoy.pem: same subject DN, different key — a name collision,
        // not a pin. The leaf is self-signed and NOT pinned, so the default
        // mode's self-signed guard rejects (the builder-level no-issuer for a
        // collision stays pinned in certificate-path.test.ts's decoy test).
        await expect(
            validateCertificateChain(
                buildCertMessageBody([fixtureDer("pinned", "cert.pem")]),
                "example.com",
                [fixtureDer("pinned", "decoy.pem")],
                NOW,
                crypto,
            ),
        ).rejects.toMatchObject({
            reason: "self-signed",
            cause: { message: expect.stringMatching(/self-signed and not a trust anchor/) },
        });
    });

    it("verifies a chain under an EXPIRED anchor (the anchor is trusted a priori)", async () => {
        // The expired-anchor fixture: root 2020..2021, intermediate and leaf
        // fully valid. Path checks never inspect the anchor (RFC 5280 §6.1),
        // so the chain verifies; the mirror assertions live in the two tests
        // around this one (expired INTERMEDIATE fails, valid chains pass).
        const chain = await validateCertificateChain(
            buildCertMessageBody([
                fixtureDer("expired-anchor", "leaf.pem"),
                fixtureDer("expired-anchor", "intermediate.pem"),
            ]),
            "example.com",
            [fixtureDer("expired-anchor", "ca.pem")],
            NOW,
            crypto,
        );
        expect(chain.intermediates).toHaveLength(1);
    });

    it("backtracks: the fully valid path is found regardless of variant order (constrained first)", async () => {
        // backtrack/c-self-plen is sent before c-cross: the route through the
        // pathlen:0 self-signed variant completes but fails the constraint
        // (K sits below it), so the builder abandons it and uses the
        // cross-signed variant. Order must not matter.
        const chain = await validateCertificateChain(
            buildCertMessageBody([
                fixtureDer("backtrack", "leaf.pem"),
                fixtureDer("backtrack", "k.pem"),
                fixtureDer("backtrack", "c-self-plen.pem"),
                fixtureDer("backtrack", "c-cross.pem"),
            ]),
            "example.com",
            [fixtureDer("backtrack", "anchor.pem")],
            NOW,
            crypto,
        );
        // The chain is the verbatim wire list (K + both variants); the
        // handshake resolving IS the proof that a fully valid path was found.
        expect(chain.intermediates).toHaveLength(3);
    });

    it("backtracks: the same chain passes with the variants in the other order", async () => {
        const chain = await validateCertificateChain(
            buildCertMessageBody([
                fixtureDer("backtrack", "leaf.pem"),
                fixtureDer("backtrack", "k.pem"),
                fixtureDer("backtrack", "c-cross.pem"),
                fixtureDer("backtrack", "c-self-plen.pem"),
            ]),
            "example.com",
            [fixtureDer("backtrack", "anchor.pem")],
            NOW,
            crypto,
        );
        expect(chain.intermediates).toHaveLength(3);
    });

    it("backtracks through two dead ends to the third candidate", async () => {
        // Wire order: c-x-signed (issuer X never sent — dead end), then
        // c-self-plen (completes, violates pathlen:0), then c-cross (valid).
        const chain = await validateCertificateChain(
            buildCertMessageBody([
                fixtureDer("backtrack", "leaf.pem"),
                fixtureDer("backtrack", "k.pem"),
                fixtureDer("backtrack", "c-x-signed.pem"),
                fixtureDer("backtrack", "c-self-plen.pem"),
                fixtureDer("backtrack", "c-cross.pem"),
            ]),
            "example.com",
            [fixtureDer("backtrack", "anchor.pem")],
            NOW,
            crypto,
        );
        expect(chain.intermediates).toHaveLength(4);
    });

    it("rejects empty anchors at option resolution with the typed TlsOptionsError", async () => {
        // The default mode verifies: verification without anchors is a
        // programming error rejected BEFORE any I/O — the contract the explicit
        // "chrome" mode already had (no silent hostname-only downgrade).
        expect(() =>
            resolveCertificatePolicy({ trustAnchors: [] }),
        ).toThrow(TlsOptionsError);
        expect(() =>
            resolveCertificatePolicy({}),
        ).toThrow(TlsOptionsError);
    });
});
