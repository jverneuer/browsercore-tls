/**
 * Pure RFC 5280 §6.1 certification-path building and path checks (no I/O).
 *
 * `buildCertificatePath` starts at the leaf and repeatedly finds the issuer of
 * the current certificate among (a) the trust anchors — preferred, reaching one
 * ends the path — and (b) the remaining server-sent certificates. Every
 * candidate must match the current certificate's issuer DN byte-for-byte AND
 * its public key must verify the current certificate's signature; each such
 * verification performed during building IS the chain verification (RFC 5280
 * §6.1.3 (a)), so callers must not verify the same pair again.
 *
 * Two invariants make termination unconditional:
 *   - a certificate is never used twice (a cycle cannot re-consume its own
 *     entries), and
 *   - at most {@link MAX_PATH_INTERMEDIATES} intermediates are accepted.
 *
 * The checks (`checkPathValidityWindow`, `checkPathCaConstraints`,
 * `checkPathLengthConstraints`) run on the BUILT path, one decision per
 * function, mirroring RFC 5280 §6.1.3/§6.1.4 step by step. The
 * signature-algorithm policy is deliberately NOT re-checked here — it lives in
 * `validateCertificateChain`'s sweep, which runs in every mode.
 *
 * DN comparison detail: candidate filtering compares the DER byte spans of the
 * candidate's subject and the current certificate's issuer. The signature check
 * is what actually binds issuer to subject — DN equality only selects the
 * candidate set (BoringSSL matches names byte-exactly for the same reason). A
 * false-negative filter (differing encodings of the same DN) yields no-issuer,
 * never a false-accept: nothing is trusted without a verifying signature.
 */

import type { Certificate, CryptoProvider } from "@browsercore/contracts";
import { TlsCertificateError } from "../errors.js";
import { assertNever, constantTimeEqual } from "../utils.js";

// ONE definition rule (code-standards §22): `Certificate` is the canonical
// contract shape; everything here is the tls-internal superset needed for path
// building. Declared in this module (the dependency leaf) so certificates.ts —
// the parser that PRODUCES these values — can import them one-way without an
// import cycle; certificates.ts re-exports them unchanged.

/**
 * tls-internal parsed certificate: the contract's {@link Certificate} plus the
 * fields path building needs that the contract deliberately does not carry.
 *
 * The DN byte spans are the issuer↔subject comparison key (see the module
 * comment); keyUsage presence and the keyCertSign bit, and the BasicConstraints
 * pathLenConstraint, feed the RFC 5280 §6.1.3 issuer-authorization checks.
 * `parseCertificate` keeps returning the bare contract type at the public
 * boundary — this superset travels only inside the package.
 */
export interface ParsedCertificate extends Certificate {
    /** DER byte span of the subject Name (candidate-filter key). */
    readonly subjectDn: Uint8Array;
    /** DER byte span of the issuer Name (candidate-filter key). */
    readonly issuerDn: Uint8Array;
    /** True when a keyUsage extension was present at all (RFC 5280 §4.2.1.3). */
    readonly keyUsagePresent: boolean;
    /** True when a present keyUsage extension asserts the keyCertSign bit. */
    readonly keyUsageKeyCertSign: boolean;
    /**
     * BasicConstraints pathLenConstraint (RFC 5280 §4.2.1.9); null when absent
     * or unparseable — the parser is lenient about malformed extension values.
     */
    readonly pathLenConstraint: number | null;
}

/**
 * The server-sent certificate list: the leaf first, then every following
 * CertificateEntry in wire order. There is deliberately NO `root` field —
 * servers almost always omit the root, and whether the last entry is a root,
 * an intermediate or an unrelated certificate is decided by path building,
 * not by wire position.
 */
export interface CertificateChain {
    readonly leaf: ParsedCertificate;
    readonly intermediates: readonly ParsedCertificate[];
}

/**
 * A trust anchor: a parsed certificate trusted a priori (RFC 5280 §6.1.1).
 * Consumers parse the anchor DER (typically a self-signed root) with
 * `parseCertificateDetails`; its SPKI verifies the top of the path and its
 * subject DN selects it as a candidate issuer.
 */
export type TrustAnchor = ParsedCertificate;

/**
 * Maximum intermediates between the leaf and the anchor. Chrome caps path
 * length the same way; without a limit a degenerate chain (or a hostile
 * server) could make the builder walk hundreds of useless entries.
 */
export const MAX_PATH_INTERMEDIATES = 8;

/** Why building stopped short of an anchor (kept distinct from the check-phase reasons). */
export type CertificatePathFailureReason = "no-issuer" | "bad-signature" | "too-long";

/**
 * The discriminated build result: `anchored` carries the ordered path from the
 * leaf to the top intermediate (the anchor is NOT part of the path — RFC 5280
 * §6.1 treats it as trusted a priori) plus the anchor that ended it;
 * `unanchored` names the certificate that could not be issued and why.
 */
export type CertificatePath =
    | {
        readonly kind: "anchored";
        readonly path: readonly ParsedCertificate[];
        readonly anchor: TrustAnchor;
    }
    | {
        readonly kind: "unanchored";
        readonly reason: CertificatePathFailureReason;
        /** The certificate whose issuer was missing/unverifiable, or that would exceed the limit. */
        readonly certificate: ParsedCertificate;
        /** Wire index of `certificate` in the server-sent list (leaf is 0). */
        readonly certificateIndex: number;
        /** For bad-signature: how many DN-matching candidate issuers were tried. */
        readonly candidateCount: number;
    };

/**
 * Outcome of one issuer-search step. `dn-matched-unverified` remembers that a
 * candidate existed with the right subject DN but no verifying key — the
 * distinction between "no-issuer" and "bad-signature" in the failure reason.
 */
type AnchorIssuerSearch =
    | { readonly outcome: "verified"; readonly issuer: TrustAnchor }
    | { readonly outcome: "dn-matched-unverified"; readonly matchedCount: number }
    | { readonly outcome: "no-match" };

/**
 * The intermediate-issuer search additionally returns the candidate list minus
 * the used issuer (a certificate is never used twice — one of the two
 * termination guarantees of the builder).
 */
type IntermediateIssuerSearch =
    | {
        readonly outcome: "verified";
        readonly issuer: ParsedCertificate;
        readonly remaining: readonly ParsedCertificate[];
    }
    | { readonly outcome: "dn-matched-unverified"; readonly matchedCount: number }
    | { readonly outcome: "no-match" };

/**
 * Verify `subject`'s signature with the candidate issuer's SPKI. Returns false
 * for a `rejected` signature algorithm — there is no TLS scheme to verify
 * with; that policy failure belongs to validateCertificateChain's sweep, and
 * treating it as "cannot verify" keeps this builder total (never throwing).
 */
function signatureVerifies(
    subject: ParsedCertificate,
    issuerSpki: Uint8Array,
    provider: CryptoProvider,
): boolean {
    const algorithm = subject.signatureAlgorithm;
    if (algorithm.kind !== "supported") {
        return false;
    }
    return provider.verifySignature(algorithm.scheme, issuerSpki, subject.signatureValue, subject.tbsBytes);
}

/**
 * Look for the current certificate's issuer among the trust anchors. ALL
 * anchors are tried, not just the first DN match: cross-signing means several
 * anchors can share a subject DN (or the same anchor DN appears under
 * different keys), and only the key that actually verifies the signature ends
 * the path.
 */
function findAnchorIssuer(
    current: ParsedCertificate,
    trustAnchors: readonly TrustAnchor[],
    provider: CryptoProvider,
): AnchorIssuerSearch {
    let matched = 0;
    for (const anchor of trustAnchors) {
        if (!constantTimeEqual(anchor.subjectDn, current.issuerDn)) {
            continue;
        }
        matched++;
        if (signatureVerifies(current, anchor.subjectPublicKeyInfo, provider)) {
            return { outcome: "verified", issuer: anchor };
        }
    }
    return matched > 0 ? { outcome: "dn-matched-unverified", matchedCount: matched } : { outcome: "no-match" };
}

/**
 * Look for the current certificate's issuer among the remaining server-sent
 * certificates. Returns the verifying issuer with the candidate list reduced
 * by it.
 */
function findIntermediateIssuer(
    current: ParsedCertificate,
    candidates: readonly ParsedCertificate[],
    provider: CryptoProvider,
): IntermediateIssuerSearch {
    let matched = 0;
    // `seen` accumulates the candidates BEFORE the match so the reduced list
    // can be rebuilt without indexed reads (noUncheckedIndexedAccess makes
    // every indexed read a branch — iteration is branch-free).
    const seen: ParsedCertificate[] = [];
    for (const candidate of candidates) {
        if (constantTimeEqual(candidate.subjectDn, current.issuerDn)) {
            matched++;
            if (signatureVerifies(current, candidate.subjectPublicKeyInfo, provider)) {
                // Found the issuing intermediate; drop it from the pool.
                const remaining = [...seen, ...candidates.slice(seen.length + 1)];
                return { outcome: "verified", issuer: candidate, remaining };
            }
        }
        seen.push(candidate);
    }
    return matched > 0 ? { outcome: "dn-matched-unverified", matchedCount: matched } : { outcome: "no-match" };
}

/**
 * Build the certification path from the leaf to a trust anchor.
 *
 * Anchors are tried FIRST at every step: reaching one ends the path, so a
 * server that sends the root (or a same-DN decoy certificate) can never extend
 * the path past its anchor. Unanchored results never throw — the caller
 * decides how to surface them.
 */
export function buildCertificatePath(
    chain: CertificateChain,
    trustAnchors: readonly TrustAnchor[],
    provider: CryptoProvider,
): CertificatePath {
    const path: ParsedCertificate[] = [chain.leaf];
    let candidates = chain.intermediates;
    let current = chain.leaf;
    // Every iteration either returns or consumes one candidate, so the loop
    // cannot run forever (the same sanctioned shape as tls.ts's read loop).
    for (;;) {
        // Reasons reflect the step that FAILED (the last one), so the flag
        // resets every iteration instead of leaking across the loop.
        let sawDnMatch = false;
        let matchedCount = 0;

        const anchorSearch = findAnchorIssuer(current, trustAnchors, provider);
        if (anchorSearch.outcome === "verified") {
            return { kind: "anchored", path, anchor: anchorSearch.issuer };
        }
        if (anchorSearch.outcome === "dn-matched-unverified") {
            sawDnMatch = true;
            matchedCount = anchorSearch.matchedCount;
        }

        const intermediateSearch = findIntermediateIssuer(current, candidates, provider);
        if (intermediateSearch.outcome === "verified") {
            // The verified issuer would become intermediate number path.length
            // — exceeding the cap is a too-long failure naming the certificate
            // that would have been added.
            if (path.length > MAX_PATH_INTERMEDIATES) {
                return {
                    kind: "unanchored",
                    reason: "too-long",
                    certificate: intermediateSearch.issuer,
                    certificateIndex: path.length,
                    candidateCount: 0,
                };
            }
            path.push(intermediateSearch.issuer);
            candidates = intermediateSearch.remaining;
            current = intermediateSearch.issuer;
            continue;
        }
        if (intermediateSearch.outcome === "dn-matched-unverified") {
            sawDnMatch = true;
            matchedCount += intermediateSearch.matchedCount;
        }
        return {
            kind: "unanchored",
            reason: sawDnMatch ? "bad-signature" : "no-issuer",
            certificate: current,
            certificateIndex: path.length - 1,
            candidateCount: matchedCount,
        };
    }
}

/**
 * Diagnostic message for an unanchored build result, naming the certificate
 * (wire index) and its issuer DN — the DN that could not be found or whose
 * candidate keys did not verify.
 */
export function describeUnanchored(result: Extract<CertificatePath, { readonly kind: "unanchored" }>): string {
    const at = `certificate at index ${result.certificateIndex}`;
    switch (result.reason) {
        case "no-issuer":
            return (
                `no issuer found for ${at} (issuer DN "${result.certificate.issuer}"): ` +
                `no trust anchor and no remaining server-sent certificate has this subject and verified the signature`
            );
        case "bad-signature":
            return (
                `signature verification failed: ${at} (issuer DN "${result.certificate.issuer}") ` +
                `matched ${result.candidateCount} candidate issuer(s) by name but none of their public keys verified the signature`
            );
        case "too-long":
            return (
                `certificate path exceeds the maximum of ${MAX_PATH_INTERMEDIATES} intermediates: ` +
                `${at} (issuer DN "${result.certificate.issuer}") would add one more`
            );
        default:
            return assertNever(result.reason);
    }
}

/**
 * Validity window for every certificate the path VERIFIES: the leaf and each
 * intermediate (RFC 5280 §6.1.2 (a)/(b) + §6.1.3). The trust anchor is
 * deliberately NOT part of the built path: an anchor is trusted a priori and
 * is not part of the certified path per RFC 5280 §6.1, so its own expiry is
 * never checked (old pinned roots outlive their notAfter all the time).
 */
export function checkPathValidityWindow(path: readonly ParsedCertificate[], now: number): void {
    for (const [index, cert] of path.entries()) {
        const window = `(valid ${new Date(cert.notBefore * 1000).toISOString()}..${new Date(cert.notAfter * 1000).toISOString()}, now ${new Date(now * 1000).toISOString()})`;
        if (now < cert.notBefore) {
            throw new TlsCertificateError(
                "not-yet-valid",
                `certificate at index ${index} (issuer DN "${cert.issuer}") is not yet valid ${window}`,
            );
        }
        if (now > cert.notAfter) {
            throw new TlsCertificateError(
                "expired",
                `certificate at index ${index} (issuer DN "${cert.issuer}") expired ${window}`,
            );
        }
    }
}

/**
 * Issuer-authorization constraints for every intermediate on the built path
 * (RFC 5280 §6.1.3 (k)/(l) + §4.2.1.3): an intermediate must carry
 * basicConstraints cA=TRUE, and when it carries a keyUsage extension, that
 * extension must assert keyCertSign. Absence of the keyUsage EXTENSION is
 * tolerated (RFC 5280 makes it optional); absence of the cA flag is not. The
 * anchor is exempt from both: it is trusted a priori and not part of the path
 * (a legacy root without basicConstraints or without keyCertSign must still
 * verify paths under it).
 */
export function checkPathCaConstraints(path: readonly ParsedCertificate[]): void {
    for (const [index, cert] of path.entries()) {
        if (index === 0) {
            // The leaf is the end-entity — it need not be a CA.
            continue;
        }
        if (!cert.isCa) {
            throw new TlsCertificateError(
                "not-a-ca",
                `intermediate certificate at index ${index} (issuer DN "${cert.issuer}") is missing basicConstraints cA`,
            );
        }
        if (cert.keyUsagePresent && !cert.keyUsageKeyCertSign) {
            throw new TlsCertificateError(
                "missing-key-cert-sign",
                `intermediate certificate at index ${index} (issuer DN "${cert.issuer}") carries a keyUsage extension without the keyCertSign bit`,
            );
        }
    }
}

/**
 * pathLenConstraint along the built path (RFC 5280 §4.2.1.9): a certificate's
 * constraint bounds the number of NON-self-issued intermediates that may
 * FOLLOW it ("below" it, towards the leaf). Every issuer on the path is
 * checked — each intermediate, and the anchor as issuer of the top
 * intermediate (RFC 5280 §6.1.1 (h) seeds max_path_length from the anchor's
 * constraint; the anchor's own status is a priori trusted, but its constraint
 * is a delegation LIMIT on the certificates below it). RFC 5280 counts
 * non-self-issued certificates only; our `selfSigned` flag (subject DN bytes
 * equal issuer DN bytes) is exactly the subject==issuer test.
 */
export function checkPathLengthConstraints(path: readonly ParsedCertificate[], anchor: TrustAnchor): void {
    // Non-self-issued intermediates BELOW the issuer currently being checked.
    let nonSelfIssuedBelow = 0;
    let index = 0;
    for (const issuer of path) {
        if (index >= 1) {
            if (issuer.pathLenConstraint !== null && nonSelfIssuedBelow > issuer.pathLenConstraint) {
                throw new TlsCertificateError(
                    "path-too-long",
                    `pathLenConstraint violated at certificate index ${index} (issuer DN "${issuer.issuer}"): ` +
                        `${nonSelfIssuedBelow} non-self-issued intermediate(s) below it exceed the limit of ${issuer.pathLenConstraint}`,
                );
            }
            // This certificate sits BELOW the next issuer up the path — count it.
            if (!issuer.selfSigned) {
                nonSelfIssuedBelow++;
            }
        }
        index++;
    }
    if (anchor.pathLenConstraint !== null && nonSelfIssuedBelow > anchor.pathLenConstraint) {
        throw new TlsCertificateError(
            "path-too-long",
            `pathLenConstraint violated at the trust anchor (issuer DN "${anchor.issuer}"): ` +
                `${nonSelfIssuedBelow} non-self-issued intermediate(s) below it exceed the limit of ${anchor.pathLenConstraint}`,
        );
    }
}
