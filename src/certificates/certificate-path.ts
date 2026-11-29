/**
 * Pure RFC 5280 §6.1 certification-path building and path checks (no I/O).
 *
 * `buildCertificatePath` runs a depth-first search with backtracking from the
 * leaf. At every step the candidates for the current certificate's issuer are
 * tried in order: first the certificate ITSELF as a pinned anchor (identity
 * match, see below), then the trust anchors as issuers, then the remaining
 * server-sent certificates in wire order. A candidate matches when its
 * subject DN equals the current certificate's issuer DN byte-for-byte AND its
 * public key verifies the current certificate's signature; each such
 * verification performed during building IS the chain verification (RFC 5280
 * §6.1.3 (a)), so no pair is ever verified twice.
 *
 * PINNED ANCHORS — matched by identity, never verified: a certificate that is
 * itself an anchor (self-signed, subject DN bytes AND subjectPublicKeyInfo
 * bytes equal to the anchor's) ends the path immediately WITHOUT any
 * signature verification, because there is no issuer edge left to verify —
 * trust rests on the anchor identity, not on the certificate's own signature
 * (old pinned leaves/roots are commonly self-signed with SHA-1 or another
 * rejected algorithm). A NON-self-signed certificate whose ISSUER is an
 * anchor is a real edge and stays signature-verified. A self-signed
 * certificate that merely SHARES the anchor's subject DN but not its SPKI is
 * a name collision: it is not the anchor and has no (real) issuer, so it
 * fails with no-issuer.
 *
 * BACKTRACKING: reaching an anchor completes a candidate path; the path
 * checks below then decide whether it is valid. The FIRST FULLY VALID path
 * (anchored and passing every check) is the result; a candidate whose
 * completed path fails a check is abandoned and the NEXT candidate is tried,
 * so the outcome never depends on the order the server happened to choose
 * (e.g. a cross-signed intermediate sent in a constrained and an unconstrained
 * variant). Termination is unconditional: a certificate is never used twice
 * on one path, and at most {@link MAX_PATH_INTERMEDIATES} intermediates are
 * accepted, so the search visits at most (candidates × path length) states.
 *
 * FAILURE REPORTING: only when every candidate is exhausted is the path
 * reported unanchored, with the failure observed at the DEEPEST search depth —
 * the attempt that got closest to acceptance, where a completed-but-invalid
 * path (anchor edge already added) outranks a dead end at the same prefix —
 * ties resolved by the FIRST attempt recorded at that depth. The message
 * always names the offending certificate.
 *
 * The signature-algorithm policy is deliberately NOT re-checked here — it
 * lives in `validateCertificateChain`'s sweep, which runs in every mode.
 *
 * DN comparison detail: candidate filtering compares the DER byte spans of the
 * candidate's subject and the current certificate's issuer. The signature check
 * is what actually binds issuer to subject — DN equality only selects the
 * candidate set (BoringSSL matches names byte-exactly for the same reason). A
 * false-negative filter (differing encodings of the same DN) yields no-issuer,
 * never a false-accept: nothing is trusted without a verifying signature (or
 * an identity match with a pinned anchor).
 */

import type { Certificate, CryptoProvider } from "@browsercore/contracts";
import { TlsCertificateError, type CertificateFailureReason } from "../errors.js";
import { assertNever, constantTimeEqual } from "../utils.js";
import type { GeneralNames } from "./general-names.js";
import { nameMatchesExact } from "./name-match.js";
import { spkiKeyAcceptable } from "./spki.js";
import {
    nameConstraintViolation,
    type NameConstraintViolation,
    type NameConstraints,
} from "./name-constraints.js";
import {
    isCriticalExtensionHandled,
    serverAuthEkuAcceptable,
    CERTIFICATE_POLICIES_OID,
} from "./extension-policy.js";

// ONE definition rule (code-standards §22): `Certificate` is the canonical
// contract shape; everything here is the tls-internal superset needed for path
// building. Declared in this module (the dependency leaf) so certificates.ts —
// the parser that PRODUCES these values — can import them one-way without an
// import cycle; certificates.ts re-exports them unchanged.

/**
 * One entry of the ordered extension inventory of a parsed certificate
 * (RFC 5280 §4.1.2.9): the dotted extnID, the critical flag (DEFAULT FALSE per
 * §4.2), and the CONTENTS of the extnValue OCTET STRING. Produced by
 * parseExtensionsBlock; consumed by the critical-extension policy
 * (pathCriticalExtensionsError via extension-policy.ts).
 */
export interface CertificateExtension {
    /** Dotted extnID OBJECT IDENTIFIER (RFC 5280 §4.1.2.9). */
    readonly oid: string;
    /** critical BOOLEAN, DEFAULT FALSE (RFC 5280 §4.2). */
    readonly critical: boolean;
    /** CONTENTS of the extnValue OCTET STRING (the DER-encoded extension value). */
    readonly value: Uint8Array;
}

/**
 * tls-internal parsed certificate: the contract's {@link Certificate} plus the
 * fields path building needs that the contract deliberately does not carry.
 *
 * The DN byte spans are the issuer↔subject comparison key (see the module
 * comment); keyUsage presence and the keyCertSign bit, and the BasicConstraints
 * pathLenConstraint, feed the RFC 5280 §6.1.3 issuer-authorization checks; the
 * extension inventory and the parsed extendedKeyUsage feed the extension-policy
 * checks (RFC 5280 §4.2 criticals, SERVER_AUTH EKU).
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
     * BasicConstraints pathLenConstraint (RFC 5280 §4.2.1.9); null when
     * absent. A sign-violating or non-minimal INTEGER is a malformed
     * certificate and throws at parse time (see parsePathLenConstraint).
     */
    readonly pathLenConstraint: number | null;
    /**
     * The ordered extension inventory (RFC 5280 §4.1.2.9) — every extension
     * the certificate carries, in wire order, with its critical flag and raw
     * extnValue contents. The critical-extension policy iterates this list.
     */
    readonly extensions: readonly CertificateExtension[];
    /**
     * True when an extendedKeyUsage extension was present at all (RFC 5280
     * §4.2.1.12). Presence matters independently of the OID list: an EMPTY
     * EKU sequence is "present, permitting nothing" and fails the SERVER_AUTH
     * rule, while an absent extension is accepted (Chrome's kEkuNotPresent
     * warning only).
     */
    readonly extendedKeyUsagePresent: boolean;
    /** The parsed EKU OID list (dotted, in order); empty when the extension is absent or empty. */
    readonly extendedKeyUsage: readonly string[];
    /**
     * The parsed subjectAltName (RFC 5280 §4.2.1.6 GeneralNames) — null when
     * the extension is absent. The name-constraint engine checks these names
     * (BoringSSL IsPermittedCert's subject_alt_names operand); the presence
     * of the EXTENSION (not the count of names) also decides whether the
     * subject's emailAddress attributes fall under rfc822Name constraints.
     */
    readonly sanNames: GeneralNames | null;
    /**
     * The parsed nameConstraints extension (RFC 5280 §4.2.1.10) — null when
     * absent. Its value is parsed for EVERY certificate carrying the
     * extension (a malformed value is a rejected certificate, critical or
     * not — kFailedParsingNameConstraints); its CONSTRAINTS apply to the
     * certificates BELOW it on the path, never to itself.
     */
    readonly nameConstraints: NameConstraints | null;
    /**
     * The subject Name's RDNSequence VALUE bytes (outer SEQUENCE tag
     * stripped) — the DN-matching operand for directoryName constraints and
     * the self-issued test (BoringSSL's normalized_subject() operand, with
     * the per-attribute normalization done inside the matcher).
     */
    readonly subjectNameValue: Uint8Array;
    /** The issuer Name's RDNSequence VALUE bytes (tag stripped) — the self-issued test operand. */
    readonly issuerNameValue: Uint8Array;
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
 * `parseCertificateDetails`; its SPKI + subject DN identify it (identity
 * match for a pinned certificate) and its key verifies the top of the path.
 */
export type TrustAnchor = ParsedCertificate;

/**
 * Maximum intermediates between the leaf and the anchor. Chrome caps path
 * length the same way; without a limit a degenerate chain (or a hostile
 * server) could make the search walk hundreds of useless entries. The
 * cap is overridable per verification policy via
 * {@link CertificatePathPolicy.maxIntermediates}.
 */
export const MAX_PATH_INTERMEDIATES = 8;

/**
 * The slice of the certificate-verification policy the path builder consumes.
 * Omitted (the legacy default) reproduces the builder's original behaviour
 * exactly: no key-strength check, no validity tolerance, the 8-intermediate
 * cap, and all three extension-policy enforcements on.
 */
export interface CertificatePathPolicy {
    /** Maximum intermediates on a built path. Default {@link MAX_PATH_INTERMEDIATES}. */
    readonly maxIntermediates?: number;
    /** Tolerated notBefore/notAfter skew in seconds. Default 0 (strict). */
    readonly validityToleranceSeconds?: number;
    /**
     * RSA modulus floor in bits (Chromium 140's kMinRsaModulusLengthBits =
     * 1024); 0 disables the key-strength check (the legacy default).
     * Non-RSA keys are policed at Chrome's fixed values: ECDSA restricted to
     * P-256/P-384/P-521.
     */
    readonly minimumRsaKeyBits?: number;
    /** Enforce RFC 5280 nameConstraints. Default true. */
    readonly enforceNameConstraints?: boolean;
    /** Enforce the serverAuth/anyExtendedKeyUsage EKU rule. Default true. */
    readonly enforceServerAuthEku?: boolean;
    /** Reject unrecognized critical extensions. Default true. */
    readonly enforceCriticalExtensions?: boolean;
    /**
     * Verify SHA-1 certificate signatures instead of refusing them (the
     * allowSha1Signatures leniency — the sweep already skipped the
     * rejection; this flag lets the builder actually VERIFY the signature
     * with the provider's sha1 scheme). Default false.
     */
    readonly allowSha1Signatures?: boolean;
}

/**
 * Why building stopped short of a fully valid path: the two search-level
 * failures plus every path-check failure (the builder validates each
 * completed candidate path, so an expired/not-CA/path-too-long intermediate
 * surfaces through the same union). This is {@link CertificateFailureReason}
 * minus "no-anchors", which verifyChain raises before building starts.
 */
export type CertificatePathFailureReason = Exclude<CertificateFailureReason, "no-anchors">;

/**
 * The discriminated build result: `anchored` carries the ordered path from the
 * leaf to the certificate that ended it plus the anchor (for an issuer edge
 * the anchor is NOT part of the path — RFC 5280 §6.1 treats it as trusted a
 * priori; for a pinned identity match the anchor IS the path's last
 * certificate). `unanchored` names the failure of the deepest attempted path:
 * `certificate`/`certificateIndex` identify the certificate whose issuer
 * search failed (or that would exceed the limit / whose completed path failed
 * a check), and `message` is the fully rendered diagnostic.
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
        /** Diagnostic for the reported (deepest) failure; names the offender. */
        readonly message: string;
        /** Structured outcome payload of the deepest failure, if it has one. */
        readonly details?: Record<string, unknown> | undefined;
        /** The certificate the failure is attributed to. */
        readonly certificate: ParsedCertificate;
        /** Wire index of `certificate` in the server-sent list (leaf is 0). */
        readonly certificateIndex: number;
        /** DN-matching candidates tried at the failure level whose signature failed. */
        readonly candidateCount: number;
    };

/**
 * A structured path-check failure: the discriminated reason plus the fully
 * rendered diagnostic (narrowed to the path-check reasons — the cores never
 * produce "no-anchors", which verifyChain raises before building). `details`
 * carries the structured outcome payload where one exists (the name-constraint
 * check puts the discriminated BoringSSL outcome under `nameConstraint`);
 * undefined otherwise. Exported because the extension-policy path checks live
 * beside the other checks here and share the shape with their throwing
 * wrappers.
 */
export interface PathCheckFailure {
    readonly reason: CertificatePathFailureReason;
    readonly message: string;
    readonly details?: Record<string, unknown> | undefined;
}

/**
 * A failure observed while searching, kept so the DEEPEST attempt can be
 * reported when every candidate is exhausted. `depth` is the number of
 * certificates on the candidate path, plus one when the anchor edge was
 * already added — a completed-but-invalid path thereby outranks a dead end at
 * the same prefix, because it got strictly closer to acceptance.
 */
interface AttemptFailure {
    readonly reason: CertificatePathFailureReason;
    readonly message: string;
    readonly details?: Record<string, unknown> | undefined;
    readonly depth: number;
    readonly certificate: ParsedCertificate;
    readonly certificateIndex: number;
    readonly candidateCount: number;
}

/**
 * The outcome of extending one path: a fully valid anchored completion, or the
 * deepest failure observed anywhere in this search subtree.
 */
type ExtendResult =
    | { readonly outcome: "anchored"; readonly anchored: Extract<CertificatePath, { readonly kind: "anchored" }> }
    | { readonly outcome: "exhausted"; readonly deepest: AttemptFailure };

/**
 * Certificate-signature schemes for the SHA-1 algorithms the parser reports as
 * rejected (`reason: "sha1"`). They live here — not in the parser — because a
 * SHA-1 certificate signature has NO place in the default policy (Chromium's
 * DigestPolicy::kStrong rejects it); the only consumer is
 * `certificatePolicy.allowSha1Signatures`, which lets the path builder verify
 * an otherwise-rejected SHA-1 chain signature with the provider's sha1
 * scheme. A SHA-1 RSASSA-PSS encoding has NO entry here: BoringSSL's
 * ParseRsaPss treats hashAlgorithm/maskGenAlgorithm/saltLength as REQUIRED
 * (the RFC 4055 defaults "correspond to SHA-1, which we do not support with
 * RSA-PSS", pki/signature_algorithm.cc:232-236) and supports only the
 * RFC 8446 SHA-256/384/512 combinations (:263-281) — a SHA-1 PSS encoding is
 * a PARAMETER failure (reason "pss-parameters"), never a weak-SHA-1 verdict,
 * so the sweep never relaxes it.
 */
const SHA1_CERTIFICATE_SCHEME_BY_OID: ReadonlyMap<string, "rsa_pkcs1_sha1" | "ecdsa_sha1"> = new Map([
    ["1.2.840.113549.1.1.5", "rsa_pkcs1_sha1"], // sha1WithRSAEncryption (RFC 3279 §2.2.3)
    ["1.2.840.10045.4.1", "ecdsa_sha1"], // ecdsa-with-SHA1 (RFC 3279 §2.2.3)
]);

/**
 * Verify `subject`'s signature with the candidate issuer's SPKI. Returns false
 * for a `rejected` signature algorithm — there is no TLS scheme to verify
 * with; that policy failure belongs to validateCertificateChain's sweep, and
 * treating it as "cannot verify" keeps this builder total (never throwing).
 * With `allowSha1Signatures`, a rejected-with-SHA-1 algorithm whose OID maps
 * to a sha1 scheme is verified with that scheme instead (the sweep already
 * skipped its rejection); a provider that does not implement the sha1 scheme
 * yields false, not a throw.
 */
function signatureVerifies(
    subject: ParsedCertificate,
    issuerSpki: Uint8Array,
    provider: CryptoProvider,
    allowSha1Signatures: boolean = false,
): boolean {
    const algorithm = subject.signatureAlgorithm;
    if (algorithm.kind !== "supported") {
        if (!allowSha1Signatures || algorithm.reason !== "sha1") {
            return false;
        }
        const sha1Scheme = SHA1_CERTIFICATE_SCHEME_BY_OID.get(algorithm.oid);
        if (sha1Scheme === undefined) {
            return false;
        }
        try {
            return provider.verifySignature(sha1Scheme, issuerSpki, subject.signatureValue, subject.tbsBytes);
        } catch {
            // The provider does not implement the sha1 certificate scheme —
            // the chain simply cannot be verified by this backend.
            return false;
        }
    }
    return provider.verifySignature(algorithm.scheme, issuerSpki, subject.signatureValue, subject.tbsBytes);
}

/**
 * The pinned-anchor identity match: `cert` is itself a trust anchor when it is
 * self-signed AND some anchor has byte-equal subject DN AND byte-equal SPKI.
 * Only identity pins — a same-DN different-key anchor is a collision, not a
 * match. Exported because verifyChain's self-signed/untrusted-root policy
 * classification uses the same rule.
 */
export function findPinnedAnchor(cert: ParsedCertificate, trustAnchors: readonly TrustAnchor[]): TrustAnchor | undefined {
    if (!cert.selfSigned) {
        return undefined;
    }
    return trustAnchors.find(
        (anchor) =>
            constantTimeEqual(anchor.subjectDn, cert.subjectDn) &&
            constantTimeEqual(anchor.subjectPublicKeyInfo, cert.subjectPublicKeyInfo),
    );
}

/**
 * Run the path checks on a completed candidate path (RFC 5280 §6.1.2–§6.1.4,
 * in verifyChain's documented order) WITHOUT throwing; the first failure is
 * returned so the search can record it and backtrack. `anchor` is the trust
 * anchor that completed this path — exempt from all the checks (trusted a
 * priori), including when a pinned anchor sits at the top of the path. The
 * extension-policy checks run AFTER the EKU check to mirror Chrome's
 * per-certificate processing order (EKU in BasicCertificateProcessing, the
 * critical-extension sweep in PrepareForNextCertificate / WrapUp — both after
 * VerifyExtendedKeyUsage).
 *
 * `policy` switches on the verification-policy extras (the key-strength
 * floor, the validity tolerance and the per-check enforcement toggles); the
 * omitted policy is the legacy behaviour — strict validity, no key-strength
 * check, every toggle on, the 8-intermediate cap.
 */
function validateBuiltPath(
    path: readonly ParsedCertificate[],
    anchor: TrustAnchor,
    now: number,
    policy?: CertificatePathPolicy,
): PathCheckFailure | undefined {
    return (
        pathValidityWindowError(path, now, policy?.validityToleranceSeconds) ??
        pathKeyStrengthError(path, anchor, policy?.minimumRsaKeyBits ?? 0) ??
        pathCaConstraintsError(path) ??
        pathLengthConstraintsError(path, anchor) ??
        (policy?.enforceNameConstraints === false ? undefined : pathNameConstraintsError(path, anchor)) ??
        (policy?.enforceServerAuthEku === false ? undefined : pathServerAuthEkuError(path, anchor)) ??
        (policy?.enforceCriticalExtensions === false ? undefined : pathCriticalExtensionsError(path, anchor))
    );
}

/**
 * Build the certification path from the leaf to a trust anchor.
 *
 * Depth-first search with backtracking: candidates are tried anchors-first,
 * then server certificates in wire order; the first FULLY VALID path (reaching
 * an anchor and passing every check) wins; exhausted candidates yield an
 * unanchored result carrying the deepest failure (see the module comment).
 * Unanchored results never throw — the caller decides how to surface them.
 *
 * `policy` (see {@link CertificatePathPolicy}) switches on the
 * verification-policy extras; omitted = the legacy behaviour.
 */
export function buildCertificatePath(
    chain: CertificateChain,
    trustAnchors: readonly TrustAnchor[],
    provider: CryptoProvider,
    now: number,
    policy?: CertificatePathPolicy,
): CertificatePath {
    const maxIntermediates = policy?.maxIntermediates ?? MAX_PATH_INTERMEDIATES;
    /**
     * Extend `path` (whose LAST element is `current` — the invariant the
     * failure records rely on) toward an anchor using `candidates`, never
     * reusing a certificate on one path. Returns the first fully valid
     * completion, or the deepest failure observed in this subtree.
     */
    const extend = (
        current: ParsedCertificate,
        path: readonly ParsedCertificate[],
        candidates: readonly ParsedCertificate[],
    ): ExtendResult => {
        // Each extend() invocation tracks its OWN deepest failure; the parent
        // merges the child's result, so a strictly deeper failure wins and —
        // on equal depth — the attempt that came first in search order.
        let deepestHere: AttemptFailure | undefined;
        const note = (failure: AttemptFailure): AttemptFailure => {
            deepestHere = deepestHere === undefined || failure.depth > deepestHere.depth ? failure : deepestHere;
            return deepestHere;
        };

        // 0. Pinned identity: current IS an anchor — no edge to verify, its
        //    own signature algorithm is irrelevant. The completed path must
        //    still pass the checks; on failure this route is abandoned like
        //    any other (backtracking) and the search continues.
        const pinned = findPinnedAnchor(current, trustAnchors);
        if (pinned !== undefined) {
            const invalid = validateBuiltPath(path, pinned, now, policy);
            if (invalid === undefined) {
                return { outcome: "anchored", anchored: { kind: "anchored", path, anchor: pinned } };
            }
            note({
                reason: invalid.reason,
                message: invalid.message,
                details: invalid.details,
                depth: path.length + 1,
                certificate: current,
                certificateIndex: path.length - 1,
                candidateCount: 0,
            });
        }

        // 1. The trust anchors as ISSUER of current: a real edge, signature
        //    verified. Every DN-matching anchor is tried until one yields a
        //    fully valid path.
        let anchorDnMatches = 0;
        let anchorSigFailed = 0;
        for (const anchor of trustAnchors) {
            if (!constantTimeEqual(anchor.subjectDn, current.issuerDn)) {
                continue;
            }
            anchorDnMatches++;
            if (!signatureVerifies(current, anchor.subjectPublicKeyInfo, provider, policy?.allowSha1Signatures ?? false)) {
                anchorSigFailed++;
                continue;
            }
            const invalid = validateBuiltPath(path, anchor, now, policy);
            if (invalid === undefined) {
                return { outcome: "anchored", anchored: { kind: "anchored", path, anchor } };
            }
            note({
                reason: invalid.reason,
                message: invalid.message,
                details: invalid.details,
                depth: path.length + 1,
                certificate: current,
                certificateIndex: path.length - 1,
                candidateCount: 0,
            });
        }

        // 2. Server-sent certificates as issuer, in wire order, each used at
        //    most once on a path (a cycle cannot re-consume its own entries).
        let intermediateDnMatches = 0;
        let intermediateSigFailed = 0;
        let candidateIndex = 0;
        for (const candidate of candidates) {
            if (constantTimeEqual(candidate.subjectDn, current.issuerDn)) {
                if (!signatureVerifies(current, candidate.subjectPublicKeyInfo, provider, policy?.allowSha1Signatures ?? false)) {
                    intermediateDnMatches++;
                    intermediateSigFailed++;
                } else if (path.length > maxIntermediates) {
                    // The verified issuer would become intermediate number
                    // path.length — exceeding the cap abandons this route
                    // (recorded, then the next candidate is tried).
                    note({
                        reason: "path-too-long",
                        message:
                            `certificate path exceeds the maximum of ${maxIntermediates} intermediates: ` +
                            `certificate at index ${path.length} (issuer DN "${candidate.issuer}") would add one more`,
                        depth: path.length + 1,
                        certificate: candidate,
                        certificateIndex: path.length,
                        candidateCount: 0,
                    });
                } else {
                    const remaining = [...candidates.slice(0, candidateIndex), ...candidates.slice(candidateIndex + 1)];
                    const child = extend(candidate, [...path, candidate], remaining);
                    if (child.outcome === "anchored") {
                        return child;
                    }
                    // The route through this candidate dead-ended — its
                    // deepest failure is merged below; try the next candidate.
                    note(child.deepest);
                }
            }
            candidateIndex++;
        }

        // 3. Dead end at this level: record the step failure so it can be
        //    reported if no deeper attempt exists. For a SELF-SIGNED current,
        //    a DN match on a different key is a name collision, not a failed
        //    verification of a real edge — the only legitimate issuer of a
        //    self-signed certificate is itself, and it is not the anchor —
        //    so that shape reports no-issuer, not bad-signature.
        const dnMatched = anchorDnMatches + intermediateDnMatches > 0;
        const reason: "no-issuer" | "bad-signature" =
            dnMatched && !current.selfSigned ? "bad-signature" : "no-issuer";
        const candidateCount = anchorSigFailed + intermediateSigFailed;
        const message =
            reason === "bad-signature"
                ? `signature verification failed: certificate at index ${path.length - 1} (issuer DN "${current.issuer}") ` +
                    `matched ${candidateCount} candidate issuer(s) by name but none of their public keys verified the signature`
                : `no issuer found for certificate at index ${path.length - 1} (issuer DN "${current.issuer}"): ` +
                    `no trust anchor and no remaining server-sent certificate has this subject and verified the signature`;
        // The returned value is this subtree's deepest failure — the note
        // above guarantees it is at least the step failure just recorded.
        const deepest = note({
            reason,
            message,
            depth: path.length,
            certificate: current,
            certificateIndex: path.length - 1,
            candidateCount,
        });
        return { outcome: "exhausted", deepest };
    };

    const result = extend(chain.leaf, [chain.leaf], chain.intermediates);
    if (result.outcome === "anchored") {
        return result.anchored;
    }
    // Every candidate exhausted: report the deepest failure of the search
    // (see the module comment).
    const failure = result.deepest;
    return {
        kind: "unanchored",
        reason: failure.reason,
        message: failure.message,
        details: failure.details,
        certificate: failure.certificate,
        certificateIndex: failure.certificateIndex,
        candidateCount: failure.candidateCount,
    };
}

/**
 * Validity window for EVERY certificate on the built path (RFC 5280 §6.1.2
 * (a)/(b) + §6.1.3) — including a pinned leaf: the path's certificates come
 * from the wire, and the wire target's validity is checked unconditionally
 * (BoringSSL's verify_certificate_chain does the same for a directly trusted
 * leaf). The trust anchor itself is never part of the built path when it acts
 * as the ISSUER of the top certificate, so its own expiry is never checked
 * (old roots outlive their notAfter all the time); there is deliberately no
 * object-identity shortcut here — whether the pinned match reuses the same
 * parsed object or a second parse of the same DER, the outcome is identical.
 *
 * `toleranceSeconds` (Chrome is strict, so the default is 0) widens the
 * window symmetrically: a certificate is expired only after
 * `notAfter + toleranceSeconds` and not-yet-valid only before
 * `notBefore - toleranceSeconds`.
 */
export function pathValidityWindowError(
    path: readonly ParsedCertificate[],
    now: number,
    toleranceSeconds: number = 0,
): PathCheckFailure | undefined {
    for (const [index, cert] of path.entries()) {
        const window = `(valid ${new Date(cert.notBefore * 1000).toISOString()}..${new Date(cert.notAfter * 1000).toISOString()}, now ${new Date(now * 1000).toISOString()})`;
        if (now < cert.notBefore - toleranceSeconds) {
            return {
                reason: "not-yet-valid",
                message: `certificate at index ${index} (issuer DN "${cert.issuer}") is not yet valid ${window}`,
            };
        }
        if (now > cert.notAfter + toleranceSeconds) {
            return {
                reason: "expired",
                message: `certificate at index ${index} (issuer DN "${cert.issuer}") expired ${window}`,
            };
        }
    }
    return undefined;
}

/** Throwing wrapper around {@link pathValidityWindowError} (see it for the WHY). */
export function checkPathValidityWindow(path: readonly ParsedCertificate[], now: number): void {
    const failure = pathValidityWindowError(path, now);
    if (failure !== undefined) {
        throw new TlsCertificateError(failure.reason, failure.message);
    }
}

/**
 * Public-key strength for every certificate on the built path AND the anchor
 * (Chromium 140: `SimplePathBuilderDelegate::IsPublicKeyAcceptable` runs for
 * each certificate the path builder admits — kRsaModulusTooSmall against
 * kMinRsaModulusLengthBits = 1024 at net/cert/cert_verify_proc_builtin.cc:87,
 * and ECDSA restricted to P-256/P-384/P-521 by IsAcceptableCurveForEcdsa).
 * `minimumRsaKeyBits` is the RSA floor; 0 disables the check entirely (the
 * legacy path keeps its original behaviour, which has no key-size check).
 * The trust anchor is checked like any other certificate — a key too weak to
 * be acceptable does not become acceptable by living in the caller's store.
 */
/** Diagnostic naming one path certificate (index + issuer DN), shared by the path checks. */
function describePathCertificate(index: number, cert: ParsedCertificate): string {
    return `certificate at index ${index} (issuer DN "${cert.issuer}")`;
}

export function pathKeyStrengthError(
    path: readonly ParsedCertificate[],
    anchor: TrustAnchor,
    minimumRsaKeyBits: number,
): PathCheckFailure | undefined {
    if (minimumRsaKeyBits <= 0) {
        return undefined;
    }
    for (const [index, cert] of path.entries()) {
        if (!spkiKeyAcceptable(cert.subjectPublicKeyInfo, minimumRsaKeyBits)) {
            return {
                reason: "weak-key",
                message:
                    `${describePathCertificate(index, cert)} has a public key below the policy's strength floor ` +
                    `(RSA modulus must be >= ${minimumRsaKeyBits} bits; ECDSA restricted to P-256/P-384/P-521)`,
            };
        }
    }
    if (!spkiKeyAcceptable(anchor.subjectPublicKeyInfo, minimumRsaKeyBits)) {
        return {
            reason: "weak-key",
            message:
                `the trust anchor (issuer DN "${anchor.issuer}") has a public key below the policy's ` +
                `strength floor (RSA modulus must be >= ${minimumRsaKeyBits} bits; ECDSA restricted to P-256/P-384/P-521)`,
        };
    }
    return undefined;
}

/**
 * Issuer-authorization constraints for every intermediate on the built path
 * (RFC 5280 §6.1.3 (k)/(l) + §4.2.1.3): an intermediate must carry
 * basicConstraints cA=TRUE, and when it carries a keyUsage extension, that
 * extension must assert keyCertSign. Absence of the keyUsage EXTENSION is
 * tolerated (RFC 5280 makes it optional); absence of the cA flag is not. The
 * anchor is exempt because it is trusted a priori AND never part of the built
 * path when it acts as the issuer of the top certificate (a legacy root
 * without basicConstraints or keyCertSign must still verify paths under it);
 * a WIRE certificate that merely matches an anchor by DN+SPKI is checked like
 * any other intermediate.
 */
export function pathCaConstraintsError(
    path: readonly ParsedCertificate[],
): PathCheckFailure | undefined {
    for (const [index, cert] of path.entries()) {
        if (index === 0) {
            // The leaf is the end-entity — it need not be a CA.
            continue;
        }
        if (!cert.isCa) {
            return {
                reason: "not-a-ca",
                message: `intermediate certificate at index ${index} (issuer DN "${cert.issuer}") is missing basicConstraints cA`,
            };
        }
        if (cert.keyUsagePresent && !cert.keyUsageKeyCertSign) {
            return {
                reason: "missing-key-cert-sign",
                message: `intermediate certificate at index ${index} (issuer DN "${cert.issuer}") carries a keyUsage extension without the keyCertSign bit`,
            };
        }
    }
    return undefined;
}

/** Throwing wrapper around {@link pathCaConstraintsError} (see it for the WHY). */
export function checkPathCaConstraints(path: readonly ParsedCertificate[]): void {
    const failure = pathCaConstraintsError(path);
    if (failure !== undefined) {
        throw new TlsCertificateError(failure.reason, failure.message);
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
 * equal issuer DN bytes) is exactly the subject==issuer test. The counting
 * loop skips `anchor` by POSITION (the certificate in anchor position is the
 * issuer, never one of the intermediates it constrains) — a WIRE certificate
 * that merely matches the anchor by DN+SPKI is counted like any other
 * intermediate, so the outcome does not depend on whether the pinned match
 * reused the same parsed object.
 */
export function pathLengthConstraintsError(
    path: readonly ParsedCertificate[],
    anchor: TrustAnchor,
): PathCheckFailure | undefined {
    // Non-self-issued intermediates BELOW the issuer currently being checked.
    let nonSelfIssuedBelow = 0;
    let index = 0;
    for (const issuer of path) {
        if (index >= 1 && issuer !== anchor) {
            if (issuer.pathLenConstraint !== null && nonSelfIssuedBelow > issuer.pathLenConstraint) {
                return {
                    reason: "path-too-long",
                    message:
                        `pathLenConstraint violated at certificate index ${index} (issuer DN "${issuer.issuer}"): ` +
                        `${nonSelfIssuedBelow} non-self-issued intermediate(s) below it exceed the limit of ${issuer.pathLenConstraint}`,
                };
            }
            // This certificate sits BELOW the next issuer up the path — count it.
            if (!issuer.selfSigned) {
                nonSelfIssuedBelow++;
            }
        }
        index++;
    }
    if (anchor.pathLenConstraint !== null && nonSelfIssuedBelow > anchor.pathLenConstraint) {
        return {
            reason: "path-too-long",
            message:
                `pathLenConstraint violated at the trust anchor (issuer DN "${anchor.issuer}"): ` +
                `${nonSelfIssuedBelow} non-self-issued intermediate(s) below it exceed the limit of ${anchor.pathLenConstraint}`,
        };
    }
    return undefined;
}

/** Throwing wrapper around {@link pathLengthConstraintsError} (see it for the WHY). */
export function checkPathLengthConstraints(path: readonly ParsedCertificate[], anchor: TrustAnchor): void {
    const failure = pathLengthConstraintsError(path, anchor);
    if (failure !== undefined) {
        throw new TlsCertificateError(failure.reason, failure.message);
    }
}

/**
 * Render a BoringSSL name-constraint outcome into the diagnostic that names
 * the constrained certificate, the constraint holder and the offending name,
 * with the excluded / not-permitted distinction carried verbatim (BoringSSL
 * reports both through kNotPermittedByNameConstraints / kTooManyName
 * ConstraintChecks; the sub-kind is this verifier's added detail).
 */
function nameConstraintViolationMessage(
    subjectIndex: number,
    subject: ParsedCertificate,
    holderDescription: string,
    violation: NameConstraintViolation,
): string {
    const subjectName = `certificate at index ${subjectIndex} (issuer DN "${subject.issuer}")`;
    switch (violation.kind) {
        case "excluded":
            return (
                `${subjectName} violates the name constraints of ${holderDescription}: ` +
                `${violation.form} "${violation.name}" matches an excludedSubtrees entry`
            );
        case "not-permitted":
            return (
                `${subjectName} violates the name constraints of ${holderDescription}: ` +
                `${violation.form} "${violation.name}" matches no permittedSubtrees entry`
            );
        case "unsupported-name-form":
            return (
                `${subjectName} violates the name constraints of ${holderDescription}: ` +
                `its subjectAltName carries a ${violation.form} constrained by a CRITICAL nameConstraints extension — ` +
                "RFC 5280 §4.2.1.10 requires processing the constraint or rejecting the certificate"
            );
        case "subject-email-unreadable":
            return (
                `${subjectName} violates the name constraints of ${holderDescription}: ` +
                "its subject (no subjectAltName present) carries an emailAddress attribute that cannot be parsed under an rfc822Name constraint"
            );
        case "too-many-checks":
            return (
                `${subjectName} violates the name constraints of ${holderDescription}: ` +
                "the name × constraint combinations exceed the 2^20 DoS limit (kTooManyNameConstraintChecks)"
            );
        default:
            // The union is exhausted; assertNever keeps it that way at
            // compile time (code-standards §15).
            return assertNever(violation);
    }
}

/**
 * nameConstraints enforcement along the built path (RFC 5280 §4.2.1.10,
 * BoringSSL `NameConstraints::IsPermittedCert` driven from
 * verify_certificate_chain.cc): the constraints of every certificate ABOVE a
 * path certificate apply to it — the trust anchor's included, because this
 * verifier's anchors are caller-supplied, exactly Chrome's
 * `additional_trust_anchors_with_constraints` which Chromium's
 * net/cert/cert_verify_proc_builtin.cc arms with
 * `WithEnforceAnchorConstraints` —
 * and NEVER the constraints of the certificate itself (BoringSSL accumulates
 * `name_constraints_list_` in PrepareForNextCertificate and checks the NEXT
 * certificates against it; the root's own name is never checked — "Don't do
 * any other checks for root certificates"). A SELF-ISSUED non-target
 * certificate skips the check ("If certificate i is self-issued and it is
 * not the final certificate in the path, skip this step for certificate i" —
 * verify_certificate_chain.cc:1176-1178; self-issued = normalized subject
 * equals normalized issuer, IsSelfIssued at :132-134).
 *
 * Checking order mirrors BoringSSL's list: the anchor's constraints first
 * (ApplyTrustAnchorConstraints pushes them at the root step), then the
 * intermediates top-down. Runs ONLY from the anchor-supplied path builder —
 * hostname-only mode never sees it.
 */
export function pathNameConstraintsError(
    path: readonly ParsedCertificate[],
    anchor: TrustAnchor,
): PathCheckFailure | undefined {
    for (const [subjectIndex, subject] of path.entries()) {
        // The anchor certificate is exempt from being CHECKED (trusted a
        // priori; BoringSSL's verification loop `continue`s past the root) —
        // including when it sits ON the path as a pinned identity match.
        if (isAnchorOnPath(subject, anchor)) {
            continue;
        }
        const subjectIsTarget = subjectIndex === 0;
        // IsSelfIssued (verify_certificate_chain.cc:132-134): normalized
        // subject == normalized issuer. The exact-match name comparator is
        // that test (see name-match.ts for the equivalence argument).
        const selfIssued = nameMatchesExact(subject.subjectNameValue, subject.issuerNameValue);
        // Constraint holders ABOVE the subject, in BoringSSL's list order:
        // the anchor (when it is not itself the pinned top-of-path entry —
        // that entry is covered by the path sweep below), then the path
        // certificates from the top down to the one just above the subject.
        const anchorIsOnPath = path.some((cert) => isAnchorOnPath(cert, anchor));
        const holders: readonly { readonly description: string; readonly constraints: NameConstraints }[] = [
            ...(anchorIsOnPath || anchor.nameConstraints === null
                ? []
                : [{ description: `the trust anchor (issuer DN "${anchor.issuer}")`, constraints: anchor.nameConstraints }]),
            ...path
                .slice(subjectIndex + 1)
                .toReversed()
                .filter((holder) => holder.nameConstraints !== null)
                .map((holder) => ({
                    description: `certificate at index ${path.indexOf(holder)} (issuer DN "${holder.issuer}")`,
                    constraints: holder.nameConstraints as NameConstraints,
                })),
        ];
        for (const holder of holders) {
            const violation = nameConstraintViolation(
                holder.constraints,
                subject.sanNames,
                subject.subjectNameValue,
                subjectIsTarget,
                selfIssued,
            );
            if (violation !== undefined) {
                return {
                    reason: "name-constraint-violation",
                    message: nameConstraintViolationMessage(subjectIndex, subject, holder.description, violation),
                    // The discriminated BoringSSL outcome rides in the thrown
                    // error's `details.nameConstraint` (see
                    // TlsCertificateError) — the caller-matchable form of the
                    // message text.
                    details: { nameConstraint: violation },
                };
            }
        }
    }
    return undefined;
}

/** Throwing wrapper around {@link pathNameConstraintsError} (see it for the WHY). */
export function checkPathNameConstraints(path: readonly ParsedCertificate[], anchor: TrustAnchor): void {
    const failure = pathNameConstraintsError(path, anchor);
    if (failure !== undefined) {
        throw new TlsCertificateError(failure.reason, failure.message, failure.details === undefined ? undefined : { details: failure.details });
    }
}

/**
 * Whether `cert` IS the trust anchor on a completed path — the pinned identity
 * match (self-signed, subject DN bytes AND SPKI bytes equal to the anchor's),
 * exactly {@link findPinnedAnchor}'s rule. Only the anchor can sit ON a built
 * path this way: when an anchor acts as the ISSUER of the top certificate it
 * is never part of `path`, and any intermediate that matched an anchor by
 * identity would have ended the path at that point. BoringSSL exempts the
 * root the same way: ProcessRootCertificate runs and then `continue`s —
 * "Don't do any other checks for root certificates" — so the trust anchor is
 * never EKU- or critical-extension-checked (unless anchor-constraint
 * enforcement is switched on, which Chrome does not do for root-store
 * anchors).
 */
function isAnchorOnPath(cert: ParsedCertificate, anchor: TrustAnchor): boolean {
    return (
        cert.selfSigned &&
        constantTimeEqual(anchor.subjectDn, cert.subjectDn) &&
        constantTimeEqual(anchor.subjectPublicKeyInfo, cert.subjectPublicKeyInfo)
    );
}

/**
 * extendedKeyUsage as Chrome 140 enforces it (RFC 5280 §4.2.1.12, BoringSSL
 * `VerifyExtendedKeyUsage` with KeyPurpose::SERVER_AUTH — the value
 * cert_verify_proc_builtin.cc passes for every TLS-server verification): every
 * certificate on the built path that carries an EKU extension must include
 * id-kp-serverAuth (1.3.6.1.5.5.7.3.1) or anyExtendedKeyUsage (2.5.29.37.0);
 * the deciding SERVER_AUTH error is `kEkuLacksServerAuth`, raised by "if
 * (cert.has_extended_key_usage() && !has_server_auth_eku && !has_any_eku)" for
 * the target and for EVERY issuer alike ("Legacy compatible" branch). A
 * MISSING extension is accepted (leaf: only the kEkuNotPresent warning;
 * intermediates: "At this time … some intermediates are lacking EKU in the
 * world at large from common CA's, so we allow the noEKU case to permit
 * everything."), and an EMPTY EKU sequence is present-but-permitting-nothing,
 * so it fails. Code-signing/time-stamping/OCSP-signing EKUs alongside
 * serverAuth are only warnings in this mode (`add_error_if_strict` → warning).
 * The anchor is exempt (see {@link isAnchorOnPath}).
 */
export function pathServerAuthEkuError(
    path: readonly ParsedCertificate[],
    anchor: TrustAnchor,
): PathCheckFailure | undefined {
    for (const [index, cert] of path.entries()) {
        if (isAnchorOnPath(cert, anchor)) {
            continue;
        }
        if (!cert.extendedKeyUsagePresent) {
            continue;
        }
        if (serverAuthEkuAcceptable(cert.extendedKeyUsage)) {
            continue;
        }
        return {
            reason: "missing-server-auth-eku",
            message:
                `certificate at index ${index} (issuer DN "${cert.issuer}") carries an extendedKeyUsage ` +
                `extension without id-kp-serverAuth (1.3.6.1.5.5.7.3.1) or anyExtendedKeyUsage (2.5.29.37.0): ` +
                `not usable for TLS server authentication`,
        };
    }
    return undefined;
}

/** Throwing wrapper around {@link pathServerAuthEkuError} (see it for the WHY). */
export function checkPathServerAuthEku(path: readonly ParsedCertificate[], anchor: TrustAnchor): void {
    const failure = pathServerAuthEkuError(path, anchor);
    if (failure !== undefined) {
        throw new TlsCertificateError(failure.reason, failure.message);
    }
}

/**
 * Unrecognized critical extensions on the built path (RFC 5280 §4.2: "A
 * certificate-using system MUST reject the certificate if it encounters a
 * critical extension it does not recognize or a critical extension that
 * contains information that it cannot process."), applied exactly like
 * Chrome's built-in verifier: BoringSSL's `VerifyNoUnconsumedCriticalExtensions`
 * runs for the target certificate (WrapUp) and for every intermediate
 * (PrepareForNextCertificate), but NOT for the trust anchor ("Don't do any
 * other checks for root certificates" in the verification loop; the anchor is
 * only checked when trust-anchor CONSTRAINT enforcement is enabled, which
 * Chrome does not do by default) — hence the {@link isAnchorOnPath} exemption.
 * The recognized set is decided by extension-policy.ts
 * ({@link isCriticalExtensionHandled}); nameConstraints (2.5.29.30) is in the
 * recognized set because its constraints are now PROCESSED (see
 * {@link pathNameConstraintsError}) — BoringSSL's IsHandledCriticalExtension
 * accepts it for the same reason.
 */
export function pathCriticalExtensionsError(
    path: readonly ParsedCertificate[],
    anchor: TrustAnchor,
): PathCheckFailure | undefined {
    for (const [index, cert] of path.entries()) {
        if (isAnchorOnPath(cert, anchor)) {
            continue;
        }
        for (const ext of cert.extensions) {
            if (!ext.critical) {
                continue;
            }
            if (isCriticalExtensionHandled(ext.oid, ext.value, cert.extendedKeyUsagePresent)) {
                continue;
            }
            const note =
                ext.oid === CERTIFICATE_POLICIES_OID
                    ? " (critical certificatePolicies must parse with only CPS or userNotice qualifiers — BoringSSL IsHandledCriticalExtension)"
                    : "";
            return {
                reason: "unsupported-critical-extension",
                message:
                    `certificate at index ${index} (issuer DN "${cert.issuer}") carries an unrecognized ` +
                    `critical extension (OID ${ext.oid}): RFC 5280 §4.2 requires rejecting critical ` +
                    `extensions that cannot be processed${note}`,
            };
        }
    }
    return undefined;
}

/** Throwing wrapper around {@link pathCriticalExtensionsError} (see it for the WHY). */
export function checkPathCriticalExtensions(path: readonly ParsedCertificate[], anchor: TrustAnchor): void {
    const failure = pathCriticalExtensionsError(path, anchor);
    if (failure !== undefined) {
        throw new TlsCertificateError(failure.reason, failure.message);
    }
}
