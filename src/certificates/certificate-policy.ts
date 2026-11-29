/**
 * Certificate-verification mode + sub-policy resolution (see TlsOptions).
 *
 * `resolveCertificatePolicy` collapses the option surface — the legacy
 * `trustAnchors` field, the optional `certificateVerification` mode and the
 * optional `certificatePolicy` overrides — into ONE immutable
 * {@link ResolvedCertificatePolicy} with every default applied. This is the
 * single object threaded through the handshake driver into the certificate
 * checks, so the driver's parameter list stays untouched and the checks read
 * one consistent snapshot.
 *
 * Conflict validation happens HERE, at option resolution — before any
 * transport I/O (the connection resolves at construction):
 *
 * - `"chrome"`/`"custom"` with no anchor bytes → error (a caller requesting a
 *   mode it cannot satisfy is a programming error, never a silent downgrade
 *   to hostname-only verification);
 * - `"chrome"` with any `certificatePolicy` field → error (chrome pins every
 *   sub-policy at its Chrome value);
 * - `"none"` with any `certificatePolicy` field or any anchors → error
 *   ("none means none");
 * - `certificatePolicy.trustAnchors` together with the legacy `trustAnchors`
 *   → error;
 * - `certificatePolicy` present while `certificateVerification` is absent →
 *   error (a sub-policy without a mode would be silently ignored);
 * - `minimumRsaKeyBits < 1024` → error (Chrome's floor is the minimum);
 * - `validityToleranceSeconds < 0`, non-integer/negative `maxIntermediates` →
 *   error;
 * - `requireSct: true` → error (no CT infrastructure — see the flag's doc);
 * - an unknown mode string (possible from JS callers — the union is compile-
 *   time only) → error.
 *
 * ABSENT mode resolves to `"legacy"`: hostname + signature-algorithm sweep
 * always, anchored path validation only when anchors are supplied — the
 * package's behaviour before the mode surface existed, unchanged.
 */

import { TlsOptionsError } from "../errors.js";
import type { CertificatePolicy, CertificateVerificationMode, TlsOptions } from "../types.js";

/**
 * The effective mode after resolution: the three explicit modes plus
 * `"legacy"` — the absent-mode default that reproduces the package's
 * original behaviour bit-for-bit.
 */
export type ResolvedCertificateMode = CertificateVerificationMode | "legacy";

/**
 * One immutable certificate-policy snapshot with every default applied. The
 * shape every certificate check consumes (and nothing else — the raw
 * TlsOptions are never read past resolution).
 */
export interface ResolvedCertificatePolicy {
    /** The effective mode (`"legacy"` = the absent-mode default). */
    readonly mode: ResolvedCertificateMode;
    /** The trust anchors (raw DER) verification runs against (possibly empty for legacy/none). */
    readonly trustAnchors: readonly Uint8Array[];
    /** Verify the leaf against the server name. Default true (custom-only override). */
    readonly verifyHostname: boolean;
    /** Fall back to the subject CommonName when no SAN dNSName matched. Default false. */
    readonly allowCommonNameFallback: boolean;
    /** Tolerated notBefore/notAfter skew in seconds. Default 0. */
    readonly validityToleranceSeconds: number;
    /** Accept a path ending at a self-signed non-anchor. Default false. */
    readonly allowUntrustedRoot: boolean;
    /** Accept a self-signed leaf. Default false. */
    readonly allowSelfSigned: boolean;
    /** Accept SHA-1 certificate signatures. Default false. */
    readonly allowSha1Signatures: boolean;
    /** Minimum RSA modulus in bits. Default 1024. */
    readonly minimumRsaKeyBits: number;
    /** Enforce RFC 5280 nameConstraints. Default true. */
    readonly enforceNameConstraints: boolean;
    /** Enforce the serverAuth/anyExtendedKeyUsage EKU rule. Default true. */
    readonly enforceServerAuthEku: boolean;
    /** Reject unrecognized critical extensions. Default true. */
    readonly enforceCriticalExtensions: boolean;
    /** Whether a valid SCT list is required (always false — no CT infrastructure). */
    readonly requireSct: boolean;
    /** Max intermediates in a built path. Default 8. */
    readonly maxIntermediates: number;
}

/** Chrome's RSA modulus floor (kMinRsaModulusLengthBits) — the flag's lower bound. */
export const MINIMUM_RSA_KEY_BITS_FLOOR = 1024 as const;

/** Default intermediate cap of the path builder. */
export const DEFAULT_MAX_INTERMEDIATES = 8 as const;

/** The legacy default (absent mode): every sub-policy at its pre-mode value. */
export function legacyCertificatePolicy(trustAnchors: readonly Uint8Array[]): ResolvedCertificatePolicy {
    return {
        mode: "legacy",
        trustAnchors,
        verifyHostname: true,
        allowCommonNameFallback: true,
        validityToleranceSeconds: 0,
        allowUntrustedRoot: false,
        allowSelfSigned: false,
        allowSha1Signatures: false,
        minimumRsaKeyBits: 0,
        enforceNameConstraints: true,
        enforceServerAuthEku: true,
        enforceCriticalExtensions: true,
        requireSct: false,
        maxIntermediates: DEFAULT_MAX_INTERMEDIATES,
    };
}

/** True when `policy` is absent or carries no field (the "absent/empty" test). */
function isEmptyPolicy(policy: CertificatePolicy | undefined): boolean {
    // `null` (a JS caller) is treated exactly like the legacy `trustAnchors`
    // field treats null — as absent; any other non-object value is a
    // malformed option, not an empty one.
    if (policy === undefined || policy === null) {
        return true;
    }
    if (typeof policy !== "object") {
        throw new TlsOptionsError(
            `certificatePolicy must be an object (or absent), got ${typeof policy === "string" ? JSON.stringify(policy) : String(policy)}`,
        );
    }
    return Object.keys(policy).length === 0;
}

/** Throw when `value` is not a finite non-negative integer. */
function requireNonNegativeInteger(value: number, what: string): void {
    if (!Number.isInteger(value) || value < 0) {
        throw new TlsOptionsError(`certificatePolicy.${what} must be a non-negative integer, got ${value}`);
    }
}

/**
 * Resolve and validate the certificate-verification option surface.
 *
 * @param options  The option fields carrying the surface (the whole
 *                 TlsOptions is accepted and only these three are read).
 * @throws TlsOptionsError on every conflict enumerated in the module comment.
 */
export function resolveCertificatePolicy(
    options: Pick<TlsOptions, "trustAnchors" | "certificateVerification" | "certificatePolicy">,
): ResolvedCertificatePolicy {
    const { trustAnchors, certificateVerification: mode, certificatePolicy: policy } = options;
    const legacyAnchors = trustAnchors ?? [];
    const legacyAnchorsPresent = legacyAnchors.length > 0;
    const policyPresent = !isEmptyPolicy(policy);

    // A sub-policy with no mode would be silently ignored — a caller who
    // sets certificatePolicy intends verification policy; fail fast instead.
    if (mode === undefined && policyPresent) {
        throw new TlsOptionsError(
            "certificatePolicy requires certificateVerification: 'custom' — a sub-policy without a mode has no effect",
        );
    }

    if (mode === undefined) {
        return legacyCertificatePolicy(legacyAnchors);
    }

    // Exhaustive mode-string re-check: the union is compile-time only; a JS
    // caller can pass any string.
    if (mode !== "none" && mode !== "chrome" && mode !== "custom") {
        throw new TlsOptionsError(
            `certificateVerification must be "none", "chrome" or "custom", got ${JSON.stringify(mode)}`,
        );
    }

    if (mode === "none") {
        if (policyPresent) {
            throw new TlsOptionsError(
                'certificateVerification "none" performs no checks: certificatePolicy must be absent or empty',
            );
        }
        if (legacyAnchorsPresent) {
            throw new TlsOptionsError(
                'certificateVerification "none" performs no checks: trustAnchors must be absent',
            );
        }
        return {
            ...legacyCertificatePolicy([]),
            mode: "none",
        };
    }

    // policy.trustAnchors and the legacy field are two spellings of one thing.
    if (policy?.trustAnchors !== undefined && legacyAnchorsPresent) {
        throw new TlsOptionsError(
            "trustAnchors and certificatePolicy.trustAnchors are the same option: set exactly one",
        );
    }

    if (mode === "chrome") {
        // chrome pins every sub-policy at its Chrome value — any override
        // (including trustAnchors, which has its own top-level field) is a
        // conflict with the mode's promise. An EMPTY policy ({}) carries no
        // field and is accepted (the design's "absent/empty" rule).
        if (!isEmptyPolicy(policy)) {
            throw new TlsOptionsError(
                'certificateVerification "chrome" pins every sub-policy at its Chrome value: ' +
                    "certificatePolicy must be absent or empty; use \"custom\" to override",
            );
        }
        if (!legacyAnchorsPresent) {
            throw new TlsOptionsError(
                'certificateVerification "chrome" verifies against the caller\'s trust anchors: ' +
                    "supply non-empty trustAnchors, or set certificateVerification: \"none\" to verify nothing",
            );
        }
        return chromePolicy(legacyAnchors);
    }

    // mode === "custom".
    const anchors = policy?.trustAnchors ?? legacyAnchors;
    if (anchors.length === 0) {
        throw new TlsOptionsError(
            'certificateVerification "custom" verifies against the caller\'s trust anchors: ' +
                "supply non-empty certificatePolicy.trustAnchors (or trustAnchors), " +
                'or set certificateVerification: "none" to verify nothing',
        );
    }
    if (policy?.minimumRsaKeyBits !== undefined
        && (!Number.isInteger(policy.minimumRsaKeyBits) || policy.minimumRsaKeyBits < MINIMUM_RSA_KEY_BITS_FLOOR)) {
        throw new TlsOptionsError(
            `certificatePolicy.minimumRsaKeyBits must be an integer >= ${MINIMUM_RSA_KEY_BITS_FLOOR} ` +
                `(Chrome's floor), got ${policy.minimumRsaKeyBits}`,
        );
    }
    if (policy?.validityToleranceSeconds !== undefined) {
        // A fractional/non-finite value (NaN, Infinity) would silently disable
        // the whole validity window — both comparisons go false — so the
        // tolerance is a non-negative integer, like maxIntermediates.
        requireNonNegativeInteger(policy.validityToleranceSeconds, "validityToleranceSeconds");
    }
    if (policy?.maxIntermediates !== undefined) {
        requireNonNegativeInteger(policy.maxIntermediates, "maxIntermediates");
    }
    if (policy?.requireSct === true) {
        throw new TlsOptionsError(
            "certificatePolicy.requireSct cannot be honored: enforcing a valid SCT list needs " +
                "Certificate-Transparency verification infrastructure this package does not have " +
                "(no log parsing, no inclusion proofs); the certificate entry's SCT list is not " +
                "even parsed today",
        );
    }
    return {
        mode: "custom",
        trustAnchors: anchors,
        verifyHostname: policy?.verifyHostname ?? true,
        allowCommonNameFallback: policy?.allowCommonNameFallback ?? false,
        validityToleranceSeconds: policy?.validityToleranceSeconds ?? 0,
        allowUntrustedRoot: policy?.allowUntrustedRoot ?? false,
        allowSelfSigned: policy?.allowSelfSigned ?? false,
        allowSha1Signatures: policy?.allowSha1Signatures ?? false,
        minimumRsaKeyBits: policy?.minimumRsaKeyBits ?? MINIMUM_RSA_KEY_BITS_FLOOR,
        enforceNameConstraints: policy?.enforceNameConstraints ?? true,
        enforceServerAuthEku: policy?.enforceServerAuthEku ?? true,
        enforceCriticalExtensions: policy?.enforceCriticalExtensions ?? true,
        requireSct: false,
        maxIntermediates: policy?.maxIntermediates ?? DEFAULT_MAX_INTERMEDIATES,
    };
}

/** The `"chrome"` mode: every sub-policy pinned at its Chrome 140 value. */
function chromePolicy(anchors: readonly Uint8Array[]): ResolvedCertificatePolicy {
    return {
        mode: "chrome",
        trustAnchors: anchors,
        verifyHostname: true,
        allowCommonNameFallback: false,
        validityToleranceSeconds: 0,
        allowUntrustedRoot: false,
        allowSelfSigned: false,
        allowSha1Signatures: false,
        minimumRsaKeyBits: MINIMUM_RSA_KEY_BITS_FLOOR,
        enforceNameConstraints: true,
        enforceServerAuthEku: true,
        enforceCriticalExtensions: true,
        requireSct: false,
        maxIntermediates: DEFAULT_MAX_INTERMEDIATES,
    };
}
