/**
 * Extension policy decisions (RFC 5280 §4.2, BoringSSL pki verify_certificate_chain.cc).
 *
 * Pure deciders over extension bytes — no path knowledge, no I/O. They answer
 * the two questions path validation asks about every certificate on a built
 * path:
 *
 *   1. May this CRITICAL extension be consumed (or must the certificate be
 *      rejected)? — mirrors BoringSSL's `IsHandledCriticalExtension` plus the
 *      special cases in `VerifyNoUnconsumedCriticalExtensions`, evaluated for
 *      Chrome's TLS-server-auth verification (KeyPurpose::SERVER_AUTH,
 *      allow_precertificate=false — SimplePathBuilderDelegate::AcceptPreCertificates
 *      returns false and cert_verify_proc_builtin.cc does not override it).
 *   2. Is this certificate's EKU usable for TLS server authentication? —
 *      mirrors BoringSSL's `VerifyExtendedKeyUsage` SERVER_AUTH ("Legacy
 *      compatible") branch, the policy Chromium 140's built-in verifier runs
 *      (cert_verify_proc_builtin.cc passes `bssl::KeyPurpose::SERVER_AUTH` to
 *      the CertPathBuilder).
 *
 * RFC 5280 §4.2 mandates the backdrop for (1): "A certificate-using system
 * MUST reject the certificate if it encounters a critical extension it does
 * not recognize or a critical extension that contains information that it
 * cannot process." The recognized set below is EXACTLY BoringSSL's — neither
 * stricter nor looser — so this verifier behaves like Chrome.
 *
 * Extension STRUCTURE parsing (the Extensions SEQUENCE, the critical BOOLEAN,
 * the EKU value itself) lives in cert-extensions.ts; this module only decides
 * about already-decoded records and extension values.
 */

import { parseOid, readTlv } from "./der.js";

// ---------------------------------------------------------------------------
// Named OID constants (RFC 5280 arcs — never write a dotted OID inline; every
// consumer imports the named constant).
// ---------------------------------------------------------------------------

/** id-ce-basicConstraints (RFC 5280 §4.2.1.9). */
export const BASIC_CONSTRAINTS_OID = "2.5.29.19";
/** id-ce-keyUsage (RFC 5280 §4.2.1.3). */
export const KEY_USAGE_OID = "2.5.29.15";
/** id-ce-subjectAltName (RFC 5280 §4.2.1.6). */
export const SUBJECT_ALT_NAME_OID = "2.5.29.17";
/** id-ce-nameConstraints (RFC 5280 §4.2.1.10). */
export const NAME_CONSTRAINTS_OID = "2.5.29.30";
/** id-ce-cRLDistributionPoints (RFC 5280 §4.2.1.13) — NOT parsed at parse time (see README). */
export const CRL_DISTRIBUTION_POINTS_OID = "2.5.29.31";
/** id-ce-subjectKeyIdentifier (RFC 5280 §4.2.1.2). */
export const SUBJECT_KEY_IDENTIFIER_OID = "2.5.29.14";
/** id-ce-authorityKeyIdentifier (RFC 5280 §4.2.1.1). */
export const AUTHORITY_KEY_IDENTIFIER_OID = "2.5.29.35";
/** id-pe-authorityInfoAccess (RFC 5280 §4.2.2.1). */
export const AUTHORITY_INFO_ACCESS_OID = "1.3.6.1.5.5.7.1.1";
/** id-ce-certificatePolicies (RFC 5280 §4.2.1.4). */
export const CERTIFICATE_POLICIES_OID = "2.5.29.32";
/** id-ce-inhibitAnyPolicy (RFC 5280 §4.2.1.5). */
export const INHIBIT_ANY_POLICY_OID = "2.5.29.54";
/** id-ce-extKeyUsage (RFC 5280 §4.2.1.12). */
export const EXTENDED_KEY_USAGE_OID = "2.5.29.37";
/** id-kp-serverAuth (RFC 5280 §4.2.1.12). */
export const SERVER_AUTH_EKU_OID = "1.3.6.1.5.5.7.3.1";
/** id-kp-clientAuth (RFC 5280 §4.2.1.12) — NOT sufficient for this client's role. */
export const CLIENT_AUTH_EKU_OID = "1.3.6.1.5.5.7.3.2";
/** anyExtendedKeyUsage (RFC 5280 §4.2.1.12: `{ id-ce-extKeyUsage 0 }`). */
export const ANY_EKU_OID = "2.5.29.37.0";
/** anyPolicy (RFC 5280 §4.2.1.4: `{ id-ce-certificatePolicies 0 }`). */
export const ANY_POLICY_OID = "2.5.29.32.0";
/** id-ce-policyMappings (RFC 5280 §4.2.1.5). */
export const POLICY_MAPPINGS_OID = "2.5.29.33";
/** id-ce-policyConstraints (RFC 5280 §4.2.1.5). */
export const POLICY_CONSTRAINTS_OID = "2.5.29.36";
/** XCN_OID_APPLICATION_CERT_POLICIES (MSApplicationPolicies), Windows-enrolled. */
export const MS_APPLICATION_POLICIES_OID = "1.3.6.1.4.1.311.21.10";
/** id-qt-cps (RFC 5280 §4.2.1.4: CPSuri qualifier). */
export const CPS_QUALIFIER_OID = "1.3.6.1.5.5.7.2.1";
/** id-qt-unotice (RFC 5280 §4.2.1.4: userNotice qualifier). */
export const USER_NOTICE_QUALIFIER_OID = "1.3.6.1.5.5.7.2.2";

/**
 * The OIDs this verifier HANDLES when a certificate marks them critical.
 *
 * This is BoringSSL's `IsHandledCriticalExtension` (pki/verify_certificate_chain.cc
 * at the revision Chromium 140 pins, boringssl 0a0009998fa180695f3e2071805dc03c9a5f3124)
 * with exactly one deliberate removal — nameConstraints, whose handling is
 * described at {@link NAME_CONSTRAINTS_OID} below. Conditional entries are NOT
 * in this list; they are decided by {@link isCriticalExtensionHandled}:
 *
 *   - certificatePolicies: BoringSSL accepts a critical certificatePolicies
 *     only if the value parses with `fail_parsing_unknown_qualifier_oids=true`
 *     (the quoted RFC 5280 §4.2.1.4 condition in its source) — see
 *     {@link criticalCertificatePoliciesProcessable}.
 *   - MSApplicationPolicies: ignored as critical only when the certificate
 *     also carries an EKU extension (`VerifyNoUnconsumedCriticalExtensions`,
 *     per crbug.com/1439638).
 *
 * Per-OID WHY (each entry: what Chrome does with it, and why accepting it
 * critical cannot accept a chain Chrome would reject):
 *
 *   - basicConstraints 2.5.29.19: PROCESSED — isCa/pathLenConstraint feed the
 *     issuer-authorization and path-length checks.
 *   - keyUsage 2.5.29.15: PROCESSED (keyCertSign on issuers). BoringSSL's own
 *     comment: "Key Usage is NOT processed for end-entity certificates (this
 *     is the responsibility of callers), however it is considered 'handled'
 *     here in order to allow being marked as critical."
 *   - extKeyUsage 2.5.29.37: PROCESSED — the SERVER_AUTH EKU rule of this
 *     subset.
 *   - subjectAltName 2.5.29.17: PROCESSED — the hostname check consumes it.
 *   - policyMappings 2.5.29.33 / policyConstraints 2.5.29.36 /
 *     inhibitAnyPolicy 2.5.29.54: BoringSSL returns true for all three (`if
 *     (extension.oid == der::Input(kPolicyMappingsOid)) { return true; }` etc.)
 *     and enforces them inside its policy graph. This verifier performs no
 *     policy processing (documented limitation); under Chrome's SERVER_AUTH
 *     verification the initial policy set is {anyPolicy}, so these constraints
 *     cannot make Chrome reject a path this verifier would accept — accepting
 *     them critical matches Chrome exactly for the purposes of this verifier.
 *   - nameConstraints 2.5.29.30: PROCESSED (the name-constraints subset) —
 *     BoringSSL marks it handled BECAUSE IT PROCESSES name constraints
 *     (`NameConstraints::Create` + `IsPermittedCert`; its
 *     IsHandledCriticalExtension branch is `if (extension.oid ==
 *     der::Input(kNameConstraintsOid)) { return true; }`); the constraints
 *     are enforced by certificate-path.ts, and the extension VALUE is
 *     strictly parsed at certificate-parse time (critical or not) by
 *     name-constraints.ts.
 */
export const RECOGNIZED_CRITICAL_EXTENSION_OIDS: readonly string[] = Object.freeze([
    BASIC_CONSTRAINTS_OID,
    KEY_USAGE_OID,
    EXTENDED_KEY_USAGE_OID,
    SUBJECT_ALT_NAME_OID,
    POLICY_MAPPINGS_OID,
    POLICY_CONSTRAINTS_OID,
    INHIBIT_ANY_POLICY_OID,
    NAME_CONSTRAINTS_OID,
]);

/**
 * Decide whether a CRITICAL extension with the given OID and (unwrapped,
 * extnValue-content) `value` may be consumed by this verifier, or must fail
 * with `unsupported-critical-extension`.
 *
 * Mirrors BoringSSL `VerifyNoUnconsumedCriticalExtensions` +
 * `IsHandledCriticalExtension` in SERVER_AUTH mode with
 * allow_precertificate=false:
 *
 *   - RCS MLS participant-information OIDs (2.23.146.2.1.4 / 2.23.146.2.1.5)
 *     are exempt only for KeyPurpose::RCS_MLS_CLIENT_AUTH — not this purpose —
 *     so a critical one is rejected here, exactly as BoringSSL does for server
 *     auth.
 *   - The CT poison OID (RFC 6962 §3.1, 1.3.6.1.4.1.11129.2.4.3) is exempt
 *     only when the delegate accepts pre-certificates
 *     (`allow_precertificate && extension.oid == kCtPoisonOid`); Chrome's
 *     verifier never does (`SimplePathBuilderDelegate::AcceptPreCertificates()
 *     { return false; }`, not overridden by cert_verify_proc_builtin.cc), so a
 *     critical poison extension is rejected — the same holds for a critical
 *     embedded SCT list (1.3.6.1.4.1.11129.2.4.2), which appears in no
 *     exemption branch at all.
 *
 * `certificateHasEku` gates the MSApplicationPolicies special case.
 */
export function isCriticalExtensionHandled(
    oid: string,
    value: Uint8Array,
    certificateHasEku: boolean,
): boolean {
    if (RECOGNIZED_CRITICAL_EXTENSION_OIDS.includes(oid)) {
        return true;
    }
    // Conditional BoringSSL case 1 — critical certificatePolicies. Its source:
    //
    //   "Policy qualifiers are skipped during processing, so if the
    //    extension is marked critical need to ensure there weren't any
    //    qualifiers other than User Notice / CPS.
    //    ...
    //    This follows from RFC 5280 section 4.2.1.4:
    //    If this extension is critical, the path validation software MUST
    //    be able to interpret this extension (including the optional
    //    qualifier), or MUST reject the certificate."
    //
    // Decided by parsing the value strictly: an unknown qualifier OID or any
    // structural fault means NOT handled → rejected (the
    // kUnconsumedCriticalExtension outcome).
    if (oid === CERTIFICATE_POLICIES_OID) {
        return criticalCertificatePoliciesProcessable(value);
    }
    // Conditional BoringSSL case 2 — MSApplicationPolicies may be ignored when
    // an EKU extension is also present ("The MSApplicationPolicies extension
    // may be ignored if the extendedKeyUsage extension is also present",
    // crbug.com/1439638); without EKU it stays an unconsumed critical
    // extension.
    if (oid === MS_APPLICATION_POLICIES_OID && certificateHasEku) {
        return true;
    }
    return false;
}

/**
 * Whether a critical certificatePolicies value is processable, mirroring
 * BoringSSL `ParseCertificatePoliciesExtensionOids(value,
 * fail_parsing_unknown_qualifier_oids=true, …)` exactly
 * (pki/certificate_policies.cc):
 *
 *   - the value is one SEQUENCE covering all its bytes, with at least one
 *     element ("The certificatePolicies sequence should have at least 1
 *     element" — kPoliciesEmptySequence otherwise);
 *   - each PolicyInformation is SEQUENCE { policyIdentifier OID, optional
 *     policyQualifiers SEQUENCE (≥ 1 element) }, no trailing data
 *     (kPolicyInformationTrailingData otherwise);
 *   - each PolicyQualifierInfo is SEQUENCE { policyQualifierId OID, qualifier
 *     ANY }, no trailing data (kPolicyQualifierInfoTrailingData), and the
 *     qualifier OID must be id-qt-cps or id-qt-unotice
 *     (`if (restrict_to_known_qualifiers && qualifier_oid != kCpsPointerId &&
 *     qualifier_oid != kUserNoticeId)` → kUnknownPolicyQualifierOid); the
 *     qualifier ANY must be present (kMissingQualifier);
 *   - no policy OID appears twice ("A certificate policy OID MUST NOT appear
 *     more than once in a certificate policies extension" — kPoliciesDuplicateOid).
 *
 * Returns false (never throws) for any malformation: a failed parse makes
 * IsHandledCriticalExtension return false, i.e. the certificate is rejected as
 * carrying an unrecognized critical extension — never a parse error.
 */
export function criticalCertificatePoliciesProcessable(value: Uint8Array): boolean {
    try {
        // certificatePolicies ::= SEQUENCE SIZE (1..MAX) OF PolicyInformation.
        const seq = readTlv(value, 0);
        if (seq.tag !== 0x30 || seq.end !== value.length || seq.valueStart >= seq.end) {
            return false;
        }
        const seenPolicyOids = new Set<string>();
        let o = seq.valueStart;
        while (o < seq.end) {
            const policyInformation = readTlv(value, o);
            if (policyInformation.tag !== 0x30 || policyInformation.end > seq.end) {
                return false;
            }
            if (!policyInformationProcessable(value, policyInformation, seenPolicyOids)) {
                return false;
            }
            o = policyInformation.end;
        }
        return true;
    } catch {
        // Truncated/garbled DER — readTlv/parseOid throw TlsHandshakeError;
        // the BoringSSL equivalent returns false (a value-parse failure only
        // means "not handled as critical extension", never a crash).
        return false;
    }
}

/**
 * One PolicyInformation ::= SEQUENCE { policyIdentifier OID, policyQualifiers
 * SEQUENCE OF PolicyQualifierInfo OPTIONAL }: OID first, no trailing data, and
 * (for the duplicate check — kPoliciesDuplicateOid) a policy OID that has not
 * been seen before. Returns false instead of throwing.
 */
function policyInformationProcessable(
    value: Uint8Array,
    policyInformation: ReturnType<typeof readTlv>,
    seenPolicyOids: Set<string>,
): boolean {
    let p = policyInformation.valueStart;
    // policyIdentifier CertPolicyId (an OBJECT IDENTIFIER).
    const oidTlv = readTlv(value, p);
    if (oidTlv.tag !== 0x06) {
        return false;
    }
    const policyOid = parseOid(value, oidTlv.valueStart, oidTlv.end);
    p = oidTlv.end;
    if (seenPolicyOids.has(policyOid)) {
        return false;
    }
    seenPolicyOids.add(policyOid);
    // Optional policyQualifiers SEQUENCE SIZE (1..MAX) OF PolicyQualifierInfo.
    if (p < policyInformation.end) {
        const qualifiers = readTlv(value, p);
        p = qualifiers.end;
        if (qualifiers.tag !== 0x30 || qualifiers.valueStart >= qualifiers.end) {
            // An empty qualifiers SEQUENCE fails ("If it is present, the
            // policyQualifiers sequence should have at least 1 element" —
            // kPolicyQualifiersEmptySequence).
            return false;
        }
        if (!policyQualifiersProcessable(value, qualifiers)) {
            return false;
        }
    }
    if (p !== policyInformation.end) {
        // kPolicyInformationTrailingData.
        return false;
    }
    return true;
}

/**
 * One policyQualifiers SEQUENCE: every PolicyQualifierInfo must be
 * SEQUENCE { policyQualifierId OID, qualifier ANY } with no trailing data, and
 * the qualifier OID must be id-qt-cps or id-qt-unotice
 * (`if (restrict_to_known_qualifiers && qualifier_oid != kCpsPointerId &&
 * qualifier_oid != kUserNoticeId)` → kUnknownPolicyQualifierOid — restricted
 * mode is always on here, fail_parsing_unknown_qualifier_oids = true;
 * BoringSSL additionally restricts when the policy OID is anyPolicy, which is
 * subsumed). Returns false instead of throwing.
 */
function policyQualifiersProcessable(value: Uint8Array, qualifiers: ReturnType<typeof readTlv>): boolean {
    let q = qualifiers.valueStart;
    while (q < qualifiers.end) {
        const qualifierInfo = readTlv(value, q);
        if (qualifierInfo.tag !== 0x30 || qualifierInfo.end > qualifiers.end) {
            return false;
        }
        let qi = qualifierInfo.valueStart;
        const qualifierOidTlv = readTlv(value, qi);
        if (qualifierOidTlv.tag !== 0x06) {
            return false;
        }
        const qualifierOid = parseOid(value, qualifierOidTlv.valueStart, qualifierOidTlv.end);
        qi = qualifierOidTlv.end;
        if (qualifierOid !== CPS_QUALIFIER_OID && qualifierOid !== USER_NOTICE_QUALIFIER_OID) {
            return false;
        }
        // qualifier ANY DEFINED BY policyQualifierId must be present
        // (kMissingQualifier) — readTlv throws, caught by the caller, if it is
        // truncated.
        const qualifierTlv = readTlv(value, qi);
        qi = qualifierTlv.end;
        if (qi !== qualifierInfo.end) {
            // kPolicyQualifierInfoTrailingData.
            return false;
        }
        q = qualifierInfo.end;
    }
    return q === qualifiers.end;
}

/**
 * Whether a parsed EKU OID list makes a certificate usable for TLS server
 * authentication, mirroring BoringSSL `VerifyExtendedKeyUsage` SERVER_AUTH
 * ("Legacy compatible") — the policy Chromium 140 runs
 * (cert_verify_proc_builtin.cc: `bssl::KeyPurpose::SERVER_AUTH`):
 *
 *   ```
 *   if (required_key_purpose == KeyPurpose::SERVER_AUTH) {
 *     // Legacy compatible.
 *     if (cert.has_extended_key_usage() && !has_server_auth_eku &&
 *         !has_any_eku) {
 *       errors->AddError(cert_errors::kEkuLacksServerAuth);
 *     }
 *   }
 *   ```
 *
 * This branch runs for the target certificate AND for every issuer (the
 * enclosing `is_target_cert` / `is_target_cert_issuer` code paths only add
 * WARNINGS in non-strict SERVER_AUTH mode: a missing EKU extension is only a
 * warning — BoringSSL's comment: "At this time (until at least 2023) some
 * intermediates are lacking EKU in the world at large from common CA's, so we
 * allow the noEKU case to permit everything." — and codeSigning /
 * timeStamping / OCSPSigning presence goes through `add_error_if_strict`,
 * i.e. warnings). The deciding error is therefore uniform for every
 * non-anchor certificate on the path:
 *
 *   - NO EKU extension → acceptable (accepted; on a leaf only the
 *     kEkuNotPresent warning).
 *   - EKU present → it must contain id-kp-serverAuth or anyExtendedKeyUsage;
 *     anything else (clientAuth-only, codeSigning-only, or the EMPTY SEQUENCE
 *     — "present" with zero OIDs) is the kEkuLacksServerAuth error.
 *
 * `ekuOids` is the parsed EKU OID list (dotted); whether the extension is
 * present at all is decided by the caller (absent → acceptable without
 * consulting this function).
 */
export function serverAuthEkuAcceptable(ekuOids: readonly string[]): boolean {
    return ekuOids.includes(SERVER_AUTH_EKU_OID) || ekuOids.includes(ANY_EKU_OID);
}
