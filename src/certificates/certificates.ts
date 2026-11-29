/**
 * X.509 certificate handling (RFC 8446 §4.4.2, RFC 5280).
 *
 * Parses DER-encoded certificates, validates hostnames against SAN/CN, and
 * verifies certificate chains against trust anchors. The cryptographic
 * signature verification itself is delegated to @browsercore/crypto — this module
 * owns validation policy and the top-level parse/verify orchestration only.
 *
 * The byte-level ASN.1 decoding lives in focused submodules so each layer can be
 * read and tested in isolation:
 *   - `der.ts`      — DER tag-length-value primitives (no X.509 semantics)
 *   - `cert-extensions.ts` — subject/issuer names, SAN, KeyUsage, BasicConstraints
 *   - `ca-constraints.ts`  — the path-validation delta: keyCertSign bit,
 *                     BasicConstraints pathLenConstraint
 *   - `certificate-path.ts` — the pure RFC 5280 §6.1 path builder and its
 *                     checks, plus the tls-internal ParsedCertificate /
 *                     CertificateChain / TrustAnchor types (re-exported here
 *                     for the stable import path)
 *   - `pem.ts`      — PEM container decoding (the only place that knows about
 *                     the BEGIN/END text wrapper; downstream code sees raw DER)
 */

// ONE definition rule (code-standards §22): the canonical Certificate shape
// lives in @browsercore/contracts (0.2.8 — it carries the signatureAlgorithm
// union and selfSigned flag); tls re-exports that single definition instead of
// maintaining a local mirror, and every import site (barrel, tests, consumers)
// keeps its import path through this module.
import type { Certificate, CryptoProvider } from "@browsercore/contracts";
import { TlsHandshakeError, TlsMalformedExtensionError, TlsCertificateError, TlsLeafKeyUsageError, ensureTlsError, type CertificateFailureReason } from "../errors.js";
import { constantTimeEqual } from "../utils.js";
import { validateHostname, validateHostnameChrome } from "./hostname.js";
import type { ResolvedCertificatePolicy } from "./certificate-policy.js";
import {
    parseTime,
    peekTag,
    readTlv,
} from "./der.js";
import { parseSignatureAlgorithm, type CertificateSignatureAlgorithm } from "./signature-algorithm.js";
import { hasKeyUsageBit, KEY_USAGE_KEY_CERT_SIGN_BIT } from "./ca-constraints.js";
import {
    buildCertificatePath,
    findPinnedAnchor,
    type CertificateChain,
    type CertificateExtension,
    type ParsedCertificate,
    type TrustAnchor,
} from "./certificate-path.js";
import {
    parseBasicConstraints,
    parseCommonName,
    parseExtendedKeyUsage,
    parseExtensionsBlock,
    parseKeyUsage,
    parseName,
    parseSubjectAltNames,
    parseNameConstraints,
    BASIC_CONSTRAINTS_OID,
    EXTENDED_KEY_USAGE_OID,
    KEY_USAGE_OID,
    SUBJECT_ALT_NAME_OID,
    type GeneralNames,
    type NameConstraints,
} from "./cert-extensions.js";
import {
    parseAuthorityInfoAccess,
    parseCertificatePolicies,
    parseInhibitAnyPolicy,
    parsePolicyConstraints,
    parsePolicyMappings,
    parseSubjectKeyIdentifier,
    parseAuthorityKeyIdentifier,
    AUTHORITY_INFO_ACCESS_OID,
    AUTHORITY_KEY_IDENTIFIER_OID,
    CERTIFICATE_POLICIES_OID,
    INHIBIT_ANY_POLICY_OID,
    NAME_CONSTRAINTS_OID,
    POLICY_CONSTRAINTS_OID,
    POLICY_MAPPINGS_OID,
    SUBJECT_KEY_IDENTIFIER_OID,
} from "./extension-values.js";

export type { Certificate };

// The chain/anchor types live in the path module (its dependency-leaf position
// lets certificates.ts import them one-way, no cycle); re-exported so the
// historical import path (certificates.js) stays the single public surface.
// CertificateExtension is re-exported because ParsedCertificate.extensions is
// part of the public parsed-certificate shape.
export type { CertificateChain, CertificateExtension, CertificatePath, CertificatePathFailureReason, ParsedCertificate, TrustAnchor } from "./certificate-path.js";
export { buildCertificatePath, MAX_PATH_INTERMEDIATES, type CertificatePathPolicy, findPinnedAnchor } from "./certificate-path.js";
export { resolveCertificatePolicy, legacyCertificatePolicy, type ResolvedCertificatePolicy, type ResolvedCertificateMode } from "./certificate-policy.js";
export { validateHostnameChrome, parseIpLiteral, classifyIpHost, type IpHostClassification, type HostnameMatchOptions } from "./hostname.js";
export { analyzeSpkiKeyStrength, spkiKeyAcceptable, type SpkiKeyStrength } from "./spki.js";

/**
 * Parse a single DER-encoded X.509 certificate (contract-type boundary).
 *
 * Thin wrapper over {@link parseCertificateDetails}: consumers see ONLY the
 * canonical contract `Certificate`; the tls-internal DN byte spans and
 * path-constraint fields ride along on the same object for path building
 * (ParsedCertificate extends Certificate, so this is a plain upcast).
 *
 * Throws {@link TlsHandshakeError} with phase "certificate" on malformed input.
 */
export function parseCertificate(buf: Uint8Array): Certificate {
    return parseCertificateDetails(buf);
}

/**
 * Parse a single DER-encoded X.509 certificate into the FULL tls-internal
 * form ({@link ParsedCertificate}).
 *
 * Decodes the outer Certificate SEQUENCE into its TBSCertificate, signature
 * algorithm, and signature value, then extracts the validation-relevant fields.
 * `tbsBytes` is captured as the EXACT DER span of the TBSCertificate so that
 * signature verification over it is byte-correct. The subject and issuer Name
 * DER spans are captured as the candidate-filter key for path building (the
 * signature check binds issuer to subject; DN equality only filters).
 *
 * Throws {@link TlsHandshakeError} with phase "certificate" on malformed input.
 * A structurally valid certificate is NEVER rejected because of its signature
 * algorithm — an unsupported/rejected algorithm is reported through
 * {@link Certificate.signatureAlgorithm} and policed by the caller.
 */
export function parseCertificateDetails(buf: Uint8Array): ParsedCertificate {
    // Outer Certificate SEQUENCE.
    const cert = readTlv(buf, 0);
    if (cert.tag !== 0x30) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error(`expected Certificate SEQUENCE, got tag 0x${cert.tag.toString(16)}`),
        });
    }

    // First element: TBSCertificate. Capture its full DER span for verification.
    if (cert.valueStart >= cert.end) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error("empty Certificate"),
        });
    }
    const tbs = readTlv(buf, cert.valueStart);
    if (tbs.tag !== 0x30) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error(`expected TBSCertificate SEQUENCE, got tag 0x${tbs.tag.toString(16)}`),
        });
    }
    const tbsBytes = buf.subarray(tbs.start, tbs.end);

    // Walk the TBSCertificate fields in order.
    let o = tbs.valueStart;

    // version [0] EXPLICIT — optional, context-constructed tag 0xA0.
    if (peekTag(buf, o) === 0xa0) {
        o = readTlv(buf, o).end;
    }

    // serialNumber INTEGER — skip.
    o = readTlv(buf, o).end;

    // signature AlgorithmIdentifier — parsed to a supported/rejected union
    // (never throws for an algorithm we merely do not accept).
    const signatureAlgorithm = parseSignatureAlgorithm(buf, o);
    o = readTlv(buf, o).end;

    // issuer Name — parse the display string and keep the DER span (the path
    // builder compares issuer↔subject DN BYTES, never the parsed strings,
    // which collapse encoding differences).
    const issuerTlv = readTlv(buf, o);
    const issuer = parseName(buf, issuerTlv.start, issuerTlv.end);
    const issuerDn = buf.subarray(issuerTlv.start, issuerTlv.end);
    o = issuerTlv.end;

    // validity SEQUENCE { notBefore, notAfter }.
    const validity = readTlv(buf, o);
    if (validity.tag !== 0x30) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error(`expected validity SEQUENCE, got tag 0x${validity.tag.toString(16)}`),
        });
    }
    let v = validity.valueStart;
    const notBeforeTlv = readTlv(buf, v);
    const notBefore = parseTime(buf, notBeforeTlv.valueStart, notBeforeTlv.end, notBeforeTlv.tag);
    v = notBeforeTlv.end;
    const notAfterTlv = readTlv(buf, v);
    const notAfter = parseTime(buf, notAfterTlv.valueStart, notAfterTlv.end, notAfterTlv.tag);
    o = validity.end;

    // subject Name — the DER span is kept for the path builder, and selfSigned
    // is decided by comparing raw subject vs issuer bytes (never the parsed
    // DN strings, which collapse encoding differences).
    const subjectTlv = readTlv(buf, o);
    const subjectDn = buf.subarray(subjectTlv.start, subjectTlv.end);
    const selfSigned = constantTimeEqual(issuerDn, subjectDn);
    o = subjectTlv.end;

    // subjectPublicKeyInfo — capture the full DER span.
    const spkiTlv = readTlv(buf, o);
    if (spkiTlv.tag !== 0x30) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error(`expected subjectPublicKeyInfo SEQUENCE, got tag 0x${spkiTlv.tag.toString(16)}`),
        });
    }
    const subjectPublicKeyInfo = buf.subarray(spkiTlv.start, spkiTlv.end);
    o = spkiTlv.end;

    // Optional trailing context tags: issuerUniqueID [1], subjectUniqueID [2],
    // extensions [3]. Only [3] carries fields we care about.
    let subjectAltNames: readonly string[] = [];
    let keyUsageDigitalSignature = false;
    let keyUsageKeyEncipherment = false;
    // keyUsage PRESENCE is tracked separately from its bits: RFC 5280 §4.2.1.3
    // makes the extension optional, and the path checker only demands
    // keyCertSign when the extension is there at all.
    let keyUsagePresent = false;
    let keyUsageKeyCertSign = false;
    // extendedKeyUsage PRESENCE is tracked separately from its OID list for
    // the same reason: an EMPTY EKU sequence is "present, permitting nothing"
    // and fails the SERVER_AUTH rule, while an absent extension is accepted
    // (Chrome's kEkuNotPresent warning only).
    let extendedKeyUsagePresent = false;
    let extendedKeyUsage: readonly string[] = [];
    let isCa = false;
    let pathLenConstraint: number | null = null;
    let commonName: string | undefined;
    // The strict parse-time VALUE checks (see the module comment of
    // extension-values.ts): every extension BoringSSL's
    // ParsedCertificate::Create parses — critical or not — gets its value
    // validated here, in the SAME order as parsed_certificate.cc so the
    // reported failure matches Chrome's when several values are malformed.
    let nameConstraints: NameConstraints | null = null;
    let sanDetails: GeneralNames | null = null;
    // The full ordered extension inventory — every extension with its critical
    // flag and raw extnValue contents — is what the critical-extension policy
    // iterates on the built path (RFC 5280 §4.2 via BoringSSL
    // VerifyNoUnconsumedCriticalExtensions).
    let extensionInventory: readonly CertificateExtension[] = [];

    while (o < tbs.end) {
        const tag = peekTag(buf, o);
        if (tag === 0xa3) {
            // extensions [3] EXPLICIT: a SEQUENCE OF Extension inside a [3] wrapper.
            const extWrapper = readTlv(buf, o);
            extensionInventory = parseExtensionsBlock(buf, extWrapper.valueStart, extWrapper.end);
            const byOid = new Map(extensionInventory.map((ext) => [ext.oid, ext]));
            // ParsedCertificate::Create's processing order (parsed_certificate.cc
            // 154-288) — the FIRST malformed value in this order is the failure
            // Chrome reports, so the order is part of the parity contract.
            const basicConstraintsExt = byOid.get(BASIC_CONSTRAINTS_OID);
            if (basicConstraintsExt !== undefined) {
                // kFailedParsingBasicConstraints — a malformed value rejects
                // the certificate whether the extension is critical or not.
                ({ isCa, pathLenConstraint } = parseBasicConstraints(basicConstraintsExt.value));
            }
            const keyUsageExt = byOid.get(KEY_USAGE_OID);
            if (keyUsageExt !== undefined) {
                keyUsagePresent = true;
                ({ digitalSignature: keyUsageDigitalSignature, keyEncipherment: keyUsageKeyEncipherment } =
                    parseKeyUsage(keyUsageExt.value));
                keyUsageKeyCertSign = hasKeyUsageBit(keyUsageExt.value, KEY_USAGE_KEY_CERT_SIGN_BIT);
            }
            const extendedKeyUsageExt = byOid.get(EXTENDED_KEY_USAGE_OID);
            if (extendedKeyUsageExt !== undefined) {
                // SEQUENCE OF KeyPurposeId; a malformed value throws
                // here (BoringSSL kFailedParsingEku rejects the
                // certificate at parse time the same way).
                extendedKeyUsagePresent = true;
                extendedKeyUsage = parseExtendedKeyUsage(extendedKeyUsageExt.value);
            }
            const subjectAltNameExt = byOid.get(SUBJECT_ALT_NAME_OID);
            if (subjectAltNameExt !== undefined) {
                // kFailedParsingSubjectAltName: GeneralNames::Create parses
                // the value for EVERY certificate carrying the extension.
                sanDetails = parseSubjectAltNames(subjectAltNameExt.value);
                subjectAltNames = sanDetails.dnsNames;
                // RFC 5280 §4.1.2.6 via parsed_certificate.cc:193-202 — a
                // certificate whose subject is EMPTY must carry the SAN
                // extension as critical ("then the subject name MUST be an
                // empty sequence and the subjectAltName extension MUST be
                // critical"); kSubjectAltNameNotCritical otherwise rejects.
                // (An empty subject SEQUENCE is `30 00` — its content span is
                // empty, i.e. valueStart === end.)
                if (subjectTlv.valueStart >= subjectTlv.end && !subjectAltNameExt.critical) {
                    throw new TlsMalformedExtensionError(
                        SUBJECT_ALT_NAME_OID,
                        "subject is empty, so the subjectAltName extension MUST be critical (RFC 5280 §4.1.2.6; kSubjectAltNameNotCritical)",
                    );
                }
            }
            const nameConstraintsExt = byOid.get(NAME_CONSTRAINTS_OID);
            if (nameConstraintsExt !== undefined) {
                // kFailedParsingNameConstraints: the value is parsed for
                // EVERY certificate carrying the extension — a malformed
                // nameConstraints value rejects the certificate critical or
                // not (parsed_certificate.cc:206-213).
                nameConstraints = parseNameConstraints(nameConstraintsExt.value, nameConstraintsExt.critical);
            }
            const authorityInfoAccessExt = byOid.get(AUTHORITY_INFO_ACCESS_OID);
            if (authorityInfoAccessExt !== undefined) {
                // kFailedParsingAia (parsed_certificate.cc:216-225).
                parseAuthorityInfoAccess(authorityInfoAccessExt.value, AUTHORITY_INFO_ACCESS_OID);
            }
            const certificatePoliciesExt = byOid.get(CERTIFICATE_POLICIES_OID);
            if (certificatePoliciesExt !== undefined) {
                // kFailedParsingPolicies — parse-time mode tolerates unknown
                // qualifier OIDs (fail_parsing_unknown_qualifier_oids=false)
                // but still polices the exact structure.
                parseCertificatePolicies(certificatePoliciesExt.value, CERTIFICATE_POLICIES_OID);
            }
            const policyConstraintsExt = byOid.get(POLICY_CONSTRAINTS_OID);
            if (policyConstraintsExt !== undefined) {
                // kFailedParsingPolicyConstraints (parsed_certificate.cc:239-246).
                parsePolicyConstraints(policyConstraintsExt.value, POLICY_CONSTRAINTS_OID);
            }
            const policyMappingsExt = byOid.get(POLICY_MAPPINGS_OID);
            if (policyMappingsExt !== undefined) {
                // kFailedParsingPolicyMappings (parsed_certificate.cc:249-255).
                parsePolicyMappings(policyMappingsExt.value, POLICY_MAPPINGS_OID);
            }
            const inhibitAnyPolicyExt = byOid.get(INHIBIT_ANY_POLICY_OID);
            if (inhibitAnyPolicyExt !== undefined) {
                // kFailedParsingInhibitAnyPolicy (parsed_certificate.cc:258-264).
                parseInhibitAnyPolicy(inhibitAnyPolicyExt.value, INHIBIT_ANY_POLICY_OID);
            }
            const subjectKeyIdentifierExt = byOid.get(SUBJECT_KEY_IDENTIFIER_OID);
            if (subjectKeyIdentifierExt !== undefined) {
                // kFailedParsingSubjectKeyIdentifier (parsed_certificate.cc:267-275).
                parseSubjectKeyIdentifier(subjectKeyIdentifierExt.value, SUBJECT_KEY_IDENTIFIER_OID);
            }
            const authorityKeyIdentifierExt = byOid.get(AUTHORITY_KEY_IDENTIFIER_OID);
            if (authorityKeyIdentifierExt !== undefined) {
                // kFailedParsingAuthorityKeyIdentifier (parsed_certificate.cc:278-287).
                parseAuthorityKeyIdentifier(authorityKeyIdentifierExt.value, AUTHORITY_KEY_IDENTIFIER_OID);
            }
            o = extWrapper.end;
        } else if (tag === 0xa1 || tag === 0xa2) {
            // issuerUniqueID / subjectUniqueID — skip.
            o = readTlv(buf, o).end;
        } else {
            // Unknown trailing element — stop scanning.
            break;
        }
    }

    // Fall back to the subject's CN if no SAN DNS names were present.
    if (subjectAltNames.length === 0) {
        commonName = parseCommonName(buf, subjectTlv.start, subjectTlv.end);
    }

    // Outer signatureAlgorithm (skip) + signatureValue.
    // The TBS signature OID is authoritative for the scheme; the outer one
    // must match it but we don't re-derive the scheme from it here.
    const signatureAlgorithmEnd = readTlv(buf, tbs.end).end;
    const sigValueTlv = readTlv(buf, signatureAlgorithmEnd);
    if (sigValueTlv.tag !== 0x03) {
        throw new TlsHandshakeError("certificate", {
            cause: new Error(`expected signatureValue BIT STRING, got tag 0x${sigValueTlv.tag.toString(16)}`),
        });
    }
    // signatureValue is a BIT STRING: first content byte is the "unused bits" count.
    const signatureValue = buf.subarray(sigValueTlv.valueStart + 1, sigValueTlv.end);

    const parsed: ParsedCertificate = {
        tbsBytes,
        subjectPublicKeyInfo,
        subjectAltNames: Object.freeze(subjectAltNames),
        notBefore,
        notAfter,
        keyUsageDigitalSignature,
        keyUsageKeyEncipherment,
        keyUsagePresent,
        keyUsageKeyCertSign,
        extensions: extensionInventory,
        extendedKeyUsagePresent,
        extendedKeyUsage,
        signatureAlgorithm,
        selfSigned,
        signatureValue,
        issuer,
        isCa,
        subjectDn,
        issuerDn,
        pathLenConstraint,
        // The strict parse-time results the name-constraint engine consumes:
        // the parsed SAN (null when the extension is absent) and the parsed
        // nameConstraints (null when absent). The subject/issuer RDNSequence
        // VALUEs (outer SEQUENCE tag stripped) are the DN-matching operands —
        // the same form BoringSSL passes as normalized_subject() /
        // directoryName constraint bytes.
        sanNames: sanDetails,
        nameConstraints,
        subjectNameValue: buf.subarray(subjectTlv.valueStart, subjectTlv.end),
        issuerNameValue: buf.subarray(issuerTlv.valueStart, issuerTlv.end),
    };
    // Under exactOptionalPropertyTypes, an optional `?:` property must be
    // omitted rather than set to undefined. Only attach `commonName` when we
    // found one.
    if (commonName !== undefined) {
        return { ...parsed, commonName };
    }
    return parsed;
}

/**
 * Validate that a certificate is valid for the given hostname per RFC 6125.
 * (Moved to {@link ./hostname.js} — re-exported here for the stable import path.)
 */
export { validateHostname, matchDnsName } from "./hostname.js";

/**
 * Verify a certificate chain against trust anchors (RFC 5280 §6.1).
 *
 * The path is BUILT from the leaf: at each step the issuer is found among the
 * trust anchors (preferred) and the remaining server-sent certificates — or a
 * self-signed certificate matches an anchor by identity (subject DN + SPKI
 * bytes), which ends the path without any signature verification. Candidates
 * are searched depth-first with backtracking, and every completed candidate
 * path is checked (validity window, basicConstraints/keyCertSign,
 * pathLenConstraint); the first FULLY VALID path wins, so the outcome never
 * depends on the order the server chose. Building IS the chain verification —
 * no signature pair is verified twice. The server may omit the root (the
 * normal case), send it, order intermediates arbitrarily, or add unrelated
 * certificates; none of that is special-cased.
 *
 * Check order: hostname (always, first — the cheap, always-applicable check),
 * then the no-anchors guard, then the signature-algorithm policy, then the
 * builder (which runs the path checks per candidate path).
 *
 * Failures are typed: {@link TlsCertificateError} carries a discriminated
 * `reason` ("no-anchors", "no-issuer", "bad-signature", "expired",
 * "not-yet-valid", "not-a-ca", "missing-key-cert-sign", "path-too-long" and —
 * for the chrome/custom modes — "hostname-mismatch", "weak-signature",
 * "weak-key", "missing-digital-signature", "self-signed", "untrusted-root").
 *
 * `policy` (a resolved chrome/custom verification policy) switches on the
 * mode extras: the Chromium-parity hostname matcher, the SHA-1 leniency flag,
 * the leaf digitalSignature requirement, the self-signed/untrusted-root
 * leniency flags and classification, and the path-builder policy extras (key
 * strength, validity tolerance, enforcement toggles, intermediate cap).
 * Omitted = the legacy behaviour: the RFC 6125 matcher with CommonName
 * fallback, no key-strength check, strict validity, no classification.
 *
 * Signature verification is delegated to @browsercore/crypto.
 */
export function verifyChain(
    chain: CertificateChain,
    trustAnchors: readonly TrustAnchor[],
    hostname: string,
    now: number,
    provider: CryptoProvider,
    policy?: ResolvedCertificatePolicy,
    handshakeVersion: "tls12" | "tls13" = "tls13",
): Promise<void> {
    // Not async: crypto.verifySignature returns a synchronous boolean (awaiting it
    // would be an error). Synchronous throws are caught and returned as a rejected
    // promise so callers can await uniformly; the original TlsHandshakeError is
    // propagated as-is (not re-wrapped) so its type reaches the caller.
    try {
        // The anchor list the leniency flags may extend (self-signed leaf /
        // server-sent self-signed root as candidate anchors); never the
        // caller's array itself.
        let effectiveAnchors = trustAnchors;
        // 1. Hostname validation against the leaf — FIRST: it is the cheap,
        //    always-applicable check and names the failure the caller cares
        //    about most. chrome/custom use the Chromium-parity matcher; the
        //    legacy path keeps the RFC 6125 matcher, its CommonName fallback
        //    driven by the resolved policy's flag (always true there). The
        //    leaf's iPAddress SAN octets ride along on both paths: an
        //    IP-literal host is matched per Chromium's rule in every
        //    verifying mode (#114).
        const isMode = policy !== undefined && (policy.mode === "chrome" || policy.mode === "custom");
        if (policy === undefined || !isMode || policy.verifyHostname) {
            const matched = isMode
                ? validateHostnameChrome(chain.leaf, hostname, {
                    ipAddresses: chain.leaf.sanNames?.ipAddresses,
                    allowCommonNameFallback: policy?.allowCommonNameFallback ?? false,
                })
                : validateHostname(chain.leaf, hostname, policy?.allowCommonNameFallback ?? true, chain.leaf.sanNames?.ipAddresses);
            if (!matched) {
                throw new TlsCertificateError(
                    "hostname-mismatch",
                    `hostname "${hostname}" does not match leaf certificate`,
                );
            }
        }

        // 2. An empty anchor list must never succeed vacuously — there is
        //    nothing the path could anchor to.
        if (effectiveAnchors.length === 0) {
            throw new TlsCertificateError(
                "no-anchors",
                "no trust anchors supplied: the certificate path cannot be anchored",
            );
        }

        // 3. Signature-algorithm policy for the direct caller (verifyChain is
        //    exported and must hold the same guarantee as
        //    validateCertificateChain's sweep without re-running it): a
        //    rejected algorithm fails with the shared diagnostic BEFORE any
        //    cryptographic operation. Self-signed certificates are exempt for
        //    the same reason the sweep exempts them — their signature covers
        //    nothing the client relies on (trust rests on the anchor match).
        const sent = [chain.leaf, ...chain.intermediates];
        for (const [index, cert] of sent.entries()) {
            if (cert.selfSigned) {
                continue;
            }
            const algorithm = cert.signatureAlgorithm;
            if (algorithm.kind === "rejected") {
                // allowSha1Signatures relaxes exactly the SHA-1 verdicts
                // (sha1WithRSAEncryption, ecdsa-with-SHA1, PSS defaulting to
                // SHA-1); MD5 and non-conforming parameters stay rejected —
                // Chromium's DigestPolicy::kStrong rejects SHA-1 and MD5 is
                // never acceptable (simple_path_builder_delegate.cc:82-83).
                if (policy?.allowSha1Signatures === true && algorithm.reason === "sha1") {
                    continue;
                }
                throw new TlsCertificateError(
                    "weak-signature",
                    rejectedAlgorithmMessage(index, cert, algorithm),
                );
            }
        }

        if (isMode) {
            // 3b. Leaf keyUsage digitalSignature — TLS 1.3 ONLY (BoringSSL
            //     enforces it in the TLS 1.3 certificate handler,
            //     ssl/tls13_both.cc:206-213 at the pin: "TLS 1.3 always uses
            //     certificate keys for signing thus the correct keyUsage is
            //     enforced"; the TLS 1.2 certificate path has no such check,
            //     and Chromium's verifier is version-agnostic for everything
            //     else). A MISSING keyUsage extension is unrestricted
            //     (RFC 5280) and accepted — only present-without-the-bit
            //     rejects.
            const leafKeyUsageEnforced = handshakeVersion !== "tls12";
            if (leafKeyUsageEnforced && chain.leaf.keyUsagePresent && !chain.leaf.keyUsageDigitalSignature) {
                // Typed alert: BoringSSL sends fatal illegal_parameter (47) for
                // this fault (ssl/tls13_both.cc:206-213 at the pin), not the
                // default bad_certificate for certificate-phase failures.
                throw new TlsLeafKeyUsageError(
                    `leaf certificate (issuer DN "${chain.leaf.issuer}") carries a keyUsage extension ` +
                        "without the digitalSignature bit: TLS 1.3 uses certificate keys for signing",
                );
            }

            // 3c. Self-signed leaf (classification + leniency): a self-signed
            //     leaf that is not a pinned anchor is trusted by nobody —
            //     reject with the dedicated reason unless the explicit
            //     leniency flag accepts it (then the leaf itself becomes the
            //     pinned anchor, and the single-certificate path still runs
            //     every path check against it).
            const leafPinned = findPinnedAnchor(chain.leaf, effectiveAnchors);
            if (leafPinned === undefined && chain.leaf.selfSigned) {
                if (!policy.allowSelfSigned) {
                    throw new TlsCertificateError(
                        "self-signed",
                        `leaf certificate (issuer DN "${chain.leaf.issuer}") is self-signed and not a ` +
                            "trust anchor: nothing vouches for it",
                    );
                }
                effectiveAnchors = [...effectiveAnchors, chain.leaf];
            }

            // 3d. allowUntrustedRoot: a server-sent SELF-SIGNED certificate
            //     (usually the root of a private PKI) becomes a candidate
            //     anchor, so a chain that terminates in it is accepted — the
            //     caller explicitly trusted whatever the server presents as
            //     self-signed. Without the flag such a chain fails with the
            //     "untrusted-root" reason (classified below).
            if (policy.allowUntrustedRoot) {
                const selfSignedSent = sent.filter((cert) => cert.selfSigned);
                if (selfSignedSent.length > 0) {
                    effectiveAnchors = [...effectiveAnchors, ...selfSignedSent];
                }
            }
        }

        // 4. Build the path. Every signature verification inside the builder IS
        //    the chain verification, and the builder validates each completed
        //    candidate path (validity, CA flags, path length) so backtracking
        //    can skip routes that would fail a check — the returned path is
        //    the first fully valid one, never verify a pair twice.
        // The builder policy is mapped for EVERY mode (legacy values are the
        // old behaviour: tolerance 0, cap 8, all toggles on, minimumRsaKeyBits
        // 0 = the key-strength check disabled — the legacy path has none).
        const built = buildCertificatePath(
            chain,
            effectiveAnchors,
            provider,
            now,
            policy === undefined
                ? undefined
                : {
                    maxIntermediates: policy.maxIntermediates,
                    validityToleranceSeconds: policy.validityToleranceSeconds,
                    minimumRsaKeyBits: policy.minimumRsaKeyBits,
                    enforceNameConstraints: policy.enforceNameConstraints,
                    enforceServerAuthEku: policy.enforceServerAuthEku,
                    enforceCriticalExtensions: policy.enforceCriticalExtensions,
                    allowSha1Signatures: policy.allowSha1Signatures,
                },
        );
        if (built.kind === "unanchored") {
            // Self-signed/untrusted-root classification (chrome/custom only):
            // a no-issuer failure whose deepest certificate is self-signed is
            // a chain rooted in an authority the caller never supplied.
            const reason: CertificateFailureReason =
                isMode
                && built.reason === "no-issuer"
                && built.certificate.selfSigned
                    ? "untrusted-root"
                    : built.reason;
            const message = reason === "untrusted-root"
                ? `certificate chain ends at a self-signed certificate that is not a trust anchor: ` +
                    `certificate at index ${built.certificateIndex} (issuer DN "${built.certificate.issuer}") is self-signed, ` +
                    "so nothing the caller supplied vouches for the chain"
                : built.message;
            throw new TlsCertificateError(reason, message, built.details === undefined ? undefined : { details: built.details });
        }
        return Promise.resolve();
    } catch (cause) {
        // Every throw in the body is a TlsHandshakeError (an Error); keep the
        // original rejection so its type reaches the caller. Only fall back to a
        // generic TlsError if a non-Error somehow escapes.
        if (cause instanceof Error) {
            return Promise.reject(cause);
        }
        return Promise.reject(ensureTlsError(cause));
    }
}

export { pemToDer } from "./pem.js";

/** The `rejected` variant of {@link CertificateSignatureAlgorithm}. */
export type RejectedSignatureAlgorithm = Extract<CertificateSignatureAlgorithm, { readonly kind: "rejected" }>;

/**
 * Diagnostic message for a certificate carrying a rejected signature
 * algorithm. Names the certificate (chain index + issuer DN), the policy
 * reason and the OID so an operator can identify the offending certificate
 * without re-running the handshake. Shared by verifyChain and the
 * validateCertificateChain policy sweep so the wording has one source.
 */
export function rejectedAlgorithmMessage(
    index: number,
    cert: Certificate,
    rejected: RejectedSignatureAlgorithm,
): string {
    return (
        `certificate at index ${index} (${cert.issuer}) carries a rejected ` +
        `signature algorithm: ${rejected.reason} (OID ${rejected.oid})`
    );
}
