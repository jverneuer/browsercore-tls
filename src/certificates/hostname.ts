/**
 * Hostname validation against a parsed certificate.
 *
 * TWO matchers live here:
 *
 * - {@link validateHostname} — the legacy matcher (RFC 6125): SAN dNSNames
 *   first, then the legacy CommonName when the certificate carries no SAN
 *   dNSNames; a single left-most-label wildcard without further restrictions.
 *   It is the matcher of the ABSENT verification mode. For an IP-LITERAL
 *   reference it follows Chromium's IP rule — the rule BOTH matchers share
 *   (x509_certificate.cc:462-467 at tag 140.0.7339.207): only the leaf's
 *   `iPAddress` SAN octets are compared, byte-exact per family; the
 *   CommonName and every dNSName (wildcards included) are never consulted
 *   for an IP host. The caller threads the leaf's IP SANs via the optional
 *   `ipAddresses` parameter (the contract `Certificate` type carries only
 *   dNSNames; `ParsedCertificate.sanNames.ipAddresses` has the octets).
 * - {@link validateHostnameChrome} — the Chromium 140 matcher (the matcher of
 *   the `"chrome"`/`"custom"` verification modes), mirroring
 *   `X509Certificate::VerifyHostname` (net/cert/x509_certificate.cc:435-568 at
 *   tag 140.0.7339.185) rule by rule:
 *
 *     1. An EMPTY SAN set fails outright — "Either a dNSName or iPAddress
 *        subjectAltName MUST be present in order to match" (:437-441). There
 *        is NO CommonName fallback (BoringSSL behaves the same: its
 *        `do_x509_check` skips the CommonName branch under
 *        X509_CHECK_FLAG_NEVER_CHECK_SUBJECT, crypto/x509/v3_utl.cc:975).
 *        `allowCommonNameFallback` restores the fallback as an explicit
 *        leniency.
 *     2. An IP-literal host is matched ONLY against iPAddress SAN entries,
 *        by byte comparison within the same address family (:452-462);
 *        dNSNames (wildcards included) never match an IP host.
 *     3. A DNS host is canonicalized: ASCII-lowercased, one trailing dot
 *        stripped, and it must be DNS-compliant (letters/digits/hyphen
 *        labels; non-ASCII or malformed hosts fail) (:469-478).
 *     4. Wildcards are gated on the REFERENCE host (:490-523): they apply
 *        only when the host has at least three labels (the structural
 *        consequence of Chromium's registry-controlled-domain check — the
 *        public-suffix DATASET itself is not shipped, so a multi-label
 *        public suffix like "co.uk" is not recognized; see the README) and
 *        only when the host is not purely numeric.
 *     5. Per presented dNSName (:529-566): lowercased, one trailing dot
 *        stripped, empty or NUL-containing names skipped; the domain part
 *        (everything from the first dot) must EQUAL the reference's; the
 *        host part (the first label) must equal the reference's first label
 *        — or be exactly "*", which matches only when wildcards are
 *        allowed. A wildcard is therefore the WHOLE left-most label: no
 *        partial-label patterns ("w*.example.com") and no second-level
 *        wildcards ("*.*.example.com").
 *
 * Both matchers accept the IPv6 reference in the bracketed form ("[::1]") —
 * the WHATWG URL hostname keeps the brackets, and Chromium's canonicalizer
 * handles bracketed and bare literals alike
 * (CanonicalizeHostSupportsBareIPV6, net/base/url_util.cc:360-366).
 *
 * `parseIpLiteral` is pure so IP-literal detection and the byte comparison
 * are unit-testable without sockets.
 */

import type { Certificate } from "./certificates.js";

/**
 * Validate that a certificate is valid for the given hostname per RFC 6125.
 *
 * If the cert carries SAN DNS names, one must match (wildcard-aware, matching
 * a single left-most label and NOT crossing dots). Otherwise we fall back to
 * the legacy CommonName. An IP-LITERAL hostname takes Chromium's branch
 * instead (x509_certificate.cc:462-467): ONLY the certificate's `iPAddress`
 * SAN entries are compared, byte-exact per family — the CommonName and the
 * dNSNames (wildcards included) never match an IP host, and no matching IP
 * SAN is a hostname-mismatch failure (Chrome: ERR_CERT_COMMON_NAME_INVALID).
 * The IP SAN octets arrive via `ipAddresses` (4 bytes IPv4 / 16 bytes IPv6 —
 * the parsed certificate's `sanNames.ipAddresses`); without them an
 * IP-literal host never matches. DNS-name matching is unchanged.
 */
export function validateHostname(
    cert: Certificate,
    hostname: string,
    allowCommonNameFallback: boolean = true,
    ipAddresses?: readonly Uint8Array[],
): boolean {
    // An IP-literal reference compares only cert_san_ip_addrs, byte exact
    // (Chromium x509_certificate.cc:462-467) — the DNS loop and the
    // CommonName are unreachable for it. The DNS-reference path below keeps
    // the legacy matcher's own comparison rules unchanged.
    const referenceBytes = parseIpLiteral(hostname);
    if (referenceBytes !== undefined) {
        return (ipAddresses ?? []).some((entry) => sameIpBytes(entry, referenceBytes));
    }
    const names = cert.subjectAltNames;
    if (names.length > 0) {
        return names.some((name) => matchDnsName(name, hostname));
    }
    if (allowCommonNameFallback && cert.commonName !== undefined) {
        return matchDnsName(cert.commonName, hostname);
    }
    return false;
}

/**
 * Options for the Chromium-parity matcher ({@link validateHostnameChrome}).
 */
export interface HostnameMatchOptions {
    /**
     * The certificate's SAN iPAddress entries as raw octets (4 bytes IPv4 /
     * 16 bytes IPv6 — `ParsedCertificate.sanNames.ipAddresses`). Required to
     * match an IP-literal host; without them an IP host never matches.
     */
    readonly ipAddresses?: readonly Uint8Array[] | undefined;
    /**
     * Fall back to the subject CommonName when no SAN dNSName matched. This
     * is the pre-parity matcher's behaviour, preserved as an explicit
     * leniency flag for old internal appliances. Default false.
     */
    readonly allowCommonNameFallback?: boolean | undefined;
}

/**
 * Validate a certificate against a server name with Chromium 140's rules.
 * See the module comment for the rule-by-rule mapping and
 * {@link HostnameMatchOptions} for the two knobs.
 */
export function validateHostnameChrome(
    cert: Certificate,
    hostname: string,
    options: HostnameMatchOptions = {},
): boolean {
    const dnsNames = cert.subjectAltNames;
    const ipAddresses = options.ipAddresses ?? [];
    const reference = canonicalizeReferenceHost(hostname);

    // An IP-literal reference matches ONLY iPAddress SAN entries (Chromium
    // x509_certificate.cc:452-462: early return over cert_san_ip_addrs).
    if (reference.kind === "ip") {
        return ipAddresses.some((entry) => sameIpBytes(entry, reference.bytes));
    }

    // Chromium :437-441: with no SAN name of either kind there is nothing to
    // match — the CommonName is never consulted (unless the explicit leniency
    // flag restores the fallback).
    if (dnsNames.length === 0 && ipAddresses.length === 0) {
        return options.allowCommonNameFallback === true
            && cert.commonName !== undefined
            && matchLegacyDnsPattern(cert.commonName, reference.name);
    }

    for (const presented of dnsNames) {
        if (chromeMatchesDnsName(presented, reference.name, wildcardAllowedFor(reference.name))) {
            return true;
        }
    }
    return false;
}

/** Match a DNS name (possibly wildcard) against a concrete hostname (RFC 6125 §6.4.3). */
export function matchDnsName(pattern: string, hostname: string): boolean {
    const p = pattern.trim().toLowerCase();
    const h = hostname.trim().toLowerCase();
    if (p.length === 0 || h.length === 0) {
        return false;
    }
    // Wildcard: only a leading "*." matches a single non-empty left label.
    if (p.startsWith("*.")) {
        const suffix = p.slice(1); // e.g. ".example.com"
        // The prefix before the suffix must be exactly one label (no dots).
        const prefix = h.slice(0, h.length - suffix.length);
        if (!h.endsWith(suffix)) {
            return false;
        }
        return prefix.length > 0 && !prefix.includes(".");
    }
    return p === h;
}

// ---------------------------------------------------------------------------
// Chromium-parity internals (x509_certificate.cc:435-568).
// ---------------------------------------------------------------------------

/** A canonicalized reference host: either IP bytes or a compliant DNS name. */
type CanonicalReference =
    | { readonly kind: "ip"; readonly name: string; readonly bytes: Uint8Array }
    | { readonly kind: "dns"; readonly name: string };

/** ASCII-lowercase (base::ToLowerASCII — no locale, no Unicode folding). */
function toAsciiLowercase(text: string): string {
    let out = "";
    for (const ch of text) {
        const codePoint = ch.codePointAt(0) ?? 0;
        out += codePoint >= 0x41 && codePoint <= 0x5a ? String.fromCodePoint(codePoint + 0x20) : ch;
    }
    return out;
}

/**
 * Canonicalize the reference host (Chromium CanonicalizeHostSupportsBareIPV6
 + IsCanonicalizedHostCompliant + trailing-dot normalization): lowercased,
 * one trailing dot stripped, recognized as an IP literal or required to be a
 * compliant DNS name. An uncanonicalizable host matches nothing.
 */
function canonicalizeReferenceHost(hostname: string): CanonicalReference {
    let name = toAsciiLowercase(hostname);
    // "If the input name was absolute (included trailing .), normalize it as
    // if it was relative" — exactly one trailing dot is stripped.
    if (name.endsWith(".")) {
        name = name.slice(0, -1);
    }
    if (name.length === 0 || name.includes("\0")) {
        return { kind: "dns", name: "" };
    }
    const ip = parseIpLiteral(name);
    if (ip !== undefined) {
        return { kind: "ip", name, bytes: ip };
    }
    if (!isCompliantDnsHost(name)) {
        return { kind: "dns", name: "" };
    }
    return { kind: "dns", name };
}

/**
 * DNS compliance of an already-canonicalized host (Chromium
 * IsCanonicalizedHostCompliant): only letters, digits, hyphens and dots;
 * every label non-empty; no label starts or ends with a hyphen. IDN names
 * must arrive punycoded (ASCII) — SNI names are ASCII by RFC 6066 §3.
 */
function isCompliantDnsHost(name: string): boolean {
    if (name.length === 0 || name.length > 253) {
        return false;
    }
    for (const label of name.split(".")) {
        if (label.length === 0) {
            return false;
        }
        if (label.startsWith("-") || label.endsWith("-")) {
            return false;
        }
        for (const c of label) {
            const isDigit = c >= "0" && c <= "9";
            const isLower = c >= "a" && c <= "z";
            const isHyphen = c === "-";
            if (!isDigit && !isLower && !isHyphen) {
                return false;
            }
        }
    }
    return true;
}

/**
 * Chromium's wildcard gate (:490-523): wildcards are disallowed when the
 * reference host is itself a registry-controlled domain, and for purely
 * numeric hosts. The registry-controlled-domain DATASET is not shipped —
 * the rule is enforced through its documented structural consequence ("this
 * ensures that all reference domains contain at least three domain
 * components when using wildcards", :510-513): the reference host must have
 * at least three labels. `*.com` / `*.org` therefore never match; a
 * multi-label public suffix (`*.co.uk`) is NOT recognized without the
 * dataset (documented package limit, tracked in #98).
 */
function wildcardAllowedFor(referenceName: string): boolean {
    const labels = referenceName.split(".");
    if (labels.length < 3) {
        return false;
    }
    // "Additionally, do not attempt wildcard matching for purely numeric
    // hostnames." (:519-522)
    return /[^0-9.]/u.test(referenceName);
}

/**
 * Chromium's per-presented-name comparison (:529-566): lowercase + one
 * trailing dot stripped on the presented name; empty/NUL names skipped; the
 * domain part must equal the reference's; the host part must equal the
 * reference's first label, or be exactly "*" — the WHOLE left-most label,
 * only when wildcards are allowed for the reference.
 */
function chromeMatchesDnsName(presentedName: string, referenceName: string, wildcardsAllowed: boolean): boolean {
    // "Catch badly corrupt cert names up front." (:531-534)
    if (presentedName.length === 0 || presentedName.includes("\0")) {
        return false;
    }
    let presented = toAsciiLowercase(presentedName);
    // "Remove trailing dot, if any." (:540-542)
    if (presented.endsWith(".")) {
        presented = presented.slice(0, -1);
    }
    // "The hostname must be at least as long as the cert name it is matching,
    // as we require the wildcard (if present) to match at least one
    // character." (:544-546)
    if (presented.length > referenceName.length) {
        return false;
    }
    // SplitOnChar splits at the FIRST dot.
    const presentedFirstDot = presented.indexOf(".");
    const referenceFirstDot = referenceName.indexOf(".");
    const hasPresentedDot = presentedFirstDot !== -1;
    const hasReferenceDot = referenceFirstDot !== -1;
    const presentedDomain = hasPresentedDot ? presented.slice(presentedFirstDot) : "";
    const referenceDomain = hasReferenceDot ? referenceName.slice(referenceFirstDot) : "";
    const presentedHost = hasPresentedDot ? presented.slice(0, presentedFirstDot) : presented;
    const referenceHost = hasReferenceDot ? referenceName.slice(0, referenceFirstDot) : referenceName;

    if (presentedDomain !== referenceDomain) {
        return false;
    }
    if (presentedHost !== "*") {
        return presentedHost === referenceHost;
    }
    return wildcardsAllowed;
}

/**
 * The legacy one-label wildcard matcher (matchDnsName) restricted to
 * RFC 6125 comparison — the shape the CommonName leniency reuses. The CN is
 * never an IP and never a wildcard in practice; the legacy matcher's rules
 * apply unchanged.
 */
function matchLegacyDnsPattern(pattern: string, hostname: string): boolean {
    return matchDnsName(pattern, hostname);
}

// ---------------------------------------------------------------------------
// IP-literal parsing (Chromium CanonicalizeHost → url::IPv4/IPv6 parsers).
// ---------------------------------------------------------------------------

/**
 * Parse an IP literal into its 4-byte (IPv4) or 16-byte (IPv6) network-order
 * form; undefined when `host` is not an IP literal. Mirrors the forms
 * Chromium's URL canonicalization accepts: strict dotted-quad IPv4, and
 * IPv6 with optional "::" compression and an embedded IPv4 tail
 * ("::ffff:192.0.2.9"). Leading zeros are rejected for IPv4 parts (URL
 * Standard §IPv4-parser) and capped at 4 hex digits for IPv6 groups.
 *
 * An IPv6 literal is accepted both BARE ("::1") and BRACKETED ("[::1]"): the
 * brackets are URL syntax, not part of the address, and Chromium's
 * CanonicalizeHostSupportsBareIPV6 canonicalizes the two forms identically
 * (net/base/url_util.cc:360-366 — a host containing ":" reaches the URL
 * canonicalizer's bracketed IPv6 parser either way). A bracket pair around
 * anything that is not a valid IPv6 literal is not an IP literal.
 */
export function parseIpLiteral(host: string): Uint8Array | undefined {
    if (host.startsWith("[") && host.endsWith("]") && host.length >= 2) {
        return parseIpv6Literal(host.slice(1, -1));
    }
    if (host.includes(":")) {
        return parseIpv6Literal(host);
    }
    return parseIpv4Literal(host);
}

/** Strict dotted-quad IPv4 (no leading zeros, each octet 0-255). */
function parseIpv4Literal(host: string): Uint8Array | undefined {
    const parts = host.split(".");
    if (parts.length !== 4) {
        return undefined;
    }
    const out = new Uint8Array(4);
    for (const [index, part] of parts.entries()) {
        if (!/^[0-9]+$/u.test(part) || (part.length > 1 && part[0] === "0")) {
            return undefined;
        }
        const value = Number(part);
        if (value > 255) {
            return undefined;
        }
        out[index] = value;
    }
    return out;
}

/**
 * IPv6 textual form → 16 bytes. Handles "::" zero compression (at most
 * once), 2-4 hex digit groups, and one embedded dotted-quad IPv4 tail
 * replacing the last two groups (RFC 4291 §2.2 form 3).
 */
function parseIpv6Literal(host: string): Uint8Array | undefined {
    const groups = new Uint16Array(8);
    let head = "";
    let tail = "";
    const doubleColon = host.indexOf("::");
    if (doubleColon === -1) {
        head = host;
    } else {
        // At most one "::" — a second occurrence makes the literal invalid.
        if (host.includes("::", doubleColon + 1)) {
            return undefined;
        }
        head = host.slice(0, doubleColon);
        tail = host.slice(doubleColon + 2);
    }
    const headGroups = head.length === 0 ? [] : head.split(":");
    const tailGroups = tail.length === 0 ? [] : tail.split(":");
    // An IPv4 tail is the LAST group of either side, dotted-quad shaped.
    let ipv4Bytes: Uint8Array | undefined;
    const lastTail = tailGroups.at(-1);
    if (lastTail !== undefined && lastTail.includes(".")) {
        ipv4Bytes = parseIpv4Literal(lastTail);
        if (ipv4Bytes === undefined) {
            return undefined;
        }
        tailGroups.pop();
    }
    const total = headGroups.length + tailGroups.length;
    if (doubleColon !== -1) {
        if (total > 6 || (total === 0 && host !== "::")) {
            return undefined;
        }
    } else if (total !== 8) {
        return undefined;
    }
    const fill = (group: string, index: number): boolean => {
        if (!/^[0-9a-fA-F]{1,4}$/u.test(group)) {
            return false;
        }
        groups[index] = Number.parseInt(group, 16);
        return true;
    };
    for (const [index, group] of headGroups.entries()) {
        if (!fill(group, index)) {
            return undefined;
        }
    }
    const tailStart = doubleColon === -1
        ? headGroups.length
        : 8 - tailGroups.length - (ipv4Bytes === undefined ? 0 : 2);
    for (const [index, group] of tailGroups.entries()) {
        if (!fill(group, tailStart + index)) {
            return undefined;
        }
    }
    if (ipv4Bytes !== undefined) {
        const tailEnd = tailStart + tailGroups.length;
        const b0 = ipv4Bytes[0] ?? 0;
        const b1 = ipv4Bytes[1] ?? 0;
        const b2 = ipv4Bytes[2] ?? 0;
        const b3 = ipv4Bytes[3] ?? 0;
        groups[tailEnd] = (b0 << 8) | b1;
        groups[tailEnd + 1] = (b2 << 8) | b3;
    }
    const out = new Uint8Array(16);
    for (let i = 0; i < 8; i++) {
        const value = groups[i] ?? 0;
        out[i * 2] = (value >> 8) & 0xff;
        out[i * 2 + 1] = value & 0xff;
    }
    return out;
}

/** Byte equality of two IP octet strings — different families never match. */
function sameIpBytes(a: Uint8Array, b: Uint8Array): boolean {
    if (a.length !== b.length) {
        return false;
    }
    return a.every((byte, index) => byte === (b[index] ?? -1));
}
