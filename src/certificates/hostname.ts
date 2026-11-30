/**
 * Hostname validation against a parsed certificate.
 *
 * TWO matchers live here:
 *
 * - {@link validateHostname} — the RFC 6125 matcher: SAN dNSNames
 *   first, then the legacy CommonName when the certificate carries no SAN
 *   dNSNames; a single left-most-label wildcard without further restrictions.
 *   An exported utility for RFC 6125 semantics — no verification mode runs
 *   it (every verifying mode uses the Chromium-parity matcher below). For an
 *   IP-LITERAL reference it follows Chromium's IP rule — the rule BOTH
 *   matchers share (x509_certificate.cc:462-467 at tag 140.0.7339.207): only
 *   the leaf's `iPAddress` SAN octets are compared, byte-exact per family;
 *   the CommonName and every dNSName (wildcards included) are never
 *   consulted for an IP host. The caller threads the leaf's IP SANs via the
 *   optional `ipAddresses` parameter (the contract `Certificate` type
 *   carries only dNSNames; `ParsedCertificate.sanNames.ipAddresses` has the
 *   octets).
 * - {@link validateHostnameChrome} — the Chromium 140 matcher (the matcher of
 *   EVERY verifying mode: the default and explicit `"chrome"`/`"custom"`),
 *   mirroring `X509Certificate::VerifyHostname` (net/cert/x509_certificate.cc:435-568 at
 *   tag 140.0.7339.207) rule by rule:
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
 * Both matchers classify the reference host through {@link classifyIpHost} —
 * ONE faithful port of Chromium's host classification
 * (CanonicalizeHostSupportsBareIPV6 → CanonicalizeHost →
 * DoCanonicalizeIPAddress, url/url_canon_ip.{h,cc}: IPv4 via
 * IPv4ComponentToNumber/DoIPv4AddressToNumber — hex, octal, short and
 * trailing-dot forms included; IPv6 via DoParseIPv6 +
 * CheckIPv6ComponentsSize + DoIPv6AddressToNumber; CanonHostInfo::BROKEN for
 * IP-like-but-invalid input), with THREE outcomes used consistently by BOTH
 * matchers and the ClientHello SNI gate:
 *
 *   - IPv4 (4 octets) / IPv6 (16 octets, never folded) → compare ONLY
 *     `iPAddress` SAN octets, byte-exact per family;
 *   - BROKEN (IP-like but invalid) → FAIL CLOSED: in Chrome such a URL never
 *     reaches TLS at all (CanonicalizeHost clears a BROKEN host,
 *     net/base/url_util.cc — navigation fails before any socket), so no SNI
 *     is sent and no SAN/CN ever matches;
 *   - not IP-like (a DNS name) → the per-matcher DNS rules below.
 *
 * The bracketed IPv6 form ("[::1]") is accepted alongside the bare form —
 * the WHATWG URL hostname keeps the brackets, and the oracle classifies the
 * two identically (CanonicalizeHostSupportsBareIPV6 brackets a colon
 * -containing host before the canonicalizer, net/base/url_util.cc:360-366).
 *
 * `parseIpLiteral` and `classifyIpHost` are pure so IP-literal detection and
 * the byte comparison are unit-testable without sockets.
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
    // Chromium classifies the reference host ONCE (VerifyHostname
    // :453-467, CanonicalizeHostSupportsBareIPV6 → CanonicalizeHost →
    // DoCanonicalizeIPAddress): IPv4 (4 octets) / IPv6 (16 octets) compare
    // ONLY cert_san_ip_addrs, byte exact (:462-467) — the DNS loop and the
    // CommonName are unreachable for them. A BROKEN classification (IP-like
    // but invalid: `url/url_canon_ip.cc` DoCanonicalizeIPv4Address /
    // DoCanonicalizeIPv6Address → CanonHostInfo::BROKEN; CanonicalizeHost
    // then clears the host, net/base/url_util.cc:331-344) leaves VerifyHostname
    // an empty reference name, which matches NOTHING (:458-459) — no SAN, no
    // CommonName. The DNS-reference path below keeps the legacy matcher's own
    // comparison rules unchanged.
    const classified = classifyIpHost(hostname);
    if (classified !== undefined) {
        if (classified.kind === "broken") {
            return false;
        }
        return (ipAddresses ?? []).some((entry) => sameIpBytes(entry, classified.bytes));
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
 * Canonicalize the reference host exactly as `X509Certificate::VerifyHostname`
 * does: ASCII-lowercase, classify the host through Chromium's URL
 * canonicalizer classification ({@link classifyIpHost} — IPv4 / IPv6 /
 * BROKEN), and only for a hostname run the DNS-path normalization (:475-482 —
 * "." fails, exactly one trailing dot popped, then
 * IsCanonicalizedHostCompliant). A BROKEN host leaves VerifyHostname an empty
 * reference name (:458-459), which matches nothing — so it maps to the
 * unmatchable DNS form here (fail closed). The trailing dot therefore must
 * NOT be stripped before classification: the IPv4 canonicalizer consumes one
 * terminal dot itself (url/url_canon_ip.h DoIPv4AddressToNumber), and a host
 * like "1.2.3.4.." is BROKEN-turned-hostname in Chrome too.
 */
function canonicalizeReferenceHost(hostname: string): CanonicalReference {
    const name = toAsciiLowercase(hostname);
    if (name.includes("\0")) {
        return { kind: "dns", name: "" };
    }
    const classified = classifyIpHost(name);
    if (classified !== undefined) {
        if (classified.kind === "broken") {
            // CanonicalizeHost cleared the host (net/base/url_util.cc:331-344,
            // family BROKEN) → VerifyHostname :458-459: empty reference, no
            // match against anything.
            return { kind: "dns", name: "" };
        }
        return { kind: "ip", name, bytes: classified.bytes };
    }
    // DNS path (x509_certificate.cc:475-482): a bare "." fails, and exactly
    // one trailing dot is popped ("normalize it as if it was relative").
    let dnsName = name;
    if (dnsName.endsWith(".")) {
        dnsName = dnsName.slice(0, -1);
    }
    if (dnsName.length === 0 || dnsName.includes("\0") || !isCompliantDnsHost(dnsName)) {
        return { kind: "dns", name: "" };
    }
    return { kind: "dns", name: dnsName };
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
// Chromium host classification — ONE faithful port used by BOTH hostname
// matchers and the ClientHello SNI gate.
//
// Ports url/url_canon_ip.{h,cc} at tag 140.0.7339.207, the classification
// `X509Certificate::VerifyHostname` runs on the reference host
// (net/cert/x509_certificate.cc:453-467 via CanonicalizeHostSupportsBareIPV6,
// net/base/url_util.cc:360-366) and — through IPAddress::AssignFromIPLiteral
// → internal::ParseIPLiteralToBytes (net/base/ip_address.h:124-153), the
// function behind HostIsIPAddressNoBrackets (net/socket/
// ssl_client_socket_impl.cc:144-150) — Chrome's SNI gate as well. Both gates
// call the SAME url::IPv4AddressToNumber / url::IPv6AddressToNumber; the
// canonicalizer wrappers (DoCanonicalizeIPv4Address / DoCanonicalizeIPv6Address)
// add the third outcome, CanonHostInfo::BROKEN (url/url_canon.h:388-399 —
// "Almost an IP, but was not canonicalized").
//
// Outcomes, for EVERY consumer here:
//   - ipv4  → 4 network-order octets (the URL canonicalizer accepts the
//     non-canonical spellings — hex "0x7f.1", octal "010.0.0.1", short
//     "127.1", "1", one trailing dot — and GURL rewrites them to dotted
//     decimal before any socket exists, which is why Chrome sends no SNI and
//     compares 4 SAN octets for them);
//   - ipv6  → 16 network-order octets, never folded to IPv4 (an IPv4-mapped
//     textual form is a 16-octet address);
//   - broken → IP-like but invalid. In Chrome such a URL never reaches TLS at
//     all: CanonicalizeHost clears a BROKEN host (net/base/url_util.cc
//     CanonicalizeHost: family BROKEN → canon_host.clear()), navigation fails
//     before a socket is opened, and VerifyHostname's empty reference matches
//     nothing (:458-459). There is no Chrome TLS datum to copy for this class
//     — both gates here FAIL CLOSED: no server_name extension is sent and no
//     SAN/CN ever matches.
// ---------------------------------------------------------------------------

/** The three Chromium canonicalizer outcomes for an IP-like host. */
export type IpHostClassification =
    | { readonly kind: "ipv4"; readonly bytes: Uint8Array }
    | { readonly kind: "ipv6"; readonly bytes: Uint8Array }
    | { readonly kind: "broken" };

/**
 * Classify `host` exactly as Chromium's host canonicalizer does
 * (CanonicalizeHostSupportsBareIPV6 → CanonicalizeHost →
 * CanonicalizeIPAddress). Returns `undefined` when the host is not IP-like at
 * all — a DNS name (CanonHostInfo::NEUTRAL). Bracketed and bare IPv6 are
 * accepted alike (brackets are this stack's URL host form; the oracle wraps a
 * colon-containing host in brackets before the canonicalizer,
 * net/base/url_util.cc:360-366).
 */
export function classifyIpHost(host: string): IpHostClassification | undefined {
    // CanonicalizeHostSupportsBareIPV6 (net/base/url_util.cc:360-366) brackets
    // a colon-containing host before the canonicalizer — which is what makes
    // bare and bracketed IPv6 classify identically. An already-bracketed host
    // goes in AS-IS (the IPv4 parser rejects the leading '[', the IPv6 parser
    // consumes the bracket pair; "[1.2.3.4]" is therefore BROKEN, exactly as
    // in Chrome).
    const alreadyBracketed = host.startsWith("[") && host.endsWith("]") && host.length >= 2;
    const canonicalizerInput = host.includes(":") && !alreadyBracketed ? `[${host}]` : host;
    // DoCanonicalizeIPv4Address first (url/url_canon_ip.cc:17-47).
    const ipv4 = ipv4AddressToNumber(canonicalizerInput);
    if (ipv4 !== "neutral") {
        // "Definitely an IPv4 address" or "Definitely broken" — the canonicalizer
        // stops here either way (BROKEN is final, never retried as IPv6/DNS).
        return ipv4 === "broken" ? { kind: "broken" } : { kind: "ipv4", bytes: ipv4.bytes };
    }
    // DoCanonicalizeIPv6Address second (url/url_canon_ip.cc:84-125).
    const ipv6 = ipv6AddressToNumber(canonicalizerInput);
    if (ipv6 !== null) {
        return { kind: "ipv6", bytes: ipv6.bytes };
    }
    // "If it's not an IPv6 address, scan for characters that should *only*
    // exist in an IPv6 address" (DoCanonicalizeIPv6Address): '[' ']' ':' make
    // the host BROKEN; a string with none of them stays NEUTRAL — a hostname.
    for (const ch of canonicalizerInput) {
        if (ch === "[" || ch === "]" || ch === ":") {
            return { kind: "broken" };
        }
    }
    return undefined;
}

/**
 * Parse an IP literal into its 4-byte (IPv4) or 16-byte (IPv6) network-order
 * form; undefined when `host` is not a USABLE IP literal — a DNS name, or an
 * IP-like but BROKEN form (which matches nothing and must not be dialled).
 * Both the matchers and the SNI gate use {@link classifyIpHost} directly to
 * tell those two apart.
 */
export function parseIpLiteral(host: string): Uint8Array | undefined {
    const classified = classifyIpHost(host);
    return classified === undefined || classified.kind === "broken" ? undefined : classified.bytes;
}

// ---------------------------------------------------------------------------
// url::IPv4AddressToNumber — the faithful port (url/url_canon_ip.h
// IPv4ComponentToNumber + DoIPv4AddressToNumber).
// ---------------------------------------------------------------------------

type Ip4Component = { readonly family: "ipv4"; readonly value: bigint } | "broken" | "neutral";

/** SharedCharTypes: decimal digit / hex digit / octal digit. */
function isCharOfType(ch: string, base: 8 | 10 | 16): boolean {
    const code = ch.codePointAt(0) ?? 0;
    if (code >= 0x30 && code <= 0x39) {
        // 0-9 are decimal and hex digits; octal stops at 7.
        return base === 8 ? code <= 0x37 : true;
    }
    if (base === 16) {
        return (code >= 0x41 && code <= 0x46) || (code >= 0x61 && code <= 0x66); // A-F, a-f
    }
    return false;
}

/**
 * IPv4ComponentToNumber: one dot-separated component to its numeric value.
 * Base detection on the leading '0' ("0x" hex, any other leading zero octal),
 * leading zeros consumed beyond the prefix, non-base DECIMAL digits mark the
 * component broken-octal, ≥0x80 bytes are non-numeric, the value buffer caps
 * at 16 digits (excess digits are validated but not buffered — the oracle's
 * kMaxComponentLen quirk), uint32 overflow is BROKEN.
 */
function ipv4ComponentToNumber(component: string): Ip4Component {
    // Empty components are considered non-numeric.
    if (component.length === 0) {
        return "neutral";
    }
    // Figure out the base.
    let base: 8 | 10 | 16;
    let basePrefixLen = 0;
    if (component[0] === "0") {
        if (component.length === 1) {
            base = 10; // a standalone zero
        } else if (component[1] === "X" || component[1] === "x") {
            base = 16;
            basePrefixLen = 2;
        } else {
            base = 8;
            basePrefixLen = 1;
        }
    } else {
        base = 10;
    }
    // Extend the prefix to consume all leading zeros.
    while (basePrefixLen < component.length && component[basePrefixLen] === "0") {
        basePrefixLen++;
    }
    let mayBeBrokenOctal = false;
    const digits: string[] = [];
    for (let i = basePrefixLen; i < component.length; i++) {
        const code = component.codePointAt(i) ?? 0;
        if (code >= 0x80) {
            return "neutral";
        }
        const ch = component[i] ?? "";
        if (!isCharOfType(ch, base)) {
            if (isCharOfType(ch, 10)) {
                // Entirely numeric components with leading 0s that aren't
                // octal are considered broken.
                mayBeBrokenOctal = true;
            } else {
                return "neutral";
            }
        }
        // Fill the buffer, if there's space remaining (kMaxComponentLen = 16);
        // the check allows verifying that all characters are numeric even
        // when some don't fit.
        if (digits.length < 16) {
            digits.push(ch);
        }
    }
    if (mayBeBrokenOctal) {
        return "broken";
    }
    const value = BigInt(`${base === 16 ? "0x" : base === 8 ? "0o" : ""}${digits.length === 0 ? "0" : digits.join("")}`);
    // Check for 32-bit overflow.
    if (value > 0xffffffffn) {
        return "broken";
    }
    return { family: "ipv4", value };
}

type Ip4Address = { readonly bytes: Uint8Array; readonly numComponents: number } | "broken" | "neutral";

/**
 * DoIPv4AddressToNumber: one terminal dot ignored, components parsed
 * RIGHT-TO-LEFT (1 to 4, more is BROKEN; a non-numeric rightmost component
 * is NEUTRAL — a hostname, a non-numeric later one is BROKEN), then the
 * rightmost component fills the remaining low bytes big-endian with a
 * residual-bits overflow check.
 */
function ipv4AddressToNumber(spec: string): Ip4Address {
    // Ignore terminal dot, if present.
    let host = spec;
    if (host.length > 0 && host.endsWith(".")) {
        host = host.slice(0, -1);
    }
    // Do nothing if empty.
    if (host.length === 0) {
        return "neutral";
    }
    // Components are populated front to back, the first corresponding to the
    // LAST textual component (early exit when it isn't a number).
    const componentValues: bigint[] = [];
    let currentComponentEnd = host.length;
    let currentPosition = host.length;
    for (;;) {
        if (currentPosition !== 0 && host[currentPosition - 1] !== ".") {
            currentPosition--;
            continue;
        }
        const component = ipv4ComponentToNumber(host.slice(currentPosition, currentComponentEnd));
        if (typeof component === "string") {
            // NEUTRAL is only a hostname outcome while it is the FIRST
            // (rightmost) component; later it — like BROKEN — fails the
            // address outright.
            if (component === "neutral" && componentValues.length === 0) {
                return "neutral";
            }
            return "broken";
        }
        componentValues.push(component.value);
        // If this is the final component, nothing else to do.
        if (currentPosition === 0) {
            break;
        }
        // If there are more than 4 components, fail.
        if (componentValues.length === 4) {
            return "broken";
        }
        currentComponentEnd = currentPosition - 1;
        currentPosition--;
    }
    const existing = componentValues.length;
    const address = new Uint8Array(4);
    // Process all components but the last, each within an 8-bit field.
    for (let i = existing - 1; i > 0; i--) {
        const value = componentValues[i] ?? 0n;
        if (value > 0xffn) {
            return "broken";
        }
        address[existing - i - 1] = Number(value);
    }
    // The last component fills the remaining bytes, big-endian, and its
    // residual bits are an overflow.
    let lastValue = componentValues[0] ?? 0n;
    for (let i = 3; i >= existing - 1; i--) {
        address[i] = Number(lastValue & 0xffn);
        lastValue >>= 8n;
    }
    if (lastValue !== 0n) {
        return "broken";
    }
    return { bytes: address, numComponents: existing };
}

// ---------------------------------------------------------------------------
// url::IPv6AddressToNumber — the faithful port (url/url_canon_ip.h
// DoParseIPv6 + CheckIPv6ComponentsSize + DoIPv6AddressToNumber).
// ---------------------------------------------------------------------------

/** IsHexChar / IsIPv4Char from url_canon_internal.h's SharedCharTypes. */
function isHexChar(ch: string): boolean {
    return isCharOfType(ch, 16);
}
function isIPv4Char(ch: string): boolean {
    return (ch >= "0" && ch <= "9") || ch === ".";
}

/** The parse half: hex components (≤8, ≤4 digits each), at most one "::", and an optional trailing IPv4 component. */
function parseIpv6(text: string): { hexComponents: string[]; indexOfContraction: number; ipv4Component: string | null } | null {
    if (text.length === 0) {
        return null;
    }
    const begin = 0;
    const end = text.length;
    const hexComponents: string[] = [];
    let indexOfContraction = -1;
    let ipv4Component: string | null = null;
    let curComponentBegin = begin;
    for (let i = begin; ; i++) {
        // spec[end] is NUL in the oracle — never a colon.
        const isColon = i < end && text[i] === ":";
        const isContraction = isColon && i < end - 1 && text[i + 1] === ":";
        if (isColon || i === end) {
            const componentLen = i - curComponentBegin;
            // A component should not have more than 4 hex digits.
            if (componentLen > 4) {
                return null;
            }
            // Don't allow empty components — except a contraction at the
            // beginning of the input, or at the end when the contraction
            // directly follows the hex components.
            if (componentLen === 0 && !((isContraction && i === begin) || (i === end && indexOfContraction === hexComponents.length))) {
                return null;
            }
            if (componentLen > 0) {
                // Can't have more than 8 components.
                if (hexComponents.length >= 8) {
                    return null;
                }
                hexComponents.push(text.slice(curComponentBegin, i));
            }
        }
        if (i === end) {
            break;
        }
        if (isContraction) {
            // There can be at most one contraction in the literal.
            if (indexOfContraction !== -1) {
                return null;
            }
            indexOfContraction = hexComponents.length;
            i++; // Consume the colon we peeked.
        }
        if (isColon) {
            curComponentBegin = i + 1;
        } else {
            if ((text.codePointAt(i) ?? 0) >= 0x80) {
                return null; // Not ASCII.
            }
            const ch = text[i] ?? "";
            if (!isHexChar(ch)) {
                // An IPv4 address can only appear at the end — assume the rest
                // of the string is the embedded IPv4 component.
                if (isIPv4Char(ch)) {
                    ipv4Component = text.slice(curComponentBegin, end);
                    break;
                }
                return null;
            }
        }
    }
    return { hexComponents, indexOfContraction, ipv4Component };
}

/** CheckIPv6ComponentsSize: the counts must add up to exactly 128 bits; a contraction spans max(16 − without, 2) bytes. */
function checkIpv6ComponentsSize(hexCount: number, hasIpv4: boolean, hasContraction: boolean): number | null {
    let bytesWithoutContraction = hexCount * 2;
    if (hasIpv4) {
        bytesWithoutContraction += 4;
    }
    let contractionBytes = 0;
    if (hasContraction) {
        contractionBytes = 16 - bytesWithoutContraction;
        if (contractionBytes < 2) {
            contractionBytes = 2;
        }
    }
    return bytesWithoutContraction + contractionBytes === 16 ? contractionBytes : null;
}

type Ip6Address = { readonly bytes: Uint8Array } | null;

/**
 * DoIPv6AddressToNumber: the input is bracket-bound ('[' … ']'), parsed per
 * {@link parseIpv6}, size-checked, then filled left-to-right — hex groups in
 * order, zero bytes for the contraction, and (when present) an embedded
 * dotted-quad tail that the URL standard requires to be exactly four
 * decimal parts with no terminal dot.
 */
function ipv6AddressToNumber(spec: string): Ip6Address {
    // Make sure the component is bounded by '[' and ']'.
    if (spec.length === 0 || spec[0] !== "[" || spec.at(-1) !== "]") {
        return null;
    }
    const parsed = parseIpv6(spec.slice(1, -1));
    if (parsed === null) {
        return null;
    }
    const contractionBytes = checkIpv6ComponentsSize(
        parsed.hexComponents.length,
        parsed.ipv4Component !== null,
        parsed.indexOfContraction !== -1,
    );
    if (contractionBytes === null) {
        return null;
    }
    const address = new Uint8Array(16);
    let cursor = 0;
    for (let i = 0; i <= parsed.hexComponents.length; i++) {
        // Append the contraction if it appears before this component.
        if (i === parsed.indexOfContraction) {
            for (let j = 0; j < contractionBytes; j++) {
                address[cursor++] = 0;
            }
        }
        if (i !== parsed.hexComponents.length) {
            const value = Number.parseInt(parsed.hexComponents[i] ?? "", 16);
            address[cursor++] = (value & 0xff00) >> 8;
            address[cursor++] = value & 0xff;
        }
    }
    if (parsed.ipv4Component !== null) {
        // "The URL standard requires the embedded IPv4 address to be
        // concisely composed of 4 parts and disallows terminal dots."
        const trailingDot = parsed.ipv4Component.endsWith(".");
        const embedded = ipv4AddressToNumber(parsed.ipv4Component);
        if (typeof embedded === "string" || embedded.numComponents !== 4 || trailingDot) {
            return null;
        }
        address.set(embedded.bytes, cursor);
    }
    return { bytes: address };
}

/** Byte equality of two IP octet strings — different families never match. */
function sameIpBytes(a: Uint8Array, b: Uint8Array): boolean {
    if (a.length !== b.length) {
        return false;
    }
    return a.every((byte, index) => byte === (b[index] ?? -1));
}
