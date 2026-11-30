/**
 * IP-literal host identity (#114) — an IP-literal reference identity is
 * matched ONLY against the leaf's iPAddress SAN entries, byte-exact per
 * family, in EVERY verifying mode (the default/legacy matcher included).
 *
 * Oracle (tag 140.0.7339.207):
 *   - net/cert/x509_certificate.cc `X509Certificate::VerifyHostname`
 *     :462-467 — `if (host_info.IsIPAddress())` returns
 *     `base::Contains(cert_san_ip_addrs, ip_addr_string)` over the
 *     `AddressLength()`-byte prefix (url/url_canon.h:412-421: 4 octets IPv4,
 *     16 octets IPv6, network order); the CommonName and the dNSName loop
 *     (:528-562) are unreachable for an IP reference, so wildcards never
 *     match one and "no matching IP SAN" is the hostname-mismatch failure
 *     (ERR_CERT_COMMON_NAME_INVALID).
 *   - url/url_canon_ip.h `DoIPv6AddressToNumber` — an IPv4-mapped literal
 *     ("::ffff:192.0.2.9") parses as a 16-octet IPv6 address; it never folds
 *     to a 4-octet comparison.
 *   - net/base/url_util.cc:360-366 `CanonicalizeHostSupportsBareIPV6` —
 *     bracketed and bare IPv6 literals canonicalize identically (the
 *     WHATWG hostname this stack passes as serverName keeps the brackets).
 *
 * The legacy matcher's DNS-reference rules are pinned unchanged by
 * hostname-verification.test.ts; this file pins the IP branch both matchers
 * now share. The e2e rows run the real SAN parse path through
 * validateCertificateChainForPolicy in the default, chrome and custom modes,
 * for the TLS 1.3 and the TLS 1.2 handshake versions.
 */

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { validateHostname, validateHostnameChrome, parseIpLiteral, classifyIpHost } from "../src/certificates/hostname.js";
import { validateCertificateChainForPolicy, validateParsedCertificateChainForPolicy } from "../src/connection/handshake-messages.js";
import { resolveCertificatePolicy } from "../src/certificates/certificate-policy.js";
import { parseCertificateDetails } from "../src/certificates/certificates.js";
import { pemToDer } from "../src/certificates/pem.js";
import { createTestCryptoProvider } from "./test-helpers.js";

const crypto = createTestCryptoProvider();
const NOW = Math.floor(Date.UTC(2050, 0, 1) / 1000);
const FIXTURES = fileURLToPath(new URL("./fixtures/certs/", import.meta.url));
const fixtureDer = (pair: string, file: string): Uint8Array =>
    pemToDer(readFileSync(`${FIXTURES}${pair}/${file}`, "utf8"));

/** A minimal Certificate record carrying just the names the matcher reads. */
function certWith(names: string[], commonName?: string): Parameters<typeof validateHostnameChrome>[0] {
    return {
        subjectAltNames: names,
        ...(commonName === undefined ? {} : { commonName }),
    } as unknown as Parameters<typeof validateHostnameChrome>[0];
}

const v4San = (a: number, b: number, c: number, d: number): Uint8Array => new Uint8Array([a, b, c, d]);
const loopbackV6San = parseIpLiteral("::1")!;
const docV6San = parseIpLiteral("2001:db8::1")!;
const mappedSan = parseIpLiteral("::ffff:192.0.2.9")!;

// ---------------------------------------------------------------------------
// parseIpLiteral — the bracketed IPv6 form
// ---------------------------------------------------------------------------

/**
 * The classification vector table — one row per Chromium canonicalizer
 * outcome, derived from the port (url/url_canon_ip.{h,cc}: IPv4ComponentToNumber,
 * DoIPv4AddressToNumber, DoParseIPv6, CheckIPv6ComponentsSize,
 * DoIPv6AddressToNumber, DoCanonicalizeIPv4Address / DoCanonicalizeIPv6Address).
 * `expected` is the classifyIpHost outcome: "ipv4" / "ipv6" / "broken", or
 * `undefined` for a DNS name (CanonHostInfo::NEUTRAL).
 */
const CLASSIFICATION_VECTORS: ReadonlyArray<readonly [string, "ipv4" | "ipv6" | "broken" | undefined] | readonly [string, "ipv4" | "ipv6" | "broken" | undefined, readonly number[]]> = [
    // --- canonical IPv4 (DoIPv4AddressToNumber, 4 decimal parts) ---
    ["127.0.0.1", "ipv4", [127, 0, 0, 1]],
    ["192.0.2.5", "ipv4", [192, 0, 2, 5]],
    ["255.255.255.255", "ipv4", [255, 255, 255, 255]],
    ["0.0.0.0", "ipv4", [0, 0, 0, 0]],
    // --- non-canonical IPv4 the oracle ACCEPTS (IPv4ComponentToNumber bases) ---
    ["0x7f.1", "ipv4", [127, 0, 0, 1]], // hex component
    ["0x7f000001", "ipv4", [127, 0, 0, 1]], // single hex component
    ["010.0.0.1", "ipv4", [8, 0, 0, 1]], // octal component
    ["01.2.3.4", "ipv4", [1, 2, 3, 4]], // "01" is valid octal (1)
    ["127.1", "ipv4", [127, 0, 0, 1]], // short form (2 components)
    ["1", "ipv4", [0, 0, 0, 1]], // single component
    ["2130706433", "ipv4", [127, 0, 0, 1]], // single 32-bit component (0x7F000001)
    ["127.0.0.1.", "ipv4", [127, 0, 0, 1]], // one trailing dot is ignored
    // --- IPv4 BROKEN (overflow, too many components, broken octal) ---
    ["0190.1.1.1", "broken"], // octal component with a non-octal digit 9 (0190 = 400 > 255)
    ["08", "broken"], // "8" is not an octal digit
    ["08.2.3.4", "broken"],
    ["256.1.1.1", "broken"], // last-component residual bits
    ["4294967296", "broken"], // 2^32 overflow
    ["1.2.3.4.5", "broken"], // more than 4 components
    // --- DNS names (NEUTRAL — not IP-like at all) ---
    ["example.com", undefined],
    ["0xg1", undefined], // "g" is neither hex nor decimal
    ["", undefined],
    // --- IPv6, bare and bracketed (DoParseIPv6 + CheckIPv6ComponentsSize) ---
    ["::1", "ipv6"],
    ["[::1]", "ipv6"],
    ["::", "ipv6"],
    ["[2001:db8::1]", "ipv6"],
    ["2001:DB8::1", "ipv6"], // hex digits are case-insensitive
    ["::ffff:192.0.2.9", "ipv6"], // the IPv4-mapped form — 16 octets
    ["::ffff:127.0.0.1", "ipv6"],
    ["[::ffff:127.0.0.1]", "ipv6"],
    ["1:2:3:4:5:6:7:8", "ipv6"], // 8 groups, no contraction
    ["::127.0.0.1", "ipv6"], // contraction + a 4-part IPv4 tail
    ["0:0:0:0:0:0:127.0.0.1", "ipv6"],
    ["1:2:3:4:5:6:1.2.3.4", "ipv6"], // full form + IPv4 tail
    ["1:2:3:4:5:6:192.0.2.9", "ipv6"],
    ["::1:2:3:4:5:6:7", "ipv6"], // contraction spans exactly 2 bytes
    ["1:2:3:4:5:6:7::", "ipv6"],
    // --- IPv6 BROKEN (CheckIPv6ComponentsSize / DoParseIPv6 failures) ---
    ["1:2:3:4:5:6::1.2.3.4", "broken"], // contraction squeezed out (18 bytes)
    ["0::0:0:0:0:ffff:1.2.3.4", "broken"], // same shape
    ["1:2:3:4:5:6:7", "broken"], // 7 groups, no contraction (14 bytes)
    ["::1:2:3:4:5:6:7:8", "broken"], // contraction + 8 groups (18 bytes)
    ["1:2:3:4:5:6:7:8:9", "broken"], // 9 groups
    ["1:2:3:4:5:6:1.2.3.4.5", "broken"], // 5-part embedded tail
    ["[1.2.3.4]", "broken"], // brackets around an IPv4: invalid host syntax
    ["[::1]x", "broken"],
    ["::1%25eth0", "broken"], // zone id (WHATWG percent-encoded form)
    ["::1%eth0", "broken"],
    [":::", "broken"],
    ["::1:", "broken"],
];

describe("classifyIpHost — the faithful Chromium canonicalizer port", () => {
    it("classifies every vector exactly as url/url_canon_ip.{h,cc} does", () => {
        for (const [host, expected, bytes] of CLASSIFICATION_VECTORS) {
            const got = classifyIpHost(host);
            const gotKind = got === undefined ? undefined : got.kind;
            expect(gotKind, `classifyIpHost(${JSON.stringify(host)})`).toBe(expected);
            if (bytes !== undefined) {
                expect(Array.from(parseIpLiteral(host)!), `bytes(${JSON.stringify(host)})`).toEqual(bytes);
            }
        }
    });

    it("maps the outcomes onto parseIpLiteral: bytes for ipv4/ipv6, undefined for broken and DNS names", () => {
        expect(parseIpLiteral("127.0.0.1")).toBeDefined();
        expect(parseIpLiteral("0x7f.1")).toBeDefined();
        expect(parseIpLiteral("0190.1.1.1")).toBeUndefined(); // broken — not a usable literal
        expect(parseIpLiteral("1:2:3:4:5:6::1.2.3.4")).toBeUndefined();
        expect(parseIpLiteral("example.com")).toBeUndefined();
    });
});

// ---------------------------------------------------------------------------
// validateHostname — the default mode's matcher gains the IP branch
// ---------------------------------------------------------------------------

describe("validateHostname (default mode) — iPAddress SANs per the oracle", () => {
    it("matches an IPv4 iPAddress SAN byte-exactly, and rejects a different address", () => {
        expect(validateHostname(certWith(["local.test"], "example.com"), "127.0.0.1", true, [v4San(127, 0, 0, 1)])).toBe(true);
        expect(validateHostname(certWith(["local.test"], "example.com"), "127.0.0.1", true, [v4San(127, 0, 0, 2)])).toBe(false);
    });

    it("matches an IPv6 iPAddress SAN across serialisations, including the bracketed reference", () => {
        // [2001:db8::1] and 2001:db8::1 are the same address — the SAN octets
        // were parsed from the expanded form 2001:0db8:0000:...:0001.
        expect(validateHostname(certWith([]), "[2001:db8::1]", true, [docV6San])).toBe(true);
        expect(validateHostname(certWith([]), "2001:DB8::1", true, [docV6San])).toBe(true);
        expect(validateHostname(certWith([]), "[::1]", true, [loopbackV6San])).toBe(true);
        expect(validateHostname(certWith([]), "[2001:db8::2]", true, [docV6San])).toBe(false);
        expect(validateHostname(certWith([]), "[::2]", true, [loopbackV6San])).toBe(false);
    });

    it("treats the IPv4-mapped form as 16 octets — never folded to a 4-octet comparison", () => {
        // The mapped reference matches the mapped SAN (same 16 octets) …
        expect(validateHostname(certWith([]), "::ffff:192.0.2.9", true, [mappedSan])).toBe(true);
        expect(validateHostname(certWith([]), "[::ffff:192.0.2.9]", true, [mappedSan])).toBe(true);
        // … but the mapped SAN never matches the bare IPv4 address (16 vs 4
        // octets — base::Contains is byte-length sensitive), and the IPv4
        // reference never matches a mapped SAN.
        expect(validateHostname(certWith([]), "192.0.2.9", true, [mappedSan])).toBe(false);
        expect(validateHostname(certWith([]), "::ffff:192.0.2.9", true, [v4San(192, 0, 2, 9)])).toBe(false);
    });

    it("never matches across families", () => {
        expect(validateHostname(certWith([]), "0.1.0.2", true, [loopbackV6San])).toBe(false);
        expect(validateHostname(certWith([]), "[::1]", true, [v4San(0, 1, 0, 2)])).toBe(false);
    });

    it("never consults the CommonName for an IP reference — even a CN holding the IP", () => {
        expect(validateHostname(certWith([], "127.0.0.1"), "127.0.0.1", true)).toBe(false);
        expect(validateHostname(certWith([], "127.0.0.1"), "127.0.0.1", true, [])).toBe(false);
        // The leniency flag does not restore the CN for an IP reference.
        expect(validateHostname(certWith([], "127.0.0.1"), "127.0.0.1", true, [])).toBe(false);
    });

    it("never matches a wildcard dNSName against an IP host", () => {
        expect(validateHostname(certWith(["*.example.com"], "127.0.0.1"), "127.0.0.1", true)).toBe(false);
        expect(validateHostname(certWith(["*"]), "127.0.0.1", true)).toBe(false);
    });

    it("never matches a dNSName SAN holding an IP string", () => {
        // RFC 6066 §3 forbids IP literals in dNSName, and Chromium's IP
        // branch only reads cert_san_ip_addrs — a dNSName "127.0.0.1" is
        // invisible to the IP comparison.
        expect(validateHostname(certWith(["127.0.0.1"]), "127.0.0.1", true)).toBe(false);
        expect(validateHostname(certWith(["::1"]), "[::1]", true)).toBe(false);
    });

    it("never matches an IP-like but BROKEN reference — not via SAN, not via a dNSName, not via the CN", () => {
        // Chrome: a BROKEN host clears the canonical host name
        // (net/base/url_util.cc CanonicalizeHost, family BROKEN) and
        // VerifyHostname's empty reference matches nothing (:458-459).
        const squeezed = parseIpLiteral("1:2:3:4:5:6:102:304")!; // the bytes "1:2:3:4:5:6::1.2.3.4" would fold to
        expect(validateHostname(certWith([]), "1:2:3:4:5:6::1.2.3.4", true, [squeezed])).toBe(false);
        expect(validateHostnameChrome(certWith([]), "1:2:3:4:5:6::1.2.3.4", { ipAddresses: [squeezed] })).toBe(false);
        expect(validateHostname(certWith(["0190.1.1.1"]), "0190.1.1.1", true)).toBe(false);
        expect(validateHostname(certWith([], "0190.1.1.1"), "0190.1.1.1", true)).toBe(false);
        expect(validateHostnameChrome(certWith(["0190.1.1.1"]), "0190.1.1.1")).toBe(false);
        expect(validateHostname(certWith(["256.1.1.1"]), "256.1.1.1", true)).toBe(false);
        expect(validateHostname(certWith([], "256.1.1.1"), "256.1.1.1", true, [v4San(1, 0, 1, 1)])).toBe(false);
        expect(validateHostname(certWith(["1:2:3:4:5:6:7"]), "1:2:3:4:5:6:7", true)).toBe(false);
    });

    it("matches the non-canonical IPv4 spellings Chrome accepts, against their rewritten 4 octets", () => {
        // GURL rewrites these at URL level (url/url_canon_ip.h
        // IPv4ComponentToNumber: hex / octal / short / trailing dot), so
        // Chrome compares 4 SAN octets for the REWRITTEN address and sends
        // no SNI for them.
        const spellings: ReadonlyArray<readonly [string, readonly number[]]> = [
            ["0x7f.1", [127, 0, 0, 1]], // hex
            ["010.0.0.1", [8, 0, 0, 1]], // octal 010 = 8
            ["127.1", [127, 0, 0, 1]], // short form
            ["1", [0, 0, 0, 1]],
            ["2130706433", [127, 0, 0, 1]],
            ["127.0.0.1.", [127, 0, 0, 1]], // trailing dot
        ];
        for (const [spelling, bytes] of spellings) {
            expect(validateHostname(certWith([]), spelling, true, [new Uint8Array(bytes)]), spelling).toBe(true);
            expect(validateHostnameChrome(certWith([]), spelling, { ipAddresses: [new Uint8Array(bytes)] }), spelling).toBe(true);
            expect(validateHostnameChrome(certWith([]), spelling, { ipAddresses: [v4San(127, 0, 0, 2)] }), spelling).toBe(false);
        }
    });

    it("does not match an iPAddress SAN entry of an invalid length", () => {
        // Parse time rejects a malformed SAN outright (kFailedParsingIp,
        // pinned in cert-extensions.test.ts); here the matcher-level guard:
        // a non-4/16 entry can never byte-equal a valid reference.
        expect(validateHostname(certWith([]), "127.0.0.1", true, [new Uint8Array([127, 0, 0])])).toBe(false);
        expect(validateHostname(certWith([]), "127.0.0.1", true, [new Uint8Array(5)])).toBe(false);
    });

    it("keeps the DNS-reference rules unchanged (dNSNames, then the CN fallback)", () => {
        expect(validateHostname(certWith(["local.test"]), "local.test", true)).toBe(true);
        expect(validateHostname(certWith([]), "local.test", true, [v4San(127, 0, 0, 1)])).toBe(false);
        expect(validateHostname(certWith([], "local.test"), "local.test", true, [v4San(127, 0, 0, 1)])).toBe(true);
        // A DNS-name reference against a certificate carrying ONLY IP SANs
        // and no CN: no dNSName exists, nothing matches.
        expect(validateHostname(certWith([], "not-the-host.test"), "local.test", true, [v4San(127, 0, 0, 1)])).toBe(false);
    });
});

// ---------------------------------------------------------------------------
// validateHostnameChrome — the bracketed IPv6 reference
// ---------------------------------------------------------------------------

describe("validateHostnameChrome — bracketed IPv6 reference", () => {
    it("matches iPAddress SANs for the bracketed reference and rejects mismatches", () => {
        expect(validateHostnameChrome(certWith([]), "[::1]", { ipAddresses: [loopbackV6San] })).toBe(true);
        expect(validateHostnameChrome(certWith([]), "[2001:DB8::1]", { ipAddresses: [docV6San] })).toBe(true);
        expect(validateHostnameChrome(certWith([]), "[::1]", { ipAddresses: [docV6San] })).toBe(false);
        expect(validateHostnameChrome(certWith(["localhost"]), "[::1]", { ipAddresses: [] })).toBe(false);
    });
});

// ---------------------------------------------------------------------------
// End-to-end rows — the real SAN parse path, every verifying mode, both
// handshake versions
// ---------------------------------------------------------------------------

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

type Mode = "default" | "chrome" | "custom";

async function leafMatches(
    pair: string,
    serverName: string,
    mode: Mode,
    handshakeVersion: "tls13" | "tls12" = "tls13",
): Promise<boolean> {
    try {
        const policy = mode === "default"
            ? resolveCertificatePolicy({ trustAnchors: [fixtureDer(pair, "ca.pem")] })
            : mode === "chrome"
                ? resolveCertificatePolicy({ certificateVerification: "chrome", trustAnchors: [fixtureDer(pair, "ca.pem")] })
                : resolveCertificatePolicy({ certificateVerification: "custom", trustAnchors: [fixtureDer(pair, "ca.pem")] });
        const chain = await validateCertificateChainForPolicy(
            certMessageBody([fixtureDer(pair, "leaf.pem")]),
            serverName,
            policy,
            NOW,
            crypto,
        );
        if (handshakeVersion === "tls13") {
            return true;
        }
        // The TLS 1.2 half runs the SAME parsed chain through the
        // version-scoped entry point (the driver's call shape).
        await validateParsedCertificateChainForPolicy(chain, serverName, policy, NOW, crypto, "tls12");
        return true;
    } catch (e) {
        if ((e as { reason?: string }).reason === "hostname-mismatch") {
            return false;
        }
        throw e;
    }
}

describe("certificate identity end-to-end — IP-literal hosts in every mode", () => {
    it("IPv4 SAN leaf: default, chrome and custom modes match the IP host (both handshake versions)", async () => {
        for (const mode of ["default", "chrome", "custom"] as const) {
            for (const version of ["tls13", "tls12"] as const) {
                expect(await leafMatches("ip-san", "192.0.2.5", mode, version), `${mode}/${version}`).toBe(true);
                expect(await leafMatches("ip-san", "192.0.2.6", mode, version), `${mode}/${version}`).toBe(false);
            }
        }
    });

    it("IPv6 SAN leaf: default, chrome and custom modes match bracketed and bare forms", async () => {
        for (const mode of ["default", "chrome", "custom"] as const) {
            expect(await leafMatches("ip-san-v6", "[::1]", mode), mode).toBe(true);
            expect(await leafMatches("ip-san-v6", "[2001:db8::1]", mode), mode).toBe(true);
            expect(await leafMatches("ip-san-v6", "2001:db8::1", mode), mode).toBe(true);
            expect(await leafMatches("ip-san-v6", "[2001:db8::2]", mode), mode).toBe(false);
            expect(await leafMatches("ip-san-v6", "192.0.2.5", mode), mode).toBe(false);
        }
    });

    it("IPv4-mapped SAN leaf: the mapped reference matches, the bare IPv4 reference does not", async () => {
        for (const mode of ["default", "chrome", "custom"] as const) {
            expect(await leafMatches("ip-san-mapped", "::ffff:192.0.2.9", mode), mode).toBe(true);
            expect(await leafMatches("ip-san-mapped", "192.0.2.9", mode), mode).toBe(false);
        }
    });

    it("a DNS-SAN leaf never matches an IP reference in any mode", async () => {
        // The wildcard family's leaf carries DNS:*.wild.example.com only.
        for (const mode of ["default", "chrome", "custom"] as const) {
            expect(await leafMatches("wildcard", "192.0.2.5", mode), mode).toBe(false);
        }
    });

    it("the parsed fixture leaves expose the IP SAN octets the matchers consume", () => {
        const v4 = parseCertificateDetails(fixtureDer("ip-san", "leaf.pem"));
        expect(v4.sanNames?.ipAddresses.map((bytes) => Array.from(bytes))).toEqual([[192, 0, 2, 5]]);
        const v6 = parseCertificateDetails(fixtureDer("ip-san-v6", "leaf.pem"));
        expect(v6.sanNames?.ipAddresses.map((bytes) => Array.from(bytes))).toEqual([
            Array.from(loopbackV6San),
            Array.from(docV6San),
        ]);
        const mapped = parseCertificateDetails(fixtureDer("ip-san-mapped", "leaf.pem"));
        expect(mapped.sanNames?.ipAddresses.map((bytes) => Array.from(bytes))).toEqual([Array.from(mappedSan)]);
    });
});

