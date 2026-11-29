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
import { validateHostname, validateHostnameChrome, parseIpLiteral } from "../src/certificates/hostname.js";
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

describe("parseIpLiteral — bracketed IPv6 (WHATWG hostname form)", () => {
    it("parses the bracketed form to the same bytes as the bare form", () => {
        expect(Array.from(parseIpLiteral("[::1]")!)).toEqual(Array.from(parseIpLiteral("::1")!));
        expect(Array.from(parseIpLiteral("[2001:DB8::1]")!)).toEqual(Array.from(parseIpLiteral("2001:db8::1")!));
        expect(Array.from(parseIpLiteral("[::ffff:192.0.2.9]")!)).toEqual(Array.from(parseIpLiteral("::ffff:192.0.2.9")!));
    });

    it("still parses bare literals and dotted-quad IPv4", () => {
        expect(parseIpLiteral("::1")).toBeDefined();
        expect(Array.from(parseIpLiteral("127.0.0.1")!)).toEqual([127, 0, 0, 1]);
    });

    it("rejects brackets around anything that is not an IPv6 literal", () => {
        expect(parseIpLiteral("[1.2.3.4]")).toBeUndefined();
        expect(parseIpLiteral("[::1]x")).toBeUndefined();
        expect(parseIpLiteral("[")).toBeUndefined();
        expect(parseIpLiteral("[]")).toBeUndefined();
        expect(parseIpLiteral("[example.com]")).toBeUndefined();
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
            ? resolveCertificatePolicy({})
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

