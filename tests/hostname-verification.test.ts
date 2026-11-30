/**
 * Hostname-verification parity (#98) — the Chromium 140 matcher that EVERY
 * verification mode runs (the default and explicit "chrome"/"custom";
 * net/cert/x509_certificate.cc VerifyHostname at tag 140.0.7339.207), against
 * the RFC 6125 matcher that remains exported as the validateHostname utility.
 *
 * Rule-by-rule coverage:
 *   - no CommonName fallback by default (an empty SAN set fails outright;
 *     BoringSSL behaves identically under X509_CHECK_FLAG_NEVER_CHECK_SUBJECT,
 *     crypto/x509/v3_utl.cc:975), with the explicit leniency flag restoring it;
 *   - iPAddress SAN matching for IP-literal hosts, byte-compared per family;
 *   - Chrome's wildcard rules: whole left-most label only, no partial-label
 *     patterns, gated off for references whose domain is registry-controlled
 *     (the shipped structural consequence: fewer than three labels) and for
 *     purely numeric hosts;
 *   - trailing-dot and case normalization on both the presented and the
 *     reference name.
 *
 * The matcher unit tests use minimal Certificate records; the end-to-end rows
 * use the fixture families so the SAN parsing path is the real one.
 */

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { validateHostname, validateHostnameChrome, matchDnsName } from "../src/certificates/hostname.js";
import { parseIpLiteral } from "../src/certificates/hostname.js";
import { validateCertificateChainForPolicy } from "../src/connection/handshake-messages.js";
import { resolveCertificatePolicy } from "../src/certificates/certificate-policy.js";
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

describe("parseIpLiteral", () => {
    it("parses dotted-quad IPv4 and rejects malformed forms", () => {
        expect(Array.from(parseIpLiteral("192.0.2.5")!)).toEqual([192, 0, 2, 5]);
        expect(Array.from(parseIpLiteral("255.255.255.255")!)).toEqual([255, 255, 255, 255]);
        // BROKEN per the canonicalizer (url/url_canon_ip.cc): not a usable literal.
        expect(parseIpLiteral("256.1.1.1")).toBeUndefined();
        // Chromium accepts the short form — "1.2.3" rewrites to "1.2.0.3"
        // (url/url_canon_ip.h DoIPv4AddressToNumber), it is not a hostname.
        expect(Array.from(parseIpLiteral("1.2.3")!)).toEqual([1, 2, 0, 3]);
        // "01" is VALID octal (1) — Chrome rewrites "01.2.3.4" to "1.2.3.4";
        // it is "08"/"0190" (digit 8/9 after the octal prefix) that are BROKEN.
        expect(Array.from(parseIpLiteral("01.2.3.4")!)).toEqual([1, 2, 3, 4]);
        expect(parseIpLiteral("08.2.3.4")).toBeUndefined();
        expect(parseIpLiteral("example.com")).toBeUndefined();
    });

    it("parses IPv6 forms including :: compression and an embedded IPv4 tail", () => {
        const loopback = parseIpLiteral("::1")!;
        expect(loopback.length).toBe(16);
        expect(loopback[15]).toBe(1);
        expect(Array.from(loopback.subarray(0, 15))).toEqual(Array(15).fill(0));
        // 2001:db8::1
        const doc = parseIpLiteral("2001:db8::1")!;
        expect(doc[0]).toBe(0x20);
        expect(doc[1]).toBe(0x01);
        expect(doc[2]).toBe(0x0d);
        expect(doc[3]).toBe(0xb8);
        expect(doc[15]).toBe(1);
        // ::ffff:192.0.2.9 — the IPv4-mapped form
        const mapped = parseIpLiteral("::ffff:192.0.2.9")!;
        expect(Array.from(mapped.subarray(12))).toEqual([192, 0, 2, 9]);
        // compression may appear only once
        expect(parseIpLiteral("1::1::1")).toBeUndefined();
    });
});

describe("Chromium matcher — CommonName fallback", () => {
    it("a CN-only certificate fails by default (an empty SAN set fails outright, x509_certificate.cc:437-441)", () => {
        expect(validateHostnameChrome(certWith([], "example.com"), "example.com")).toBe(false);
    });

    it("allowCommonNameFallback restores the legacy fallback", () => {
        expect(validateHostnameChrome(certWith([], "example.com"), "example.com", { allowCommonNameFallback: true })).toBe(true);
        expect(validateHostnameChrome(certWith([], "example.com"), "other.example", { allowCommonNameFallback: true })).toBe(false);
    });

    it("a SAN extension with only email names does not enable CN matching (no dNSName/iPAddress present)", () => {
        // The cert parser exposes only DNS names in subjectAltNames; the
        // fixture-level test below pins the real SAN parsing path.
        expect(validateHostnameChrome(certWith([], "example.com"), "example.com")).toBe(false);
    });

    it("the LEGACY matcher (absent mode) still falls back to the CN — unchanged", () => {
        expect(validateHostname(certWith([], "example.com"), "example.com")).toBe(true);
    });
});

describe("Chromium matcher — wildcard rules", () => {
    it("matches a whole-leftmost-label wildcard (*.wild.example.com for a.wild.example.com)", () => {
        expect(validateHostnameChrome(certWith(["*.wild.example.com"]), "a.wild.example.com")).toBe(true);
    });

    it("the wildcard label replaces exactly ONE label (no deeper match)", () => {
        expect(validateHostnameChrome(certWith(["*.wild.example.com"]), "a.b.wild.example.com")).toBe(false);
        expect(validateHostnameChrome(certWith(["*.wild.example.com"]), "wild.example.com")).toBe(false);
    });

    it("rejects a public-suffix wildcard (*.com never matches foo.com — registry-controlled reference)", () => {
        expect(validateHostnameChrome(certWith(["*.com"]), "foo.com")).toBe(false);
        expect(validateHostnameChrome(certWith(["*.org"]), "foo.org")).toBe(false);
    });

    it("gates wildcards structurally: a reference with fewer than three labels never wildcard-matches", () => {
        expect(validateHostnameChrome(certWith(["*"]), "anything")).toBe(false);
        expect(validateHostnameChrome(certWith(["*.example"]), "host.example")).toBe(false);
    });

    it("rejects partial-label wildcards (w*.) — the wildcard must be the WHOLE left-most label", () => {
        expect(validateHostnameChrome(certWith(["w*.wild.example.com"]), "www.wild.example.com")).toBe(false);
        expect(validateHostnameChrome(certWith(["ww*.wild.example.com"]), "www.wild.example.com")).toBe(false);
    });

    it("rejects wildcards for purely numeric reference hosts", () => {
        // "1.2.3.4.5" is not a valid IP (five labels) so it takes the DNS
        // path — and the numeric-host rule disables wildcards there.
        expect(validateHostnameChrome(certWith(["*.4.5"]), "1.2.3.4.5")).toBe(false);
    });

    it("the LEGACY matcher still accepts *.com and partial wildcards — absent mode unchanged", () => {
        expect(matchDnsName("*.com", "foo.com")).toBe(true);
        expect(validateHostname(certWith(["*.com"]), "foo.com")).toBe(true);
    });
});

describe("Chromium matcher — IP-literal hosts", () => {
    it("matches an iPAddress SAN for an IPv4 host, byte-compared", () => {
        expect(validateHostnameChrome(certWith([]), "192.0.2.5", { ipAddresses: [new Uint8Array([192, 0, 2, 5])] })).toBe(true);
        expect(validateHostnameChrome(certWith([]), "192.0.2.5", { ipAddresses: [new Uint8Array([192, 0, 2, 6])] })).toBe(false);
    });

    it("never matches a dNSName (wildcards included) for an IP host", () => {
        expect(validateHostnameChrome(certWith(["1.2.3.4", "*.0.2.3"]), "1.2.3.4")).toBe(false);
    });

    it("never matches across address families even with a coinciding byte prefix", () => {
        // Both directions must compare FAMILIES (length) first: Chromium
        // compares cert_san_ip_addrs — a std::string of 4 or 16 bytes —
        // against the host_info.address span of the reference's family.
        // The v4 SAN's four bytes are EXACTLY the v6 host's first four
        // (0001:0002:0003:0004:: -> 00 01 00 02 00 03 00 04 00*8 vs
        // 0.1.0.2 -> 00 01 00 02), so a matcher that drops the length check
        // and compares only the reference's byte count returns true here.
        const v6Host = "0001:0002:0003:0004::";
        const v6Bytes = parseIpLiteral(v6Host)!;
        const v4San = new Uint8Array(v6Bytes.subarray(0, 4)); // 00 01 00 02 = 0.1.0.2
        // IPv4 host with an IPv6 SAN that starts with the host's bytes.
        const v6San = new Uint8Array(v6Bytes);
        expect(validateHostnameChrome(certWith([]), "0.1.0.2", { ipAddresses: [v6San] })).toBe(false);
        // IPv6 host with an IPv4 SAN equal to the host's first four bytes.
        expect(validateHostnameChrome(certWith([]), v6Host, { ipAddresses: [v4San] })).toBe(false);
    });

    it("matches IPv6 literals against the 16-byte SAN form", () => {
        expect(validateHostnameChrome(certWith([]), "::", { ipAddresses: [new Uint8Array(16)] })).toBe(true);
        expect(validateHostnameChrome(certWith([]), "2001:DB8::1", { ipAddresses: [parseIpLiteral("2001:db8::1")!] })).toBe(true);
    });

    it("an IP host with no iPAddress SAN fails even with DNS SANs (Chromium returns early over cert_san_ip_addrs)", () => {
        expect(validateHostnameChrome(certWith(["example.com"]), "192.0.2.5")).toBe(false);
    });
});

describe("Chromium matcher — canonicalization", () => {
    it("is case-insensitive on both sides", () => {
        expect(validateHostnameChrome(certWith(["EXAMPLE.Com"]), "example.COM")).toBe(true);
    });

    it("strips one trailing dot from the reference AND the presented name", () => {
        expect(validateHostnameChrome(certWith(["example.com"]), "example.com.")).toBe(true);
        expect(validateHostnameChrome(certWith(["example.com."]), "example.com")).toBe(true);
    });

    it("rejects a non-DNS-compliant reference (empty label, bad characters)", () => {
        expect(validateHostnameChrome(certWith(["example.com"]), "exa_mple.com")).toBe(false);
        expect(validateHostnameChrome(certWith(["example.com"]), ".example.com")).toBe(false);
        expect(validateHostnameChrome(certWith(["example.com"]), "")).toBe(false);
    });

    it("skips empty and NUL-containing presented names", () => {
        expect(validateHostnameChrome(certWith(["", "exa\0mple.com", "example.com"]), "example.com")).toBe(true);
    });
});

describe("end-to-end through the mode pipeline (real SAN parsing)", () => {
    /** Run chrome/custom validation over a fixture leaf + its root anchor. */
    const e2e = async (
        pair: string,
        leaf: string,
        serverName: string,
        policyFields?: Record<string, unknown>,
    ): Promise<boolean> => {
        try {
            const policy = resolveCertificatePolicy({
                certificateVerification: policyFields === undefined ? "chrome" : "custom",
                trustAnchors: [fixtureDer(pair, "ca.pem")],
                ...(policyFields === undefined ? {} : { certificatePolicy: policyFields }),
            });
            await validateCertificateChainForPolicy(
                certMessageBody([fixtureDer(pair, leaf)]),
                serverName,
                policy,
                NOW,
                crypto,
            );
            return true;
        } catch (e) {
            if ((e as { reason?: string }).reason === "hostname-mismatch") {
                return false;
            }
            throw e;
        }
    };

    it("a CN-only leaf: rejected by default, accepted with allowCommonNameFallback", async () => {
        expect(await e2e("cn-only", "leaf.pem", "example.com")).toBe(false);
        expect(await e2e("cn-only", "leaf.pem", "example.com", { allowCommonNameFallback: true })).toBe(true);
        // The default (absent mode) resolves to the same chrome policy: the
        // CN-only leaf fails hostname matching there too.
        const defaultPolicy = resolveCertificatePolicy({ trustAnchors: [fixtureDer("cn-only", "ca.pem")] });
        await expect(
            validateCertificateChainForPolicy(
                certMessageBody([fixtureDer("cn-only", "leaf.pem")]),
                "example.com",
                defaultPolicy,
                NOW,
                crypto,
            ),
        ).rejects.toMatchObject({ reason: "hostname-mismatch" });
    });

    it("an email-only SAN leaf: rejected by default (no dNSName/iPAddress, no fallback), accepted via the leniency", async () => {
        expect(await e2e("san-email-only", "leaf.pem", "example.com")).toBe(false);
        expect(await e2e("san-email-only", "leaf.pem", "example.com", { allowCommonNameFallback: true })).toBe(true);
    });

    it("a legitimate wildcard leaf matches its subdomain", async () => {
        expect(await e2e("wildcard", "leaf.pem", "a.wild.example.com")).toBe(true);
        expect(await e2e("wildcard", "leaf.pem", "wild.example.com")).toBe(false);
    });

    it("a *.com wildcard leaf never matches (registry-controlled reference)", async () => {
        expect(await e2e("wildcard-public-suffix", "leaf.pem", "foo.com")).toBe(false);
    });

    it("a partial-label wildcard leaf never matches", async () => {
        expect(await e2e("wildcard-partial", "leaf.pem", "www.wild.example.com")).toBe(false);
    });

    it("an iPAddress SAN leaf matches the IP-literal host (and no DNS host)", async () => {
        expect(await e2e("ip-san", "leaf.pem", "192.0.2.5")).toBe(true);
        expect(await e2e("ip-san", "leaf.pem", "example.com")).toBe(false);
    });
});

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
