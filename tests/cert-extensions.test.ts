/**
 * Direct tests for @browsercore/tls X.509 name + extension parsing
 * (src/certificates/cert-extensions.ts).
 *
 * These helpers (parseName, parseCommonName, parseExtensionsBlock,
 * parseSubjectAltNames, parseKeyUsage, parseBasicConstraints) are exercised
 * indirectly by certificates.test.ts and certificates.parse.test.ts through
 * parseCertificate, but several branches are only reachable by feeding the
 * functions crafted DER directly. This file drives every branch that the
 * indirect path misses — the early returns, the lenient skips, and the
 * bit-level decoders — so the parser's real behaviour is pinned rather than
 * inferred from the top-level parse.
 */

import { describe, it, expect } from "vitest";
import {
    parseName,
    parseCommonName,
    parseExtensionsBlock,
    parseSubjectAltNames,
    parseKeyUsage,
    parseBasicConstraints,
} from "../src/certificates/cert-extensions.js";
import { hasKeyUsageBit, KEY_USAGE_KEY_CERT_SIGN_BIT, parsePathLenConstraint } from "../src/certificates/ca-constraints.js";
import { BASIC_CONSTRAINTS_OID, KEY_USAGE_OID, SUBJECT_ALT_NAME_OID } from "../src/certificates/extension-policy.js";
import { TlsHandshakeError, TlsMalformedExtensionError } from "../src/errors.js";

// ---------------------------------------------------------------------------
// Minimal ASN.1 encoding helpers (test-only). Kept local so this file is
// self-contained.
// ---------------------------------------------------------------------------

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
    const total = chunks.reduce((sum, c) => sum + c.length, 0);
    const out = new Uint8Array(total);
    let o = 0;
    for (const c of chunks) {
        out.set(c, o);
        o += c.length;
    }
    return out;
}

function encodeLength(length: number): Uint8Array {
    if (length < 0x80) {
        return new Uint8Array([length]);
    }
    const bytes: number[] = [];
    let remaining = length;
    while (remaining > 0) {
        bytes.unshift(remaining & 0xff);
        remaining >>= 8;
    }
    return new Uint8Array([0x80 | bytes.length, ...bytes]);
}

function wrapTag(tag: number, content: Uint8Array): Uint8Array {
    return concatBytes(new Uint8Array([tag]), encodeLength(content.length), content);
}

function wrapSequence(content: Uint8Array): Uint8Array {
    return wrapTag(0x30, content);
}

function wrapOid(oid: string): Uint8Array {
    const parts = oid.split(".").map((p) => Number.parseInt(p, 10));
    const first = parts[0]! * 40 + parts[1]!;
    const rest: number[] = [];
    for (const arc of parts.slice(2)) {
        if (arc === 0) {
            rest.push(0);
            continue;
        }
        const bytes: number[] = [];
        let value = arc;
        while (value > 0) {
            bytes.unshift((value & 0x7f) | (bytes.length === 0 ? 0 : 0x80));
            value >>= 7;
        }
        rest.push(...bytes);
    }
    return wrapTag(0x06, new Uint8Array([first, ...rest]));
}

function wrapUtf8String(value: Uint8Array): Uint8Array {
    return wrapTag(0x0c, value);
}

function wrapSetOf(...parts: Uint8Array[]): Uint8Array {
    return wrapTag(0x31, concatBytes(...parts));
}

// ---------------------------------------------------------------------------
// parseName
// ---------------------------------------------------------------------------

describe("parseName", () => {
    function encodeName(commonName: string): Uint8Array {
        const cnValue = wrapUtf8String(new TextEncoder().encode(commonName));
        const atv = wrapSequence(concatBytes(wrapOid("2.5.4.3"), cnValue));
        const rdn = wrapSetOf(atv);
        return wrapSequence(concatBytes(rdn));
    }

    it("returns an empty string when the input is not a SEQUENCE", () => {
        // A SET (0x31) instead of a SEQUENCE (0x30) — parseName bails early.
        const notASequence = wrapTag(0x31, new Uint8Array(0));
        expect(parseName(notASequence, 0, notASequence.length)).toBe("");
    });

    it("formats a single-attribute Name as `2.5.4.3=<cn>`", () => {
        const name = encodeName("example.com");
        expect(parseName(name, 0, name.length)).toBe("2.5.4.3=example.com");
    });

    it("joins multiple RDN parts with commas", () => {
        const cnValue = wrapUtf8String(new TextEncoder().encode("example.com"));
        const cnAtv = wrapSequence(concatBytes(wrapOid("2.5.4.3"), cnValue));
        const cnRdn = wrapSetOf(cnAtv);
        // OID 2.5.4.10 = organizationName.
        const orgValue = wrapUtf8String(new TextEncoder().encode("ACME"));
        const orgAtv = wrapSequence(concatBytes(wrapOid("2.5.4.10"), orgValue));
        const orgRdn = wrapSetOf(orgAtv);
        const name = wrapSequence(concatBytes(cnRdn, orgRdn));
        const parsed = parseName(name, 0, name.length);
        expect(parsed).toContain("2.5.4.3=example.com");
        expect(parsed).toContain("2.5.4.10=ACME");
    });

    it("breaks out of the loop on a malformed RDN (not a SET)", () => {
        // SEQUENCE { INTEGER } — the lone element is not a SET (0x31), so the
        // RDN loop breaks and the (empty) accumulator is returned.
        const bad = wrapSequence(wrapTag(0x02, new Uint8Array([0x01])));
        expect(parseName(bad, 0, bad.length)).toBe("");
    });

    it("skips an AttributeTypeAndValue that is not a SEQUENCE", () => {
        // SET { INTEGER } — the ATV inside the SET is not a SEQUENCE, so the
        // inner `continue` fires and the RDN contributes no part.
        const badAtv = wrapSetOf(wrapTag(0x02, new Uint8Array([0x01])));
        const name = wrapSequence(concatBytes(badAtv));
        expect(parseName(name, 0, name.length)).toBe("");
    });
});

// ---------------------------------------------------------------------------
// parseCommonName
// ---------------------------------------------------------------------------

describe("parseCommonName", () => {
    function encodeNameWithCn(cn: string): Uint8Array {
        const cnValue = wrapUtf8String(new TextEncoder().encode(cn));
        const atv = wrapSequence(concatBytes(wrapOid("2.5.4.3"), cnValue));
        const rdn = wrapSetOf(atv);
        return wrapSequence(concatBytes(rdn));
    }

    it("returns undefined when the input is not a SEQUENCE", () => {
        const notASequence = wrapTag(0x31, new Uint8Array(0));
        expect(parseCommonName(notASequence, 0, notASequence.length)).toBeUndefined();
    });

    it("returns undefined when no RDN carries OID 2.5.4.3", () => {
        // An organizationName (2.5.4.10) but no commonName.
        const orgValue = wrapUtf8String(new TextEncoder().encode("ACME"));
        const atv = wrapSequence(concatBytes(wrapOid("2.5.4.10"), orgValue));
        const rdn = wrapSetOf(atv);
        const name = wrapSequence(concatBytes(rdn));
        expect(parseCommonName(name, 0, name.length)).toBeUndefined();
    });

    it("extracts the CN from a well-formed Name", () => {
        const name = encodeNameWithCn("legacy.example.org");
        expect(parseCommonName(name, 0, name.length)).toBe("legacy.example.org");
    });
});

// ---------------------------------------------------------------------------
// parseExtensionsBlock
// ---------------------------------------------------------------------------

describe("parseExtensionsBlock", () => {
    /** Encode one Extension { OID, critical BOOLEAN TRUE, OCTET STRING{value} }. */
    function extWith(oid: string, value: Uint8Array, critical = false): Uint8Array {
        const body = critical
            ? concatBytes(wrapOid(oid), wrapTag(0x01, new Uint8Array([0xff])), wrapTag(0x04, value))
            : concatBytes(wrapOid(oid), wrapTag(0x04, value));
        return wrapSequence(body);
    }

    it("throws when the block is not a SEQUENCE", () => {
        const bad = wrapTag(0x31, new Uint8Array(0)); // SET, not SEQUENCE
        expect(() => parseExtensionsBlock(bad, 0, bad.length)).toThrow(TlsHandshakeError);
    });

    it("parses a block with a single extension", () => {
        const block = wrapSequence(extWith("2.5.29.17", new Uint8Array([0x01])));
        const extensions = parseExtensionsBlock(block, 0, block.length);
        expect(extensions).toHaveLength(1);
        expect(extensions[0]!.oid).toBe("2.5.29.17");
        expect(extensions[0]!.value).toEqual(new Uint8Array([0x01]));
    });

    it("parses an extension carrying the critical BOOLEAN", () => {
        const block = wrapSequence(extWith("2.5.29.19", new Uint8Array([0xff]), true));
        const extensions = parseExtensionsBlock(block, 0, block.length);
        expect(extensions).toHaveLength(1);
        expect(extensions[0]!.oid).toBe("2.5.29.19");
    });

    it("throws when an entry is not a SEQUENCE", () => {
        // SEQUENCE OF { INTEGER } — every entry of an Extensions block must be
        // an Extension SEQUENCE (RFC 5280 §4.1.2.9); BoringSSL's ParseExtension
        // fails its ReadSequence and rejects the certificate. The parser used
        // to stop scanning silently, which accepted certificates Chrome
        // rejects.
        const block = wrapSequence(wrapTag(0x02, new Uint8Array([0x01])));
        expect(() => parseExtensionsBlock(block, 0, block.length)).toThrow(
            /expected Extension SEQUENCE inside extensions block/,
        );
    });

    it("throws when the extnValue is not an OCTET STRING", () => {
        // Extension { OID, INTEGER(instead of OCTET STRING) }
        const ext = wrapSequence(concatBytes(wrapOid("2.5.29.17"), wrapTag(0x02, new Uint8Array([0x00]))));
        const block = wrapSequence(ext);
        expect(() => parseExtensionsBlock(block, 0, block.length)).toThrow(/expected extnValue OCTET STRING/);
    });
});

// ---------------------------------------------------------------------------
// parseSubjectAltNames — the STRICT GeneralNames::Create twin: a malformed
// SAN VALUE rejects the certificate at parse time (kFailedParsingSubject
// AltName), critical or not.
// ---------------------------------------------------------------------------

describe("parseSubjectAltNames", () => {
    it("throws the typed malformed-extension error when the value is not a SEQUENCE", () => {
        // An INTEGER instead of a SEQUENCE OF GeneralName — BoringSSL
        // GeneralNames::Create's ReadTag(CBS_ASN1_SEQUENCE) fails and
        // ParsedCertificate::Create rejects the certificate
        // (kFailedParsingSubjectAltName); the old lenient empty-list result
        // accepted certificates Chrome rejects.
        const bad = wrapTag(0x02, new Uint8Array([0x00]));
        expect(() => parseSubjectAltNames(bad)).toThrow(TlsMalformedExtensionError);
        try {
            parseSubjectAltNames(bad);
        } catch (e) {
            expect((e as TlsMalformedExtensionError).extensionOid).toBe(SUBJECT_ALT_NAME_OID);
            expect((e as TlsMalformedExtensionError).message).toMatch(/expected GeneralNames SEQUENCE/);
        }
    });

    it("throws for an empty SEQUENCE (kGeneralNamesEmpty)", () => {
        // "GeneralNames ::= SEQUENCE SIZE (1..MAX) OF GeneralName" — zero
        // elements is the kGeneralNamesEmpty fault.
        const empty = wrapSequence(new Uint8Array(0));
        expect(() => parseSubjectAltNames(empty)).toThrow(/sequence of 0 elements/);
    });

    it("extracts a single dNSName (context tag [2])", () => {
        const dns = wrapTag(0x82, new TextEncoder().encode("example.com"));
        const san = wrapSequence(dns);
        const names = parseSubjectAltNames(san);
        expect(names.dnsNames).toEqual(["example.com"]);
    });

    it("extracts multiple dNSNames in order", () => {
        const a = wrapTag(0x82, new TextEncoder().encode("a.example.com"));
        const b = wrapTag(0x82, new TextEncoder().encode("b.example.com"));
        const san = wrapSequence(concatBytes(a, b));
        expect(parseSubjectAltNames(san).dnsNames).toEqual(["a.example.com", "b.example.com"]);
    });

    it("retains iPAddress and rfc822Name entries alongside the DNS names", () => {
        const ip = wrapTag(0x87, new Uint8Array([127, 0, 0, 1]));
        const dns = wrapTag(0x82, new TextEncoder().encode("example.com"));
        const email = wrapTag(0x81, new TextEncoder().encode("root@example.com"));
        const san = wrapSequence(concatBytes(ip, dns, email));
        const names = parseSubjectAltNames(san);
        expect(names.dnsNames).toEqual(["example.com"]);
        expect(Array.from(names.ipAddresses[0] ?? new Uint8Array())).toEqual([127, 0, 0, 1]);
        expect(names.rfc822Names).toEqual(["root@example.com"]);
    });

    it("throws for a dNSName that is not ASCII (kDnsNameNotAscii)", () => {
        const dns = wrapTag(0x82, new Uint8Array([0x65, 0x78, 0x80, 0x6d])); // 0x80 > 0x7f
        const san = wrapSequence(dns);
        expect(() => parseSubjectAltNames(san)).toThrow(/dNSName is not ASCII/);
    });

    it("throws for an iPAddress whose length is not 4 or 16 (kFailedParsingIp)", () => {
        const ip = wrapTag(0x87, new Uint8Array([1, 2, 3, 4, 5]));
        const san = wrapSequence(ip);
        expect(() => parseSubjectAltNames(san)).toThrow(/iPAddress GeneralName must be 4 or 16 octets/);
    });

    it("throws for an unknown GeneralName tag (kUnknownGeneralNameType)", () => {
        // Context tag [9] is in no CHOICE arm.
        const bad = wrapTag(0x89, new Uint8Array([0x00]));
        const san = wrapSequence(bad);
        expect(() => parseSubjectAltNames(san)).toThrow(/unknown GeneralName tag 0x89/);
    });
});

// ---------------------------------------------------------------------------
// parseKeyUsage — the STRICT ParseKeyUsage twin (kFailedParsingKeyUsage).
// ---------------------------------------------------------------------------

describe("parseKeyUsage", () => {
    it("throws the typed malformed-extension error when the value is not a BIT STRING", () => {
        // An INTEGER instead of a BIT STRING (0x03) — BoringSSL
        // parser.ReadBitString fails and rejects the certificate; the old
        // lenient all-false result accepted certificates Chrome rejects. One
        // typed error for every parse-time value failure (README rule 10):
        // TlsMalformedExtensionError naming the extension OID.
        const bad = wrapTag(0x02, new Uint8Array([0x00]));
        expect(() => parseKeyUsage(bad)).toThrow(TlsMalformedExtensionError);
        try {
            parseKeyUsage(bad);
        } catch (e) {
            expect((e as TlsMalformedExtensionError).extensionOid).toBe(KEY_USAGE_OID);
            expect((e as TlsMalformedExtensionError).message).toMatch(/expected a single BIT STRING/);
        }
    });

    it("throws for a BIT STRING that is all zero (RFC 5280 §4.2.1.3)", () => {
        // "at least one of the bits MUST be set to 1" — the too-short
        // single-unused-byte case is the empty, all-zero BIT STRING.
        const inner = wrapTag(0x03, new Uint8Array([0x00]));
        expect(() => parseKeyUsage(inner)).toThrow(/all zero/);
        const zeroBits = wrapTag(0x03, new Uint8Array([0x00, 0x00]));
        expect(() => parseKeyUsage(zeroBits)).toThrow(/all zero/);
    });

    it("throws for an unused-bits byte above 7", () => {
        const inner = wrapTag(0x03, new Uint8Array([0x08, 0xff]));
        expect(() => parseKeyUsage(inner)).toThrow(/unused-bits byte must be 0..7/);
    });

    it("decodes digitalSignature (bit 0) and keyEncipherment (bit 2)", () => {
        // KeyUsage BIT STRING: unused-bits=0, then a single byte.
        //   bit 0 = digitalSignature, bit 2 = keyEncipherment.
        // To set bit 0 only: byte = 0b1000_0000 (the MSB is bit 0).
        const onlySig = wrapTag(0x03, new Uint8Array([0x00, 0b1000_0000]));
        expect(parseKeyUsage(onlySig)).toEqual({ digitalSignature: true, keyEncipherment: false });

        // To set bit 2 only: byte = 0b0010_0000 (bit 2 from the left).
        const onlyEnc = wrapTag(0x03, new Uint8Array([0x00, 0b0010_0000]));
        expect(parseKeyUsage(onlyEnc)).toEqual({ digitalSignature: false, keyEncipherment: true });

        // Both bits set.
        const both = wrapTag(0x03, new Uint8Array([0x00, 0b1010_0000]));
        expect(parseKeyUsage(both)).toEqual({ digitalSignature: true, keyEncipherment: true });
    });
});

// ---------------------------------------------------------------------------
// parseBasicConstraints — the STRICT ParseBasicConstraints twin
// (kFailedParsingBasicConstraints). An explicitly-encoded cA FALSE is
// TOLERATED (BoringSSL's own TODO notes real certificates use the broken
// encoding), but structural faults reject the certificate.
// ---------------------------------------------------------------------------

describe("parseBasicConstraints", () => {
    it("throws the typed malformed-extension error when the value is not a SEQUENCE", () => {
        const bad = wrapTag(0x02, new Uint8Array([0x00]));
        expect(() => parseBasicConstraints(bad)).toThrow(TlsMalformedExtensionError);
        try {
            parseBasicConstraints(bad);
        } catch (e) {
            expect((e as TlsMalformedExtensionError).extensionOid).toBe(BASIC_CONSTRAINTS_OID);
            expect((e as TlsMalformedExtensionError).message).toMatch(/expected a single SEQUENCE/);
        }
    });

    it("parses an empty SEQUENCE as cA=false with no pathLenConstraint", () => {
        // DEFAULT FALSE applies; BoringSSL's ReadOptionalTag accepts the
        // absence of both fields.
        const empty = wrapSequence(new Uint8Array(0));
        expect(parseBasicConstraints(empty)).toEqual({ isCa: false, pathLenConstraint: null });
    });

    it("parses SEQUENCE { INTEGER } as cA=false with that pathLenConstraint", () => {
        // No BOOLEAN at value start — the cA DEFAULT applies and the INTEGER
        // is read as pathLenConstraint (der::ParseUint8).
        const noBool = wrapSequence(wrapTag(0x02, new Uint8Array([0x00])));
        expect(parseBasicConstraints(noBool)).toEqual({ isCa: false, pathLenConstraint: 0 });
    });

    it("returns isCa=false for cA = FALSE (0x00)", () => {
        const inner = wrapSequence(wrapTag(0x01, new Uint8Array([0x00])));
        expect(parseBasicConstraints(inner).isCa).toBe(false);
    });

    it("returns isCa=true for cA = TRUE (0xFF)", () => {
        const inner = wrapSequence(wrapTag(0x01, new Uint8Array([0xff])));
        expect(parseBasicConstraints(inner).isCa).toBe(true);
    });

    it("throws for a non-canonical BOOLEAN byte (der::ParseBool)", () => {
        // 0x01 is neither DER FALSE (0x00) nor DER TRUE (0xFF).
        const inner = wrapSequence(wrapTag(0x01, new Uint8Array([0x01])));
        expect(() => parseBasicConstraints(inner)).toThrow(/cA BOOLEAN must be exactly one byte/);
    });

    it("throws for trailing data inside the SEQUENCE", () => {
        // cA + pathLenConstraint + a THIRD element: "There shouldn't be any
        // unconsumed data in the extension" (sequence_parser.HasMore()).
        const inner = wrapSequence(concatBytes(
            wrapTag(0x01, new Uint8Array([0xff])),
            wrapTag(0x02, new Uint8Array([0x03])),
            wrapTag(0x02, new Uint8Array([0x04])),
        ));
        expect(() => parseBasicConstraints(inner)).toThrow(/unexpected element after cA\/pathLenConstraint/);
    });
});

// ---------------------------------------------------------------------------
// ca-constraints: the path-validation delta (keyCertSign bit, pathLenConstraint)
// ---------------------------------------------------------------------------

/** DER INTEGER with minimal length encoding. */
function wrapIntegerBytes(content: Uint8Array): Uint8Array {
    return wrapTag(0x02, content);
}

describe("hasKeyUsageBit (ca-constraints)", () => {
    it("returns false when the value is not a BIT STRING", () => {
        expect(hasKeyUsageBit(wrapIntegerBytes(new Uint8Array([0xff])), KEY_USAGE_KEY_CERT_SIGN_BIT)).toBe(false);
    });

    it("returns false when the bit index lies beyond the BIT STRING", () => {
        // One content byte: bit 0 asserted, bits 1..8 unasserted.
        const bitString = wrapTag(0x03, new Uint8Array([0x00, 0x80]));
        expect(hasKeyUsageBit(bitString, 0)).toBe(true);
        expect(hasKeyUsageBit(bitString, KEY_USAGE_KEY_CERT_SIGN_BIT)).toBe(false);
    });

    it("decodes bit 5 (keyCertSign) from the MSB-first layout", () => {
        const asserted = wrapTag(0x03, new Uint8Array([0x00, 0b00000100]));
        expect(hasKeyUsageBit(asserted, KEY_USAGE_KEY_CERT_SIGN_BIT)).toBe(true);
        // 0b11111011 clears bit 5 only (bit value 4, i.e. 1 << (7 - 5)).
        const unasserted = wrapTag(0x03, new Uint8Array([0x00, 0b11111011]));
        expect(hasKeyUsageBit(unasserted, KEY_USAGE_KEY_CERT_SIGN_BIT)).toBe(false);
    });
});

describe("parsePathLenConstraint (ca-constraints)", () => {
    /** Locate the INTEGER TLV (`02 <len> <content>`) inside its wrapping SEQUENCE. */
    function readIntElement(content: Uint8Array): { buf: Uint8Array; tlv: { tag: number; valueStart: number; end: number } } {
        const integerTlv = wrapIntegerBytes(content);
        const seq = wrapSequence(integerTlv);
        const tagOffset = seq.length - integerTlv.length;
        const lenByte = seq[tagOffset + 1] ?? 0;
        const valueStart = lenByte < 0x80 ? tagOffset + 2 : tagOffset + 2 + (lenByte & 0x7f);
        return { buf: seq, tlv: { tag: 0x02, valueStart, end: valueStart + content.length } };
    }

    it("decodes one-byte INTEGERs (0 and small values)", () => {
        const zero = readIntElement(new Uint8Array([0x00]));
        expect(parsePathLenConstraint(zero.buf, zero.tlv, "2.5.29.19")).toBe(0);
        const three = readIntElement(new Uint8Array([0x03]));
        expect(parsePathLenConstraint(three.buf, three.tlv, "2.5.29.19")).toBe(3);
    });

    it("decodes the two-byte padded form of values above 127 (der::ParseUint8)", () => {
        // INTEGER 128 = 02 02 00 80 — the leading 0x00 is mandatory (0x80
        // alone would be negative); der::ParseUint8 accepts it (value ≤ 255).
        const v128 = readIntElement(new Uint8Array([0x00, 0x80]));
        expect(parsePathLenConstraint(v128.buf, v128.tlv, "2.5.29.19")).toBe(128);
        const v255 = readIntElement(new Uint8Array([0x00, 0xff]));
        expect(parsePathLenConstraint(v255.buf, v255.tlv, "2.5.29.19")).toBe(255);
    });

    it("throws for a negative INTEGER (high bit of the leading byte set)", () => {
        const neg = readIntElement(new Uint8Array([0xff]));
        expect(() => parsePathLenConstraint(neg.buf, neg.tlv, "2.5.29.19")).toThrow(/negative/);
    });

    it("throws for a non-minimal INTEGER (0x00 0x03)", () => {
        // 02 02 00 03 is not a valid DER encoding of 3 (the padding octet is
        // redundant — CBS_is_valid_asn1_integer rejects it).
        const nonMinimal = readIntElement(new Uint8Array([0x00, 0x03]));
        expect(() => parsePathLenConstraint(nonMinimal.buf, nonMinimal.tlv, "2.5.29.19")).toThrow(/not minimally encoded/);
    });

    it("throws for values above 255 (der::ParseUint8 rejects the overflow)", () => {
        const big = readIntElement(new Uint8Array([0x01, 0x00]));
        expect(() => parsePathLenConstraint(big.buf, big.tlv, "2.5.29.19")).toThrow(/fit one unsigned byte/);
        const bigger = readIntElement(new Uint8Array([0x01, 0x02, 0x03, 0x04]));
        expect(() => parsePathLenConstraint(bigger.buf, bigger.tlv, "2.5.29.19")).toThrow(/fit one unsigned byte/);
    });

    it("throws for an empty INTEGER (no content bytes)", () => {
        const empty = readIntElement(new Uint8Array([]));
        expect(() => parsePathLenConstraint(empty.buf, empty.tlv, "2.5.29.19")).toThrow(/no content bytes/);
    });
});
