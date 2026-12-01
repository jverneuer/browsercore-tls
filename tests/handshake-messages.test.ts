/**
 * Tests for @browsercore/tls connection handshake-message helpers.
 *
 * ALPN extraction from EncryptedExtensions, Certificate message parsing and
 * chain validation, client Finished construction, and the encrypted-handshake
 * message reader (decrypt + inner-type recovery + buffer threading).
 */

import { describe, it, expect } from "vitest";
import { createTestCryptoProvider } from "./test-helpers.js";

const crypto = createTestCryptoProvider();
import { generateKeyPairSync, createSign, constants } from "node:crypto";
import {
    parseAlpnFromEncryptedExtensions,
    parseApplicationSettingsAckFromEncryptedExtensions,
    offeredApplicationSettingsCodepoint,
    validateApplicationSettingsAck,
    buildClientApplicationSettingsMessage,
    parseCertificateMessage,
    validateCertificateChain,
    buildClientFinishedMessage,
    readEncryptedHandshakeMessage,
    splitHandshakeMessages,
    HandshakeMessageReassembler,
    certificateVerifySignedContent,
    verifyCertificateVerify,
} from "../src/connection/handshake-messages.js";
import { xorNonce } from "../src/connection/record-layer.js";
import { ContentType, encryptRecord, serializeRecordHeader } from "../src/record/record.js";
import { ExtensionType } from "../src/extensions/extensions.js";
import { Tls13CertificateVerifyDecodeError, Tls13WrongSignatureSchemeError, TlsHandshakeError, TlsDecryptError } from "../src/errors.js";
import type { SignatureScheme } from "../src/types.js";
import { FakeTransport } from "./fake-transport.js";

// ---------------------------------------------------------------------------
// DER helpers (test-only scaffolding, mirrors certificates.test.ts)
// ---------------------------------------------------------------------------

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
    const total = chunks.reduce((s, c) => s + c.length, 0);
    const out = new Uint8Array(total);
    let o = 0;
    for (const c of chunks) { out.set(c, o); o += c.length; }
    return out;
}
function derTagged(tag: number, content: Uint8Array): Uint8Array {
    const len = content.length < 0x80
        ? new Uint8Array([content.length])
        : content.length < 0x100
            ? new Uint8Array([0x81, content.length])
            : new Uint8Array([0x82, (content.length >> 8) & 0xff, content.length & 0xff]);
    return concatBytes(new Uint8Array([tag]), len, content);
}
function derSequence(...parts: Uint8Array[]): Uint8Array { return derTagged(0x30, concatBytes(...parts)); }
function derSet(...parts: Uint8Array[]): Uint8Array { return derTagged(0x31, concatBytes(...parts)); }
function derNull(): Uint8Array { return new Uint8Array([0x05, 0x00]); }
function derInteger(value: Uint8Array): Uint8Array {
    const pad = value.length > 0 && (value[0]! & 0x80) !== 0;
    return derTagged(0x02, pad ? concatBytes(new Uint8Array([0x00]), value) : value);
}
function derBitString(content: Uint8Array): Uint8Array { return derTagged(0x03, concatBytes(new Uint8Array([0x00]), content)); }
function derUtf8String(bytes: Uint8Array): Uint8Array { return derTagged(0x0c, bytes); }
function derGeneralizedTime(text: string): Uint8Array { return derTagged(0x18, new TextEncoder().encode(text)); }
function derOid(oid: string): Uint8Array {
    const parts = oid.split(".").map((p) => Number.parseInt(p, 10));
    const first = parts[0]! * 40 + parts[1]!;
    const rest: number[] = [];
    for (const arc of parts.slice(2)) {
        if (arc === 0) { rest.push(0); continue; }
        const bytes: number[] = [];
        let value = arc;
        while (value > 0) { bytes.unshift((value & 0x7f) | (bytes.length === 0 ? 0 : 0x80)); value >>= 7; }
        rest.push(...bytes);
    }
    return derTagged(0x06, new Uint8Array([first, ...rest]));
}

/** Build a self-signed ECDSA P-256 certificate DER for the given commonName. */
function makeSelfSignedCert(commonName: string): Uint8Array {
    const { publicKey, privateKey } = generateKeyPairSync("ec", {
        namedCurve: "P-256",
        publicKeyEncoding: { type: "spki", format: "der" },
        privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    const spki = new Uint8Array(publicKey);
    const cnValue = derUtf8String(new TextEncoder().encode(commonName));
    const name = derSequence(derSet(derSequence(derOid("2.5.4.3"), cnValue)));
    const sigAlg = derSequence(derOid("1.2.840.10045.4.3.2"), derNull());
    const validity = derSequence(derGeneralizedTime("20240101000000Z"), derGeneralizedTime("20340101000000Z"));
    const serial = derInteger(new Uint8Array([0x01]));
    // subjectAltName (2.5.29.17) carrying the same name as a dNSName — the
    // Chromium-parity hostname matcher (the default mode's matcher) reads SAN
    // dNSNames only; a CN-only synthetic leaf would fail every verifying mode.
    const sanExtension = derTagged(0xa3, derSequence(derSequence(
        derOid("2.5.29.17"),
        derTagged(0x04, derSequence(derTagged(0x82, new TextEncoder().encode(commonName)))),
    )));
    const tbs = derSequence(concatBytes(serial, sigAlg, name, validity, name, spki, sanExtension));

    const signer = createSign("SHA256");
    signer.update(Buffer.from(tbs));
    const signature = new Uint8Array(signer.sign({ key: privateKey, dsaEncoding: "der" }));
    return derSequence(concatBytes(tbs, sigAlg, derBitString(signature)));
}

/** Build a Certificate handshake message body from one or more DER certs. */
function buildCertMessageBody(certs: Uint8Array[]): Uint8Array {
    const entries: Uint8Array[] = [];
    let entriesLen = 0;
    for (const cert of certs) {
        // cert_data length(3) || cert || extensions_len(2)=0
        const entry = new Uint8Array(3 + cert.length + 2);
        entry[0] = (cert.length >> 16) & 0xff;
        entry[1] = (cert.length >> 8) & 0xff;
        entry[2] = cert.length & 0xff;
        entry.set(cert, 3);
        entries.push(entry);
        entriesLen += entry.length;
    }
    const body = new Uint8Array(1 + 3 + entriesLen);
    let o = 0;
    body[o++] = 0; // request context length
    body[o++] = (entriesLen >> 16) & 0xff;
    body[o++] = (entriesLen >> 8) & 0xff;
    body[o++] = entriesLen & 0xff;
    for (const e of entries) { body.set(e, o); o += e.length; }
    return body;
}

// ---------------------------------------------------------------------------
// EncryptedExtensions / ALPN
// ---------------------------------------------------------------------------

/** Wrap a single extension's data in a length-prefixed extensions block. */
function extBlock(type: number, data: Uint8Array): Uint8Array {
    const ext = new Uint8Array(2 + 2 + 2 + data.length);
    ext[0] = 0x00;
    ext[1] = (2 + 2 + data.length) & 0xff;
    ext[2] = (type >> 8) & 0xff;
    ext[3] = type & 0xff;
    ext[4] = (data.length >> 8) & 0xff;
    ext[5] = data.length & 0xff;
    ext.set(data, 6);
    return ext;
}

/** ALPN extension body: list_len(2) || name_len(1) || name. */
function alpnBody(name: string): Uint8Array {
    const nameBytes = new TextEncoder().encode(name);
    const body = new Uint8Array(2 + 1 + nameBytes.length);
    body[0] = 0x00;
    body[1] = (1 + nameBytes.length) & 0xff;
    body[2] = nameBytes.length;
    body.set(nameBytes, 3);
    return body;
}

describe("parseAlpnFromEncryptedExtensions", () => {
    it("returns the negotiated ALPN protocol name", () => {
        const body = extBlock(ExtensionType.APPLICATION_LAYER_PROTOCOL_NEGOTIATION, alpnBody("h2"));
        expect(parseAlpnFromEncryptedExtensions(body)).toBe("h2");
    });

    it("returns undefined when there is no ALPN extension", () => {
        const body = extBlock(ExtensionType.SUPPORTED_VERSIONS, new Uint8Array([0x03, 0x04]));
        expect(parseAlpnFromEncryptedExtensions(body)).toBeUndefined();
    });

    it("returns undefined when the ALPN data is truncated (< 3 bytes)", () => {
        const body = extBlock(ExtensionType.APPLICATION_LAYER_PROTOCOL_NEGOTIATION, new Uint8Array([0x00, 0x01]));
        expect(parseAlpnFromEncryptedExtensions(body)).toBeUndefined();
    });

    it("returns undefined when the declared name length exceeds the data", () => {
        const body = extBlock(ExtensionType.APPLICATION_LAYER_PROTOCOL_NEGOTIATION, new Uint8Array([0x00, 0x01, 99]));
        expect(parseAlpnFromEncryptedExtensions(body)).toBeUndefined();
    });

    it("attributes a truncated extensions block to encrypted_extensions, not server_hello", () => {
        // extensions_len says 8 bytes follow but the buffer ends after 2: the
        // shared parser reports the message whose bytes failed.
        const body = new Uint8Array([0x00, 0x08, 0x00, 0x2b]);
        try {
            parseAlpnFromEncryptedExtensions(body);
            expect.unreachable("expected a throw");
        } catch (e) {
            expect(e).toBeInstanceOf(TlsHandshakeError);
            expect((e as TlsHandshakeError).phase).toBe("encrypted_extensions");
        }
    });
});

// ---------------------------------------------------------------------------
// ALPS: ack parsing, offer computation, ack validation, client message bytes
// ---------------------------------------------------------------------------

describe("parseApplicationSettingsAckFromEncryptedExtensions", () => {
    it("returns an empty list when EE carries no application_settings extension", () => {
        const body = extBlock(ExtensionType.APPLICATION_LAYER_PROTOCOL_NEGOTIATION, alpnBody("h2"));
        expect(parseApplicationSettingsAckFromEncryptedExtensions(body)).toEqual([]);
    });

    it("returns [17613] for a new-codepoint ack", () => {
        const body = extBlock(ExtensionType.APPLICATION_SETTINGS, new Uint8Array(0));
        expect(parseApplicationSettingsAckFromEncryptedExtensions(body)).toEqual([17613]);
    });

    it("returns [17513] for a legacy-codepoint ack", () => {
        const body = extBlock(ExtensionType.APPLICATION_SETTINGS_OLD, new Uint8Array(0));
        expect(parseApplicationSettingsAckFromEncryptedExtensions(body)).toEqual([17513]);
    });

    it("returns BOTH codepoints for a double ack", () => {
        // One EE extensions block carrying two application_settings extensions.
        const old = extBlock(ExtensionType.APPLICATION_SETTINGS_OLD, new Uint8Array(0)).subarray(2);
        const neu = extBlock(ExtensionType.APPLICATION_SETTINGS, new Uint8Array(0)).subarray(2);
        const inner = concatBytes(old, neu);
        const body = concatBytes(new Uint8Array([0x00, inner.length]), inner);
        expect(parseApplicationSettingsAckFromEncryptedExtensions(body)).toEqual([17613, 17513]);
    });
});

describe("offeredApplicationSettingsCodepoint", () => {
    it("returns 17613 when the extension order lists the new codepoint", () => {
        expect(offeredApplicationSettingsCodepoint([0, 10, 17613, 43], ["h2", "http/1.1"])).toBe(17613);
    });

    it("returns 17513 when the extension order lists ONLY the legacy codepoint", () => {
        expect(offeredApplicationSettingsCodepoint([0, 10, 17513, 43], ["h2"])).toBe(17513);
    });

    it("returns undefined when the extension order lists neither codepoint", () => {
        expect(offeredApplicationSettingsCodepoint([0, 10, 43], ["h2"])).toBeUndefined();
    });

    it("returns undefined when the ALPN list has no h2 (the encoder omits the extension)", () => {
        expect(offeredApplicationSettingsCodepoint([0, 10, 17613, 43], ["http/1.1"])).toBeUndefined();
    });

    it("defaults the ALPN list to h2 when the profile lists none", () => {
        expect(offeredApplicationSettingsCodepoint([0, 10, 17613, 43], undefined)).toBe(17613);
    });
});

describe("validateApplicationSettingsAck", () => {
    it("accepts a matching ack and returns the OFFERED codepoint to send", () => {
        expect(
            validateApplicationSettingsAck({
                ackedCodepoints: [17613],
                offeredCodepoint: 17613,
                negotiatedAlpn: "h2",
            }),
        ).toBe(17613);
    });

    it("accepts a legacy (17513) ack but still returns the offered 17613", () => {
        expect(
            validateApplicationSettingsAck({
                ackedCodepoints: [17513],
                offeredCodepoint: 17613,
                negotiatedAlpn: "h2",
            }),
        ).toBe(17613);
    });

    it("throws unsupported_extension (110) when the ClientHello offered no application_settings", () => {
        try {
            validateApplicationSettingsAck({ ackedCodepoints: [17613], offeredCodepoint: undefined, negotiatedAlpn: "h2" });
            expect.unreachable("expected the unsolicited ack to be rejected");
        } catch (e) {
            expect(e).toBeInstanceOf(TlsHandshakeError);
            expect((e as TlsHandshakeError).phase).toBe("encrypted_extensions");
            expect((e as TlsHandshakeError).cause?.message).toMatch(/unsupported_extension \(110\)/);
        }
    });

    it("throws unsupported_extension (110) when BOTH codepoints are acked", () => {
        try {
            validateApplicationSettingsAck({ ackedCodepoints: [17513, 17613], offeredCodepoint: 17613, negotiatedAlpn: "h2" });
            expect.unreachable("expected the double ack to be rejected");
        } catch (e) {
            expect((e as TlsHandshakeError).cause?.message).toMatch(/unsupported_extension \(110\)/);
        }
    });

    it("throws illegal_parameter (47) when the ack arrives without ALPN", () => {
        try {
            validateApplicationSettingsAck({ ackedCodepoints: [17613], offeredCodepoint: 17613, negotiatedAlpn: undefined });
            expect.unreachable("expected the ack-without-ALPN to be rejected");
        } catch (e) {
            expect((e as TlsHandshakeError).cause?.message).toMatch(/illegal_parameter \(47\)/);
        }
    });

    it("throws illegal_parameter (47) when the negotiated protocol is outside the offered ALPS list", () => {
        try {
            validateApplicationSettingsAck({ ackedCodepoints: [17613], offeredCodepoint: 17613, negotiatedAlpn: "http/1.1" });
            expect.unreachable("expected the non-h2 ack to be rejected");
        } catch (e) {
            expect((e as TlsHandshakeError).cause?.message).toMatch(/illegal_parameter \(47\)/);
        }
    });
});

describe("buildClientApplicationSettingsMessage", () => {
    it("emits the Chrome-exact h2 bytes: type 8, offered codepoint 17613, empty settings", () => {
        expect(Array.from(buildClientApplicationSettingsMessage(17613, new Uint8Array(0)))).toEqual([
            0x08, 0x00, 0x00, 0x06, 0x00, 0x04, 0x44, 0xcd, 0x00, 0x00,
        ]);
    });

    it("emits the legacy codepoint bytes when THAT codepoint is offered", () => {
        expect(Array.from(buildClientApplicationSettingsMessage(17513, new Uint8Array(0)))).toEqual([
            0x08, 0x00, 0x00, 0x06, 0x00, 0x04, 0x44, 0x69, 0x00, 0x00,
        ]);
    });
});

// ---------------------------------------------------------------------------
// Certificate message parsing
// ---------------------------------------------------------------------------

describe("parseCertificateMessage", () => {
    it("parses a single-cert chain into the leaf with no intermediates", () => {
        const der = makeSelfSignedCert("example.com");
        const body = buildCertMessageBody([der]);
        const chain = parseCertificateMessage(body);
        expect(chain.intermediates).toHaveLength(0);
        expect(chain.leaf.sanNames?.dnsNames).toEqual(["example.com"]);
    });

    it("keeps every non-leaf entry in wire order (no root forcing)", () => {
        const leaf = makeSelfSignedCert("leaf.example.com");
        const inter = makeSelfSignedCert("intermediate.example.com");
        const root = makeSelfSignedCert("root.example.com");
        const body = buildCertMessageBody([leaf, inter, root]);
        const chain = parseCertificateMessage(body);
        expect(chain.leaf.sanNames?.dnsNames).toEqual(["leaf.example.com"]);
        // The chain carries the SERVER-SENT list verbatim: whether the last
        // entry is a root is a path-building decision, not a parse decision —
        // so both trailing entries land in intermediates, in wire order.
        expect(chain.intermediates).toHaveLength(2);
        expect(chain.intermediates[0]!.sanNames?.dnsNames).toEqual(["intermediate.example.com"]);
        expect(chain.intermediates[1]!.sanNames?.dnsNames).toEqual(["root.example.com"]);
    });

    it("throws when the certificate_list is empty", () => {
        const body = buildCertMessageBody([]);
        expect(() => parseCertificateMessage(body)).toThrow(TlsHandshakeError);
        try {
            parseCertificateMessage(body);
        } catch (e) {
            expect((e as TlsHandshakeError).cause?.message).toMatch(/empty certificate_list/);
        }
    });

    it("throws when the list length exceeds the body", () => {
        const body = new Uint8Array([0x00, 0xff, 0xff, 0xff]);
        expect(() => parseCertificateMessage(body)).toThrow(TlsHandshakeError);
    });

    it("attributes a certificate_list truncation to the certificate phase", () => {
        const body = new Uint8Array([0x00, 0xff, 0xff, 0xff]);
        try {
            parseCertificateMessage(body);
            expect.unreachable("expected a throw");
        } catch (e) {
            expect(e).toBeInstanceOf(TlsHandshakeError);
            expect((e as TlsHandshakeError).phase).toBe("certificate");
            expect((e as TlsHandshakeError).cause?.message).toMatch(/certificate_list length exceeds/);
        }
    });

    it("throws when the body is truncated mid-read", () => {
        const body = new Uint8Array([0x00]);
        expect(() => parseCertificateMessage(body)).toThrow(TlsHandshakeError);
    });

    it("throws a clear compression diagnostic when cert_data is not valid DER (brotli-like)", () => {
        // Simulate a compressed certificate: brotli streams start with 0x21 or
        // similar non-DER bytes. A DER Certificate always starts with 0x30.
        const compressedBytes = new Uint8Array([0x21, 0x8b, 0x80, 0x00, 0x00, 0x00, 0xff]);
        const body = buildCertMessageBody([compressedBytes]);
        expect(() => parseCertificateMessage(body)).toThrow(TlsHandshakeError);
        try {
            parseCertificateMessage(body);
        } catch (e) {
            const msg = (e as TlsHandshakeError).cause?.message ?? "";
            expect(msg).toMatch(/may be compressed/);
            expect(msg).toMatch(/CertificateEntry 0/);
            expect(msg).toMatch(/0x21/);
            expect(msg).toMatch(/ext 27/);
        }
    });

    it("includes the correct entry index for a compressed second certificate", () => {
        const validCert = makeSelfSignedCert("valid.example.com");
        const compressedBytes = new Uint8Array([0xce, 0xba, 0xfe, 0x00]);
        const body = buildCertMessageBody([validCert, compressedBytes]);
        try {
            parseCertificateMessage(body);
            expect.fail("should have thrown");
        } catch (e) {
            const msg = (e as TlsHandshakeError).cause?.message ?? "";
            expect(msg).toMatch(/CertificateEntry 1/);
        }
    });

    it("wraps the original DER parse error as the inner cause", () => {
        // Use bytes that parseTlv can decode but whose tag isn't a SEQUENCE:
        // 0x04 (OCTET STRING) with length 1, value 0x00 — a valid TLV but not
        // a DER Certificate. parseCertificate's tag check will throw.
        const nonDerBytes = new Uint8Array([0x04, 0x01, 0x00]);
        const body = buildCertMessageBody([nonDerBytes]);
        try {
            parseCertificateMessage(body);
            expect.fail("should have thrown");
        } catch (e) {
            const cause = (e as TlsHandshakeError).cause;
            expect(cause).toBeDefined();
            const innerCause = cause?.cause;
            expect(innerCause).toBeInstanceOf(Error);
            // The inner cause should be the original parseCertificate error
            // (a TlsHandshakeError about the tag mismatch).
            if (innerCause instanceof Error) {
                expect(innerCause.message).toMatch(/tag/);
            }
        }
    });
});

describe("validateCertificateChain", () => {
    it("passes hostname validation and returns the chain in the anchored default mode", async () => {
        const der = makeSelfSignedCert("example.com");
        const body = buildCertMessageBody([der]);
        const chain = await validateCertificateChain(body, "example.com", [der], 1_800_000_000, crypto);
        expect(chain.leaf.sanNames?.dnsNames).toEqual(["example.com"]);
    });

    it("throws when the server name does not match the leaf CN", async () => {
        const der = makeSelfSignedCert("example.com");
        const body = buildCertMessageBody([der]);
        await expect(
            validateCertificateChain(body, "evil.com", [der], 1_700_000_000, crypto),
        ).rejects.toThrow(TlsHandshakeError);
        try {
            await validateCertificateChain(body, "evil.com", [der], 1_700_000_000, crypto);
        } catch (e) {
            expect((e as TlsHandshakeError).cause?.message).toMatch(/does not match/);
        }
    });

    it("runs full chain verification when trust anchors are provided", async () => {
        // A self-signed cert presented as its own trust anchor: the leaf is the
        // root, its SPKI matches the anchor, and the hostname is valid.
        const der = makeSelfSignedCert("example.com");
        const body = buildCertMessageBody([der]);
        // now must fall inside the cert's validity window (2024..2034).
        const chain = await validateCertificateChain(body, "example.com", [der], 1_800_000_000, crypto);
        expect(chain.leaf.sanNames?.dnsNames).toEqual(["example.com"]);
    });

    it("fails chain verification when the leaf is not anchored by a trust anchor", async () => {
        const leafDer = makeSelfSignedCert("example.com");
        const unrelatedAnchor = makeSelfSignedCert("ca.example.com");
        const body = buildCertMessageBody([leafDer]);
        await expect(
            validateCertificateChain(body, "example.com", [unrelatedAnchor], 1_800_000_000, crypto),
        ).rejects.toThrow(TlsHandshakeError);
    });
});

// ---------------------------------------------------------------------------
// CertificateVerify signed-content construction (RFC 8446 §4.4.3)
// ---------------------------------------------------------------------------

describe("certificateVerifySignedContent", () => {
    it("builds the exact RFC 8446 §4.4.3 layout: 64*0x20 || context || 0x00 || hash", () => {
        const transcriptHashValue = new Uint8Array(32).fill(0xab);
        const content = certificateVerifySignedContent(transcriptHashValue);

        // 64 space bytes (domain-separation prefix).
        for (let i = 0; i < 64; i++) {
            expect(content[i]).toBe(0x20);
        }

        // Context string at offset 64.
        const context = new TextEncoder().encode("TLS 1.3, server CertificateVerify");
        for (let i = 0; i < context.length; i++) {
            expect(content[64 + i]).toBe(context[i]);
        }

        // 0x00 separator after the context string.
        const sepOffset = 64 + context.length;
        expect(content[sepOffset]).toBe(0x00);

        // Transcript hash appended after the separator.
        for (let i = 0; i < transcriptHashValue.length; i++) {
            expect(content[sepOffset + 1 + i]).toBe(transcriptHashValue[i]);
        }

        // Total length check.
        expect(content.length).toBe(64 + context.length + 1 + transcriptHashValue.length);
    });

    it("preserves the transcript hash bytes verbatim", () => {
        const hash = new Uint8Array([0xde, 0xad, 0xbe, 0xef]);
        const content = certificateVerifySignedContent(hash);
        const tailStart = content.length - hash.length;
        expect(content.subarray(tailStart)).toEqual(hash);
    });
});

// ---------------------------------------------------------------------------
// CertificateVerify signature verification (RFC 8446 §4.4.3)
// ---------------------------------------------------------------------------

describe("verifyCertificateVerify", () => {
    /**
     * Generate a fresh ECDSA P-256 key pair and return the SPKI, PEM private
     * key, and the transcript-hash bytes for a deterministic test transcript.
     */
    function setupCertVerify(hashId: "SHA-256" | "SHA-384"): {
        spki: Uint8Array;
        privateKeyPem: string;
        transcript: Uint8Array[];
        hashValue: Uint8Array;
        signedContent: Uint8Array;
    } {
        const { publicKey, privateKey } = generateKeyPairSync("ec", {
            namedCurve: "P-256",
            publicKeyEncoding: { type: "spki", format: "der" },
            privateKeyEncoding: { type: "pkcs8", format: "pem" },
        });
        const transcript = [new Uint8Array([1, 2, 3]), new Uint8Array([4, 5, 6])];
        const blob = concatBytes(...transcript);
        const hashValue = hashId === "SHA-384" ? crypto.sha384(blob) : crypto.sha256(blob);
        return {
            spki: new Uint8Array(publicKey),
            privateKeyPem: privateKey,
            transcript,
            hashValue,
            signedContent: certificateVerifySignedContent(hashValue),
        };
    }

    /** Generate a fresh RSA key pair of the given modulus size (SPKI + pkcs8 PEM). */
    function makeRsaKey(modulusBits: 1024 | 2048): { spki: Uint8Array; privateKeyPem: string } {
        const { publicKey, privateKey } = generateKeyPairSync("rsa", {
            modulusLength: modulusBits,
            publicKeyEncoding: { type: "spki", format: "der" },
            privateKeyEncoding: { type: "pkcs8", format: "pem" },
        });
        return { spki: new Uint8Array(publicKey), privateKeyPem: privateKey };
    }

    /** Generate a fresh EC key on the given curve (SPKI + pkcs8 PEM). */
    function makeEcKey(curve: "P-256" | "P-384"): { spki: Uint8Array; privateKeyPem: string } {
        const { publicKey, privateKey } = generateKeyPairSync("ec", {
            namedCurve: curve,
            publicKeyEncoding: { type: "spki", format: "der" },
            privateKeyEncoding: { type: "pkcs8", format: "pem" },
        });
        return { spki: new Uint8Array(publicKey), privateKeyPem: privateKey };
    }

    /** Build a CertificateVerify body for `scheme`: scheme(2) || sig_len(2) || sig. */
    function buildCertVerifyBody(schemeWire: number, signature: Uint8Array): Uint8Array {
        const body = new Uint8Array(4 + signature.length);
        body[0] = (schemeWire >> 8) & 0xff;
        body[1] = schemeWire & 0xff;
        body[2] = (signature.length >> 8) & 0xff;
        body[3] = signature.length & 0xff;
        body.set(signature, 4);
        return body;
    }

    it("accepts a valid ECDSA P-256 signature over the transcript hash", () => {
        const ctx = setupCertVerify("SHA-256");
        const signer = createSign("SHA256");
        signer.update(Buffer.from(ctx.signedContent));
        const signature = new Uint8Array(signer.sign({ key: ctx.privateKeyPem, dsaEncoding: "der" }));
        const body = buildCertVerifyBody(0x0403, signature); // ecdsa_secp256r1_sha256

        // Should not throw — the scheme is offered and matches the P-256 key,
        // and the signature verifies.
        expect(() =>
            verifyCertificateVerify(body, ctx.spki, ctx.transcript, "SHA-256", crypto, ["ecdsa_secp256r1_sha256"]),
        ).not.toThrow();
    });

    it("accepts a valid RSA PSS signature (rsa_pss_rsae_sha256) with a 2048-bit RSA certificate key", () => {
        const rsa = makeRsaKey(2048);
        const transcript = [new Uint8Array([7, 8, 9])];
        const signedContent = certificateVerifySignedContent(crypto.sha256(concatBytes(...transcript)));
        const signer = createSign("sha256");
        signer.update(Buffer.from(signedContent));
        const signature = new Uint8Array(signer.sign({
            key: rsa.privateKeyPem,
            padding: constants.RSA_PKCS1_PSS_PADDING,
            saltLength: 32,
        }));
        const body = buildCertVerifyBody(0x0804, signature); // rsa_pss_rsae_sha256
        expect(() =>
            verifyCertificateVerify(body, rsa.spki, transcript, "SHA-256", crypto, ["rsa_pss_rsae_sha256"]),
        ).not.toThrow();
    });

    it("rejects rsa_pss_rsae_* used with an ECDSA certificate key (key-type mismatch → illegal_parameter class)", () => {
        const ctx = setupCertVerify("SHA-256");
        const body = buildCertVerifyBody(0x0804, new Uint8Array([0x00])); // rsa_pss_rsae_sha256
        try {
            verifyCertificateVerify(body, ctx.spki, ctx.transcript, "SHA-256", crypto, ["rsa_pss_rsae_sha256"]);
            expect.unreachable("expected a throw");
        } catch (e) {
            expect(e).toBeInstanceOf(Tls13WrongSignatureSchemeError);
            const err = e as Tls13WrongSignatureSchemeError;
            expect(err.phase).toBe("certificate_verify");
            expect(err.schemeWire).toBe(0x0804);
            expect(err.cause?.message).toMatch(/certificate-verify/);
            expect(err.cause?.message).toMatch(/SSL_R_WRONG_SIGNATURE_TYPE/);
        }
    });

    it("rejects ecdsa_secp256r1_sha256 used with a P-384 certificate key (TLS 1.3 curve match, ssl_pkey_supports_algorithm)", () => {
        const p384 = makeEcKey("P-384");
        const body = buildCertVerifyBody(0x0403, new Uint8Array([0x00])); // ecdsa_secp256r1_sha256
        try {
            verifyCertificateVerify(body, p384.spki, [], "SHA-256", crypto, ["ecdsa_secp256r1_sha256", "ecdsa_secp384r1_sha384"]);
            expect.unreachable("expected a throw");
        } catch (e) {
            expect(e).toBeInstanceOf(Tls13WrongSignatureSchemeError);
            expect((e as Tls13WrongSignatureSchemeError).schemeWire).toBe(0x0403);
        }
    });

    it("rejects ecdsa_secp384r1_sha384 used with an RSA certificate key (key-type mismatch)", () => {
        const rsa = makeRsaKey(2048);
        const body = buildCertVerifyBody(0x0503, new Uint8Array([0x00])); // ecdsa_secp384r1_sha384
        expect(() =>
            verifyCertificateVerify(body, rsa.spki, [], "SHA-256", crypto, ["ecdsa_secp384r1_sha384"]),
        ).toThrow(Tls13WrongSignatureSchemeError);
    });

    it("rejects rsa_pss_rsae_sha512 with a 1024-bit RSA key (PSS modulus-size floor: 128 < 2*64+2)", () => {
        const rsa1024 = makeRsaKey(1024);
        const body = buildCertVerifyBody(0x0806, new Uint8Array([0x00])); // rsa_pss_rsae_sha512
        try {
            verifyCertificateVerify(body, rsa1024.spki, [], "SHA-256", crypto, ["rsa_pss_rsae_sha512"]);
            expect.unreachable("expected a throw");
        } catch (e) {
            expect(e).toBeInstanceOf(Tls13WrongSignatureSchemeError);
            expect((e as Tls13WrongSignatureSchemeError).schemeWire).toBe(0x0806);
            expect((e as Tls13WrongSignatureSchemeError).cause?.message).toMatch(/not acceptable for the certificate key/);
        }
    });

    it("rejects a scheme the client did not offer, even for a compatible key (offered-list conjunct)", () => {
        const ctx = setupCertVerify("SHA-256"); // P-256 key
        const body = buildCertVerifyBody(0x0403, new Uint8Array([0x00])); // ecdsa_secp256r1_sha256
        const offered: readonly SignatureScheme[] = ["rsa_pss_rsae_sha256", "ecdsa_secp384r1_sha384"];
        expect(() => verifyCertificateVerify(body, ctx.spki, ctx.transcript, "SHA-256", crypto, offered))
            .toThrow(Tls13WrongSignatureSchemeError);
    });

    it("rejects rsa_pkcs1_sha384 for CertificateVerify even when offered (certificate-only scheme, BoringSSL tls13_ok=false)", () => {
        const rsa = makeRsaKey(2048);
        const body = buildCertVerifyBody(0x0501, new Uint8Array([0x00])); // rsa_pkcs1_sha384
        expect(() =>
            verifyCertificateVerify(body, rsa.spki, [], "SHA-256", crypto, ["rsa_pkcs1_sha384"]),
        ).toThrow(Tls13WrongSignatureSchemeError);
    });

    it("rejects a tampered signature with a certificate_verify TlsHandshakeError", () => {
        const ctx = setupCertVerify("SHA-256");
        const signer = createSign("SHA256");
        signer.update(Buffer.from(ctx.signedContent));
        const signature = new Uint8Array(signer.sign({ key: ctx.privateKeyPem, dsaEncoding: "der" }));

        // Corrupt the last byte (still valid DER, wrong value → verify returns false).
        signature[signature.length - 1]! ^= 0xff;
        const body = buildCertVerifyBody(0x0403, signature);

        expect(() =>
            verifyCertificateVerify(body, ctx.spki, ctx.transcript, "SHA-256", crypto, ["ecdsa_secp256r1_sha256"]),
        ).toThrow(TlsHandshakeError);
        try {
            verifyCertificateVerify(body, ctx.spki, ctx.transcript, "SHA-256", crypto, ["ecdsa_secp256r1_sha256"]);
        } catch (e) {
            const err = e as TlsHandshakeError;
            expect(err.phase).toBe("certificate_verify");
            expect(err.cause?.message).toMatch(/does not match the leaf certificate public key/);
        }
    });

    it("rejects a signature made with a different private key", () => {
        const ctx = setupCertVerify("SHA-256");
        // Sign with an unrelated key pair.
        const other = generateKeyPairSync("ec", {
            namedCurve: "P-256",
            privateKeyEncoding: { type: "pkcs8", format: "pem" },
        });
        const signer = createSign("SHA256");
        signer.update(Buffer.from(ctx.signedContent));
        const signature = new Uint8Array(signer.sign({ key: other.privateKey, dsaEncoding: "der" }));
        const body = buildCertVerifyBody(0x0403, signature);

        expect(() =>
            verifyCertificateVerify(body, ctx.spki, ctx.transcript, "SHA-256", crypto, ["ecdsa_secp256r1_sha256"]),
        ).toThrow(TlsHandshakeError);
    });

    it("rejects an unsupported signature scheme wire code with the wrong-scheme class (illegal_parameter)", () => {
        const spki = new Uint8Array(91).fill(0x00);
        // scheme = 0xFFFF (unallocated), sig_len = 1, sig = [0x00].
        const body = new Uint8Array([0xff, 0xff, 0x00, 0x01, 0x00]);
        expect(() => verifyCertificateVerify(body, spki, [], "SHA-256", crypto, [])).toThrow(Tls13WrongSignatureSchemeError);
        try {
            verifyCertificateVerify(body, spki, [], "SHA-256", crypto, []);
        } catch (e) {
            expect((e as Tls13WrongSignatureSchemeError).cause?.message).toMatch(/not in the IANA TLS SignatureScheme registry/);
        }
    });

    it("rejects a body shorter than 4 bytes with the grammar decode class (tls13_both.cc:343-349)", () => {
        const spki = new Uint8Array(91).fill(0x00);
        expect(() => verifyCertificateVerify(new Uint8Array(2), spki, [], "SHA-256", crypto, [])).toThrow(Tls13CertificateVerifyDecodeError);
        expect(() => verifyCertificateVerify(new Uint8Array(2), spki, [], "SHA-256", crypto, [])).toThrow(/too short for scheme/);
    });

    it("rejects when the declared signature length exceeds the remaining body (grammar decode class)", () => {
        const spki = new Uint8Array(91).fill(0x00);
        // scheme = ecdsa_secp256r1_sha256, sig_len = 255, no signature bytes.
        const body = new Uint8Array([0x04, 0x03, 0x00, 0xff]);
        expect(() => verifyCertificateVerify(body, spki, [], "SHA-256", crypto, [])).toThrow(Tls13CertificateVerifyDecodeError);
        expect(() => verifyCertificateVerify(body, spki, [], "SHA-256", crypto, [])).toThrow(/exceeds remaining body/);
    });

    it("rejects trailing bytes after the signature with the grammar decode class (CBS_len != 0)", async () => {
        const ctx = setupCertVerify("SHA-256");
        const signer = createSign("SHA256");
        signer.update(Buffer.from(ctx.signedContent));
        const signature = new Uint8Array(signer.sign({ key: ctx.privateKeyPem, dsaEncoding: "der" }));
        // Valid signature, then two trailing bytes.
        const body = concatBytes(buildCertVerifyBody(0x0403, signature), new Uint8Array([0xde, 0xad]));
        const error = await Promise.resolve().then(() =>
            verifyCertificateVerify(body, ctx.spki, ctx.transcript, "SHA-256", crypto, ["ecdsa_secp256r1_sha256"]),
        ).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(Tls13CertificateVerifyDecodeError);
        expect((error as Tls13CertificateVerifyDecodeError).cause?.message).toMatch(/2 trailing bytes after the signature/);
    });

    it("rejects an unregistered wire scheme with the wrong-scheme class (illegal_parameter, not decode_error)", () => {
        const spki = makeEcKey("P-256").spki;
        // 0xFEFE is not in the IANA registry: BoringSSL's get_signature_algorithm
        // returns null → ssl_pkey_supports_algorithm false → the value fails
        // tls12_check_peer_sigalg with SSL_R_WRONG_SIGNATURE_TYPE + illegal_parameter.
        const body = new Uint8Array([0xfe, 0xfe, 0x00, 0x01, 0x00]);
        try {
            verifyCertificateVerify(body, spki, [], "SHA-256", crypto, ["ecdsa_secp256r1_sha256"]);
            expect.unreachable("expected a throw");
        } catch (e) {
            expect(e).toBeInstanceOf(Tls13WrongSignatureSchemeError);
            expect((e as Tls13WrongSignatureSchemeError).schemeWire).toBe(0xfefe);
        }
    });

    // Exhaustive coverage of every wireToSignatureSchemeName case arm. Each
    // scheme code is a separate branch in v8 coverage; testing them all prevents
    // a coverage drop when the switch is extended. The wire code is mapped by
    // the switch; with a garbage SPKI the SPKI parse (or the scheme/key gate
    // when the SPKI parses) rejects before the provider is ever reached.
    it.each([
        ["ecdsa_secp256r1_sha256", 0x0403],
        ["ecdsa_secp384r1_sha384", 0x0503],
        ["ecdsa_secp521r1_sha512", 0x0603],
        ["ecdsa_sha1", 0x0203],
        ["rsa_pss_rsae_sha256", 0x0804],
        ["rsa_pss_rsae_sha384", 0x0805],
        ["rsa_pss_rsae_sha512", 0x0806],
        ["rsa_pkcs1_sha256", 0x0401],
        ["rsa_pkcs1_sha384", 0x0501],
        ["rsa_pkcs1_sha512", 0x0601],
        ["rsa_pkcs1_sha1", 0x0201],
        ["ed25519", 0x0807],
    ] as const)("rejects scheme %s (0x%s) before signature verification", (_name, wire) => {
        const spki = new Uint8Array(91).fill(0x00);
        const body = new Uint8Array([wire >> 8, wire & 0xff, 0x00, 0x01, 0x00]);
        expect(() => verifyCertificateVerify(body, spki, [], "SHA-256", crypto, [])).toThrow();
    });
});

// ---------------------------------------------------------------------------
// Client Finished construction
// ---------------------------------------------------------------------------

describe("buildClientFinishedMessage", () => {
    it("emits a Finished handshake message with type 20 and a verify_data body", () => {
        const secret = new Uint8Array(32).fill(0x7c);
        const transcript = [new Uint8Array([1, 2, 3]), new Uint8Array([4, 5])];
        const msg = buildClientFinishedMessage("SHA-256", secret, transcript, crypto);
        expect(msg[0]).toBe(20); // HandshakeType.FINISHED
        const bodyLen = (msg[1]! << 16) | (msg[2]! << 8) | msg[3]!;
        expect(bodyLen).toBe(32); // SHA-256 verify_data length
        expect(msg.length).toBe(4 + 32);
    });

    it("produces a 48-byte verify_data for SHA-384", () => {
        const secret = new Uint8Array(48).fill(0x7c);
        const msg = buildClientFinishedMessage("SHA-384", secret, [], crypto);
        const bodyLen = (msg[1]! << 16) | (msg[2]! << 8) | msg[3]!;
        expect(bodyLen).toBe(48);
    });
});

// ---------------------------------------------------------------------------
// Encrypted handshake message reader
// ---------------------------------------------------------------------------

const HS_TRAFFIC = {
    key: new Uint8Array(16).fill(0xde),
    iv: new Uint8Array(12).fill(0xf0),
};

/** Encrypt a handshake message into a standalone APPLICATION_DATA record. */
function encryptHandshakeRecord(content: Uint8Array, seq: number, traffic = HS_TRAFFIC): Uint8Array {
    const plaintext = new Uint8Array(content.length + 1);
    plaintext.set(content, 0);
    plaintext[content.length] = ContentType.HANDSHAKE; // inner type
    const header = serializeRecordHeader(ContentType.APPLICATION_DATA, plaintext.length + 16);
    const nonce = xorNonce(traffic.iv, seq);
    const ciphertext = encryptRecord(plaintext, traffic.key, nonce, header, "AES-128-GCM", crypto);
    return concatBytes(header, ciphertext);
}

describe("readEncryptedHandshakeMessage", () => {
    it("decrypts a handshake message and splits it into whole + body", async () => {
        const body = new Uint8Array([0xaa, 0xbb, 0xcc]);
        const whole = new Uint8Array(4 + body.length);
        whole[0] = 8;
        whole[3] = body.length;
        whole.set(body, 4);

        const record = encryptHandshakeRecord(whole, 0);
        const result = await readEncryptedHandshakeMessage(record, new FakeTransport(), "AES-128-GCM", HS_TRAFFIC, 0, crypto, new HandshakeMessageReassembler(), "encrypted_extensions");
        expect(result.whole).toEqual(whole);
        expect(result.body).toEqual(body);
        expect(result.readBuffer.length).toBe(0);
    });

    it("throws when the outer record type is not application_data", async () => {
        const header = serializeRecordHeader(ContentType.HANDSHAKE, 4);
        const buf = concatBytes(header, new Uint8Array(4));
        await expect(
            readEncryptedHandshakeMessage(buf, new FakeTransport(), "AES-128-GCM", HS_TRAFFIC, 0, crypto, new HandshakeMessageReassembler(), "encrypted_extensions"),
        ).rejects.toThrow(TlsHandshakeError);
    });

    it("throws when the inner content type is not handshake", async () => {
        const content = new Uint8Array([1, 2, 3]);
        const plaintext = new Uint8Array(content.length + 1);
        plaintext.set(content, 0);
        plaintext[content.length] = ContentType.APPLICATION_DATA;
        const header = serializeRecordHeader(ContentType.APPLICATION_DATA, plaintext.length + 16);
        const nonce = xorNonce(HS_TRAFFIC.iv, 0);
        const ciphertext = encryptRecord(plaintext, HS_TRAFFIC.key, nonce, header, "AES-128-GCM", crypto);
        await expect(
            readEncryptedHandshakeMessage(concatBytes(header, ciphertext), new FakeTransport(), "AES-128-GCM", HS_TRAFFIC, 0, crypto, new HandshakeMessageReassembler(), "encrypted_extensions"),
        ).rejects.toThrow(TlsHandshakeError);
    });

    it("throws when the plaintext is all zero padding (no inner type byte)", async () => {
        const zeros = new Uint8Array(4).fill(0);
        const header = serializeRecordHeader(ContentType.APPLICATION_DATA, zeros.length + 16);
        const nonce = xorNonce(HS_TRAFFIC.iv, 0);
        const ciphertext = encryptRecord(zeros, HS_TRAFFIC.key, nonce, header, "AES-128-GCM", crypto);
        await expect(
            readEncryptedHandshakeMessage(concatBytes(header, ciphertext), new FakeTransport(), "AES-128-GCM", HS_TRAFFIC, 0, crypto, new HandshakeMessageReassembler(), "encrypted_extensions"),
        ).rejects.toThrow(TlsHandshakeError);
    });

    it("throws TlsDecryptError when the key is wrong (auth failure)", async () => {
        const whole = new Uint8Array([0, 0, 0, 1, 0x42]);
        const record = encryptHandshakeRecord(whole, 0);
        const wrong = { key: new Uint8Array(16).fill(0x00), iv: HS_TRAFFIC.iv };
        await expect(
            readEncryptedHandshakeMessage(record, new FakeTransport(), "AES-128-GCM", wrong, 0, crypto, new HandshakeMessageReassembler(), "encrypted_extensions"),
        ).rejects.toThrow(TlsDecryptError);
    });
});

// ---------------------------------------------------------------------------
// Coalesced handshake message splitting
// ---------------------------------------------------------------------------

/** Build a handshake message: type(1) || 24-bit length || body. */
function hsMessage(type: number, body: Uint8Array): Uint8Array {
    const msg = new Uint8Array(4 + body.length);
    msg[0] = type;
    msg[1] = (body.length >> 16) & 0xff;
    msg[2] = (body.length >> 8) & 0xff;
    msg[3] = body.length & 0xff;
    msg.set(body, 4);
    return msg;
}

describe("splitHandshakeMessages", () => {
    it("returns a single-element array for a non-coalesced record", () => {
        const msg = hsMessage(8, new Uint8Array([0xaa, 0xbb]));
        const result = splitHandshakeMessages(msg);
        expect(result).toHaveLength(1);
        expect(result[0]).toEqual(msg);
    });

    it("splits two coalesced messages preserving boundaries", () => {
        const msg1 = hsMessage(8, new Uint8Array([0x01, 0x02, 0x03]));
        const msg2 = hsMessage(11, new Uint8Array([0x04, 0x05]));
        const combined = concatBytes(msg1, msg2);
        const result = splitHandshakeMessages(combined);
        expect(result).toHaveLength(2);
        expect(result[0]).toEqual(msg1);
        expect(result[1]).toEqual(msg2);
    });

    it("splits four coalesced messages (the full server flight)", () => {
        const ee = hsMessage(8, new Uint8Array([0x00, 0x00]));
        const cert = hsMessage(11, new Uint8Array(20).fill(0xce));
        const cv = hsMessage(15, new Uint8Array(8).fill(0xee));
        const fin = hsMessage(20, new Uint8Array(32).fill(0xff));
        const combined = concatBytes(ee, cert, cv, fin);
        const result = splitHandshakeMessages(combined);
        expect(result).toHaveLength(4);
        expect(result[0]).toEqual(ee);
        expect(result[1]).toEqual(cert);
        expect(result[2]).toEqual(cv);
        expect(result[3]).toEqual(fin);
    });

    it("returns an empty array for empty content", () => {
        expect(splitHandshakeMessages(new Uint8Array(0))).toEqual([]);
    });

    it("throws when the header is truncated (< 4 bytes)", () => {
        expect(() => splitHandshakeMessages(new Uint8Array([8, 0, 0])))
            .toThrow(TlsHandshakeError);
    });

    it("throws when a message body exceeds the content boundary", () => {
        // Declares 10 bytes of body but only provides 2.
        const truncated = new Uint8Array([8, 0, 0, 10, 0xaa, 0xbb]);
        expect(() => splitHandshakeMessages(truncated)).toThrow(TlsHandshakeError);
    });

    it("throws when the second message header is truncated", () => {
        const msg1 = hsMessage(8, new Uint8Array([0x01]));
        // Append only 2 bytes (not enough for a 4-byte header).
        const combined = concatBytes(msg1, new Uint8Array([0x0b, 0x00]));
        expect(() => splitHandshakeMessages(combined)).toThrow(TlsHandshakeError);
    });
});
