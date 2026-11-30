/**
 * Tests for certificate signature-algorithm parsing and policy (0.4.19).
 *
 * parseCertificate must accept every structurally valid certificate — the
 * signature algorithm is reported as a supported/rejected union, never a
 * parse-time throw (the old oidToSignatureScheme threw for every OID outside
 * four hardcoded entries, breaking any server whose chain carried e.g.
 * sha384WithRSAEncryption). The acceptance policy (reject sha1/md5/unknown
 * OIDs and non-conforming PSS parameters unless the certificate is
 * self-signed) lives in validateCertificateChain and is Chrome's: enforced in
 * EVERY mode, not only against a trust store.
 *
 * Layers covered here:
 *   a. unit — every OID mapping and every rejection reason, incl. PSS
 *      parameter edge cases (RFC 4055 §3.1) and NULL-vs-absent PKCS#1 params
 *   b. corpus — every certificate in Node's `tls.rootCertificates` parses and
 *      none resolves to reason "unknown"
 *   c. policy — hostname-only accept, SHA-1/unknown rejections, self-signed
 *      exemption, SHA-1 trust anchors parse without error
 *   d. end-to-end — TlsConnectionImpl handshake against the server sim with
 *      fixture leafs signed by RSA PKCS#1 SHA-384, RSA-PSS SHA-384, Ed25519
 *   e. diagnostics — the RFC 8879 "may be compressed" hint only appears for
 *      entries that do not start with a DER SEQUENCE (0x30)
 *
 * Fixtures: tests/fixtures/certs/ (see its README; regenerate with its
 * generate.sh — throwaway keys only).
 */

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { ContentType } from "../src/record/record.js";
import tls from "node:tls";
import { fileURLToPath } from "node:url";
import { connectTls } from "../src/tls.js";
import type { ClientHelloConfig } from "../src/types.js";
import { parseCertificate, parseCertificateDetails, validateHostname, verifyChain } from "../src/certificates/certificates.js";
import { parseCertificateMessage, validateCertificateChain } from "../src/connection/handshake-messages.js";
import { pemToDer } from "../src/certificates/pem.js";
import { Tls13WrongSignatureSchemeError, TlsHandshakeError } from "../src/errors.js";
import type { CertificateChain, TrustAnchor } from "../src/certificates/certificates.js";
import type { CryptoProvider } from "@browsercore/contracts";
import { FakeTransport } from "./fake-transport.js";
import { TlsServerSim } from "./server-sim.js";
import { createMockEventProvider, createTestCryptoProvider } from "./test-helpers.js";
import { TLS_1_3, type SignatureScheme } from "../src/types.js";

const crypto = createTestCryptoProvider();

const FIXTURES = fileURLToPath(new URL("./fixtures/certs/", import.meta.url));
const readFixturePem = (pair: string, file: string): Uint8Array =>
    pemToDer(readFileSync(`${FIXTURES}${pair}/${file}`, "utf8"));

// ---------------------------------------------------------------------------
// Minimal ASN.1 encoding helpers (test-only scaffolding, same style as
// certificates.test.ts — kept local so test files stay independent).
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

function wrapTag(tag: number, content: Uint8Array): Uint8Array {
    const len = content.length;
    const lenBytes = len < 0x80
        ? new Uint8Array([len])
        : len < 0x100
            ? new Uint8Array([0x81, len])
            : new Uint8Array([0x82, (len >> 8) & 0xff, len & 0xff]);
    return concatBytes(new Uint8Array([tag]), lenBytes, content);
}

function wrapSequenceOf(...parts: Uint8Array[]): Uint8Array {
    return wrapTag(0x30, concatBytes(...parts));
}
function wrapSetOf(...parts: Uint8Array[]): Uint8Array {
    return wrapTag(0x31, concatBytes(...parts));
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
function wrapNull(): Uint8Array {
    return new Uint8Array([0x05, 0x00]);
}
function wrapInteger(value: Uint8Array): Uint8Array {
    const needsPad = value.length > 0 && (value[0]! & 0x80) !== 0;
    const body = needsPad ? concatBytes(new Uint8Array([0x00]), value) : value;
    return wrapTag(0x02, body);
}
function wrapIntValue(n: number): Uint8Array {
    return wrapInteger(new Uint8Array([n]));
}
function wrapUtf8String(text: string): Uint8Array {
    return wrapTag(0x0c, new TextEncoder().encode(text));
}
function wrapGeneralizedTime(text: string): Uint8Array {
    return wrapTag(0x18, new TextEncoder().encode(text));
}
function wrapBitString(content: Uint8Array): Uint8Array {
    return wrapTag(0x03, concatBytes(new Uint8Array([0x00]), content));
}
function wrapOctetString(content: Uint8Array): Uint8Array {
    return wrapTag(0x04, content);
}
function contextTag(tag: number, content: Uint8Array): Uint8Array {
    return wrapTag(tag, content);
}

// --- signature AlgorithmIdentifier encoders (the material under test) ---

const OID_RSA_SHA256 = "1.2.840.113549.1.1.11";
const OID_RSA_SHA384 = "1.2.840.113549.1.1.12";
const OID_RSA_SHA512 = "1.2.840.113549.1.1.13";
const OID_RSA_SHA1 = "1.2.840.113549.1.1.5";
const OID_RSA_MD5 = "1.2.840.113549.1.1.4";
const OID_RSA_PSS = "1.2.840.113549.1.1.10";
const OID_MGF1 = "1.2.840.113549.1.1.8";
const OID_ECDSA_SHA1 = "1.2.840.10045.4.1";
const OID_ECDSA_SHA256 = "1.2.840.10045.4.3.2";
const OID_ECDSA_SHA384 = "1.2.840.10045.4.3.3";
const OID_ECDSA_SHA512 = "1.2.840.10045.4.3.4";
const OID_ED25519 = "1.3.101.112";
const OID_SHA1_DIGEST = "1.3.14.3.2.26";
const OID_SHA224_DIGEST = "2.16.840.1.101.3.4.2.4";
const OID_SHA256_DIGEST = "2.16.840.1.101.3.4.2.1";
const OID_SHA384_DIGEST = "2.16.840.1.101.3.4.2.2";
const OID_SHA512_DIGEST = "2.16.840.1.101.3.4.2.3";

function rsaAlg(oid: string, params?: Uint8Array): Uint8Array {
    return params === undefined ? wrapSequenceOf(wrapOid(oid)) : wrapSequenceOf(wrapOid(oid), params);
}
function digestAlg(oid: string, withNullParams: boolean): Uint8Array {
    return withNullParams ? wrapSequenceOf(wrapOid(oid), wrapNull()) : wrapSequenceOf(wrapOid(oid));
}
/** RFC 4055 §3.1 RSASSA-PSS params with explicit fields (in tag order). */
function pssParams(opts: {
    hashOid?: string;
    hashNullParams?: boolean;
    omitHash?: boolean;
    mgf1Oid?: string;
    mgf1DigestOid?: string;
    omitMgf1?: boolean;
    saltLength?: number;
    omitSalt?: boolean;
    trailerField?: number;
    /** Replace saltLength with an AlgorithmIdentifier-shaped element (pSpecified-style). */
    pSpecifiedAtSalt?: boolean;
    /** Replace the saltLength INTEGER with a raw INTEGER TLV (encoding probes). */
    saltRaw?: Uint8Array;
    /** Replace the trailerField INTEGER with a raw INTEGER TLV (encoding probes). */
    trailerRaw?: Uint8Array;
}): Uint8Array {
    const parts: Uint8Array[] = [];
    if (!opts.omitHash) {
        parts.push(contextTag(0xa0, digestAlg(opts.hashOid ?? OID_SHA256_DIGEST, opts.hashNullParams ?? false)));
    }
    if (!opts.omitMgf1) {
        parts.push(contextTag(
            0xa1,
            wrapSequenceOf(
                wrapOid(opts.mgf1Oid ?? OID_MGF1),
                digestAlg(opts.mgf1DigestOid ?? opts.hashOid ?? OID_SHA256_DIGEST, false),
            ),
        ));
    }
    if (opts.pSpecifiedAtSalt === true) {
        // A pSourceAlgorithm-style element where saltLength belongs: RSAES-OAEP
        // encoding leaked into PSS params — non-conforming.
        parts.push(contextTag(0xa2, wrapSequenceOf(
            wrapOid("1.2.840.113549.1.1.9"),
            wrapOctetString(new Uint8Array([0xde, 0xad, 0xbe, 0xef])),
        )));
    } else if (opts.saltRaw !== undefined) {
        parts.push(contextTag(0xa2, opts.saltRaw));
    } else if (!opts.omitSalt) {
        parts.push(contextTag(0xa2, wrapIntValue(opts.saltLength ?? 32)));
    }
    if (opts.trailerRaw !== undefined) {
        parts.push(contextTag(0xa3, opts.trailerRaw));
    } else if (opts.trailerField !== undefined) {
        parts.push(contextTag(0xa3, wrapIntValue(opts.trailerField)));
    }
    // The caller (rsaAlg) already wraps the PSS OID and the outer SEQUENCE —
    // this returns the RSASSA-PSS-params SEQUENCE only.
    return wrapSequenceOf(...parts);
}
function ed25519Alg(params?: Uint8Array): Uint8Array {
    return params === undefined ? wrapSequenceOf(wrapOid(OID_ED25519)) : wrapSequenceOf(wrapOid(OID_ED25519), params);
}

// Static stand-in SPKI (P-256 shape) — parse tests never verify signatures, so
// the key bytes only need to be a well-formed SEQUENCE.
const STATIC_SPKI = wrapSequenceOf(
    wrapOid("1.2.840.10045.2.1"),
    wrapOid("1.2.840.10045.3.1.7"),
    wrapBitString(new Uint8Array(66).fill(0xab)),
);

/** Subject/issuer Name holding a single CN RDN. */
function nameWithCn(cn: string): Uint8Array {
    return wrapSequenceOf(wrapSetOf(wrapSequenceOf(wrapOid("2.5.4.3"), wrapUtf8String(cn))));
}

/** SAN extension carrying DNS names (context tag [2] per name). */
function sanExtension(dnsNames: readonly string[]): Uint8Array {
    const entries = dnsNames.map((n) => wrapTag(0x82, new TextEncoder().encode(n)));
    const extValue = wrapOctetString(wrapSequenceOf(...entries));
    return wrapSequenceOf(wrapOid("2.5.29.17"), extValue);
}

/**
 * Structurally complete certificate with a substituted signature
 * AlgorithmIdentifier. Signature value and key bytes are inert — algorithm
 * parse/policy tests never perform cryptographic verification.
 */
function handCert(opts: {
    subjectCn: string;
    issuerCn?: string;
    sigAlg: Uint8Array;
    sans?: readonly string[];
    validFrom?: string;
    validTo?: string;
}): Uint8Array {
    const issuerCn = opts.issuerCn ?? opts.subjectCn;
    const issuerName = nameWithCn(issuerCn);
    const subjectName = nameWithCn(opts.subjectCn);
    const validity = wrapSequenceOf(
        wrapGeneralizedTime(opts.validFrom ?? "20240101000000Z"),
        wrapGeneralizedTime(opts.validTo ?? "21340101000000Z"),
    );
    const tail = opts.sans !== undefined && opts.sans.length > 0
        ? contextTag(0xa3, wrapSequenceOf(sanExtension(opts.sans)))
        : new Uint8Array(0);
    const tbs = wrapSequenceOf(
        wrapIntValue(1),
        opts.sigAlg,
        issuerName,
        validity,
        subjectName,
        STATIC_SPKI,
        tail,
    );
    return wrapSequenceOf(tbs, opts.sigAlg, wrapBitString(new Uint8Array(64).fill(0x42)));
}

/** Certificate message body: context(0) + 24-bit list of {cert, exts(0)}. */
function buildCertMessageBody(certs: Uint8Array[]): Uint8Array {
    const entries: Uint8Array[] = [];
    let entriesLen = 0;
    for (const cert of certs) {
        const entry = concatBytes(
            new Uint8Array([(cert.length >> 16) & 0xff, (cert.length >> 8) & 0xff, cert.length & 0xff]),
            cert,
            new Uint8Array([0x00, 0x00]),
        );
        entries.push(entry);
        entriesLen += entry.length;
    }
    return concatBytes(
        new Uint8Array([0x00, (entriesLen >> 16) & 0xff, (entriesLen >> 8) & 0xff, entriesLen & 0xff]),
        ...entries,
    );
}

// ---------------------------------------------------------------------------
// a. Unit — OID → scheme mapping and rejection reasons.
// ---------------------------------------------------------------------------

describe("parseCertificate — signature algorithm mapping (supported)", () => {
    const cases: readonly { name: string; sigAlg: Uint8Array; scheme: string }[] = [
        { name: "sha256WithRSAEncryption, NULL params", sigAlg: rsaAlg(OID_RSA_SHA256, wrapNull()), scheme: "rsa_pkcs1_sha256" },
        { name: "sha384WithRSAEncryption, NULL params", sigAlg: rsaAlg(OID_RSA_SHA384, wrapNull()), scheme: "rsa_pkcs1_sha384" },
        { name: "sha512WithRSAEncryption, NULL params", sigAlg: rsaAlg(OID_RSA_SHA512, wrapNull()), scheme: "rsa_pkcs1_sha512" },
        { name: "sha384WithRSAEncryption, absent params (legacy encoders)", sigAlg: rsaAlg(OID_RSA_SHA384), scheme: "rsa_pkcs1_sha384" },
        { name: "ecdsa-with-SHA256, absent params", sigAlg: rsaAlg(OID_ECDSA_SHA256), scheme: "ecdsa_secp256r1_sha256" },
        { name: "ecdsa-with-SHA384, absent params", sigAlg: rsaAlg(OID_ECDSA_SHA384), scheme: "ecdsa_secp384r1_sha384" },
        { name: "ecdsa-with-SHA512, absent params", sigAlg: rsaAlg(OID_ECDSA_SHA512), scheme: "ecdsa_secp521r1_sha512" },
        { name: "ecdsa-with-SHA256, NULL params (historical encoders; OpenSSL/Chrome accept)", sigAlg: rsaAlg(OID_ECDSA_SHA256, wrapNull()), scheme: "ecdsa_secp256r1_sha256" },
        { name: "Ed25519, absent params", sigAlg: ed25519Alg(), scheme: "ed25519" },
        {
            name: "RSA-PSS SHA-256, salt 32, MGF1-SHA256",
            sigAlg: rsaAlg(OID_RSA_PSS, pssParams({ hashOid: OID_SHA256_DIGEST, saltLength: 32 })),
            scheme: "rsa_pss_rsae_sha256",
        },
        {
            name: "RSA-PSS SHA-384, salt 48, MGF1-SHA384",
            sigAlg: rsaAlg(OID_RSA_PSS, pssParams({ hashOid: OID_SHA384_DIGEST, mgf1DigestOid: OID_SHA384_DIGEST, saltLength: 48 })),
            scheme: "rsa_pss_rsae_sha384",
        },
        {
            name: "RSA-PSS SHA-512, salt 64, MGF1-SHA512",
            sigAlg: rsaAlg(OID_RSA_PSS, pssParams({ hashOid: OID_SHA512_DIGEST, mgf1DigestOid: OID_SHA512_DIGEST, saltLength: 64 })),
            scheme: "rsa_pss_rsae_sha512",
        },
        {
            name: "RSA-PSS with NULL digest parameters inside the hash AlgorithmIdentifier (OpenSSL encoding)",
            sigAlg: rsaAlg(OID_RSA_PSS, pssParams({ hashOid: OID_SHA256_DIGEST, hashNullParams: true, saltLength: 32 })),
            scheme: "rsa_pss_rsae_sha256",
        },
        {
            name: "RSA-PSS with explicit trailerField 1 (0xBC)",
            sigAlg: rsaAlg(OID_RSA_PSS, pssParams({ saltLength: 32, trailerField: 1 })),
            scheme: "rsa_pss_rsae_sha256",
        },
    ];
    for (const c of cases) {
        it(`parses ${c.name} → ${c.scheme}`, () => {
            const cert = parseCertificate(handCert({ subjectCn: "example.com", sigAlg: c.sigAlg }));
            expect(cert.signatureAlgorithm).toEqual({ kind: "supported", scheme: c.scheme });
            // The scheme name's curve is conventional — verification uses the
            // issuer's actual key with the OID's hash; nothing else to assert here.
        });
    }
});

describe("parseCertificate — signature algorithm rejections", () => {
    const cases: readonly { name: string; sigAlg: Uint8Array; reason: string; oid: string }[] = [
        { name: "sha1WithRSAEncryption", sigAlg: rsaAlg(OID_RSA_SHA1, wrapNull()), reason: "sha1", oid: OID_RSA_SHA1 },
        { name: "md5WithRSAEncryption", sigAlg: rsaAlg(OID_RSA_MD5, wrapNull()), reason: "md5", oid: OID_RSA_MD5 },
        { name: "ecdsa-with-SHA1", sigAlg: rsaAlg(OID_ECDSA_SHA1), reason: "sha1", oid: OID_ECDSA_SHA1 },
        { name: "unknown OID", sigAlg: rsaAlg("1.2.3.4.5", wrapNull()), reason: "unknown", oid: "1.2.3.4.5" },
        { name: "PKCS#1 OID with non-NULL (OCTET STRING) parameters", sigAlg: wrapSequenceOf(wrapOid(OID_RSA_SHA256), wrapOctetString(new Uint8Array([0x01]))), reason: "unknown", oid: OID_RSA_SHA256 },
        { name: "Ed25519 with parameters (RFC 8410 requires absent)", sigAlg: ed25519Alg(wrapNull()), reason: "unknown", oid: OID_ED25519 },
        { name: "PSS with the whole parameters SEQUENCE absent", sigAlg: rsaAlg(OID_RSA_PSS), reason: "pss-parameters", oid: OID_RSA_PSS },
        { name: "PSS with non-SEQUENCE parameters", sigAlg: wrapSequenceOf(wrapOid(OID_RSA_PSS), wrapNull()), reason: "pss-parameters", oid: OID_RSA_PSS },
        // BoringSSL ParseRsaPss (pki/signature_algorithm.cc:232-281) treats the
        // three parameter fields as REQUIRED and supports only the RFC 8446
        // SHA-256/384/512 combinations — a SHA-1 PSS encoding is a PARAMETER
        // failure, never a weak-SHA-1 verdict, so allowSha1Signatures cannot
        // relax it.
        { name: "PSS hash SHA-1 explicit", sigAlg: rsaAlg(OID_RSA_PSS, pssParams({ hashOid: OID_SHA1_DIGEST, saltLength: 20 })), reason: "pss-parameters", oid: OID_RSA_PSS },
        { name: "PSS hashAlgorithm absent (RFC 4055 default SHA-1 unsupported)", sigAlg: rsaAlg(OID_RSA_PSS, pssParams({ omitHash: true, saltLength: 20 })), reason: "pss-parameters", oid: OID_RSA_PSS },
        { name: "PSS hash not in {SHA-256,384,512} (SHA-224)", sigAlg: rsaAlg(OID_RSA_PSS, pssParams({ hashOid: OID_SHA224_DIGEST, mgf1DigestOid: OID_SHA224_DIGEST, saltLength: 28 })), reason: "pss-parameters", oid: OID_RSA_PSS },
        { name: "PSS MGF1 with a different hash than hashAlgorithm", sigAlg: rsaAlg(OID_RSA_PSS, pssParams({ hashOid: OID_SHA256_DIGEST, mgf1DigestOid: OID_SHA384_DIGEST, saltLength: 32 })), reason: "pss-parameters", oid: OID_RSA_PSS },
        { name: "PSS maskGenAlgorithm absent (RFC 4055 default MGF1-SHA1 never matches)", sigAlg: rsaAlg(OID_RSA_PSS, pssParams({ omitMgf1: true, saltLength: 32 })), reason: "pss-parameters", oid: OID_RSA_PSS },
        { name: "PSS maskGen not MGF1", sigAlg: rsaAlg(OID_RSA_PSS, pssParams({ mgf1Oid: "1.2.3.4.5", saltLength: 32 })), reason: "pss-parameters", oid: OID_RSA_PSS },
        { name: "PSS MGF1 without a digest parameter", sigAlg: rsaAlg(OID_RSA_PSS, wrapSequenceOf(wrapSequenceOf(
            wrapOid(OID_RSA_PSS),
            wrapSequenceOf(
                contextTag(0xa0, digestAlg(OID_SHA256_DIGEST, false)),
                contextTag(0xa1, wrapSequenceOf(wrapOid(OID_MGF1))),
                contextTag(0xa2, wrapIntValue(32)),
            ),
        ))), reason: "pss-parameters", oid: OID_RSA_PSS },
        { name: "PSS saltLength 0", sigAlg: rsaAlg(OID_RSA_PSS, pssParams({ saltLength: 0 })), reason: "pss-parameters", oid: OID_RSA_PSS },
        { name: "PSS saltLength wrong (16)", sigAlg: rsaAlg(OID_RSA_PSS, pssParams({ saltLength: 16 })), reason: "pss-parameters", oid: OID_RSA_PSS },
        { name: "PSS saltLength max (222, not the digest length)", sigAlg: rsaAlg(OID_RSA_PSS, pssParams({ saltLength: 222 })), reason: "pss-parameters", oid: OID_RSA_PSS },
        { name: "PSS saltLength absent (RFC 4055 default 20)", sigAlg: rsaAlg(OID_RSA_PSS, pssParams({ omitSalt: true })), reason: "pss-parameters", oid: OID_RSA_PSS },
        { name: "PSS saltLength encoded non-minimally (02 02 00 20 — BoringSSL rejects)", sigAlg: rsaAlg(OID_RSA_PSS, pssParams({ saltRaw: wrapTag(0x02, new Uint8Array([0x00, 0x20])) })), reason: "pss-parameters", oid: OID_RSA_PSS },
        { name: "PSS saltLength with a redundant 0xFF pad (02 03 ff ff 7f)", sigAlg: rsaAlg(OID_RSA_PSS, pssParams({ saltRaw: wrapTag(0x02, new Uint8Array([0xff, 0xff, 0x7f])) })), reason: "pss-parameters", oid: OID_RSA_PSS },
        { name: "PSS saltLength negative (02 01 80)", sigAlg: rsaAlg(OID_RSA_PSS, pssParams({ saltRaw: wrapTag(0x02, new Uint8Array([0x80])) })), reason: "pss-parameters", oid: OID_RSA_PSS },
        { name: "PSS trailerField encoded non-minimally (02 02 00 01)", sigAlg: rsaAlg(OID_RSA_PSS, pssParams({ saltLength: 32, trailerRaw: wrapTag(0x02, new Uint8Array([0x00, 0x01])) })), reason: "pss-parameters", oid: OID_RSA_PSS },
        { name: "PSS trailerField 0", sigAlg: rsaAlg(OID_RSA_PSS, pssParams({ saltLength: 32, trailerField: 0 })), reason: "pss-parameters", oid: OID_RSA_PSS },
        { name: "PSS pSpecified-style AlgorithmIdentifier where saltLength belongs", sigAlg: rsaAlg(OID_RSA_PSS, pssParams({ pSpecifiedAtSalt: true })), reason: "pss-parameters", oid: OID_RSA_PSS },
        { name: "PSS elements out of order", sigAlg: rsaAlg(OID_RSA_PSS, wrapSequenceOf(wrapSequenceOf(
            wrapOid(OID_RSA_PSS),
            wrapSequenceOf(
                contextTag(0xa1, wrapSequenceOf(wrapOid(OID_MGF1), digestAlg(OID_SHA256_DIGEST, false))),
                contextTag(0xa0, digestAlg(OID_SHA256_DIGEST, false)),
                contextTag(0xa2, wrapIntValue(32)),
            ),
        ))), reason: "pss-parameters", oid: OID_RSA_PSS },
        { name: "PSS duplicate hashAlgorithm", sigAlg: rsaAlg(OID_RSA_PSS, wrapSequenceOf(wrapSequenceOf(
            wrapOid(OID_RSA_PSS),
            wrapSequenceOf(
                contextTag(0xa0, digestAlg(OID_SHA256_DIGEST, false)),
                contextTag(0xa0, digestAlg(OID_SHA256_DIGEST, false)),
                contextTag(0xa1, wrapSequenceOf(wrapOid(OID_MGF1), digestAlg(OID_SHA256_DIGEST, false))),
                contextTag(0xa2, wrapIntValue(32)),
            ),
        ))), reason: "pss-parameters", oid: OID_RSA_PSS },
    ];
    for (const c of cases) {
        it(`rejects ${c.name} (reason ${c.reason}) without throwing`, () => {
            const cert = parseCertificate(handCert({ subjectCn: "example.com", sigAlg: c.sigAlg }));
            expect(cert.signatureAlgorithm).toEqual({ kind: "rejected", reason: c.reason, oid: c.oid });
        });
    }

    it("still throws TlsHandshakeError for structural AlgorithmIdentifier malformations", () => {
        // The union models ALGORITHM policy only — a certificate whose
        // AlgorithmIdentifier is not parseable is malformed input.
        expect(() => parseCertificate(handCert({ subjectCn: "example.com", sigAlg: wrapIntValue(1) })))
            .toThrow(/expected AlgorithmIdentifier SEQUENCE/);
        expect(() => parseCertificate(handCert({ subjectCn: "example.com", sigAlg: wrapSequenceOf() })))
            .toThrow(/empty AlgorithmIdentifier/);
        expect(() => parseCertificate(handCert({ subjectCn: "example.com", sigAlg: wrapSequenceOf(wrapIntValue(1)) })))
            .toThrow(/expected OID in AlgorithmIdentifier/);
    });
});

// ---------------------------------------------------------------------------
// b. Corpus — every Node built-in root must parse; none may be "unknown".
// ---------------------------------------------------------------------------

describe("parseCertificate — Node built-in root certificate corpus", () => {
    // Pinned to STABLE invariants only: the store's composition (which schemes
    // appear, how many SHA-1 roots survive, self-signedness of each entry)
    // changes with Node releases and must not gate CI. While developing, the
    // observed distribution (printed via a scratch script, not committed) was:
    // 54 rsa_pkcs1_sha256, 18 rsa_pkcs1_sha384, 4 rsa_pkcs1_sha512,
    // 32 ecdsa_secp384r1_sha384, 6 ecdsa_secp256r1_sha256,
    // 1 ecdsa_secp521r1_sha512, 5 rejected sha1 (all self-signed) — zero
    // "unknown". Assert only what must hold for ANY root store.
    it("parses every root in tls.rootCertificates and never reports 'unknown'", () => {
        const roots = tls.rootCertificates;
        expect(roots.length).toBeGreaterThan(0);
        for (const pem of roots) {
            const cert = parseCertificate(pemToDer(pem));
            const alg = cert.signatureAlgorithm;
            expect(alg.kind === "rejected" && alg.reason === "unknown").toBe(false);
        }
    });
});

// ---------------------------------------------------------------------------
// Fixtures — every generated pair parses and verifies with real crypto.
// ---------------------------------------------------------------------------

describe("fixture certificates (tests/fixtures/certs)", () => {
    const SUPPORTED_PAIRS: readonly { pair: string; scheme: string }[] = [
        { pair: "rsa-pkcs1-sha256", scheme: "rsa_pkcs1_sha256" },
        { pair: "rsa-pkcs1-sha384", scheme: "rsa_pkcs1_sha384" },
        { pair: "rsa-pkcs1-sha512", scheme: "rsa_pkcs1_sha512" },
        { pair: "rsa-pss-sha256", scheme: "rsa_pss_rsae_sha256" },
        { pair: "rsa-pss-sha384", scheme: "rsa_pss_rsae_sha384" },
        { pair: "rsa-pss-sha512", scheme: "rsa_pss_rsae_sha512" },
        { pair: "ecdsa-p256", scheme: "ecdsa_secp256r1_sha256" },
        { pair: "ecdsa-p384", scheme: "ecdsa_secp384r1_sha384" },
        { pair: "ecdsa-p521", scheme: "ecdsa_secp521r1_sha512" },
        { pair: "ed25519", scheme: "ed25519" },
    ];

    it("parses every supported pair to its expected scheme", () => {
        for (const { pair, scheme } of SUPPORTED_PAIRS) {
            const ca = parseCertificate(readFixturePem(pair, "ca.pem"));
            const leaf = parseCertificate(readFixturePem(pair, "leaf.pem"));
            expect(ca.signatureAlgorithm).toEqual({ kind: "supported", scheme });
            expect(ca.selfSigned).toBe(true);
            expect(leaf.signatureAlgorithm).toEqual({ kind: "supported", scheme });
            // The leaf is issued by the CA: different DN bytes.
            expect(leaf.selfSigned).toBe(false);
            expect(leaf.subjectAltNames).toEqual(["example.com"]);
        }
    });

    it("parses the sha1 pair as rejected (sha1) with the CA self-signed", () => {
        const ca = parseCertificate(readFixturePem("sha1", "ca.pem"));
        const leaf = parseCertificate(readFixturePem("sha1", "leaf.pem"));
        expect(ca.signatureAlgorithm).toEqual({ kind: "rejected", reason: "sha1", oid: OID_RSA_SHA1 });
        expect(ca.selfSigned).toBe(true);
        expect(leaf.signatureAlgorithm).toEqual({ kind: "rejected", reason: "sha1", oid: OID_RSA_SHA1 });
        expect(leaf.selfSigned).toBe(false);
    });

    it("parses the md5 pair as rejected (md5)", () => {
        const ca = parseCertificate(readFixturePem("md5", "ca.pem"));
        const leaf = parseCertificate(readFixturePem("md5", "leaf.pem"));
        expect(ca.signatureAlgorithm).toEqual({ kind: "rejected", reason: "md5", oid: OID_RSA_MD5 });
        expect(ca.selfSigned).toBe(true);
        expect(leaf.signatureAlgorithm).toEqual({ kind: "rejected", reason: "md5", oid: OID_RSA_MD5 });
        expect(leaf.selfSigned).toBe(false);
    });

    it("parses the ecdsa-sha1 pair as rejected (sha1, ECDSA OID)", () => {
        const ca = parseCertificate(readFixturePem("ecdsa-sha1", "ca.pem"));
        const leaf = parseCertificate(readFixturePem("ecdsa-sha1", "leaf.pem"));
        expect(ca.signatureAlgorithm).toEqual({ kind: "rejected", reason: "sha1", oid: OID_ECDSA_SHA1 });
        expect(ca.selfSigned).toBe(true);
        expect(leaf.signatureAlgorithm).toEqual({ kind: "rejected", reason: "sha1", oid: OID_ECDSA_SHA1 });
        expect(leaf.selfSigned).toBe(false);
    });

    it("verifyChain verifies every supported pair with the provider's real scheme", async () => {
        // Fixed epoch inside every fixture's 100-year validity window.
        const now = Math.floor(Date.UTC(2030, 0, 1) / 1000);
        for (const { pair } of SUPPORTED_PAIRS) {
            const leaf = parseCertificateDetails(readFixturePem(pair, "leaf.pem"));
            const chain: CertificateChain = { leaf, intermediates: [] };
            // The anchor is the parsed root (TrustAnchor = ParsedCertificate).
            const anchor: TrustAnchor = parseCertificateDetails(readFixturePem(pair, "ca.pem"));
            await expect(verifyChain(chain, [anchor], "example.com", now, crypto)).resolves.toBeUndefined();
        }
    });

    it("verifyChain fails with a typed error for a rejected scheme and never calls the provider", async () => {
        const now = Math.floor(Date.UTC(2030, 0, 1) / 1000);
        const leaf = parseCertificateDetails(readFixturePem("sha1", "leaf.pem"));
        const chain: CertificateChain = { leaf, intermediates: [] };
        const anchor: TrustAnchor = parseCertificateDetails(readFixturePem("sha1", "ca.pem"));
        // A provider that explodes if called proves the rejected scheme is
        // refused BEFORE any cryptographic operation.
        const spy: CryptoProvider = {
            ...crypto,
            verifySignature: () => {
                throw new Error("provider must not be called for a rejected signature algorithm");
            },
        };
        await expect(verifyChain(chain, [anchor], "example.com", now, spy)).rejects.toMatchObject({
            kind: "TlsHandshakeError",
            phase: "certificate",
            cause: { message: expect.stringMatching(/index 0.*sha1.*1\.2\.840\.113549\.1\.1\.5/) },
        });
    });
});

// ---------------------------------------------------------------------------
// c. Policy — validateCertificateChain in every mode.
// ---------------------------------------------------------------------------

describe("validateCertificateChain — signature-algorithm policy", () => {
    const now = Math.floor(Date.UTC(2030, 0, 1) / 1000);

    it("accepts a leaf signed with RSA/SHA-384 (the sweep passes in the anchored default mode)", async () => {
        const leaf = readFixturePem("rsa-pkcs1-sha384", "leaf.pem");
        const ca = readFixturePem("rsa-pkcs1-sha384", "ca.pem");
        const chain = await validateCertificateChain(buildCertMessageBody([leaf]), "example.com", [ca], now, crypto);
        expect(chain.leaf.signatureAlgorithm).toEqual({ kind: "supported", scheme: "rsa_pkcs1_sha384" });
    });

    it("rejects a leaf with a SHA-1 signature, naming reason, OID and certificate", async () => {
        const leaf = readFixturePem("sha1", "leaf.pem");
        const sha1Ca = readFixturePem("sha1", "ca.pem");
        await expect(
            validateCertificateChain(buildCertMessageBody([leaf]), "example.com", [sha1Ca], now, crypto),
        ).rejects.toMatchObject({
            kind: "TlsHandshakeError",
            phase: "certificate",
            cause: { message: expect.stringMatching(/index 0.*sha1.*1\.2\.840\.113549\.1\.1\.5/) },
        });
    });

    it("rejects a self-signed SHA-1 leaf sent alone with the typed self-signed reason (the sweep never fires)", async () => {
        const root = readFixturePem("pinned-sha1", "cert.pem");
        const unrelatedCa = readFixturePem("unrelated-ca", "ca.pem");
        // The sweep exempts self-signed certificates, so the rejection is the
        // default mode's self-signed guard, not a signature-policy error.
        await expect(
            validateCertificateChain(
                buildCertMessageBody([root]), "example.com", [unrelatedCa], now, crypto,
            ),
        ).rejects.toMatchObject({
            cause: { message: expect.stringMatching(/self-signed and not a trust anchor/) },
        });
    });

    it("rejects a non-self-signed intermediate with a SHA-1 signature", async () => {
        const root = handCert({ subjectCn: "policy-root", sigAlg: rsaAlg(OID_ECDSA_SHA256, wrapNull()) });
        const intermediate = handCert({
            subjectCn: "policy-intermediate",
            issuerCn: "policy-root",
            sigAlg: rsaAlg(OID_RSA_SHA1, wrapNull()),
        });
        const leaf = handCert({
            subjectCn: "example.com",
            issuerCn: "policy-intermediate",
            sigAlg: rsaAlg(OID_ECDSA_SHA256, wrapNull()),
            sans: ["example.com"],
        });
        await expect(
            validateCertificateChain(
                buildCertMessageBody([leaf, intermediate, root]), "example.com", [root], now, crypto,
            ),
        ).rejects.toMatchObject({
            cause: { message: expect.stringMatching(/index 1.*sha1.*1\.2\.840\.113549\.1\.1\.5/) },
        });
    });

    it("rejects an unknown OID", async () => {
        const leaf = handCert({
            subjectCn: "example.com",
            // NOT self-signed — a self-signed leaf would be exempt from policy.
            issuerCn: "unknown-oid-ca",
            sigAlg: rsaAlg("1.2.3.4.5", wrapNull()),
            sans: ["example.com"],
        });
        const anchor = handCert({ subjectCn: "unknown-oid-ca", sigAlg: rsaAlg(OID_ECDSA_SHA256, wrapNull()) });
        await expect(
            validateCertificateChain(buildCertMessageBody([leaf]), "example.com", [anchor], now, crypto),
        ).rejects.toMatchObject({
            cause: { message: expect.stringMatching(/index 0.*unknown.*1\.2\.3\.4\.5/) },
        });
    });

    it("parses a trust-anchor list containing SHA-1-self-signed roots without error", async () => {
        const ecdsaLeaf = readFixturePem("ecdsa-p256", "leaf.pem");
        const ecdsaCa = readFixturePem("ecdsa-p256", "ca.pem");
        const sha1Root = readFixturePem("sha1", "ca.pem");
        // The SHA-1 anchor sits FIRST: parsing it must not throw, and the
        // handshake must still validate against the real anchor.
        const chain = await validateCertificateChain(
            buildCertMessageBody([ecdsaLeaf, ecdsaCa]),
            "example.com",
            [sha1Root, ecdsaCa],
            now,
            crypto,
        );
        expect(chain.leaf.signatureAlgorithm).toEqual({ kind: "supported", scheme: "ecdsa_secp256r1_sha256" });
    });

    it("keeps the hostname check first (mismatched hostname wins over SHA-1 policy)", async () => {
        const leaf = readFixturePem("sha1", "leaf.pem");
        const sha1Ca = readFixturePem("sha1", "ca.pem");
        await expect(
            validateCertificateChain(buildCertMessageBody([leaf]), "other.example", [sha1Ca], now, crypto),
        ).rejects.toMatchObject({
            cause: { message: expect.stringMatching(/hostname "other\.example" does not match/) },
        });
    });

    it("validateHostname is untouched by the type change (shape is structural)", () => {
        const leaf = parseCertificate(readFixturePem("rsa-pkcs1-sha384", "leaf.pem"));
        expect(validateHostname(leaf, "example.com")).toBe(true);
        expect(validateHostname(leaf, "other.example")).toBe(false);
    });
});

// ---------------------------------------------------------------------------
// e. Diagnostics — the RFC 8879 hint only fires for non-0x30 entries.
// ---------------------------------------------------------------------------

describe("parseCertificateMessage — error clarity", () => {
    it("does not mention compression when a 0x30-prefixed entry fails to parse", () => {
        // A truncated real certificate: starts with the SEQUENCE tag (0x30),
        // so compression is ruled out — the parser's own typed error must be
        // the primary message.
        const truncated = readFixturePem("ecdsa-p256", "leaf.pem").subarray(0, 120);
        try {
            parseCertificateMessage(buildCertMessageBody([truncated]));
            expect.fail("should have thrown");
        } catch (e) {
            const err = e as TlsHandshakeError;
            expect(err).toBeInstanceOf(TlsHandshakeError);
            expect(err.phase).toBe("certificate");
            const message = err.cause?.message ?? err.message;
            expect(message).not.toMatch(/compressed/i);
            expect(message).toMatch(/RFC 7468|DER|truncated|SEQUENCE|offset/i);
        }
    });

    it("keeps the compression hint for a genuinely non-DER entry", () => {
        const compressed = new Uint8Array([0x21, 0x8b, 0x80, 0x00, 0x00, 0x00, 0xff]);
        try {
            parseCertificateMessage(buildCertMessageBody([compressed]));
            expect.fail("should have thrown");
        } catch (e) {
            const message = (e as TlsHandshakeError).cause?.message ?? "";
            expect(message).toMatch(/may be compressed/);
            expect(message).toMatch(/CertificateEntry 0/);
            expect(message).toMatch(/0x21/);
        }
    });
});

// ---------------------------------------------------------------------------
// d. End-to-end — TlsConnectionImpl with fixture leafs on non-default
//    signature algorithms (server sim signs CertificateVerify with the same
//    key/scheme family).
// ---------------------------------------------------------------------------

const E2E_PROFILE: ClientHelloConfig = {
    cipherSuites: ["TLS_AES_128_GCM_SHA256"],
    extensionOrder: [0, 10, 11, 13, 16, 17613, 18, 23, 27, 35, 41, 43, 45, 5, 51, 65281],
    keyShareGroups: ["x25519"],
    // The sim's CertificateVerify scheme must be advertised; the sim does not
    // enforce it, but real servers select from this list.
    signatureAlgorithms: ["rsa_pkcs1_sha384", "rsa_pss_rsae_sha384", "ed25519", "ecdsa_secp256r1_sha256"],
    supportedVersions: [TLS_1_3],
    serverName: "example.com",
    grease: true,
};

/** Transport driving the sim, mirroring the handshake-driver test harness. */
class SimTransport extends FakeTransport {
    private readonly sim: TlsServerSim;
    constructor(sim: TlsServerSim) {
        super();
        this.sim = sim;
    }
    public override async write(data: Uint8Array): Promise<void> {
        await super.write(data);
        if (data.length > 0 && data[0] === ContentType.HANDSHAKE) {
            this.sim.onClientHello(data);
            for (const resp of this.sim.responses) {
                this.readQueue.push(resp);
            }
        }
    }
}

describe("connectTls — handshake with non-default certificate signature algorithms", () => {
    const CASES: readonly { name: string; pair: string; verifyScheme: SignatureScheme }[] = [
        // NOTE: no rsa_pkcs1_sha384 case here — PKCS#1 schemes are
        // CERTIFICATE-ONLY in TLS 1.3 (RFC 8446 §4.2.3; BoringSSL
        // kSignatureAlgorithms marks every rsa_pkcs1_* tls13_ok=false), so a
        // CertificateVerify signed with one is rejected by the scheme gate:
        // see the rejection test below.
        { name: "RSA-PSS SHA-384 leaf (salt = digest length)", pair: "rsa-pss-sha384", verifyScheme: "rsa_pss_rsae_sha384" },
        { name: "Ed25519 leaf", pair: "ed25519", verifyScheme: "ed25519" },
    ];
    for (const c of CASES) {
        it(`completes the handshake with a ${c.name}`, async () => {
            const sim = new TlsServerSim({
                leafCertificate: {
                    der: readFixturePem(c.pair, "leaf.pem"),
                    privateKeyPem: readFileSync(`${FIXTURES}${c.pair}/leaf-key.pem`, "utf8"),
                    certificateVerifyScheme: c.verifyScheme,
                },
            });
            const tls = await connectTls({
                transport: new SimTransport(sim),
                serverName: "example.com",
                profile: E2E_PROFILE,
                trustAnchors: [readFixturePem(c.pair, "ca.pem")],
                events: createMockEventProvider(),
                crypto,
            });
            expect(tls.state.state).toBe("open");
            // The negotiated certificate carries the fixture's real algorithm.
            const alg = tls.peerCertificate?.signatureAlgorithm;
            expect(alg).toEqual({ kind: "supported", scheme: c.verifyScheme });
            await tls.close();
        });
    }

    it("rejects a CertificateVerify signed with rsa_pkcs1_sha384 (certificate-only scheme) with the typed scheme-gate error", async () => {
        // BoringSSL: ssl_pkey_supports_algorithm's TLS 1.3 branch returns false
        // for rsa_pkcs1_* (`if (!alg->tls13_ok) return false;`,
        // ssl/ssl_privkey.cc:143-146), so tls12_check_peer_sigalg fails with
        // SSL_R_WRONG_SIGNATURE_TYPE + SSL_AD_ILLEGAL_PARAMETER. The sim signs
        // the CertificateVerify with the leaf's own key, so ONLY the scheme
        // gate can reject here.
        const sim = new TlsServerSim({
            leafCertificate: {
                der: readFixturePem("rsa-pkcs1-sha384", "leaf.pem"),
                privateKeyPem: readFileSync(`${FIXTURES}rsa-pkcs1-sha384/leaf-key.pem`, "utf8"),
                certificateVerifyScheme: "rsa_pkcs1_sha384",
            },
        });
        const error = await connectTls({
            transport: new SimTransport(sim),
            serverName: "example.com",
            profile: E2E_PROFILE,
            trustAnchors: [readFixturePem("rsa-pkcs1-sha384", "ca.pem")],
            events: createMockEventProvider(),
            crypto,
        }).then(
            () => expect.unreachable("expected the handshake to fail"),
            (e: unknown) => e,
        );
        expect(error).toBeInstanceOf(Tls13WrongSignatureSchemeError);
        expect((error as Tls13WrongSignatureSchemeError).schemeWire).toBe(0x0501);
        expect((error as Tls13WrongSignatureSchemeError).phase).toBe("certificate_verify");
        expect((error as Tls13WrongSignatureSchemeError).cause?.message).toMatch(/SSL_R_WRONG_SIGNATURE_TYPE/);
    });

    it("rejects a sim chain whose leaf carries a SHA-1 signature with the typed policy error", async () => {
        const sim = new TlsServerSim({
            leafCertificate: {
                der: readFixturePem("sha1", "leaf.pem"),
                privateKeyPem: readFileSync(`${FIXTURES}sha1/leaf-key.pem`, "utf8"),
                certificateVerifyScheme: "rsa_pkcs1_sha256",
            },
        });
        await expect(
            connectTls({
                transport: new SimTransport(sim),
                serverName: "example.com",
                profile: E2E_PROFILE,
                trustAnchors: [readFixturePem("sha1", "ca.pem")],
                events: createMockEventProvider(),
                crypto,
            }),
        ).rejects.toMatchObject({
            kind: "TlsHandshakeError",
            phase: "certificate",
            cause: { message: expect.stringMatching(/index 0.*sha1.*1\.2\.840\.113549\.1\.1\.5/) },
        });
    });
});
