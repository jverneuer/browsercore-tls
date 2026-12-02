/**
 * Tests for src/certificates/key-algorithms.ts — peer key-algorithm parsing
 * and signature-scheme compatibility.
 *
 * Oracles and structure:
 * 1. SPKI parsing — real keys generated with node:crypto (RSA-2048, RSA-PSS,
 *    EC P-256/P-384/P-521, Ed25519) exported as SPKI DER and parsed to the
 *    expected PeerKey; exotic cases are HAND-BUILT DER (local minimal ASN.1
 *    helpers, same style as certificate-signature-algorithms.test.ts): an EC
 *    key on secp256k1 → `unsupported` carrying 1.3.132.0.10, Ed25519 with
 *    parameters / rsaEncryption without NULL / EC without a named curve /
 *    truncation / trailing bytes → the certificate-phase typed error. The
 *    parameter forms accepted are exactly the RFC-conforming ones (RFC 5280
 *    §4.1.2.7 → RFC 3279 §2.3.1 NULL for rsaEncryption; RFC 4055 §3.1
 *    absent-or-SEQUENCE for id-RSASSA-PSS; RFC 5480 §2.1.1 named curve required;
 *    RFC 8410 parameters absent for Ed25519).
 * 2. The compatibility MATRIX — every (key kind × SignatureScheme in the
 *    package's union × context) cell with its expected boolean written out
 *    explicitly below as a literal, NOT derived by calling the table, so the
 *    test is an independent statement of the rule (RFC 8446 §4.2.3 /
 *    RFC 5246 §7.4.3 + the SHA-1 policy). A wrong table row, a swapped
 *    context, or a mis-parsed key kind breaks cells here.
 */

import { describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import type { KeyObject } from "node:crypto";
import type { NonSharedBuffer } from "node:buffer";
import {
    parseSubjectPublicKeyInfo,
    peerHandshakeSignatureSchemeAcceptable,
    signatureSchemeAllowedForKey,
    type PeerKey,
} from "../src/certificates/key-algorithms.js";
import { readTlv } from "../src/certificates/der.js";
import { TlsHandshakeError } from "../src/errors.js";
import type { SignatureScheme } from "../src/types.js";

// ---------------------------------------------------------------------------
// Minimal DER encoding helpers (test-only, kept local per the existing test
// convention so the hand-built vectors are self-contained).
// ---------------------------------------------------------------------------

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
    const total = chunks.reduce((sum, c) => sum + c.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const c of chunks) {
        out.set(c, offset);
        offset += c.length;
    }
    return out;
}

function wrapTag(tag: number, content: Uint8Array): Uint8Array {
    const length = content.length;
    const lengthBytes = length < 0x80
        ? [length]
        : length < 0x100
            ? [0x81, length]
            : [0x82, (length >> 8) & 0xff, length & 0xff];
    return concatBytes(new Uint8Array([tag]), new Uint8Array(lengthBytes), content);
}

function oid(dotted: string): Uint8Array {
    const arcs = dotted.split(".").map((arc) => Number.parseInt(arc, 10));
    const first = arcs[0];
    const second = arcs[1];
    if (first === undefined || second === undefined) {
        throw new Error(`test OID must have at least two arcs: ${dotted}`);
    }
    // First byte packs the first two arcs (X.690 §8.19.4); the rest are
    // base-128 with the continuation bit on every byte except the last.
    const bytes: number[] = [first * 40 + second];
    for (const arc of arcs.slice(2)) {
        if (arc < 0x80) {
            bytes.push(arc);
            continue;
        }
        // Least-significant 7-bit groups first (the last encoded byte), then
        // the higher groups each carrying the continuation bit.
        const groups: number[] = [arc & 0x7f];
        let remaining = arc >> 7;
        while (remaining > 0) {
            groups.push(0x80 | (remaining & 0x7f));
            remaining >>= 7;
        }
        bytes.push(...groups.reverse());
    }
    return wrapTag(0x06, new Uint8Array(bytes));
}

const NULL_BYTES = new Uint8Array([0x05, 0x00]);
const OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1";
const OID_RSASSA_PSS = "1.2.840.113549.1.1.10";
const OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1";
const OID_ED25519 = "1.3.101.112";
const OID_SECP256K1 = "1.3.132.0.10";
const OID_ML_DSA_44 = "2.16.840.1.101.3.4.3.17";

/** SPKI DER of a node:crypto public key. */
function spkiDer(publicKey: KeyObject): Uint8Array {
    // The `der` format overload returns a Buffer; the union-typed signature
    // needs the explicit narrowing for exactOptionalPropertyTypes-safe TS.
    return new Uint8Array(publicKey.export({ type: "spki", format: "der" }) as NonSharedBuffer);
}

/** Extract the raw subjectPublicKey BIT STRING CONTENT (incl. unused-bits byte). */
function subjectPublicKeyBits(spki: Uint8Array): Uint8Array {
    const outer = readTlv(spki, 0);
    const algorithm = readTlv(spki, outer.valueStart);
    const key = readTlv(spki, algorithm.end);
    return spki.subarray(key.valueStart, key.end);
}

/** Assemble an SPKI SEQUENCE from an algorithm OID, parameters and key bits. */
function buildSpki(algorithmOid: Uint8Array, parameters: Uint8Array | undefined, keyBits: Uint8Array): Uint8Array {
    // AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY OPTIONAL }
    const algorithmIdentifier = parameters === undefined
        ? wrapTag(0x30, algorithmOid)
        : wrapTag(0x30, concatBytes(algorithmOid, parameters));
    return wrapTag(0x30, concatBytes(algorithmIdentifier, wrapTag(0x03, keyBits)));
}

// ---------------------------------------------------------------------------
// Real keys (node:crypto) — the SPKI parse's primary subjects.
// ---------------------------------------------------------------------------

const rsaPair = generateKeyPairSync("rsa", { modulusLength: 2048 });
// saltLength defaults to the digest length with these hash options (32 for
// SHA-256); RSAPSSKeyPairOptions types saltLength as string, so it is omitted.
const rsaPssPair = generateKeyPairSync("rsa-pss", { modulusLength: 2048, hashAlgorithm: "sha256", mgf1HashAlgorithm: "sha256" });
const p256Pair = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const p384Pair = generateKeyPairSync("ec", { namedCurve: "secp384r1" });
const p521Pair = generateKeyPairSync("ec", { namedCurve: "secp521r1" });
const ed25519Pair = generateKeyPairSync("ed25519");

const RSA_SPKI = spkiDer(rsaPair.publicKey);
const EC_P256_SPKI = spkiDer(p256Pair.publicKey);
const ED25519_SPKI = spkiDer(ed25519Pair.publicKey);
// The raw EC point (uncompressed P-256: 0x04 || X || Y, 65 bytes) is the BIT
// STRING content of the real P-256 SPKI — reused as filler for hand-built
// EC SPKIs whose algorithm parameters are the point of the test.
const EC_POINT_BITS = subjectPublicKeyBits(EC_P256_SPKI);

describe("parseSubjectPublicKeyInfo: real keys from node:crypto", () => {
    it("parses an RSA-2048 SPKI (rsaEncryption + NULL parameters)", () => {
        expect(parseSubjectPublicKeyInfo(RSA_SPKI)).toEqual({ kind: "rsa", modulusBytes: 256 });
    });

    it("parses an RSA-PSS SPKI (id-RSASSA-PSS with parameters)", () => {
        // Node exports PSS keys with id-RSASSA-PSS and RSASSA-PSS-params — the
        // "present" form of RFC 4055 §3.1.
        expect(parseSubjectPublicKeyInfo(spkiDer(rsaPssPair.publicKey))).toEqual({ kind: "rsa-pss", modulusBytes: 256 });
    });

    it.each([
        ["P-256", p256Pair, "secp256r1"],
        ["P-384", p384Pair, "secp384r1"],
        ["P-521", p521Pair, "secp521r1"],
    ] as const)("parses an EC %s SPKI to curve %s", (_name, pair, curve) => {
        expect(parseSubjectPublicKeyInfo(spkiDer(pair.publicKey))).toEqual({ kind: "ec", curve });
    });

    it("parses an Ed25519 SPKI (id-Ed25519, no parameters)", () => {
        expect(parseSubjectPublicKeyInfo(ED25519_SPKI)).toEqual({ kind: "ed25519" });
    });
});

describe("parseSubjectPublicKeyInfo: hand-built parameter variants (RFC-conforming forms only)", () => {
    it("accepts id-RSASSA-PSS with ABSENT parameters — RFC 4055 §3.1 allows both forms", () => {
        const spki = buildSpki(oid(OID_RSASSA_PSS), undefined, subjectPublicKeyBits(spkiDer(rsaPssPair.publicKey)));
        expect(parseSubjectPublicKeyInfo(spki)).toEqual({ kind: "rsa-pss", modulusBytes: 256 });
    });

    it("rejects id-RSASSA-PSS with NULL parameters (not RSASSA-PSS-params, RFC 4055 §3.1)", () => {
        const spki = buildSpki(oid(OID_RSASSA_PSS), NULL_BYTES, subjectPublicKeyBits(spkiDer(rsaPssPair.publicKey)));
        expect(() => parseSubjectPublicKeyInfo(spki)).toThrow(TlsHandshakeError);
    });

    it("rejects rsaEncryption with ABSENT parameters — RFC 5280 §4.1.2.7 adopts RFC 3279 §2.3.1 (MUST be NULL)", () => {
        const spki = buildSpki(oid(OID_RSA_ENCRYPTION), undefined, subjectPublicKeyBits(RSA_SPKI));
        expect(() => parseSubjectPublicKeyInfo(spki)).toThrow(TlsHandshakeError);
    });

    it("accepts rsaEncryption with NULL parameters (the RFC-required form)", () => {
        const spki = buildSpki(oid(OID_RSA_ENCRYPTION), NULL_BYTES, subjectPublicKeyBits(RSA_SPKI));
        expect(parseSubjectPublicKeyInfo(spki)).toEqual({ kind: "rsa", modulusBytes: 256 });
    });

    it("rejects rsaEncryption with non-NULL, non-empty parameters", () => {
        const spki = buildSpki(oid(OID_RSA_ENCRYPTION), wrapTag(0x30, NULL_BYTES), subjectPublicKeyBits(RSA_SPKI));
        expect(() => parseSubjectPublicKeyInfo(spki)).toThrow(TlsHandshakeError);
    });

    it("rejects an EC key WITHOUT ECParameters (RFC 5480 §2.1.1: MUST always be present)", () => {
        const spki = buildSpki(oid(OID_EC_PUBLIC_KEY), undefined, EC_POINT_BITS);
        expect(() => parseSubjectPublicKeyInfo(spki)).toThrow(TlsHandshakeError);
    });

    it("rejects an EC key with NULL ECParameters (implicitCurve — RFC 5480 §2.1.1: MUST NOT be used in PKIX)", () => {
        const spki = buildSpki(oid(OID_EC_PUBLIC_KEY), NULL_BYTES, EC_POINT_BITS);
        expect(() => parseSubjectPublicKeyInfo(spki)).toThrow(TlsHandshakeError);
    });

    it("parses explicit EC parameters (specifiedCurve) as unsupported", () => {
        // specifiedCurve MUST NOT be used in PKIX (RFC 5480 §2.1.1); the
        // module groups it with unsupported rather than erroring — either way
        // no scheme may ever be used with it.
        const specifiedCurve = wrapTag(0x30, oid("1.2.840.10045.3.1.7"));
        const spki = buildSpki(oid(OID_EC_PUBLIC_KEY), specifiedCurve, EC_POINT_BITS);
        expect(parseSubjectPublicKeyInfo(spki)).toEqual({ kind: "unsupported", oid: "1.2.840.10045.2.1" });
    });

    it("parses an EC key on secp256k1 as unsupported, carrying the curve OID", () => {
        const spki = buildSpki(oid(OID_EC_PUBLIC_KEY), oid(OID_SECP256K1), EC_POINT_BITS);
        expect(parseSubjectPublicKeyInfo(spki)).toEqual({ kind: "unsupported", oid: OID_SECP256K1 });
    });

    it("rejects Ed25519 WITH parameters (RFC 8410: parameters MUST be absent)", () => {
        const spki = buildSpki(oid(OID_ED25519), NULL_BYTES, subjectPublicKeyBits(ED25519_SPKI));
        expect(() => parseSubjectPublicKeyInfo(spki)).toThrow(TlsHandshakeError);
    });

    it("parses an unsupported ALGORITHM OID (RSA-KEM 1.2.840.113549.1.9.16.2.53 stand-in) with its OID", () => {
        const spki = buildSpki(oid("1.2.840.113549.1.9.16.2.53"), NULL_BYTES, subjectPublicKeyBits(RSA_SPKI));
        expect(parseSubjectPublicKeyInfo(spki)).toEqual({ kind: "unsupported", oid: "1.2.840.113549.1.9.16.2.53" });
    });
});

describe("parseSubjectPublicKeyInfo: malformed DER fails with the certificate-phase typed error", () => {
    it("rejects a truncated SPKI", () => {
        expect(() => parseSubjectPublicKeyInfo(RSA_SPKI.subarray(0, 30))).toThrow(TlsHandshakeError);
    });

    it("rejects an empty buffer", () => {
        expect(() => parseSubjectPublicKeyInfo(new Uint8Array(0))).toThrow(TlsHandshakeError);
    });

    it("rejects trailing bytes after the SPKI SEQUENCE", () => {
        const trailing = concatBytes(RSA_SPKI, new Uint8Array([0x00]));
        expect(() => parseSubjectPublicKeyInfo(trailing)).toThrow(TlsHandshakeError);
    });

    it("rejects a wrong outer tag (INTEGER where the SEQUENCE belongs)", () => {
        const wrongTag = concatBytes(new Uint8Array([0x02, 0x04, 0x01, 0x02, 0x03, 0x04]));
        expect(() => parseSubjectPublicKeyInfo(wrongTag)).toThrow(TlsHandshakeError);
    });

    it("rejects an empty AlgorithmIdentifier SEQUENCE", () => {
        const spki = wrapTag(0x30, concatBytes(wrapTag(0x30, new Uint8Array(0)), wrapTag(0x03, subjectPublicKeyBits(ED25519_SPKI))));
        expect(() => parseSubjectPublicKeyInfo(spki)).toThrow(TlsHandshakeError);
    });

    it("rejects a wrong subjectPublicKey tag (OCTET STRING where the BIT STRING belongs)", () => {
        const algorithmIdentifier = wrapTag(0x30, oid(OID_ED25519));
        const spki = wrapTag(0x30, concatBytes(algorithmIdentifier, wrapTag(0x04, subjectPublicKeyBits(ED25519_SPKI))));
        expect(() => parseSubjectPublicKeyInfo(spki)).toThrow(TlsHandshakeError);
    });

    it("rejects an AlgorithmIdentifier without an OID", () => {
        const spki = wrapTag(0x30, concatBytes(wrapTag(0x30, NULL_BYTES), wrapTag(0x03, subjectPublicKeyBits(ED25519_SPKI))));
        expect(() => parseSubjectPublicKeyInfo(spki)).toThrow(TlsHandshakeError);
    });

    it("rejects a bare OID where the AlgorithmIdentifier SEQUENCE belongs", () => {
        const spki = wrapTag(0x30, concatBytes(oid(OID_ED25519), wrapTag(0x03, subjectPublicKeyBits(ED25519_SPKI))));
        expect(() => parseSubjectPublicKeyInfo(spki)).toThrow(TlsHandshakeError);
    });

    it("rejects an empty SPKI SEQUENCE", () => {
        const empty = new Uint8Array([0x30, 0x00]);
        expect(() => parseSubjectPublicKeyInfo(empty)).toThrow(TlsHandshakeError);
    });

    it("rejects a zero-length BIT STRING", () => {
        const spki = wrapTag(0x30, concatBytes(wrapTag(0x30, oid(OID_ED25519)), wrapTag(0x03, new Uint8Array(0))));
        expect(() => parseSubjectPublicKeyInfo(spki)).toThrow(TlsHandshakeError);
    });

    it("rejects a BIT STRING carrying only the unused-bits byte", () => {
        const spki = wrapTag(0x30, concatBytes(wrapTag(0x30, oid(OID_ED25519)), wrapTag(0x03, new Uint8Array([0x00]))));
        expect(() => parseSubjectPublicKeyInfo(spki)).toThrow(TlsHandshakeError);
    });

    it("rejects a BIT STRING with non-zero unused bits", () => {
        // A public key is whole octets; declared unused bits make it malformed.
        const bits = concatBytes(new Uint8Array([0x02]), subjectPublicKeyBits(ED25519_SPKI).subarray(1));
        const spki = wrapTag(0x30, concatBytes(wrapTag(0x30, oid(OID_ED25519)), wrapTag(0x03, bits)));
        expect(() => parseSubjectPublicKeyInfo(spki)).toThrow(TlsHandshakeError);
    });

    it("rejects an extra element after the BIT STRING inside the SPKI", () => {
        const spki = wrapTag(
            0x30,
            concatBytes(wrapTag(0x30, oid(OID_ED25519)), wrapTag(0x03, subjectPublicKeyBits(ED25519_SPKI)), NULL_BYTES),
        );
        expect(() => parseSubjectPublicKeyInfo(spki)).toThrow(TlsHandshakeError);
    });

    it("rejects a NULL parameters with a value byte (not the DER NULL)", () => {
        const nonEmptyNull = new Uint8Array([0x05, 0x01, 0x00]);
        const spki = buildSpki(oid(OID_RSA_ENCRYPTION), nonEmptyNull, subjectPublicKeyBits(RSA_SPKI));
        expect(() => parseSubjectPublicKeyInfo(spki)).toThrow(TlsHandshakeError);
    });

    it("ignores trailing junk inside the AlgorithmIdentifier (BoringSSL/OpenSSL leniency)", () => {
        // Same deliberate leniency as signature-algorithm.ts: only the FIRST
        // element after the OID is the parameters; trailing elements are
        // ignored rather than rejected, matching what real verifiers accept.
        const algIdWithJunk = wrapTag(0x30, concatBytes(oid(OID_RSA_ENCRYPTION), NULL_BYTES, NULL_BYTES));
        const spki = wrapTag(0x30, concatBytes(algIdWithJunk, wrapTag(0x03, subjectPublicKeyBits(RSA_SPKI))));
        expect(parseSubjectPublicKeyInfo(spki)).toEqual({ kind: "rsa", modulusBytes: 256 });
    });

    it("hits the assertNever default for an unrecognised PeerKey kind", () => {
        // Same future-union-member pattern as key-derivation.test.ts: a new
        // kind must fail compilation at peerKeyDescriptorOf until handled.
        const bogus = { kind: "TLS_FUTURE_KEY" } as unknown as PeerKey;
        expect(() => signatureSchemeAllowedForKey(bogus, "ed25519", "certificate-verify")).toThrow();
    });

    it("errors carry the certificate phase", () => {
        try {
            parseSubjectPublicKeyInfo(ED25519_SPKI.subarray(0, 12));
            expect.unreachable("must throw");
        } catch (e) {
            expect(e).toBeInstanceOf(TlsHandshakeError);
            expect((e as TlsHandshakeError).phase).toBe("certificate");
        }
    });
});

// ---------------------------------------------------------------------------
// The full compatibility matrix.
//
// EXPECTED MATRIX — written out explicitly, cell by cell, from RFC 8446 §4.2.3
// and RFC 5246 §7.4.3 plus the SHA-1 policy; NOT derived from the
// implementation table. Columns: certificate-verify (TLS 1.3 CertificateVerify),
// server-key-exchange (TLS 1.2 SKE), certificate.
//
// The matrix key objects are the PARSED keys (or the hand-built unsupported
// key), so a mis-parse (e.g. PSS treated as plain RSA, secp256k1 mapped to a
// supported curve) shifts rows and breaks cells — parsing and policy are
// checked together.
// ---------------------------------------------------------------------------

const SUPPORTED_SCHEME_SECP256K1_KEY = parseSubjectPublicKeyInfo(
    buildSpki(oid(OID_EC_PUBLIC_KEY), oid(OID_SECP256K1), EC_POINT_BITS),
);

const MATRIX_KEYS = {
    rsa: parseSubjectPublicKeyInfo(RSA_SPKI),
    "rsa-pss": parseSubjectPublicKeyInfo(spkiDer(rsaPssPair.publicKey)),
    "ec-p256": parseSubjectPublicKeyInfo(EC_P256_SPKI),
    "ec-p384": parseSubjectPublicKeyInfo(spkiDer(p384Pair.publicKey)),
    "ec-p521": parseSubjectPublicKeyInfo(spkiDer(p521Pair.publicKey)),
    ed25519: parseSubjectPublicKeyInfo(ED25519_SPKI),
    // Hand-built id-ML-DSA-44 SPKI (parameters absent, RFC 9881) with a dummy
    // 2-byte key body — the parser recognises it as `ml-dsa` without reading
    // the key (no ML-DSA backend).
    "ml-dsa": parseSubjectPublicKeyInfo(
        buildSpki(oid(OID_ML_DSA_44), undefined, new Uint8Array([0x00, 0xaa, 0xbb])),
    ),
    unsupported: SUPPORTED_SCHEME_SECP256K1_KEY,
} as const satisfies Record<string, PeerKey>;

/** One matrix row: expected booleans per context for one (key kind, scheme). */
interface MatrixRow {
    readonly key: keyof typeof MATRIX_KEYS;
    readonly scheme: SignatureScheme;
    /** Allowed as a TLS 1.3 CertificateVerify signature scheme? */
    readonly certificateVerify: boolean;
    /** Allowed as a TLS 1.2 ServerKeyExchange signature scheme? */
    readonly serverKeyExchange: boolean;
    /** Allowed as a certificate-signature scheme for this key? */
    readonly certificate: boolean;
}

const MATRIX: readonly MatrixRow[] = [
    // ---- rsa (rsaEncryption key, RFC 8446 §4.2.3 + RFC 5246 §7.4.3) ----
    { key: "rsa", scheme: "rsa_pss_rsae_sha256", certificateVerify: true, serverKeyExchange: true, certificate: true },
    { key: "rsa", scheme: "rsa_pss_rsae_sha384", certificateVerify: true, serverKeyExchange: true, certificate: true },
    { key: "rsa", scheme: "rsa_pss_rsae_sha512", certificateVerify: true, serverKeyExchange: true, certificate: true },
    // ML-DSA is advertised but unverifiable: an mldsa* scheme requires an ML-DSA
    // key (BoringSSL ssl_pkey_supports_algorithm), so it is false for RSA keys.
    { key: "rsa", scheme: "mldsa44", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "rsa", scheme: "mldsa65", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "rsa", scheme: "mldsa87", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "rsa", scheme: "rsa_pkcs1_sha256", certificateVerify: false, serverKeyExchange: true, certificate: true },
    { key: "rsa", scheme: "rsa_pkcs1_sha384", certificateVerify: false, serverKeyExchange: true, certificate: true },
    { key: "rsa", scheme: "rsa_pkcs1_sha512", certificateVerify: false, serverKeyExchange: true, certificate: true },
    { key: "rsa", scheme: "rsa_pkcs1_sha1", certificateVerify: false,
      // BoringSSL's DEFAULT TLS 1.2 verify list ends with
      // SSL_SIGN_ECDSA_SHA1 / SSL_SIGN_RSA_PKCS1_SHA1 ("If the peer supports
      // nothing else, sign with SHA-1", ssl/extensions.cc:305-318) and the
      // kSignatureAlgorithms row is tls12_ok=true (ssl/ssl_privkey.cc:56-60).
      serverKeyExchange: true, certificate: false },
    { key: "rsa", scheme: "ecdsa_secp256r1_sha256", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "rsa", scheme: "ecdsa_secp384r1_sha384", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "rsa", scheme: "ecdsa_secp521r1_sha512", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "rsa", scheme: "ecdsa_sha1", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "rsa", scheme: "ed25519", certificateVerify: false, serverKeyExchange: false, certificate: false },
    // ---- rsa-pss (id-RSASSA-PSS key: rsa_pss_pss_* are not in this package's
    // union, so no cell is allowed — see the table's rsa-pss row) ----
    { key: "rsa-pss", scheme: "rsa_pss_rsae_sha256", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "rsa-pss", scheme: "rsa_pss_rsae_sha384", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "rsa-pss", scheme: "rsa_pss_rsae_sha512", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "rsa-pss", scheme: "mldsa44", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "rsa-pss", scheme: "mldsa65", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "rsa-pss", scheme: "mldsa87", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "rsa-pss", scheme: "rsa_pkcs1_sha256", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "rsa-pss", scheme: "rsa_pkcs1_sha384", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "rsa-pss", scheme: "rsa_pkcs1_sha512", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "rsa-pss", scheme: "rsa_pkcs1_sha1", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "rsa-pss", scheme: "ecdsa_secp256r1_sha256", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "rsa-pss", scheme: "ecdsa_secp384r1_sha384", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "rsa-pss", scheme: "ecdsa_secp521r1_sha512", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "rsa-pss", scheme: "ecdsa_sha1", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "rsa-pss", scheme: "ed25519", certificateVerify: false, serverKeyExchange: false, certificate: false },
    // ---- EC P-256: curve-matched ONLY in TLS 1.3 CertificateVerify
    // (ssl_privkey.cc TLS 1.3 branch); in TLS 1.2 ServerKeyExchange
    // (ssl_privkey.cc:193: TLS 1.2 branch checks only tls12_ok) and in
    // certificate signatures (verify_signed_data.cc:258: key TYPE only) the
    // curve component of the scheme name carries no information, so ALL THREE
    // curve names are allowed and ecdsa_sha1 stays excluded by SHA-1 policy.
    { key: "ec-p256", scheme: "ecdsa_secp256r1_sha256", certificateVerify: true, serverKeyExchange: true, certificate: true },
    { key: "ec-p256", scheme: "ecdsa_secp384r1_sha384", certificateVerify: false, serverKeyExchange: true, certificate: true },
    { key: "ec-p256", scheme: "ecdsa_secp521r1_sha512", certificateVerify: false, serverKeyExchange: true, certificate: true },
    { key: "ec-p256", scheme: "ecdsa_sha1", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p256", scheme: "ed25519", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p256", scheme: "rsa_pss_rsae_sha256", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p256", scheme: "rsa_pss_rsae_sha384", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p256", scheme: "rsa_pss_rsae_sha512", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p256", scheme: "mldsa44", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p256", scheme: "mldsa65", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p256", scheme: "mldsa87", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p256", scheme: "rsa_pkcs1_sha256", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p256", scheme: "rsa_pkcs1_sha384", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p256", scheme: "rsa_pkcs1_sha512", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p256", scheme: "rsa_pkcs1_sha1", certificateVerify: false, serverKeyExchange: false, certificate: false },
    // ---- EC P-384 (same three-column rule as P-256) ----
    { key: "ec-p384", scheme: "ecdsa_secp256r1_sha256", certificateVerify: false, serverKeyExchange: true, certificate: true },
    { key: "ec-p384", scheme: "ecdsa_secp384r1_sha384", certificateVerify: true, serverKeyExchange: true, certificate: true },
    { key: "ec-p384", scheme: "ecdsa_secp521r1_sha512", certificateVerify: false, serverKeyExchange: true, certificate: true },
    { key: "ec-p384", scheme: "ecdsa_sha1", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p384", scheme: "ed25519", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p384", scheme: "rsa_pss_rsae_sha256", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p384", scheme: "rsa_pss_rsae_sha384", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p384", scheme: "rsa_pss_rsae_sha512", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p384", scheme: "mldsa44", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p384", scheme: "mldsa65", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p384", scheme: "mldsa87", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p384", scheme: "rsa_pkcs1_sha256", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p384", scheme: "rsa_pkcs1_sha384", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p384", scheme: "rsa_pkcs1_sha512", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p384", scheme: "rsa_pkcs1_sha1", certificateVerify: false, serverKeyExchange: false, certificate: false },
    // ---- EC P-521 (same three-column rule as P-256) ----
    { key: "ec-p521", scheme: "ecdsa_secp256r1_sha256", certificateVerify: false, serverKeyExchange: true, certificate: true },
    { key: "ec-p521", scheme: "ecdsa_secp384r1_sha384", certificateVerify: false, serverKeyExchange: true, certificate: true },
    { key: "ec-p521", scheme: "ecdsa_secp521r1_sha512", certificateVerify: true, serverKeyExchange: true, certificate: true },
    { key: "ec-p521", scheme: "ecdsa_sha1", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p521", scheme: "ed25519", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p521", scheme: "rsa_pss_rsae_sha256", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p521", scheme: "rsa_pss_rsae_sha384", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p521", scheme: "rsa_pss_rsae_sha512", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p521", scheme: "mldsa44", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p521", scheme: "mldsa65", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p521", scheme: "mldsa87", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p521", scheme: "rsa_pkcs1_sha256", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p521", scheme: "rsa_pkcs1_sha384", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p521", scheme: "rsa_pkcs1_sha512", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ec-p521", scheme: "rsa_pkcs1_sha1", certificateVerify: false, serverKeyExchange: false, certificate: false },
    // ---- Ed25519 ----
    { key: "ed25519", scheme: "ed25519", certificateVerify: true, serverKeyExchange: false,
      // ED25519 is absent from kVerifySignatureAlgorithms (ssl/extensions.cc:277-294) — a default BoringSSL client rejects an Ed25519-signed TLS 1.2 SKE.
      certificate: true },
    { key: "ed25519", scheme: "ecdsa_secp256r1_sha256", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ed25519", scheme: "ecdsa_secp384r1_sha384", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ed25519", scheme: "ecdsa_secp521r1_sha512", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ed25519", scheme: "ecdsa_sha1", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ed25519", scheme: "rsa_pss_rsae_sha256", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ed25519", scheme: "rsa_pss_rsae_sha384", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ed25519", scheme: "rsa_pss_rsae_sha512", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ed25519", scheme: "mldsa44", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ed25519", scheme: "mldsa65", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ed25519", scheme: "mldsa87", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ed25519", scheme: "rsa_pkcs1_sha256", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ed25519", scheme: "rsa_pkcs1_sha384", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ed25519", scheme: "rsa_pkcs1_sha512", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ed25519", scheme: "rsa_pkcs1_sha1", certificateVerify: false, serverKeyExchange: false, certificate: false },
    // ---- ml-dsa (id-ML-DSA-44 key: RECOGNISED but UNVERIFIABLE — no ML-DSA
    // backend, so every cell is false; draft-ietf-tls-mldsa-06 Table 1) ----
    { key: "ml-dsa", scheme: "ecdsa_secp256r1_sha256", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ml-dsa", scheme: "ecdsa_secp384r1_sha384", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ml-dsa", scheme: "ecdsa_secp521r1_sha512", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ml-dsa", scheme: "ecdsa_sha1", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ml-dsa", scheme: "ed25519", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ml-dsa", scheme: "mldsa44", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ml-dsa", scheme: "mldsa65", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ml-dsa", scheme: "mldsa87", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ml-dsa", scheme: "rsa_pss_rsae_sha256", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ml-dsa", scheme: "rsa_pss_rsae_sha384", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ml-dsa", scheme: "rsa_pss_rsae_sha512", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ml-dsa", scheme: "rsa_pkcs1_sha256", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ml-dsa", scheme: "rsa_pkcs1_sha384", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ml-dsa", scheme: "rsa_pkcs1_sha512", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "ml-dsa", scheme: "rsa_pkcs1_sha1", certificateVerify: false, serverKeyExchange: false, certificate: false },
    // ---- unsupported (secp256k1 EC key: no scheme may apply) ----
    { key: "unsupported", scheme: "ecdsa_secp256r1_sha256", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "unsupported", scheme: "ecdsa_secp384r1_sha384", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "unsupported", scheme: "ecdsa_secp521r1_sha512", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "unsupported", scheme: "ecdsa_sha1", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "unsupported", scheme: "ed25519", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "unsupported", scheme: "rsa_pss_rsae_sha256", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "unsupported", scheme: "rsa_pss_rsae_sha384", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "unsupported", scheme: "rsa_pss_rsae_sha512", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "unsupported", scheme: "mldsa44", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "unsupported", scheme: "mldsa65", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "unsupported", scheme: "mldsa87", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "unsupported", scheme: "rsa_pkcs1_sha256", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "unsupported", scheme: "rsa_pkcs1_sha384", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "unsupported", scheme: "rsa_pkcs1_sha512", certificateVerify: false, serverKeyExchange: false, certificate: false },
    { key: "unsupported", scheme: "rsa_pkcs1_sha1", certificateVerify: false, serverKeyExchange: false, certificate: false },
];

describe("signatureSchemeAllowedForKey: full matrix (key × scheme × context)", () => {
    const CONTEXTS = [
        ["certificate-verify", (row: MatrixRow) => row.certificateVerify],
        ["server-key-exchange", (row: MatrixRow) => row.serverKeyExchange],
        ["certificate", (row: MatrixRow) => row.certificate],
    ] as const;

    for (const [context, expectedOf] of CONTEXTS) {
        describe(`context ${context}`, () => {
            it.each(MATRIX.map((row) => [row.key, row.scheme, expectedOf(row)] as const))(
                "%s × %s → %s",
                (keyName, scheme, expected) => {
                    expect(signatureSchemeAllowedForKey(MATRIX_KEYS[keyName], scheme, context)).toBe(expected);
                },
            );
        });
    }

    it("the matrix covers every key kind, every package scheme and all three contexts", () => {
        const schemes = new Set(MATRIX.map((row) => row.scheme));
        expect(schemes.size).toBe(15);
        expect(MATRIX.length).toBe(120);
    });
});

// ---------------------------------------------------------------------------
// The RSA-PSS minimum-key-size rule (BoringSSL ssl/ssl_privkey.cc
// ssl_pkey_supports_algorithm): "if (alg->is_rsa_pss && (size_t)EVP_PKEY_size(pkey)
// < 2 * EVP_MD_size(alg->digest_func()) + 2) return false;" — emLen ≥
// hLen + sLen + 2 with salt = digest length → 66 / 98 / 130 bytes for
// SHA-256/384/512. 1024-bit RSA (128 bytes) passes SHA-256 and SHA-384 but is
// "slightly too small for SHA-512" (the BoringSSL comment verbatim).
// ---------------------------------------------------------------------------

const rsa1024Pair = generateKeyPairSync("rsa", { modulusLength: 1024 });
const rsa4096Pair = generateKeyPairSync("rsa", { modulusLength: 4096 });
const PSS_SIZE_KEYS = {
    rsa1024: parseSubjectPublicKeyInfo(spkiDer(rsa1024Pair.publicKey)),
    rsa2048: MATRIX_KEYS.rsa,
    rsa4096: parseSubjectPublicKeyInfo(spkiDer(rsa4096Pair.publicKey)),
};

describe("rsa_pss_rsae_* minimum-key-size rule (modulus ≥ 2*digestLen + 2)", () => {
    it("parses the generated keys to the exact modulus byte sizes (leading-zero stripping included)", () => {
        expect(PSS_SIZE_KEYS.rsa1024).toEqual({ kind: "rsa", modulusBytes: 128 });
        expect(PSS_SIZE_KEYS.rsa2048).toEqual({ kind: "rsa", modulusBytes: 256 });
        expect(PSS_SIZE_KEYS.rsa4096).toEqual({ kind: "rsa", modulusBytes: 512 });
    });

    it.each([
        ["rsa1024", "rsa_pss_rsae_sha256", true], // 66 ≤ 128
        ["rsa1024", "rsa_pss_rsae_sha384", true], // 98 ≤ 128
        ["rsa1024", "rsa_pss_rsae_sha512", false], // 130 > 128 — "slightly too small for SHA-512"
        ["rsa1024", "rsa_pkcs1_sha512", true], // PKCS#1 has NO size rule (is_rsa_pss=false)
        ["rsa2048", "rsa_pss_rsae_sha256", true],
        ["rsa2048", "rsa_pss_rsae_sha384", true],
        ["rsa2048", "rsa_pss_rsae_sha512", true],
        ["rsa4096", "rsa_pss_rsae_sha256", true],
        ["rsa4096", "rsa_pss_rsae_sha384", true],
        ["rsa4096", "rsa_pss_rsae_sha512", true],
    ] as const)("TLS 1.2 ServerKeyExchange: %s × %s → %s", (keyName, scheme, expected) => {
        expect(signatureSchemeAllowedForKey(PSS_SIZE_KEYS[keyName], scheme, "server-key-exchange")).toBe(expected);
    });

    it("the rule holds in every context (BoringSSL checks it before the version branches)", () => {
        // 1024-bit + SHA-512 PSS is rejected for certificate-verify and
        // certificate signatures too — ssl_pkey_supports_algorithm runs the
        // size gate unconditionally.
        for (const context of ["certificate-verify", "server-key-exchange", "certificate"] as const) {
            expect(signatureSchemeAllowedForKey(PSS_SIZE_KEYS.rsa1024, "rsa_pss_rsae_sha512", context)).toBe(false);
            expect(signatureSchemeAllowedForKey(PSS_SIZE_KEYS.rsa2048, "rsa_pss_rsae_sha512", context)).toBe(true);
        }
    });

    it("rejects trailing bytes after the RSAPublicKey SEQUENCE inside subjectPublicKey", () => {
        const bits = concatBytes(
            new Uint8Array([0x00]), // BIT STRING unused-bits byte
            wrapTag(0x30, concatBytes(wrapTag(0x02, new Uint8Array([0x80])), wrapTag(0x02, new Uint8Array([0x03])))),
            new Uint8Array([0xff]), // junk after the RSAPublicKey SEQUENCE
        );
        const spki = buildSpki(oid(OID_RSA_ENCRYPTION), NULL_BYTES, bits);
        expect(() => parseSubjectPublicKeyInfo(spki)).toThrow(/trailing bytes after RSAPublicKey/);
    });

    it("rejects a non-INTEGER first element in RSAPublicKey", () => {
        const bits = concatBytes(new Uint8Array([0x00]), wrapTag(0x30, NULL_BYTES));
        const spki = buildSpki(oid(OID_RSA_ENCRYPTION), NULL_BYTES, bits);
        expect(() => parseSubjectPublicKeyInfo(spki)).toThrow(/expected modulus INTEGER/);
    });

    it("rejects an empty modulus INTEGER in RSAPublicKey", () => {
        const bits = concatBytes(new Uint8Array([0x00]), wrapTag(0x30, concatBytes(wrapTag(0x02, new Uint8Array()), wrapTag(0x02, new Uint8Array([0x03])))));
        const spki = buildSpki(oid(OID_RSA_ENCRYPTION), NULL_BYTES, bits);
        expect(() => parseSubjectPublicKeyInfo(spki)).toThrow(/empty modulus INTEGER/);
    });

    it("the rule also gates a PSS-restricted key (kind rsa-pss)", () => {
        const pss1024 = generateKeyPairSync("rsa-pss", { modulusLength: 1024, hashAlgorithm: "sha512", mgf1HashAlgorithm: "sha512" });
        const key = parseSubjectPublicKeyInfo(spkiDer(pss1024.publicKey));
        expect(key).toEqual({ kind: "rsa-pss", modulusBytes: 128 });
        // The rsa-pss compatibility row is EMPTY for this package's union, so
        // every cell stays false — the size rule cannot loosen that; assert
        // the parse itself (the modulus read) is what this check adds.
        expect(signatureSchemeAllowedForKey(key, "rsa_pss_rsae_sha512", "server-key-exchange")).toBe(false);
    });
});

// ---------------------------------------------------------------------------
// peerHandshakeSignatureSchemeAcceptable — the FULL handshake rule: offered
// AND key-compatible. Chrome's ClientHello "signature_algorithms" list (the
// chrome-140 profile's signatureAlgorithms; BoringSSL's client sends exactly
// such a list and tls12_check_peer_sigalg requires the peer's scheme to be in
// it — ssl/extensions.cc:356 `std::find(sigalgs...)`), written out here as an
// independent test constant.
// ---------------------------------------------------------------------------

const CHROME_OFFERED: readonly SignatureScheme[] = [
    "ecdsa_secp256r1_sha256",
    "rsa_pss_rsae_sha256",
    "rsa_pkcs1_sha256",
    "ecdsa_secp384r1_sha384",
    "rsa_pss_rsae_sha384",
    "rsa_pkcs1_sha384",
    "rsa_pss_rsae_sha512",
    "rsa_pkcs1_sha512",
];

/** One row of the Chrome-offered handshake gate: explicit expected booleans. */
interface HandshakeMatrixRow {
    readonly key: keyof typeof MATRIX_KEYS;
    readonly scheme: SignatureScheme;
    /** TLS 1.3 CertificateVerify with Chrome's exact offered list. */
    readonly certificateVerify: boolean;
    /** TLS 1.2 ServerKeyExchange with Chrome's exact offered list. */
    readonly serverKeyExchange: boolean;
}

// NOT offered by Chrome (absent from CHROME_OFFERED): ed25519,
// ecdsa_secp521r1_sha512, ecdsa_sha1, rsa_pkcs1_sha1 — those cells are false
// even when the key itself would be compatible.
const HANDSHAKE_MATRIX: readonly HandshakeMatrixRow[] = [
    // ---- rsa ----
    { key: "rsa", scheme: "rsa_pss_rsae_sha256", certificateVerify: true, serverKeyExchange: true },
    { key: "rsa", scheme: "rsa_pss_rsae_sha384", certificateVerify: true, serverKeyExchange: true },
    { key: "rsa", scheme: "rsa_pss_rsae_sha512", certificateVerify: true, serverKeyExchange: true },
    { key: "rsa", scheme: "rsa_pkcs1_sha256", certificateVerify: false, serverKeyExchange: true },
    { key: "rsa", scheme: "rsa_pkcs1_sha384", certificateVerify: false, serverKeyExchange: true },
    { key: "rsa", scheme: "rsa_pkcs1_sha512", certificateVerify: false, serverKeyExchange: true },
    { key: "rsa", scheme: "rsa_pkcs1_sha1", certificateVerify: false, serverKeyExchange: false },
    { key: "rsa", scheme: "ecdsa_secp256r1_sha256", certificateVerify: false, serverKeyExchange: false },
    { key: "rsa", scheme: "ecdsa_secp384r1_sha384", certificateVerify: false, serverKeyExchange: false },
    { key: "rsa", scheme: "ecdsa_secp521r1_sha512", certificateVerify: false, serverKeyExchange: false },
    { key: "rsa", scheme: "ecdsa_sha1", certificateVerify: false, serverKeyExchange: false },
    { key: "rsa", scheme: "ed25519", certificateVerify: false, serverKeyExchange: false },
    // ---- rsa-pss (nothing in the union is legal for a PSS-restricted key) ----
    { key: "rsa-pss", scheme: "rsa_pss_rsae_sha256", certificateVerify: false, serverKeyExchange: false },
    { key: "rsa-pss", scheme: "rsa_pss_rsae_sha384", certificateVerify: false, serverKeyExchange: false },
    { key: "rsa-pss", scheme: "rsa_pss_rsae_sha512", certificateVerify: false, serverKeyExchange: false },
    { key: "rsa-pss", scheme: "rsa_pkcs1_sha256", certificateVerify: false, serverKeyExchange: false },
    { key: "rsa-pss", scheme: "rsa_pkcs1_sha384", certificateVerify: false, serverKeyExchange: false },
    { key: "rsa-pss", scheme: "rsa_pkcs1_sha512", certificateVerify: false, serverKeyExchange: false },
    { key: "rsa-pss", scheme: "rsa_pkcs1_sha1", certificateVerify: false, serverKeyExchange: false },
    { key: "rsa-pss", scheme: "ecdsa_secp256r1_sha256", certificateVerify: false, serverKeyExchange: false },
    { key: "rsa-pss", scheme: "ecdsa_secp384r1_sha384", certificateVerify: false, serverKeyExchange: false },
    { key: "rsa-pss", scheme: "ecdsa_secp521r1_sha512", certificateVerify: false, serverKeyExchange: false },
    { key: "rsa-pss", scheme: "ecdsa_sha1", certificateVerify: false, serverKeyExchange: false },
    { key: "rsa-pss", scheme: "ed25519", certificateVerify: false, serverKeyExchange: false },
    // ---- EC P-256 (curve-generic in both handshake contexts, but Chrome
    // does not offer ecdsa_secp521r1_sha512) ----
    { key: "ec-p256", scheme: "ecdsa_secp256r1_sha256", certificateVerify: true, serverKeyExchange: true },
    { key: "ec-p256", scheme: "ecdsa_secp384r1_sha384", certificateVerify: false, serverKeyExchange: true },
    { key: "ec-p256", scheme: "ecdsa_secp521r1_sha512", certificateVerify: false, serverKeyExchange: false },
    { key: "ec-p256", scheme: "ecdsa_sha1", certificateVerify: false, serverKeyExchange: false },
    { key: "ec-p256", scheme: "ed25519", certificateVerify: false, serverKeyExchange: false },
    { key: "ec-p256", scheme: "rsa_pss_rsae_sha256", certificateVerify: false, serverKeyExchange: false },
    { key: "ec-p256", scheme: "rsa_pss_rsae_sha384", certificateVerify: false, serverKeyExchange: false },
    { key: "ec-p256", scheme: "rsa_pss_rsae_sha512", certificateVerify: false, serverKeyExchange: false },
    { key: "ec-p256", scheme: "rsa_pkcs1_sha256", certificateVerify: false, serverKeyExchange: false },
    { key: "ec-p256", scheme: "rsa_pkcs1_sha384", certificateVerify: false, serverKeyExchange: false },
    { key: "ec-p256", scheme: "rsa_pkcs1_sha512", certificateVerify: false, serverKeyExchange: false },
    { key: "ec-p256", scheme: "rsa_pkcs1_sha1", certificateVerify: false, serverKeyExchange: false },
    // ---- EC P-384 ----
    { key: "ec-p384", scheme: "ecdsa_secp256r1_sha256", certificateVerify: false, serverKeyExchange: true },
    { key: "ec-p384", scheme: "ecdsa_secp384r1_sha384", certificateVerify: true, serverKeyExchange: true },
    { key: "ec-p384", scheme: "ecdsa_secp521r1_sha512", certificateVerify: false, serverKeyExchange: false },
    { key: "ec-p384", scheme: "ecdsa_sha1", certificateVerify: false, serverKeyExchange: false },
    { key: "ec-p384", scheme: "ed25519", certificateVerify: false, serverKeyExchange: false },
    { key: "ec-p384", scheme: "rsa_pss_rsae_sha256", certificateVerify: false, serverKeyExchange: false },
    { key: "ec-p384", scheme: "rsa_pss_rsae_sha384", certificateVerify: false, serverKeyExchange: false },
    { key: "ec-p384", scheme: "rsa_pss_rsae_sha512", certificateVerify: false, serverKeyExchange: false },
    { key: "ec-p384", scheme: "rsa_pkcs1_sha256", certificateVerify: false, serverKeyExchange: false },
    { key: "ec-p384", scheme: "rsa_pkcs1_sha384", certificateVerify: false, serverKeyExchange: false },
    { key: "ec-p384", scheme: "rsa_pkcs1_sha512", certificateVerify: false, serverKeyExchange: false },
    { key: "ec-p384", scheme: "rsa_pkcs1_sha1", certificateVerify: false, serverKeyExchange: false },
    // ---- EC P-521 (key-compatible with all three curve names in SKE and
    // key-compatible only with its own name in CertificateVerify; but Chrome
    // does not OFFER ecdsa_secp521r1_sha512, so every secp521 cell is false,
    // while the offered secp256r1/secp384r1 names pass in SKE and fail the
    // TLS 1.3 curve check in CertificateVerify) ----
    { key: "ec-p521", scheme: "ecdsa_secp256r1_sha256", certificateVerify: false, serverKeyExchange: true },
    { key: "ec-p521", scheme: "ecdsa_secp384r1_sha384", certificateVerify: false, serverKeyExchange: true },
    { key: "ec-p521", scheme: "ecdsa_secp521r1_sha512", certificateVerify: false, serverKeyExchange: false },
    { key: "ec-p521", scheme: "ecdsa_sha1", certificateVerify: false, serverKeyExchange: false },
    { key: "ec-p521", scheme: "ed25519", certificateVerify: false, serverKeyExchange: false },
    { key: "ec-p521", scheme: "rsa_pss_rsae_sha256", certificateVerify: false, serverKeyExchange: false },
    { key: "ec-p521", scheme: "rsa_pss_rsae_sha384", certificateVerify: false, serverKeyExchange: false },
    { key: "ec-p521", scheme: "rsa_pss_rsae_sha512", certificateVerify: false, serverKeyExchange: false },
    { key: "ec-p521", scheme: "rsa_pkcs1_sha256", certificateVerify: false, serverKeyExchange: false },
    { key: "ec-p521", scheme: "rsa_pkcs1_sha384", certificateVerify: false, serverKeyExchange: false },
    { key: "ec-p521", scheme: "rsa_pkcs1_sha512", certificateVerify: false, serverKeyExchange: false },
    { key: "ec-p521", scheme: "rsa_pkcs1_sha1", certificateVerify: false, serverKeyExchange: false },
    // ---- Ed25519 (key-compatible everywhere, but Chrome never offers
    // ed25519 — the offered-list conjunct rejects it) ----
    { key: "ed25519", scheme: "ed25519", certificateVerify: false, serverKeyExchange: false },
    { key: "ed25519", scheme: "ecdsa_secp256r1_sha256", certificateVerify: false, serverKeyExchange: false },
    { key: "ed25519", scheme: "ecdsa_secp384r1_sha384", certificateVerify: false, serverKeyExchange: false },
    { key: "ed25519", scheme: "ecdsa_secp521r1_sha512", certificateVerify: false, serverKeyExchange: false },
    { key: "ed25519", scheme: "ecdsa_sha1", certificateVerify: false, serverKeyExchange: false },
    { key: "ed25519", scheme: "rsa_pss_rsae_sha256", certificateVerify: false, serverKeyExchange: false },
    { key: "ed25519", scheme: "rsa_pss_rsae_sha384", certificateVerify: false, serverKeyExchange: false },
    { key: "ed25519", scheme: "rsa_pss_rsae_sha512", certificateVerify: false, serverKeyExchange: false },
    { key: "ed25519", scheme: "rsa_pkcs1_sha256", certificateVerify: false, serverKeyExchange: false },
    { key: "ed25519", scheme: "rsa_pkcs1_sha384", certificateVerify: false, serverKeyExchange: false },
    { key: "ed25519", scheme: "rsa_pkcs1_sha512", certificateVerify: false, serverKeyExchange: false },
    { key: "ed25519", scheme: "rsa_pkcs1_sha1", certificateVerify: false, serverKeyExchange: false },
    // ---- unsupported (secp256k1 key) ----
    { key: "unsupported", scheme: "ecdsa_secp256r1_sha256", certificateVerify: false, serverKeyExchange: false },
    { key: "unsupported", scheme: "ecdsa_secp384r1_sha384", certificateVerify: false, serverKeyExchange: false },
    { key: "unsupported", scheme: "ecdsa_secp521r1_sha512", certificateVerify: false, serverKeyExchange: false },
    { key: "unsupported", scheme: "ecdsa_sha1", certificateVerify: false, serverKeyExchange: false },
    { key: "unsupported", scheme: "ed25519", certificateVerify: false, serverKeyExchange: false },
    { key: "unsupported", scheme: "rsa_pss_rsae_sha256", certificateVerify: false, serverKeyExchange: false },
    { key: "unsupported", scheme: "rsa_pss_rsae_sha384", certificateVerify: false, serverKeyExchange: false },
    { key: "unsupported", scheme: "rsa_pss_rsae_sha512", certificateVerify: false, serverKeyExchange: false },
    { key: "unsupported", scheme: "rsa_pkcs1_sha256", certificateVerify: false, serverKeyExchange: false },
    { key: "unsupported", scheme: "rsa_pkcs1_sha384", certificateVerify: false, serverKeyExchange: false },
    { key: "unsupported", scheme: "rsa_pkcs1_sha512", certificateVerify: false, serverKeyExchange: false },
    { key: "unsupported", scheme: "rsa_pkcs1_sha1", certificateVerify: false, serverKeyExchange: false },
];

describe("peerHandshakeSignatureSchemeAcceptable: offered list AND key compatibility", () => {
    const HANDSHAKE_CONTEXTS = [
        ["certificate-verify", (row: HandshakeMatrixRow) => row.certificateVerify],
        ["server-key-exchange", (row: HandshakeMatrixRow) => row.serverKeyExchange],
    ] as const;

    for (const [context, expectedOf] of HANDSHAKE_CONTEXTS) {
        describe(`context ${context} with Chrome's exact offered list`, () => {
            it.each(HANDSHAKE_MATRIX.map((row) => [row.key, row.scheme, expectedOf(row)] as const))(
                "%s × %s → %s",
                (keyName, scheme, expected) => {
                    expect(
                        peerHandshakeSignatureSchemeAcceptable({
                            peerKey: MATRIX_KEYS[keyName],
                            scheme,
                            context,
                            offeredSchemes: CHROME_OFFERED,
                        }),
                    ).toBe(expected);
                },
            );
        });
    }

    it("Chrome's offered list is exactly the 8-scheme browser profile set", () => {
        expect(CHROME_OFFERED.length).toBe(8);
        // The absent schemes are what makes the ed25519 / secp521 cells false.
        expect(CHROME_OFFERED).not.toContain("ed25519");
        expect(CHROME_OFFERED).not.toContain("ecdsa_secp521r1_sha512");
        expect(CHROME_OFFERED).not.toContain("ecdsa_sha1");
        expect(CHROME_OFFERED).not.toContain("rsa_pkcs1_sha1");
    });

    it("an offered list WITHOUT ed25519 rejects ed25519 even for an Ed25519 key", () => {
        const edKey = MATRIX_KEYS.ed25519;
        expect(
            peerHandshakeSignatureSchemeAcceptable({ peerKey: edKey, scheme: "ed25519", context: "certificate-verify", offeredSchemes: CHROME_OFFERED }),
        ).toBe(false);
        expect(
            peerHandshakeSignatureSchemeAcceptable({ peerKey: edKey, scheme: "ed25519", context: "server-key-exchange", offeredSchemes: CHROME_OFFERED }),
        ).toBe(false);
        // ...while the KEY-compatibility table alone would allow it (the two
        // rules are conjuncts, and this isolates the offered-list conjunct).
        expect(signatureSchemeAllowedForKey(edKey, "ed25519", "certificate-verify")).toBe(true);
    });

    it("offering ed25519 makes an Ed25519-key handshake signature acceptable", () => {
        const offered: readonly SignatureScheme[] = [...CHROME_OFFERED, "ed25519"];
        expect(
            peerHandshakeSignatureSchemeAcceptable({
                peerKey: MATRIX_KEYS.ed25519,
                scheme: "ed25519",
                context: "certificate-verify",
                offeredSchemes: offered,
            }),
        ).toBe(true);
        // TLS 1.2 SKE: now FALSE — ED25519 is absent from
        // kVerifySignatureAlgorithms (ssl/extensions.cc:277-294).
        expect(
            peerHandshakeSignatureSchemeAcceptable({
                peerKey: MATRIX_KEYS.ed25519,
                scheme: "ed25519",
                context: "server-key-exchange",
                offeredSchemes: offered,
            }),
        ).toBe(false);
    });

    it("an offered list WITHOUT ecdsa_secp521r1_sha512 rejects it even for a P-521 key", () => {
        const p521 = MATRIX_KEYS["ec-p521"];
        expect(
            peerHandshakeSignatureSchemeAcceptable({
                peerKey: p521,
                scheme: "ecdsa_secp521r1_sha512",
                context: "certificate-verify",
                offeredSchemes: CHROME_OFFERED,
            }),
        ).toBe(false);
        expect(
            peerHandshakeSignatureSchemeAcceptable({
                peerKey: p521,
                scheme: "ecdsa_secp521r1_sha512",
                context: "server-key-exchange",
                offeredSchemes: CHROME_OFFERED,
            }),
        ).toBe(false);
        expect(signatureSchemeAllowedForKey(p521, "ecdsa_secp521r1_sha512", "server-key-exchange")).toBe(true);
    });

    it("offering ecdsa_secp521r1_sha512 makes a P-521-key handshake signature acceptable", () => {
        const offered: readonly SignatureScheme[] = [...CHROME_OFFERED, "ecdsa_secp521r1_sha512"];
        expect(
            peerHandshakeSignatureSchemeAcceptable({
                peerKey: MATRIX_KEYS["ec-p521"],
                scheme: "ecdsa_secp521r1_sha512",
                context: "certificate-verify",
                offeredSchemes: offered,
            }),
        ).toBe(true);
        expect(
            peerHandshakeSignatureSchemeAcceptable({
                peerKey: MATRIX_KEYS["ec-p521"],
                scheme: "ecdsa_secp521r1_sha512",
                context: "server-key-exchange",
                offeredSchemes: offered,
            }),
        ).toBe(true);
    });

    it("an EMPTY offered list rejects every handshake signature regardless of key compatibility", () => {
        for (const scheme of CHROME_OFFERED) {
            expect(
                peerHandshakeSignatureSchemeAcceptable({
                    peerKey: MATRIX_KEYS.rsa,
                    scheme,
                    context: "server-key-exchange",
                    offeredSchemes: [],
                }),
            ).toBe(false);
        }
    });

    it("key compatibility alone is not acceptance: a offered-mismatched scheme fails the conjunct", () => {
        // rsa_pkcs1_sha256 is allowed for an RSA key in SKE, but if the client
        // did not offer it, the handshake signature is unacceptable.
        expect(signatureSchemeAllowedForKey(MATRIX_KEYS.rsa, "rsa_pkcs1_sha256", "server-key-exchange")).toBe(true);
        expect(
            peerHandshakeSignatureSchemeAcceptable({
                peerKey: MATRIX_KEYS.rsa,
                scheme: "rsa_pkcs1_sha256",
                context: "server-key-exchange",
                offeredSchemes: ["ecdsa_secp256r1_sha256"],
            }),
        ).toBe(false);
    });
});
