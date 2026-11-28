/**
 * Tests for verifyServerKeyExchange (src/tls12/server-key-exchange.ts) with
 * node:crypto as the INDEPENDENT signing oracle: signatures are created at
 * test time with node:crypto over `serverKeyExchangeSignedData(...)` using the
 * EXISTING certificate fixtures (tests/fixtures/certs — see its README; no
 * openssl binary is invoked at test time), then checked through the injected
 * CryptoProvider the same way the production path does.
 */

import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { createSign, constants as cryptoConstants } from "node:crypto";
import { parseServerKeyExchange } from "../../src/tls12/messages.js";
import { verifyServerKeyExchange } from "../../src/tls12/server-key-exchange.js";
import { Tls12BadSignatureError, Tls12UnsupportedGroupError, Tls12WrongSignatureSchemeError, TlsHandshakeError } from "../../src/errors.js";
import { SIGNATURE_SCHEME_CODES } from "../../src/iana/signature-schemes.js";
import type { Tls12AeadCipherSuite } from "../../src/tls12/suites.js";
import { parseCertificate } from "../../src/certificates/certificates.js";
import { pemToDer } from "../../src/certificates/pem.js";
import type { SignatureScheme } from "../../src/types.js";
import { createTestCryptoProvider } from "../test-helpers.js";
import { CLIENT_RANDOM, SERVER_RANDOM, buildServerKeyExchangeMessage, fakePoint, pattern } from "./tls12-vectors.js";

const provider = createTestCryptoProvider();

const FIXTURES = fileURLToPath(new URL("../fixtures/certs/", import.meta.url));
const readFixture = (pair: string, file: string): string =>
    readFileSync(`${FIXTURES}${pair}/${file}`, "utf8");

/** Fixture certificates (leaf) and their PEM private keys. */
const RSA_CERT = parseCertificate(pemToDer(readFixture("rsa-pkcs1-sha256", "leaf.pem")));
const RSA_KEY_PEM = readFixture("rsa-pkcs1-sha256", "leaf-key.pem");
const P256_CERT = parseCertificate(pemToDer(readFixture("ecdsa-p256", "leaf.pem")));
const P256_KEY_PEM = readFixture("ecdsa-p256", "leaf-key.pem");
const P384_CERT = parseCertificate(pemToDer(readFixture("ecdsa-p384", "leaf.pem")));
const P384_KEY_PEM = readFixture("ecdsa-p384", "leaf-key.pem");

/**
 * Sign `data` with node:crypto — the ORACLE, independent of the package's
 * verifySignature: RSA-PSS uses salt length = digest length (the TLS
 * rsa_pss_rsae_* convention, RFC 8446 §4.2.3; the provider's verifier expects
 * exactly that), PKCS#1 v1.5 uses RSA_PKCS1_PADDING, ECDSA signs bare.
 */
function signWithNode(scheme: SignatureScheme, keyPem: string, data: Uint8Array): Uint8Array {
    switch (scheme) {
        case "rsa_pss_rsae_sha256":
            return signWithPadding("sha256", keyPem, data, { padding: cryptoConstants.RSA_PKCS1_PSS_PADDING, saltLength: 32 });
        case "rsa_pss_rsae_sha384":
            return signWithPadding("sha384", keyPem, data, { padding: cryptoConstants.RSA_PKCS1_PSS_PADDING, saltLength: 48 });
        case "rsa_pss_rsae_sha512":
            return signWithPadding("sha512", keyPem, data, { padding: cryptoConstants.RSA_PKCS1_PSS_PADDING, saltLength: 64 });
        case "rsa_pkcs1_sha256":
            return signWithPadding("sha256", keyPem, data, { padding: cryptoConstants.RSA_PKCS1_PADDING });
        case "rsa_pkcs1_sha384":
            return signWithPadding("sha384", keyPem, data, { padding: cryptoConstants.RSA_PKCS1_PADDING });
        case "rsa_pkcs1_sha512":
            return signWithPadding("sha512", keyPem, data, { padding: cryptoConstants.RSA_PKCS1_PADDING });
        case "ecdsa_secp256r1_sha256":
            return new Uint8Array(createSign("sha256").update(data).sign(keyPem));
        case "ecdsa_secp384r1_sha384":
            return new Uint8Array(createSign("sha384").update(data).sign(keyPem));
        case "ecdsa_secp521r1_sha512":
            return new Uint8Array(createSign("sha512").update(data).sign(keyPem));
        default:
            throw new Error(`oracle does not sign ${scheme}`);
    }
}

/** node:crypto sign with RSA padding options (padding constants inlined to keep the oracle self-contained). */
function signWithPadding(hash: "sha256" | "sha384" | "sha512", keyPem: string, data: Uint8Array, options: { padding: number; saltLength?: number }): Uint8Array {
    return new Uint8Array(createSign(hash).update(data).sign({ key: keyPem, ...options }));
}

/** Suite names used across the cases. */
const ECDHE_RSA_SUITE: Tls12AeadCipherSuite = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";
const ECDHE_ECDSA_SUITE: Tls12AeadCipherSuite = "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256";

/** Build + parse a valid P-256 SKE signed by `keyPem` with `scheme`, ready to verify. */
function buildSignedSke(scheme: SignatureScheme, keyPem: string, group: "secp256r1" | "x25519" | "secp384r1" = "secp256r1") {
    // The signing input is assembled TEST-SIDE — client_random || server_random
    // || ServerECDHParams per RFC 5246 §7.4.3 + RFC 4492 §5.4 — so the oracle
    // signature is independent of src/tls12/messages.ts's
    // serverKeyExchangeSignedData (a wrong src concatenation fails here too).
    const params = skeParamsOf(group);
    const signedData = new Uint8Array(CLIENT_RANDOM.length + SERVER_RANDOM.length + params.length);
    signedData.set(CLIENT_RANDOM, 0);
    signedData.set(SERVER_RANDOM, CLIENT_RANDOM.length);
    signedData.set(params, CLIENT_RANDOM.length + SERVER_RANDOM.length);
    const signature = signWithNode(scheme, keyPem, signedData);
    const message = buildServerKeyExchangeMessage(group, fakePoint(group), schemeWire(scheme), signature);
    return parseServerKeyExchange(message.subarray(4));
}

/** The ServerECDHParams bytes for `group`'s fake point (mirror of the builder layout). */
function skeParamsOf(group: "secp256r1" | "x25519" | "secp384r1"): Uint8Array {
    const point = fakePoint(group);
    const groupCode = group === "secp256r1" ? 0x0017 : group === "secp384r1" ? 0x0018 : 0x001d;
    const params = new Uint8Array(4 + point.length);
    params[0] = 3;
    params[1] = (groupCode >> 8) & 0xff;
    params[2] = groupCode & 0xff;
    params[3] = point.length;
    params.set(point, 4);
    return params;
}

/** SignatureScheme wire code (mirror of the IANA registry — the values cross-checked in messages-parse.test.ts). */
function schemeWire(scheme: SignatureScheme): number {
    switch (scheme) {
        case "ecdsa_secp256r1_sha256": return 0x0403;
        case "ecdsa_secp384r1_sha384": return 0x0503;
        case "ecdsa_secp521r1_sha512": return 0x0603;
        case "rsa_pss_rsae_sha256": return 0x0804;
        case "rsa_pss_rsae_sha384": return 0x0805;
        case "rsa_pss_rsae_sha512": return 0x0806;
        case "rsa_pkcs1_sha256": return 0x0401;
        case "rsa_pkcs1_sha384": return 0x0501;
        case "rsa_pkcs1_sha512": return 0x0601;
        default: throw new Error(`no wire code in the oracle for ${scheme}`);
    }
}

/** Run verifyServerKeyExchange and return the thrown value (or undefined). */
function verifyOrThrow(input: Parameters<typeof verifyServerKeyExchange>[0]): unknown {
    try {
        verifyServerKeyExchange(input);
        return undefined;
    } catch (error) {
        return error;
    }
}

// ---------------------------------------------------------------------------
// Accepted signatures (node:crypto oracle).
// ---------------------------------------------------------------------------

describe("verifyServerKeyExchange accepts genuine signatures", () => {
    it.each([
        "rsa_pss_rsae_sha256",
        "rsa_pss_rsae_sha384",
        "rsa_pss_rsae_sha512",
        "rsa_pkcs1_sha256",
        "rsa_pkcs1_sha384",
        "rsa_pkcs1_sha512",
    ] as const)("accepts %s with an RSA certificate and an ECDHE_RSA suite", (scheme) => {
        const ske = buildSignedSke(scheme, RSA_KEY_PEM);
        expect(() => verifyServerKeyExchange({
            ske,
            serverCertificate: RSA_CERT,
            negotiatedSuite: ECDHE_RSA_SUITE,
            clientRandom: CLIENT_RANDOM,
            serverRandom: SERVER_RANDOM,
            offeredSchemes: [scheme],
            provider,
        })).not.toThrow();
    });

    it.each([
        ["ecdsa_secp256r1_sha256", "secp256r1", P256_KEY_PEM],
        ["ecdsa_secp384r1_sha384", "secp384r1", P384_KEY_PEM],
    ] as const)("accepts %s on %s with the matching EC certificate and an ECDHE_ECDSA suite", (scheme, group, keyPem) => {
        const ske = buildSignedSke(scheme, keyPem, group);
        expect(() => verifyServerKeyExchange({
            ske,
            serverCertificate: group === "secp256r1" ? P256_CERT : P384_CERT,
            negotiatedSuite: ECDHE_ECDSA_SUITE,
            clientRandom: CLIENT_RANDOM,
            serverRandom: SERVER_RANDOM,
            offeredSchemes: [scheme],
            provider,
        })).not.toThrow();
    });

    it("accepts a curve-generic ECDSA scheme (P-256 certificate + ecdsa_secp384r1_sha384, SHA-384-signed)", () => {
        // BoringSSL's TLS 1.2 behaviour: ssl_privkey.cc ssl_pkey_supports_algorithm's
        // TLS 1.2 branch checks only alg->tls12_ok and the key TYPE — the curve
        // requirement lives in the TLS 1.3 branch only. The compatibility table
        // (certificates/key-algorithms.ts) encodes exactly that for context
        // "server-key-exchange": all three ecdsa_* schemes for ANY EC key.
        const ske = buildSignedSke("ecdsa_secp384r1_sha384", P256_KEY_PEM, "secp256r1");
        expect(() => verifyServerKeyExchange({
            ske,
            serverCertificate: P256_CERT,
            negotiatedSuite: ECDHE_ECDSA_SUITE,
            clientRandom: CLIENT_RANDOM,
            serverRandom: SERVER_RANDOM,
            offeredSchemes: ["ecdsa_secp384r1_sha384"],
            provider,
        })).not.toThrow();
    });

    it("accepts a curve-generic ECDSA scheme (P-256 certificate + ecdsa_secp521r1_sha512, SHA-512-signed)", () => {
        const ske = buildSignedSke("ecdsa_secp521r1_sha512", P256_KEY_PEM, "secp256r1");
        expect(() => verifyServerKeyExchange({
            ske,
            serverCertificate: P256_CERT,
            negotiatedSuite: ECDHE_ECDSA_SUITE,
            clientRandom: CLIENT_RANDOM,
            serverRandom: SERVER_RANDOM,
            offeredSchemes: ["ecdsa_secp521r1_sha512"],
            provider,
        })).not.toThrow();
    });
});

// ---------------------------------------------------------------------------
// Rejected signatures / mismatches.
// ---------------------------------------------------------------------------

describe("verifyServerKeyExchange rejects forged or mismatched input", () => {
    it("rejects a tampered signature (decrypt_error mapping)", () => {
        const ske = buildSignedSke("rsa_pss_rsae_sha256", RSA_KEY_PEM);
        const tampered = { ...ske, signature: flipByte(ske.signature) };
        const thrown = verifyOrThrow({
            ske: tampered,
            serverCertificate: RSA_CERT,
            negotiatedSuite: ECDHE_RSA_SUITE,
            clientRandom: CLIENT_RANDOM,
            serverRandom: SERVER_RANDOM,
            offeredSchemes: ["rsa_pss_rsae_sha256"],
            provider,
        });
        expect(thrown).toBeInstanceOf(TlsHandshakeError);
        const error = thrown as TlsHandshakeError;
        expect(error.phase).toBe("server_key_exchange");
        // The message carries the decrypt_error marker — BoringSSL answers a
        // bad SKE signature with SSL_AD_DECRYPT_ERROR.
        expect(error.message).toContain("decrypt_error");
    });

    it("rejects a tampered ServerECDHParams (signature was over different parameters)", () => {
        const ske = buildSignedSke("rsa_pss_rsae_sha256", RSA_KEY_PEM);
        const params = Uint8Array.from(ske.params);
        params[params.length - 1] = (params[params.length - 1] ?? 0) ^ 0xff;
        const tampered = { ...ske, params };
        const thrown = verifyOrThrow({
            ske: tampered,
            serverCertificate: RSA_CERT,
            negotiatedSuite: ECDHE_RSA_SUITE,
            clientRandom: CLIENT_RANDOM,
            serverRandom: SERVER_RANDOM,
            offeredSchemes: ["rsa_pss_rsae_sha256"],
            provider,
        });
        expect(thrown).toBeInstanceOf(TlsHandshakeError);
        expect((thrown as TlsHandshakeError).message).toContain("decrypt_error");
    });

    it("rejects a scheme outside the offered list", () => {
        const ske = buildSignedSke("rsa_pkcs1_sha256", RSA_KEY_PEM);
        const thrown = verifyOrThrow({
            ske,
            serverCertificate: RSA_CERT,
            negotiatedSuite: ECDHE_RSA_SUITE,
            clientRandom: CLIENT_RANDOM,
            serverRandom: SERVER_RANDOM,
            offeredSchemes: ["ecdsa_secp256r1_sha256"], // scheme NOT offered
            provider,
        });
        // Dedicated class: BoringSSL's tls12_check_peer_sigalg answers the
        // not-offered conjunct with SSL_R_WRONG_SIGNATURE_TYPE +
        // SSL_AD_ILLEGAL_PARAMETER (ssl/extensions.cc), so the alert mapping
        // routes this class to illegal_parameter by type.
        expect(thrown).toBeInstanceOf(Tls12WrongSignatureSchemeError);
        const error = thrown as Tls12WrongSignatureSchemeError;
        expect(error.phase).toBe("server_key_exchange");
        expect(error.schemeWire).toBe(SIGNATURE_SCHEME_CODES["rsa_pkcs1_sha256"]);
    });

    it("rejects an empty offered list", () => {
        const ske = buildSignedSke("rsa_pss_rsae_sha256", RSA_KEY_PEM);
        expect(verifyOrThrow({
            ske,
            serverCertificate: RSA_CERT,
            negotiatedSuite: ECDHE_RSA_SUITE,
            clientRandom: CLIENT_RANDOM,
            serverRandom: SERVER_RANDOM,
            offeredSchemes: [],
            provider,
        })).toBeInstanceOf(TlsHandshakeError);
    });

    it("rejects an ecdsa_* scheme with an RSA certificate", () => {
        const ske = buildSignedSke("ecdsa_secp256r1_sha256", P256_KEY_PEM, "secp256r1");
        // RSA certificate + ecdsa scheme: the compatibility table's rsa rows
        // list no ecdsa scheme for context "server-key-exchange" (BoringSSL
        // ssl_pkey_supports_algorithm: key type must match the algorithm).
        const thrown = verifyOrThrow({
            ske,
            serverCertificate: RSA_CERT,
            negotiatedSuite: ECDHE_RSA_SUITE,
            clientRandom: CLIENT_RANDOM,
            serverRandom: SERVER_RANDOM,
            offeredSchemes: ["ecdsa_secp256r1_sha256"],
            provider,
        });
        expect(thrown).toBeInstanceOf(TlsHandshakeError);
        expect(thrown).not.toBeInstanceOf(Tls12UnsupportedGroupError);
        // The key/scheme-compatibility conjunct is the SAME dedicated class —
        // ssl_pkey_supports_algorithm false → SSL_R_WRONG_SIGNATURE_TYPE →
        // illegal_parameter (tls12_check_peer_sigalg, ssl/extensions.cc).
        expect(thrown).toBeInstanceOf(Tls12WrongSignatureSchemeError);
    });

    it("rejects an ECDHE_ECDSA suite negotiated with an RSA certificate (suite/cert key-type mismatch)", () => {
        // GENUINE signature by the RSA key, over the right bytes — the
        // signature is fine, the SUITE is not: RFC 5289 §3/§4 + RFC 4492 §2.2
        // require an ECDSA-capable certificate for ECDHE_ECDSA suites.
        const ske = buildSignedSke("rsa_pkcs1_sha256", RSA_KEY_PEM);
        const thrown = verifyOrThrow({
            ske,
            serverCertificate: RSA_CERT,
            negotiatedSuite: ECDHE_ECDSA_SUITE,
            clientRandom: CLIENT_RANDOM,
            serverRandom: SERVER_RANDOM,
            offeredSchemes: ["rsa_pkcs1_sha256"],
            provider,
        });
        expect(thrown).toBeInstanceOf(TlsHandshakeError);
        const error = thrown as TlsHandshakeError;
        expect(error.phase).toBe("server_key_exchange");
        expect(error.message).toContain("requires a EC certificate");
    });

    it("rejects an ECDHE_RSA suite negotiated with an EC certificate (symmetric mismatch)", () => {
        const ske = buildSignedSke("ecdsa_secp256r1_sha256", P256_KEY_PEM, "secp256r1");
        const thrown = verifyOrThrow({
            ske,
            serverCertificate: P256_CERT,
            negotiatedSuite: ECDHE_RSA_SUITE,
            clientRandom: CLIENT_RANDOM,
            serverRandom: SERVER_RANDOM,
            offeredSchemes: ["ecdsa_secp256r1_sha256"],
            provider,
        });
        expect(thrown).toBeInstanceOf(TlsHandshakeError);
    });

    it("accepts an ECDHE_RSA suite negotiated with an RSA-PSS-restricted certificate key at the suite gate", () => {
        // An id-RSASSA-PSS SPKI is still an RSA public key (RFC 4055 §3.1), so
        // the SUITE gate accepts it for ECDHE_RSA (RFC 4492 §2.4); its (empty)
        // usable scheme set is then rejected by the scheme gate — which is
        // exactly BoringSSL's split between the suite/certificate selection
        // and ssl_pkey_supports_algorithm. Hand-built SPKI: SEQUENCE {
        // AlgorithmIdentifier { OID 1.2.840.113549.1.1.10 } , BIT STRING }.
        // BIT STRING content = DER RSAPublicKey SEQUENCE { modulus INTEGER
        // 0x80 (1 byte, no leading zero — top bit set), exponent INTEGER 3 }.
        const pssSpki = new Uint8Array([
            0x30, 0x18,
            0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, // AlgorithmIdentifier: id-RSASSA-PSS, params absent
            0x03, 0x09, 0x00, 0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x03, // BIT STRING: RSAPublicKey { modulus INTEGER 0x80, exponent INTEGER 3 }
        ]);
        const pssCert = { ...RSA_CERT, subjectPublicKeyInfo: pssSpki };
        const message = buildServerKeyExchangeMessage("secp256r1", fakePoint("secp256r1"), 0x0401, pattern(8, 0x77));
        const ske = parseServerKeyExchange(message.subarray(4));
        // Suite gate passes (RSA key type); the scheme gate rejects
        // rsa_pkcs1_sha256 for a PSS-restricted key (empty compatibility row).
        const thrown = verifyOrThrow({
            ske,
            serverCertificate: pssCert,
            negotiatedSuite: ECDHE_RSA_SUITE,
            clientRandom: CLIENT_RANDOM,
            serverRandom: SERVER_RANDOM,
            offeredSchemes: ["rsa_pkcs1_sha256"],
            provider,
        });
        const error = thrown as TlsHandshakeError;
        expect(error.phase).toBe("server_key_exchange");
        // The rejection is the SCHEME gate (wrong signature type), not the
        // suite gate — the failure message is about the scheme, and the same
        // input against an EC suite fails the suite gate with "RSA-PSS key".
        expect(error.message).toContain("rsa_pkcs1_sha256");
        const suiteThrown = verifyOrThrow({
            ske,
            serverCertificate: pssCert,
            negotiatedSuite: ECDHE_ECDSA_SUITE,
            clientRandom: CLIENT_RANDOM,
            serverRandom: SERVER_RANDOM,
            offeredSchemes: ["rsa_pkcs1_sha256"],
            provider,
        });
        expect((suiteThrown as TlsHandshakeError).message).toContain("RSA-PSS key");
    });

    it("rejects any ECDHE suite negotiated with an Ed25519 certificate", () => {
        // The six in-scope suites are ECDHE_ECDSA/ECDHE_RSA only (RFC 4492
        // §2.2/§2.4); an Ed25519 key matches neither certificate family.
        const ed25519Cert = parseCertificate(pemToDer(readFixture("ed25519", "leaf.pem")));
        const message = buildServerKeyExchangeMessage("secp256r1", fakePoint("secp256r1"), 0x0807, pattern(8, 0x77));
        const ske = parseServerKeyExchange(message.subarray(4));
        const thrown = verifyOrThrow({
            ske,
            serverCertificate: ed25519Cert,
            negotiatedSuite: ECDHE_RSA_SUITE,
            clientRandom: CLIENT_RANDOM,
            serverRandom: SERVER_RANDOM,
            offeredSchemes: ["ed25519"],
            provider,
        });
        const error = thrown as TlsHandshakeError;
        expect(error.phase).toBe("server_key_exchange");
        expect(error.message).toContain("Ed25519 key");
    });

    it("rejects a certificate whose SPKI algorithm is unknown to this client", () => {
        // Hand-built SPKI: SEQUENCE { AlgorithmIdentifier { OID 1.2.840.10040.4.1
        // (DSA) }, BIT STRING } — parseSubjectPublicKeyInfo classifies it
        // `unsupported`, and neither suite family can match that key.
        const spki = new Uint8Array([
            0x30, 0x13,
            0x30, 0x09, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01, // AlgorithmIdentifier: OID 1.2.840.10040.4.1, no params
            0x03, 0x06, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // BIT STRING, 0 unused bits, 5 key bytes
        ]);
        const unknownCert = { ...RSA_CERT, subjectPublicKeyInfo: spki };
        const message = buildServerKeyExchangeMessage("secp256r1", fakePoint("secp256r1"), 0x0401, pattern(8, 0x77));
        const ske = parseServerKeyExchange(message.subarray(4));
        const thrown = verifyOrThrow({
            ske,
            serverCertificate: unknownCert,
            negotiatedSuite: ECDHE_RSA_SUITE,
            clientRandom: CLIENT_RANDOM,
            serverRandom: SERVER_RANDOM,
            offeredSchemes: ["rsa_pkcs1_sha256"],
            provider,
        });
        const error = thrown as TlsHandshakeError;
        expect(error.phase).toBe("server_key_exchange");
        expect(error.message).toContain("1.2.840.10040.4.1");
    });

    it("rejects an empty signature", () => {
        // Grammar-valid (signature<0..2^16-1>, parse accepts) but never valid.
        const message = buildServerKeyExchangeMessage("secp256r1", fakePoint("secp256r1"), 0x0804, new Uint8Array(0));
        const ske = parseServerKeyExchange(message.subarray(4));
        const thrown = verifyOrThrow({
            ske,
            serverCertificate: RSA_CERT,
            negotiatedSuite: ECDHE_RSA_SUITE,
            clientRandom: CLIENT_RANDOM,
            serverRandom: SERVER_RANDOM,
            offeredSchemes: ["rsa_pss_rsae_sha256"],
            provider,
        });
        expect(thrown).toBeInstanceOf(TlsHandshakeError);
    });

    it("rejects rsa_pss_rsae_sha512 on a 1024-bit RSA certificate end to end (Tls12WrongSignatureSchemeError)", () => {
        // The full path for BoringSSL's PSS minimum-key-size rule
        // (ssl/ssl_privkey.cc ssl_pkey_supports_algorithm: emLen >=
        // hLen + sLen + 2 — 1024-bit = 128 bytes < 2*64+2 = 130 for SHA-512).
        // The rule itself is unit-tested at signatureSchemeAllowedForKey
        // (certificate-key-algorithms.test.ts) and the shared throw site is
        // class-asserted; this pins the WHOLE path — a real 1024-bit
        // certificate (tests/fixtures/certs/rsa-1024), an SKE selecting
        // rsa_pss_rsae_sha512 OFFERED by this client, suite gate (a) passed —
        // and asserts the rejection class, which is what the alert mapping
        // routes to illegal_parameter.
        const rsa1024Cert = parseCertificate(pemToDer(readFixture("rsa-1024", "leaf.pem")));
        // The signature bytes are never reached: the scheme check (b) fires
        // before verification (c) — node:crypto could not produce a valid
        // PSS/SHA-512 signature on a 1024-bit key anyway (no emLen fits).
        // 128 bytes is the wire length a 1024-bit RSA signature would have.
        const message = buildServerKeyExchangeMessage("secp256r1", fakePoint("secp256r1"), 0x0806, pattern(128, 0x66));
        const ske = parseServerKeyExchange(message.subarray(4));
        const thrown = verifyOrThrow({
            ske,
            serverCertificate: rsa1024Cert,
            negotiatedSuite: ECDHE_RSA_SUITE,
            clientRandom: CLIENT_RANDOM,
            serverRandom: SERVER_RANDOM,
            offeredSchemes: ["rsa_pss_rsae_sha512"],
            provider,
        });
        expect(thrown).toBeInstanceOf(Tls12WrongSignatureSchemeError);
        const error = thrown as Tls12WrongSignatureSchemeError;
        expect(error.phase).toBe("server_key_exchange");
        expect(error.schemeWire).toBe(0x0806);
        // NOT the bad-signature class: the scheme gate rejected the key/scheme
        // pair, so the alert mapping must send illegal_parameter, not
        // decrypt_error.
        expect(thrown).not.toBeInstanceOf(Tls12BadSignatureError);
    });
});

/** Flip one byte of a signature (deterministic middle byte). */
function flipByte(signature: Uint8Array): Uint8Array {
    const copy = Uint8Array.from(signature);
    const middle = Math.floor(copy.length / 2);
    copy[middle] = (copy[middle] ?? 0) ^ 0x01;
    return copy;
}
