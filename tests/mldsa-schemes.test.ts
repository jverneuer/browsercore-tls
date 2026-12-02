/**
 * ML-DSA (FIPS 204) in the ClientHello — ADVERTISED for parity, VERIFICATION
 * FAIL-CLOSED.
 *
 * Real Chrome 158.0.8127.91 leads its signature_algorithms list with
 * `0904 0905 0906` (capture connection 0). Those are mldsa44/65/87:
 * BoringSSL main include/openssl/ssl.h `SSL_SIGN_ML_DSA_44/65/87 = 0x0904/05/06`
 * and ssl/ssl_privkey.cc kSignatureAlgorithmNames ("mldsa44"/"mldsa65"/
 * "mldsa87"); draft-ietf-tls-mldsa-06 §3 Table 1 maps them to the
 * id-ML-DSA-44/65/87 AlgorithmIdentifiers (2.16.840.1.101.3.4.3.17/.18/.19).
 *
 * This stack has NO ML-DSA backend, so a peer that actually signs with one is
 * rejected with the typed {@link TlsMlDsaUnsupportedError} naming the scheme and
 * the missing backend — never a silent accept.
 */

import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type { CryptoProvider } from "@browsercore/contracts";
import { verifyCertificateVerify } from "../src/connection/handshake-messages.js";
import { verifyServerKeyExchange } from "../src/tls12/server-key-exchange.js";
import { parseServerKeyExchange } from "../src/tls12/messages.js";
import { parseCertificate } from "../src/certificates/certificates.js";
import { pemToDer } from "../src/certificates/pem.js";
import { SIGNATURE_SCHEME_CODES } from "../src/iana/signature-schemes.js";
import {
    isMlDsaPublicKeyOid,
    isMlDsaScheme,
    parseSubjectPublicKeyInfo,
    signatureSchemeAllowedForKey,
} from "../src/certificates/key-algorithms.js";
import { buildClientHello } from "../src/handshake/client-hello.js";
import { TLS_1_3 } from "../src/types.js";
import type { ClientHelloConfig, SignatureScheme } from "../src/types.js";
import { TlsMlDsaUnsupportedError, TlsHandshakeError } from "../src/errors.js";
import { createTestCryptoProvider } from "./test-helpers.js";
import { buildServerKeyExchangeMessage, fakePoint, pattern } from "./tls12/tls12-vectors.js";

const provider = createTestCryptoProvider();

const FIXTURES = fileURLToPath(new URL("./fixtures/certs/", import.meta.url));
const RSA_CERT = parseCertificate(
    pemToDer(readFileSync(`${FIXTURES}/rsa-pkcs1-sha256/leaf.pem`, "utf8")),
);

// ---------------------------------------------------------------------------
// Minimal DER helpers for a hand-built id-ML-DSA-44 SPKI.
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
    const lenBytes = len < 0x80 ? [len] : len < 0x100 ? [0x81, len] : [0x82, (len >> 8) & 0xff, len & 0xff];
    return concatBytes(new Uint8Array([tag]), new Uint8Array(lenBytes), content);
}

function oidBytes(dotted: string): Uint8Array {
    const arcs = dotted.split(".").map(Number);
    const out: number[] = [arcs[0]! * 40 + arcs[1]!];
    for (const arc of arcs.slice(2)) {
        const groups: number[] = [];
        let v = arc;
        do {
            groups.unshift((v & 0x7f) | (groups.length > 0 ? 0x80 : 0));
            v >>= 7;
        } while (v > 0);
        out.push(...groups);
    }
    return wrapTag(0x06, new Uint8Array(out));
}

const OID_ML_DSA_44 = "2.16.840.1.101.3.4.3.17";
const OID_ML_DSA_65 = "2.16.840.1.101.3.4.3.18";
const OID_ML_DSA_87 = "2.16.840.1.101.3.4.3.19";

/** id-ML-DSA-44 SPKI: SEQUENCE { AlgorithmIdentifier { OID }, BIT STRING }. */
function mlDsaSpki(oid: string, keyBytes: Uint8Array): Uint8Array {
    const algorithm = wrapTag(0x30, oidBytes(oid));
    const bits = concatBytes(new Uint8Array([0x00]), keyBytes);
    return wrapTag(0x30, concatBytes(algorithm, wrapTag(0x03, bits)));
}

const ML_DSA_SPKI = mlDsaSpki(OID_ML_DSA_44, new Uint8Array([0xaa, 0xbb, 0xcc]));

/** A provider wrapper that counts verifySignature calls (proves fail-closed BEFORE crypto). */
function spyingProvider(): { provider: CryptoProvider; calls: () => number } {
    const inner = createTestCryptoProvider();
    let calls = 0;
    return {
        provider: {
            ...inner,
            verifySignature(scheme: string, publicKey: Uint8Array, signature: Uint8Array, data: Uint8Array): boolean {
                calls++;
                return inner.verifySignature(scheme, publicKey, signature, data);
            },
        },
        calls: () => calls,
    };
}

function certificateVerifyBody(schemeWire: number, signature: Uint8Array): Uint8Array {
    const body = new Uint8Array(4 + signature.length);
    body[0] = (schemeWire >> 8) & 0xff;
    body[1] = schemeWire & 0xff;
    body[2] = (signature.length >> 8) & 0xff;
    body[3] = signature.length & 0xff;
    body.set(signature, 4);
    return body;
}

const TRANSCRIPT = [new Uint8Array(32).fill(0x11)];

describe("ML-DSA schemes are in the IANA table and the package union", () => {
    it("maps 0x0904/0x0905/0x0906 (draft-ietf-tls-mldsa-06 Table 1; BoringSSL ssl.h)", () => {
        expect(SIGNATURE_SCHEME_CODES["mldsa44"]).toBe(0x0904);
        expect(SIGNATURE_SCHEME_CODES["mldsa65"]).toBe(0x0905);
        expect(SIGNATURE_SCHEME_CODES["mldsa87"]).toBe(0x0906);
        expect(isMlDsaScheme("mldsa44")).toBe(true);
        expect(isMlDsaScheme("mldsa65")).toBe(true);
        expect(isMlDsaScheme("mldsa87")).toBe(true);
        expect(isMlDsaScheme("rsa_pss_rsae_sha256")).toBe(false);
    });
});

describe("ML-DSA public keys are recognised (and named) by the SPKI parser", () => {
    it.each([
        [OID_ML_DSA_44, "17"],
        [OID_ML_DSA_65, "18"],
        [OID_ML_DSA_87, "19"],
    ] as const)("classifies id-ML-DSA-%s as { kind: 'ml-dsa' }", (oid, _arc) => {
        expect(parseSubjectPublicKeyInfo(mlDsaSpki(oid, new Uint8Array([1, 2, 3])))).toEqual({ kind: "ml-dsa", oid });
        expect(isMlDsaPublicKeyOid(oid)).toBe(true);
    });

    it("allows NO signature scheme for an ML-DSA key in any context", () => {
        const key = parseSubjectPublicKeyInfo(ML_DSA_SPKI);
        for (const scheme of ["mldsa44", "mldsa65", "mldsa87", "rsa_pss_rsae_sha256", "ecdsa_secp256r1_sha256"] as const) {
            for (const context of ["certificate-verify", "server-key-exchange", "certificate"] as const) {
                expect(signatureSchemeAllowedForKey(key, scheme, context)).toBe(false);
            }
        }
    });
});

describe("(e) the offered list accepts mldsa44/65/87 and encodes them first, in order", () => {
    it("emits 0x0904/0x0905/0x0906 then the profile list", () => {
        const offered: readonly SignatureScheme[] = [
            "mldsa44",
            "mldsa65",
            "mldsa87",
            "ecdsa_secp256r1_sha256",
            "rsa_pss_rsae_sha256",
        ];
        const config: ClientHelloConfig = {
            cipherSuites: ["TLS_AES_128_GCM_SHA256"],
            extensionOrder: [13],
            keyShareGroups: ["x25519"],
            signatureAlgorithms: offered,
            supportedVersions: [TLS_1_3],
            serverName: "example.com",
            grease: false,
        };
        const hello = buildClientHello(
            config,
            [{ algorithm: "x25519", privateKey: new Uint8Array(32), publicKey: new Uint8Array(32) }],
            () => 0,
            provider,
        );
        let o = 4 + 2 + 32;
        o += 1 + hello[o]!;
        o += 2 + ((hello[o]! << 8) | hello[o + 1]!);
        o += 1 + hello[o]!;
        o += 2; // extensions block length (one extension)
        const bodyLen = (hello[o + 2]! << 8) | hello[o + 3]!;
        const body = hello.subarray(o + 4, o + 4 + bodyLen);
        const wires: number[] = [];
        for (let i = 0; i < offered.length; i++) {
            wires.push((body[2 + i * 2]! << 8) | body[2 + i * 2 + 1]!);
        }
        expect(wires).toEqual([0x0904, 0x0905, 0x0906, 0x0403, 0x0804]);
    });
});

describe("(b) a peer signing with ML-DSA against a non-ML-DSA key is rejected fail-closed", () => {
    it("CertificateVerify with mldsa44: TlsMlDsaUnsupportedError, no provider call", () => {
        const body = certificateVerifyBody(0x0904, new Uint8Array(64).fill(0x77));
        const spy = spyingProvider();
        let thrown: unknown;
        try {
            verifyCertificateVerify(body, RSA_CERT.subjectPublicKeyInfo, TRANSCRIPT, "SHA-256", spy.provider, ["mldsa44"]);
        } catch (error) {
            thrown = error;
        }
        expect(thrown).toBeInstanceOf(TlsMlDsaUnsupportedError);
        const error = thrown as TlsMlDsaUnsupportedError;
        expect(error.phase).toBe("certificate_verify");
        expect(error.scheme).toBe("mldsa44");
        expect(error.schemeWire).toBe(0x0904);
        expect(error.message).toContain("ML-DSA");
        expect(error.message).toContain("no ML-DSA backend");
        expect(spy.calls()).toBe(0);
    });

    it("TLS 1.2 ServerKeyExchange with mldsa65: TlsMlDsaUnsupportedError, no provider call", () => {
        const message = buildServerKeyExchangeMessage("secp256r1", fakePoint("secp256r1"), 0x0905, pattern(64, 0x66));
        const ske = parseServerKeyExchange(message.subarray(4));
        const spy = spyingProvider();
        let thrown: unknown;
        try {
            verifyServerKeyExchange({
                ske,
                serverCertificate: RSA_CERT,
                negotiatedSuite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                clientRandom: new Uint8Array(32),
                serverRandom: new Uint8Array(32),
                offeredSchemes: ["mldsa65"],
                provider: spy.provider,
            });
        } catch (error) {
            thrown = error;
        }
        expect(thrown).toBeInstanceOf(TlsMlDsaUnsupportedError);
        expect((thrown as TlsMlDsaUnsupportedError).phase).toBe("server_key_exchange");
        expect((thrown as TlsMlDsaUnsupportedError).scheme).toBe("mldsa65");
        expect((thrown as TlsMlDsaUnsupportedError).message).toContain("no ML-DSA backend");
        expect(spy.calls()).toBe(0);
    });

    // mldsa65/87 drive the two wireToSignatureSchemeName arms that mldsa44
    // does not reach (handshake-messages.ts): the code must map the wire value
    // BEFORE the key/scheme gate, or these would surface as a generic
    // wrong-signature-type error naming nothing.
    it.each([
        ["mldsa65", 0x0905],
        ["mldsa87", 0x0906],
    ] as const)("CertificateVerify with %s: TlsMlDsaUnsupportedError, no provider call", (schemeName, schemeWire) => {
        const body = certificateVerifyBody(schemeWire, new Uint8Array(64).fill(0x77));
        const spy = spyingProvider();
        let thrown: unknown;
        try {
            verifyCertificateVerify(body, RSA_CERT.subjectPublicKeyInfo, TRANSCRIPT, "SHA-256", spy.provider, [schemeName]);
        } catch (error) {
            thrown = error;
        }
        expect(thrown).toBeInstanceOf(TlsMlDsaUnsupportedError);
        const error = thrown as TlsMlDsaUnsupportedError;
        expect(error.phase).toBe("certificate_verify");
        expect(error.scheme).toBe(schemeName);
        expect(error.schemeWire).toBe(schemeWire);
        expect(spy.calls()).toBe(0);
    });
});

describe("(a) a server certificate whose SPKI is ML-DSA is rejected fail-closed", () => {
    it("CertificateVerify with any scheme against an ML-DSA certificate key: TlsMlDsaUnsupportedError naming ML-DSA", () => {
        const mlDsaCert = { ...RSA_CERT, subjectPublicKeyInfo: ML_DSA_SPKI };
        const body = certificateVerifyBody(0x0904, new Uint8Array(64).fill(0x77));
        const spy = spyingProvider();
        let thrown: unknown;
        try {
            verifyCertificateVerify(body, mlDsaCert.subjectPublicKeyInfo, TRANSCRIPT, "SHA-256", spy.provider, ["mldsa44"]);
        } catch (error) {
            thrown = error;
        }
        expect(thrown).toBeInstanceOf(TlsMlDsaUnsupportedError);
        const error = thrown as TlsMlDsaUnsupportedError;
        expect(error.phase).toBe("certificate_verify");
        expect(error.message).toContain("ML-DSA certificate key");
        expect(error.message).toContain("id-ML-DSA-44");
        expect(spy.calls()).toBe(0);
    });

    // The suite/certificate key-type gate fires BEFORE the signature-scheme
    // gate, so an ECDHE_RSA suite paired with an ML-DSA certificate key fails
    // there; the diagnostic names the ML-DSA key (describePeerKey's ml-dsa arm,
    // server-key-exchange.ts) rather than "unsupported algorithm OID".
    it("an ECDHE_RSA suite with an ML-DSA certificate key fails the suite/key match naming ML-DSA", () => {
        const mlDsaCert = { ...RSA_CERT, subjectPublicKeyInfo: ML_DSA_SPKI };
        const message = buildServerKeyExchangeMessage("secp256r1", fakePoint("secp256r1"), 0x0804, pattern(64, 0x66));
        const ske = parseServerKeyExchange(message.subarray(4));
        let thrown: unknown;
        try {
            verifyServerKeyExchange({
                ske,
                serverCertificate: mlDsaCert,
                negotiatedSuite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                clientRandom: new Uint8Array(32),
                serverRandom: new Uint8Array(32),
                offeredSchemes: ["rsa_pss_rsae_sha256"],
                provider,
            });
        } catch (error) {
            thrown = error;
        }
        expect(thrown).toBeInstanceOf(TlsHandshakeError);
        expect(thrown).not.toBeInstanceOf(TlsMlDsaUnsupportedError);
        const error = thrown as TlsHandshakeError;
        expect(error.phase).toBe("server_key_exchange");
        expect(error.message).toContain(
            "an ML-DSA key (FIPS 204, algorithm OID 2.16.840.1.101.3.4.3.17)",
        );
    });

    it("the ML-DSA rejection is still a TlsHandshakeError (alert mapping routes it to illegal_parameter)", () => {
        const body = certificateVerifyBody(0x0904, new Uint8Array(64).fill(0x77));
        try {
            verifyCertificateVerify(body, RSA_CERT.subjectPublicKeyInfo, TRANSCRIPT, "SHA-256", provider, ["mldsa44"]);
            expect.unreachable("must throw");
        } catch (error) {
            expect(error).toBeInstanceOf(TlsHandshakeError);
        }
    });
});
