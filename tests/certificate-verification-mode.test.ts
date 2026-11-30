/**
 * Certificate-verification mode semantics (TlsOptions.certificateVerification,
 * the #97 surface) and the option-conflict validation.
 *
 * The invariant of the whole step: an ABSENT mode behaves exactly like the
 * pre-mode package (hostname + signature-algorithm sweep always, anchored
 * path validation only when legacy trustAnchors are supplied) — the entire
 * pre-existing certificate suite is the regression net for that. This file
 * pins the mode dispatch itself:
 *
 *   absent  = legacy (bit-for-bit: same checks, same outcomes)
 *   "none"  = no hostname / sweep / path / policy check, but the Certificate
 *             message must still PARSE and CertificateVerify is untouched
 *   "chrome"= the caller's anchors + every sub-policy pinned at its Chrome
 *             value (any certificatePolicy field is a typed error)
 *   "custom"= the caller's anchors + the same defaults, each overridable
 *
 * Every conflicting option combination rejects with TlsOptionsError BEFORE
 * any transport I/O — asserted against transport.written.
 */

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { connectTls } from "../src/tls.js";
import { TlsCertificateError, TlsLeafKeyUsageError, TlsOptionsError } from "../src/errors.js";
import { validateCertificateChainForPolicy } from "../src/connection/handshake-messages.js";
import { resolveCertificatePolicy } from "../src/certificates/certificate-policy.js";
import { pemToDer } from "../src/certificates/pem.js";
import { createMockEventProvider, createTestCryptoProvider } from "./test-helpers.js";
import { NobleX25519Backend } from "@browsercore/crypto";
import type { CryptoProvider } from "../src/index.js";
import { FakeTransport } from "./fake-transport.js";
import { TlsServerSim } from "./server-sim.js";
import { ContentType, CLIENT_HELLO_RECORD_VERSION, decryptRecord } from "../src/record/record.js";
import { xorNonce } from "../src/connection/record-layer.js";
import { deriveTrafficSecrets } from "../src/crypto/keySchedule.js";
import { TLS_1_3 } from "../src/types.js";
import type { ClientHelloConfig, TlsOptions } from "../src/types.js";

const crypto = createTestCryptoProvider();

const FIXTURES = fileURLToPath(new URL("./fixtures/certs/", import.meta.url));
const fixtureDer = (pair: string, file: string): Uint8Array =>
    pemToDer(readFileSync(`${FIXTURES}${pair}/${file}`, "utf8"));

/** A fixed epoch inside every fixture's 100-year validity window. */
const NOW = Math.floor(Date.UTC(2050, 0, 1) / 1000);

const GOOD_CHAIN_ANCHOR = fixtureDer("cross-signed", "anchor.pem");
const GOOD_LEAF = fixtureDer("cross-signed", "leaf.pem");
const GOOD_INTERMEDIATE = fixtureDer("cross-signed", "intermediate.pem");
const GOOD_SUBROOT_CROSS = fixtureDer("cross-signed", "subroot-cross.pem");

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

const GOOD_BODY = certMessageBody([GOOD_LEAF, GOOD_INTERMEDIATE, GOOD_SUBROOT_CROSS]);
const SELF_SIGNED_LEAF_BODY = certMessageBody([fixtureDer("pinned", "cert.pem")]);
/** The good leaf queried under a name its SAN does not carry. */
const WRONG_HOST_BODY = GOOD_BODY;
const WRONG_HOST_NAME = "other.example";
const GARBAGE_BODY = new Uint8Array(4); // context len 0, list len 0 — an EMPTY certificate_list

/** Resolve with the option triple, throwing the typed error on conflicts. */
const resolve = (options: {
    trustAnchors?: readonly Uint8Array[];
    certificateVerification?: "none" | "chrome" | "custom";
    certificatePolicy?: Record<string, unknown>;
}) =>
    resolveCertificatePolicy(options as Parameters<typeof resolveCertificatePolicy>[0]);

describe("option-conflict validation (TlsOptionsError, before any I/O)", () => {
    it("explicit chrome without anchors is rejected", () => {
        expect(() => resolve({ certificateVerification: "chrome" })).toThrow(TlsOptionsError);
        expect(() => resolve({ certificateVerification: "chrome", trustAnchors: [] })).toThrow(TlsOptionsError);
    });

    it("explicit custom without anchors is rejected", () => {
        expect(() => resolve({ certificateVerification: "custom" })).toThrow(TlsOptionsError);
        expect(() => resolve({ certificateVerification: "custom", certificatePolicy: {} })).toThrow(TlsOptionsError);
    });

    it("chrome together with any certificatePolicy field is rejected (chrome pins every sub-policy)", () => {
        const anchor = GOOD_CHAIN_ANCHOR;
        expect(() => resolve({ certificateVerification: "chrome", trustAnchors: [anchor] })).not.toThrow();
        for (const [field, value] of [
            ["verifyHostname", false],
            ["allowCommonNameFallback", true],
            ["validityToleranceSeconds", 60],
            ["allowUntrustedRoot", true],
            ["allowSelfSigned", true],
            ["allowSha1Signatures", true],
            ["minimumRsaKeyBits", 2048],
            ["enforceNameConstraints", false],
            ["enforceServerAuthEku", false],
            ["enforceCriticalExtensions", false],
            ["requireSct", false],
            ["maxIntermediates", 10],
        ] as const) {
            expect(() =>
                resolve({ certificateVerification: "chrome", trustAnchors: [anchor], certificatePolicy: { [field]: value } }),
            ).toThrow(TlsOptionsError);
        }
    });

    it('"none" with a certificatePolicy field or anchors is rejected (none means none)', () => {
        expect(() => resolve({ certificateVerification: "none", certificatePolicy: { verifyHostname: false } })).toThrow(TlsOptionsError);
        expect(() => resolve({ certificateVerification: "none", trustAnchors: [GOOD_CHAIN_ANCHOR] })).toThrow(TlsOptionsError);
        expect(() => resolve({ certificateVerification: "none" })).not.toThrow();
    });

    it("certificatePolicy without an explicit mode is rejected (a sub-policy without a mode is silent)", () => {
        expect(() => resolve({ certificatePolicy: { verifyHostname: false } })).toThrow(TlsOptionsError);
        expect(() => resolve({ certificatePolicy: { validityToleranceSeconds: 60 } })).toThrow(TlsOptionsError);
    });

    it("certificatePolicy.trustAnchors together with legacy trustAnchors is rejected", () => {
        expect(() =>
            resolve({
                certificateVerification: "custom",
                trustAnchors: [GOOD_CHAIN_ANCHOR],
                certificatePolicy: { trustAnchors: [GOOD_CHAIN_ANCHOR] },
            }),
        ).toThrow(TlsOptionsError);
    });

    it("an unknown mode string is rejected at runtime (JS callers bypass the union)", () => {
        expect(() => resolve({ certificateVerification: "Chrome" as unknown as "chrome" })).toThrow(TlsOptionsError);
        expect(() => resolve({ certificateVerification: "" as unknown as "chrome" })).toThrow(TlsOptionsError);
    });

    it("minimumRsaKeyBits below Chrome's 1024 floor is rejected; raising is accepted", () => {
        const anchors = [GOOD_CHAIN_ANCHOR];
        expect(() => resolve({ certificateVerification: "custom", trustAnchors: anchors, certificatePolicy: { minimumRsaKeyBits: 512 } })).toThrow(TlsOptionsError);
        expect(() => resolve({ certificateVerification: "custom", trustAnchors: anchors, certificatePolicy: { minimumRsaKeyBits: 1023 } })).toThrow(TlsOptionsError);
        expect(() => resolve({ certificateVerification: "custom", trustAnchors: anchors, certificatePolicy: { minimumRsaKeyBits: 2048 } })).not.toThrow();
    });

    it("negative validityToleranceSeconds and negative maxIntermediates are rejected", () => {
        const anchors = [GOOD_CHAIN_ANCHOR];
        expect(() => resolve({ certificateVerification: "custom", trustAnchors: anchors, certificatePolicy: { validityToleranceSeconds: -1 } })).toThrow(TlsOptionsError);
        expect(() => resolve({ certificateVerification: "custom", trustAnchors: anchors, certificatePolicy: { maxIntermediates: -1 } })).toThrow(TlsOptionsError);
        expect(() => resolve({ certificateVerification: "custom", trustAnchors: anchors, certificatePolicy: { maxIntermediates: 1.5 } })).toThrow(TlsOptionsError);
        expect(() => resolve({ certificateVerification: "custom", trustAnchors: anchors, certificatePolicy: { validityToleranceSeconds: 0 } })).not.toThrow();
    });

    it("a non-finite/fractional validityToleranceSeconds is rejected (it would disable the window)", () => {
        // NaN / Infinity make BOTH validity comparisons false — the window
        // would vanish entirely. The tolerance is therefore a non-negative
        // integer, validated like maxIntermediates.
        const anchors = [GOOD_CHAIN_ANCHOR];
        expect(() => resolve({ certificateVerification: "custom", trustAnchors: anchors, certificatePolicy: { validityToleranceSeconds: Number.NaN } })).toThrow(TlsOptionsError);
        expect(() => resolve({ certificateVerification: "custom", trustAnchors: anchors, certificatePolicy: { validityToleranceSeconds: Number.POSITIVE_INFINITY } })).toThrow(TlsOptionsError);
        expect(() => resolve({ certificateVerification: "custom", trustAnchors: anchors, certificatePolicy: { validityToleranceSeconds: 1.5 } })).toThrow(TlsOptionsError);
    });

    it("a fractional minimumRsaKeyBits is rejected; the integer floor values stay valid", () => {
        const anchors = [GOOD_CHAIN_ANCHOR];
        expect(() => resolve({ certificateVerification: "custom", trustAnchors: anchors, certificatePolicy: { minimumRsaKeyBits: 2047.5 } })).toThrow(TlsOptionsError);
        expect(() => resolve({ certificateVerification: "custom", trustAnchors: anchors, certificatePolicy: { minimumRsaKeyBits: 1024 } })).not.toThrow();
        expect(() => resolve({ certificateVerification: "custom", trustAnchors: anchors, certificatePolicy: { minimumRsaKeyBits: 2048 } })).not.toThrow();
    });

    it("certificatePolicy null is treated as absent (like trustAnchors null); a non-object is rejected", () => {
        // JS callers can pass null — the legacy trustAnchors field treats
        // null as absent (`?? []`), so the policy does too.
        expect(() => resolve({ certificateVerification: "chrome", trustAnchors: [GOOD_CHAIN_ANCHOR], certificatePolicy: null as unknown as Record<string, never> })).not.toThrow();
        expect(() => resolve({ certificateVerification: "none", certificatePolicy: null as unknown as Record<string, never> })).not.toThrow();
        expect(() => resolve({ certificateVerification: "custom", trustAnchors: [GOOD_CHAIN_ANCHOR], certificatePolicy: null as unknown as Record<string, never> })).not.toThrow();
        expect(() => resolve({ certificateVerification: "custom", trustAnchors: [GOOD_CHAIN_ANCHOR], certificatePolicy: 5 as unknown as Record<string, never> })).toThrow(TlsOptionsError);
        expect(() => resolve({ certificateVerification: "custom", trustAnchors: [GOOD_CHAIN_ANCHOR], certificatePolicy: "nope" as unknown as Record<string, never> })).toThrow(TlsOptionsError);
    });

    it("chrome accepts an EMPTY certificatePolicy ({} carries no field) and still rejects any override", () => {
        const anchors = [GOOD_CHAIN_ANCHOR];
        expect(() => resolve({ certificateVerification: "chrome", trustAnchors: anchors, certificatePolicy: {} })).not.toThrow();
        expect(() => resolve({ certificateVerification: "chrome", trustAnchors: anchors })).not.toThrow();
        // same for none mode: an empty policy is no policy
        expect(() => resolve({ certificateVerification: "none", certificatePolicy: {} })).not.toThrow();
        for (const [field, value] of [["verifyHostname", false], ["minimumRsaKeyBits", 2048]] as const) {
            expect(() =>
                resolve({ certificateVerification: "chrome", trustAnchors: anchors, certificatePolicy: { [field]: value } }),
            ).toThrow(TlsOptionsError);
        }
    });

    it("requireSct: true is rejected (no CT infrastructure — documented)", () => {
        expect(() =>
            resolve({ certificateVerification: "custom", trustAnchors: [GOOD_CHAIN_ANCHOR], certificatePolicy: { requireSct: true } }),
        ).toThrow(/Certificate-Transparency/);
    });

    it("connectTls rejects before any transport write (fail fast, never a silent downgrade)", async () => {
        const transport = new FakeTransport();
        await expect(
            connectTls({
                transport,
                crypto,
                serverName: "example.com",
                profile: MINIMAL_PROFILE,
                certificateVerification: "chrome",
                events: createMockEventProvider(),
            }),
        ).rejects.toThrow(TlsOptionsError);
        expect(transport.written).toHaveLength(0);
    });
});

describe("absent mode = the chrome policy (the default)", () => {
    it("resolves to the chrome policy over the caller's anchors; no anchors is the typed option error", () => {
        expect(() => resolve({})).toThrow(TlsOptionsError);
        const policy = resolve({ trustAnchors: [GOOD_CHAIN_ANCHOR] });
        expect(policy.mode).toBe("chrome");
    });

    it("a wrong-hostname leaf fails with the typed hostname reason", async () => {
        const policy = resolve({ trustAnchors: [GOOD_CHAIN_ANCHOR] });
        await expect(
            validateCertificateChainForPolicy(WRONG_HOST_BODY, WRONG_HOST_NAME, policy, NOW, crypto),
        ).rejects.toMatchObject({ kind: "TlsHandshakeError", phase: "certificate" });
        await expect(
            validateCertificateChainForPolicy(WRONG_HOST_BODY, WRONG_HOST_NAME, policy, NOW, crypto),
        ).rejects.toThrow(TlsCertificateError);
    });

    it("anchors: path validation runs — an untrusted chain fails with no-issuer", async () => {
        const policy = resolve({ trustAnchors: [fixtureDer("unrelated-ca", "ca.pem")] });
        await expect(
            validateCertificateChainForPolicy(GOOD_BODY, "example.com", policy, NOW, crypto),
        ).rejects.toThrow(TlsCertificateError);
    });

    it("anchors: the key-strength and leaf-keyUsage checks run — weak-RSA and keyEncipherment-only leaves are REJECTED exactly as in the modes", async () => {
        // The default (chrome) policy runs the same checks the explicit modes
        // run: a 512-bit-RSA leaf and a leaf whose keyUsage lacks
        // digitalSignature both reject, in the default AND in chrome/custom.
        const weakBody = certMessageBody([fixtureDer("weak-rsa-512", "leaf.pem")]);
        const weakAnchors = [fixtureDer("weak-rsa-512", "ca.pem")];
        const noDsBody = certMessageBody([fixtureDer("no-digitalsignature", "leaf.pem")]);
        const noDsAnchors = [fixtureDer("no-digitalsignature", "ca.pem")];
        const defaultWeak = resolve({ trustAnchors: weakAnchors });
        const defaultNoDs = resolve({ trustAnchors: noDsAnchors });
        expect(defaultWeak.mode).toBe("chrome");
        await expect(
            validateCertificateChainForPolicy(weakBody, "example.com", defaultWeak, NOW, crypto),
        ).rejects.toMatchObject({ reason: "weak-key" });
        await expect(
            validateCertificateChainForPolicy(noDsBody, "example.com", defaultNoDs, NOW, crypto),
        ).rejects.toMatchObject({ reason: "missing-digital-signature" });

        // The same two chains in the explicit modes: identical rejections —
        // the gate is pinned in BOTH directions.
        for (const mode of ["chrome", "custom"] as const) {
            const weakPolicy = resolve(
                mode === "chrome" ? { certificateVerification: mode, trustAnchors: weakAnchors } : { certificateVerification: mode, trustAnchors: weakAnchors, certificatePolicy: {} },
            );
            await expect(
                validateCertificateChainForPolicy(weakBody, "example.com", weakPolicy, NOW, crypto),
            ).rejects.toMatchObject({ reason: "weak-key" });
            const noDsPolicy = resolve(
                mode === "chrome" ? { certificateVerification: mode, trustAnchors: noDsAnchors } : { certificateVerification: mode, trustAnchors: noDsAnchors, certificatePolicy: {} },
            );
            await expect(
                validateCertificateChainForPolicy(noDsBody, "example.com", noDsPolicy, NOW, crypto),
            ).rejects.toMatchObject({ reason: "missing-digital-signature" });
        }
    });

    it("anchors: the caller's own store verifies the chain", async () => {
        const policy = resolve({ trustAnchors: [GOOD_CHAIN_ANCHOR] });
        const chain = await validateCertificateChainForPolicy(GOOD_BODY, "example.com", policy, NOW, crypto);
        expect(chain.intermediates.length).toBe(2);
    });
});

describe("leaf keyUsage digitalSignature — BoringSSL's illegal_parameter alert", () => {
    it("throws TlsLeafKeyUsageError carrying alert 47 and sends fatal illegal_parameter (47) on the wire", async () => {
        // BoringSSL at the pin: a TLS 1.3 leaf whose keyUsage lacks
        // digitalSignature aborts with fatal illegal_parameter (47)
        // (ssl/tls13_both.cc:206-213, SSL3_AD_ILLEGAL_PARAMETER 47 at
        // include/openssl/ssl3.h:189) — not bad_certificate (42).
        const sim = new TlsServerSim({
            leafCertificate: {
                der: fixtureDer("no-digitalsignature", "leaf.pem"),
                privateKeyPem: readFileSync(`${FIXTURES}no-digitalsignature/leaf-key.pem`, "utf8"),
                certificateVerifyScheme: "rsa_pkcs1_sha256" as const,
            },
        });
        const transport = new SimTransport(sim);
        await expect(
            connectTls({
                transport,
                crypto,
                serverName: "example.com",
                profile: MINIMAL_PROFILE,
                certificateVerification: "chrome",
                trustAnchors: [fixtureDer("no-digitalsignature", "ca.pem")],
                events: createMockEventProvider(),
            }),
        ).rejects.toSatisfy((e: unknown) => {
            const err = e as TlsLeafKeyUsageError;
            return err instanceof TlsLeafKeyUsageError
                && err.reason === "missing-digital-signature"
                && err.alert === 47
                && err instanceof TlsCertificateError;
        });

        // Pin the WIRE alert: the client's fatal alert rides the LAST
        // protected record (outer type application_data, RFC 8446 §5) —
        // decrypt it with the client handshake traffic secrets the sim
        // derived (AEAD seq 0) and read the description byte.
        const alertRecord = transport.written.at(-1);
        expect(alertRecord).toBeDefined();
        expect(alertRecord![0]).toBe(ContentType.APPLICATION_DATA);
        const traffic = deriveTrafficSecrets(
            sim.lastFlight!.clientTrafficSecret,
            "TLS_AES_128_GCM_SHA256",
            "SHA-256",
            crypto,
        );
        const plaintext = decryptRecord(
            alertRecord!.subarray(5),
            traffic.key,
            xorNonce(traffic.iv, 0),
            alertRecord!.subarray(0, 5),
            "AES-128-GCM",
            crypto,
        );
        expect(plaintext.length).toBe(3);
        expect(plaintext[0]).toBe(2); // fatal
        expect(plaintext[1]).toBe(47); // illegal_parameter
        expect(plaintext[2]).toBe(ContentType.ALERT);
    }, 15_000);
});

describe("mode none — the crawler escape hatch", () => {
    it("accepts a self-signed leaf with no matching anchor and a wrong hostname", async () => {
        const policy = resolve({ certificateVerification: "none" });
        const chain = await validateCertificateChainForPolicy(SELF_SIGNED_LEAF_BODY, "other.example", policy, NOW, crypto);
        expect(chain.leaf.selfSigned).toBe(true);
    });

    it("still rejects a structurally invalid Certificate message (none is not accept-garbage)", async () => {
        const policy = resolve({ certificateVerification: "none" });
        await expect(
            validateCertificateChainForPolicy(GARBAGE_BODY, "example.com", policy, NOW, crypto),
        ).rejects.toThrow(/empty certificate_list/);
    });

    it("still rejects undecodable DER inside an entry", async () => {
        const policy = resolve({ certificateVerification: "none" });
        const body = certMessageBody([new Uint8Array([0x01, 0x02, 0x03])]);
        await expect(
            validateCertificateChainForPolicy(body, "example.com", policy, NOW, crypto),
        ).rejects.toThrow(/failed to parse CertificateEntry 0 as DER/);
    });
});

describe("mode chrome — Chrome policy over the caller's anchors", () => {
    it("verifies a valid anchored chain", async () => {
        const policy = resolve({ certificateVerification: "chrome", trustAnchors: [GOOD_CHAIN_ANCHOR] });
        const chain = await validateCertificateChainForPolicy(GOOD_BODY, "example.com", policy, NOW, crypto);
        expect(chain.leaf.subjectAltNames).toContain("example.com");
    });

    it("rejects a self-signed leaf with the self-signed reason", async () => {
        const policy = resolve({ certificateVerification: "chrome", trustAnchors: [GOOD_CHAIN_ANCHOR] });
        await expect(
            validateCertificateChainForPolicy(SELF_SIGNED_LEAF_BODY, "example.com", policy, NOW, crypto),
        ).rejects.toMatchObject({ reason: "self-signed" });
    });

    it("rejects a chain rooted outside the caller's anchors with the untrusted-root reason", async () => {
        // ecdsa-p256 leaf + intermediate + its own self-signed root sent on the
        // wire; the anchor is a DIFFERENT root, so nothing vouches for the chain.
        const policy = resolve({ certificateVerification: "chrome", trustAnchors: [GOOD_CHAIN_ANCHOR] });
        const body = certMessageBody([
            fixtureDer("ecdsa-p256", "chain-leaf.pem"),
            fixtureDer("ecdsa-p256", "intermediate.pem"),
            fixtureDer("ecdsa-p256", "ca.pem"),
        ]);
        await expect(
            validateCertificateChainForPolicy(body, "example.com", policy, NOW, crypto),
        ).rejects.toMatchObject({ reason: "untrusted-root" });
    });

    it("rejects a weak-RSA leaf with the weak-key reason (no key-size check existed before)", async () => {
        const policy = resolve({ certificateVerification: "chrome", trustAnchors: [fixtureDer("weak-rsa-512", "ca.pem")] });
        await expect(
            validateCertificateChainForPolicy(certMessageBody([fixtureDer("weak-rsa-512", "leaf.pem")]), "example.com", policy, NOW, crypto),
        ).rejects.toMatchObject({ reason: "weak-key" });
    });

    it("rejects a leaf without the digitalSignature keyUsage bit", async () => {
        const policy = resolve({ certificateVerification: "chrome", trustAnchors: [fixtureDer("no-digitalsignature", "ca.pem")] });
        await expect(
            validateCertificateChainForPolicy(certMessageBody([fixtureDer("no-digitalsignature", "leaf.pem")]), "example.com", policy, NOW, crypto),
        ).rejects.toMatchObject({ reason: "missing-digital-signature" });
    });
});

describe("mode custom — the same engine with the caller's knobs", () => {
    it("anchors come from certificatePolicy.trustAnchors", async () => {
        const policy = resolve({
            certificateVerification: "custom",
            certificatePolicy: { trustAnchors: [GOOD_CHAIN_ANCHOR] },
        });
        const chain = await validateCertificateChainForPolicy(GOOD_BODY, "example.com", policy, NOW, crypto);
        expect(chain.leaf.subjectAltNames).toContain("example.com");
    });

    it("anchors fall back to legacy trustAnchors", async () => {
        const policy = resolve({ certificateVerification: "custom", trustAnchors: [GOOD_CHAIN_ANCHOR] });
        const chain = await validateCertificateChainForPolicy(GOOD_BODY, "example.com", policy, NOW, crypto);
        expect(chain.leaf.subjectAltNames).toContain("example.com");
    });

    it("allowSelfSigned accepts the self-signed leaf; the flag-off default rejects it", async () => {
        const rejectPolicy = resolve({
            certificateVerification: "custom",
            trustAnchors: [GOOD_CHAIN_ANCHOR],
        });
        await expect(
            validateCertificateChainForPolicy(SELF_SIGNED_LEAF_BODY, "example.com", rejectPolicy, NOW, crypto),
        ).rejects.toMatchObject({ reason: "self-signed" });

        const acceptPolicy = resolve({
            certificateVerification: "custom",
            trustAnchors: [GOOD_CHAIN_ANCHOR],
            certificatePolicy: { allowSelfSigned: true },
        });
        const chain = await validateCertificateChainForPolicy(SELF_SIGNED_LEAF_BODY, "example.com", acceptPolicy, NOW, crypto);
        expect(chain.leaf.selfSigned).toBe(true);
    });

    it("allowUntrustedRoot accepts a chain ending at a server-sent self-signed root", async () => {
        const body = certMessageBody([
            fixtureDer("ecdsa-p256", "chain-leaf.pem"),
            fixtureDer("ecdsa-p256", "intermediate.pem"),
            fixtureDer("ecdsa-p256", "ca.pem"),
        ]);
        const rejectPolicy = resolve({ certificateVerification: "custom", trustAnchors: [GOOD_CHAIN_ANCHOR] });
        await expect(
            validateCertificateChainForPolicy(body, "example.com", rejectPolicy, NOW, crypto),
        ).rejects.toMatchObject({ reason: "untrusted-root" });

        const acceptPolicy = resolve({
            certificateVerification: "custom",
            trustAnchors: [GOOD_CHAIN_ANCHOR],
            certificatePolicy: { allowUntrustedRoot: true },
        });
        const chain = await validateCertificateChainForPolicy(body, "example.com", acceptPolicy, NOW, crypto);
        expect(chain.intermediates.length).toBe(2);
    });
});

// ---------------------------------------------------------------------------
// Byte fidelity: the mode is consumed only after ServerHello, so the
// ClientHello (and every client-sent byte) is identical across all modes.
// ---------------------------------------------------------------------------

/** Minimal profile (same shape as live-handshake.test.ts). */
const MINIMAL_PROFILE: ClientHelloConfig = {
    cipherSuites: ["TLS_AES_128_GCM_SHA256"],
    extensionOrder: [0, 10, 13, 43, 51],
    keyShareGroups: ["x25519"],
    // The sim's fixture leaf is Ed25519 — the offered schemes must include
    // it or 0.4.26's CertificateVerify scheme gate (BoringSSL
    // tls12_check_peer_sigalg via tls13_process_certificate_verify) rejects
    // the flight before the fidelity comparison matters.
    signatureAlgorithms: ["ecdsa_secp256r1_sha256", "ed25519"],
    supportedVersions: [TLS_1_3],
    serverName: "example.com",
    grease: false,
};

/** Transport that drives the sim on every HANDSHAKE write. */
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

/**
 * The sim's default leaf is self-signed with SAN DNS:example.com — so the
 * chrome/custom runs use a fixture leaf (issued directly by its root) whose
 * anchor is supplied, and every mode completes the handshake.
 */
// The Ed25519 pair: Ed25519 signatures are DETERMINISTIC (RFC 8032), so the
// sim's CertificateVerify bytes — and therefore the whole transcript and the
// client Finished — are reproducible run to run (RSA-PSS carries a random
// salt; rsa_pkcs1_* is not in the TLS 1.3 CertificateVerify scheme set and
// 0.4.26's gate rejects it). Ed25519 is in the TLS 1.3 scheme set and the
// profile offers it.
const ED25519_PROFILE_OK = {
    leafCertificate: {
        der: fixtureDer("ed25519", "leaf.pem"),
        privateKeyPem: readFileSync(`${FIXTURES}ed25519/leaf-key.pem`, "utf8"),
        certificateVerifyScheme: "ed25519" as const,
    },
};

/**
 * Deterministic provider: the ClientHello embeds the handshake random and the
 * ephemeral key share, both drawn from the provider. Seeding both draws makes
 * the ClientHello byte-reproducible so the fidelity assertion can compare the
 * WHOLE record instead of diffing around randomness.
 */
const seedBytes = (seed: number) => (length: number): Uint8Array =>
    Uint8Array.from({ length }, (_, i) => (i * 7 + seed * 41 + 3) & 0xff);
const deterministicCrypto: CryptoProvider = {
    ...crypto,
    randomBytes: seedBytes(1),
    x25519GenerateKeyPair: () => {
        const secretKey = seedBytes(2)(32);
        return { publicKey: new NobleX25519Backend().publicKey(secretKey), secretKey };
    },
};
/**
 * The sim's OWN X25519 pair is drawn from its module-level random provider —
 * pinning it too makes the shared secret (and therefore every derived key,
 * AEAD nonce and ciphertext of BOTH directions) reproducible, so the whole
 * client-sent stream can be compared byte-for-byte across modes.
 */
function makeDeterministicServerKeys(): { publicKey: Uint8Array; secretKey: Uint8Array } {
    const secretKey = seedBytes(3)(32);
    return { publicKey: new NobleX25519Backend().publicKey(secretKey), secretKey };
}

describe("byte fidelity — no flag changes a client-sent byte", () => {
    it("the WHOLE client-sent record stream is byte-identical across absent / none / chrome / custom and policy variants", async () => {
        const variants: Partial<TlsOptions>[] = [
            { trustAnchors: [fixtureDer("ed25519", "ca.pem")] }, // absent mode (the default) over anchors
            { certificateVerification: "none" as const },
            { certificateVerification: "chrome" as const, trustAnchors: [fixtureDer("ed25519", "ca.pem")] },
            { certificateVerification: "custom" as const, trustAnchors: [fixtureDer("ed25519", "ca.pem")] },
            {
                certificateVerification: "custom" as const,
                trustAnchors: [fixtureDer("ed25519", "ca.pem")],
                certificatePolicy: { minimumRsaKeyBits: 2048, validityToleranceSeconds: 60, maxIntermediates: 4 },
            },
        ];
        const streams: Uint8Array[][] = [];
        for (const tlsOptions of variants) {
            const sim = new TlsServerSim(ED25519_PROFILE_OK);
            (sim as unknown as { serverKeys: { publicKey: Uint8Array; secretKey: Uint8Array } }).serverKeys =
                makeDeterministicServerKeys();
            const transport = new SimTransport(sim);
            const conn = await connectTls({
                ...tlsOptions,
                transport,
                crypto: deterministicCrypto,
                serverName: "example.com",
                profile: MINIMAL_PROFILE,
                events: createMockEventProvider(),
            });
            expect(conn.state.state).toBe("open");
            // The WHOLE client-sent stream: the ClientHello record plus the
            // encrypted second flight (client Finished — with the
            // deterministic provider every key/nonce/byte is reproducible, so
            // even the AEAD ciphertexts must match across modes).
            streams.push(transport.written.map((w) => new Uint8Array(w)));
            await conn.close();
        }
        const first = streams[0]!;
        expect(first.length).toBeGreaterThanOrEqual(2);
        const hello = first[0]!;
        expect(hello[0]).toBe(ContentType.HANDSHAKE);
        expect(((hello[1] ?? 0) << 8) | (hello[2] ?? 0)).toBe(CLIENT_HELLO_RECORD_VERSION);
        for (const stream of streams) {
            expect(stream.length).toBe(first.length);
            for (const [recordIndex, record] of stream.entries()) {
                const expected = first[recordIndex]!;
                expect(record.length).toBe(expected.length);
                expect(Array.from(record)).toEqual(Array.from(expected));
            }
        }
    });

    it("a 'none'-mode handshake against a hostile (self-signed) server sends the same ClientHello as a chrome-mode one", async () => {
        const sim = new TlsServerSim(); // self-signed leaf, SAN example.com
        (sim as unknown as { serverKeys: { publicKey: Uint8Array; secretKey: Uint8Array } }).serverKeys =
            makeDeterministicServerKeys();
        const transport = new SimTransport(sim);
        const conn = await connectTls({
            transport,
            crypto: deterministicCrypto,
            serverName: "example.com",
            profile: MINIMAL_PROFILE,
            certificateVerification: "none",
            events: createMockEventProvider(),
        });
        expect(conn.state.state).toBe("open");
        const hostileStream = transport.written.map((w) => new Uint8Array(w));
        const benignSim = new TlsServerSim(ED25519_PROFILE_OK);
        (benignSim as unknown as { serverKeys: { publicKey: Uint8Array; secretKey: Uint8Array } }).serverKeys =
            makeDeterministicServerKeys();
        const benignTransport = new SimTransport(benignSim);
        const benign = await connectTls({
            transport: benignTransport,
            crypto: deterministicCrypto,
            serverName: "example.com",
            profile: MINIMAL_PROFILE,
            certificateVerification: "chrome",
            trustAnchors: [fixtureDer("ed25519", "ca.pem")],
            events: createMockEventProvider(),
        });
        expect(benign.state.state).toBe("open");
        // The ClientHello (the server-independent client byte stream) is
        // identical; the encrypted client Finished legitimately covers the
        // SERVER's flight (different leaf certificates → different
        // transcripts), so it is compared in the same-flight test above.
        const benignHello = benignTransport.written[0]!;
        expect(hostileStream[0]!.length).toBe(benignHello.length);
        expect(Array.from(hostileStream[0]!)).toEqual(Array.from(benignHello));
        await benign.close();
        await conn.close();
    });
});
