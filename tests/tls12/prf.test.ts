/**
 * Tests for the TLS 1.2 PRF (src/tls12/prf.ts, RFC 5246 §5).
 *
 * Oracle strategy, in decreasing order of authority:
 * 1. Published vectors: RFC 4231 for the HMAC primitive and OpenSSL's
 *    evpkdf_tls12_prf.txt ("TLS12 PRF tests (from NIST test vectors)") for the
 *    TLS 1.2 PRF itself. Every expected byte is hard-coded below with its
 *    source; nothing is recomputed from the implementation under test.
 * 2. tests/tls12/reference-prf.ts — an independent reference implementation
 *    written directly from RFC 5246 §5 (explicit recursive A(i) chain,
 *    node:crypto HMACs, no shared code with src/) — for the combinations the
 *    published vectors do not cover.
 * 3. node:crypto `createHmac` as a third, independent check of the provider's
 *    HMAC (the only primitive the PRF consumes).
 *
 * No published TLS 1.2 PRF vector exists for the raw P_hash function with
 * arbitrary (non-handshake) inputs; those cases are covered by oracles 2 and 3.
 */

import { describe, expect, it } from "vitest";
import { createHmac } from "node:crypto";
import { createTestCryptoProvider } from "../test-helpers.js";
import { tls12PHash, tls12Prf } from "../../src/tls12/prf.js";
import { Tls12PrfError } from "../../src/errors.js";
import {
    hex,
    referenceHashName,
    referenceHmac,
    referencePHash,
    referencePrf,
    unhex,
} from "./reference-prf.js";
import type { HashId } from "@browsercore/contracts";

const provider = createTestCryptoProvider();

/** The two PRF hashes of the six supported TLS 1.2 suites. */
const PRF_HASHES = ["SHA-256", "SHA-384"] as const;

describe("HMAC primitive (RFC 4231 published vectors)", () => {
    // RFC 4231 §4.2 Test Case 1, HMAC-SHA-256 and HMAC-SHA-384.
    const tc1Key = unhex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    const tc1Data = unhex("4869205468657265");
    const tc1Sha256 = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";
    const tc1Sha384 = "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6";

    // RFC 4231 §4.3 Test Case 2 ("Jefe"), HMAC-SHA-256 and HMAC-SHA-384.
    const tc2Key = unhex("4a656665");
    const tc2Data = unhex("7768617420646f2079612077616e7420666f72206e6f7468696e673f");
    const tc2Sha256 = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
    const tc2Sha384 = "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649";

    // RFC 4231 §4.7 Test Case 6 (131-byte key — longer than either hash's
    // block size, so the key must be hashed before use), HMAC-SHA-256/384.
    const tc6Key = new Uint8Array(131).fill(0xaa); // RFC 4231: 131 bytes of 0xaa
    const tc6Data = unhex("54657374205573696e67204c6172676572205468616e20426c6f636b2d53697a65204b6579202d2048617368204b6579204669727374");
    const tc6Sha256 = "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54";
    const tc6Sha384 = "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952";

    it.each([
        ["SHA-256", tc1Key, tc1Data, tc1Sha256],
        ["SHA-384", tc1Key, tc1Data, tc1Sha384],
        ["SHA-256", tc2Key, tc2Data, tc2Sha256],
        ["SHA-384", tc2Key, tc2Data, tc2Sha384],
        ["SHA-256", tc6Key, tc6Data, tc6Sha256],
        ["SHA-384", tc6Key, tc6Data, tc6Sha384],
    ])("provider.hmac matches RFC 4231 for %s", (hash, key, data, expected) => {
        expect(hex(provider.hmac(hash as HashId, key, data))).toBe(expected);
    });

    it.each([
        ["SHA-256", tc1Key, tc1Data, tc1Sha256],
        ["SHA-384", tc1Key, tc1Data, tc1Sha384],
        ["SHA-256", tc2Key, tc2Data, tc2Sha256],
        ["SHA-384", tc2Key, tc2Data, tc2Sha384],
        ["SHA-256", tc6Key, tc6Data, tc6Sha256],
        ["SHA-384", tc6Key, tc6Data, tc6Sha384],
    ])("referenceHmac matches RFC 4231 for %s", (hash, key, data, expected) => {
        expect(hex(referenceHmac(referenceHashName(hash as HashId), key, data))).toBe(expected);
    });
});

describe("HMAC primitive agrees with node:crypto (independent cross-check)", () => {
    it.each(PRF_HASHES)("provider.hmac === createHmac for random inputs, %s", (hash) => {
        const key = provider.randomBytes(37);
        const data = provider.randomBytes(123);
        expect(hex(provider.hmac(hash as HashId, key, data))).toBe(
            createHmac(referenceHashName(hash as HashId), key).update(data).digest().toString("hex"),
        );
    });

    it.each(PRF_HASHES)("empty key is valid and matches createHmac, %s", (hash) => {
        const data = provider.randomBytes(11);
        expect(hex(provider.hmac(hash as HashId, new Uint8Array(0), data))).toBe(
            createHmac(referenceHashName(hash as HashId), new Uint8Array(0)).update(data).digest().toString("hex"),
        );
    });

    it.each(PRF_HASHES)("empty data is valid and matches createHmac, %s", (hash) => {
        const key = provider.randomBytes(5);
        expect(hex(provider.hmac(hash as HashId, key, new Uint8Array(0)))).toBe(
            createHmac(referenceHashName(hash as HashId), key).update(new Uint8Array(0)).digest().toString("hex"),
        );
    });
});

describe("published TLS 1.2 PRF vectors", () => {
    // Source: OpenSSL test/recipes/30-test_evp_data/evpkdf_tls12_prf.txt,
    // "Title = TLS12 PRF tests (from NIST test vectors)"
    // (https://github.com/openssl/openssl/blob/master/test/recipes/30-test_evp_data/evpkdf_tls12_prf.txt),
    // first KDF = TLS1-PRF block. The KDF's seed is label + client_random +
    // server_random (the OpenSSL TLS1-PRF control order in the file), which is
    // exactly RFC 5246 §8.1's master-secret seed.
    const ossl = {
        secret: unhex("f8938ecc9edebc5030c0c6a441e213cd24e6f770a50dda07876f8d55da062bcadb386b411fd4fe4313a604fce6c17fbc"),
        clientRandom: unhex("36c129d01a3200894b9179faac589d9835d58775f9b5ea3587cb8fd0364cae8c"),
        serverRandom: unhex("f6c9575ed7ddd73e1f7d16eca115415812a43c2b747daaaae043abfb50053fce"),
        masterSecret: "202c88c00f84a17a20027079604787461176455539e705be730890602c289a5001e34eeb3a043e5d52a65e66125188bf",
        keyExpansionServerRandom: unhex("ae6c806f8ad4d80784549dff28a4b58fd837681a51d928c3e30ee5ff14f39868"),
        keyExpansionClientRandom: unhex("62e1fd91f23f558a605f28478c58cf72637b89784d959df7e946d3f07bd1b616"),
        keyExpansion:
            "d06139889fffac1e3a71865f504aa5d0d2a2e89506c6f2279b670c3e1b74f531016a2530c51a3a0f7e1d6590d0f0566b2f387f8d11fd4f731cdd572d2eae927f6f2f81410b25e6960be68985add6c38445ad9f8c64bf8068bf9a6679485d966f1ad6f68b43495b10a683755ea2b858d70ccac7ec8b053c6bd41ca299d4e51928",
    };

    it("reproduces the published 'master secret' PRF output (SHA-256, 48 bytes)", () => {
        // Seed = "master secret" + client_random + server_random per the file's
        // control order; digest SHA-256; output 48 bytes.
        const seed = new Uint8Array([...ossl.clientRandom, ...ossl.serverRandom]);
        const out = tls12Prf(ossl.secret, "master secret", seed, 48, "SHA-256", provider);
        expect(hex(out)).toBe(ossl.masterSecret);
    });

    it("reproduces the published 'key expansion' PRF output (SHA-256, 128 bytes)", () => {
        // Seed = "key expansion" + server_random + client_random — the file's
        // control order, i.e. RFC 5246 §6.3's reversed random order; secret is
        // the master secret from the previous vector, as in the file.
        const seed = new Uint8Array([...ossl.keyExpansionServerRandom, ...ossl.keyExpansionClientRandom]);
        const masterSecret = unhex(ossl.masterSecret);
        const out = tls12Prf(masterSecret, "key expansion", seed, 128, "SHA-256", provider);
        expect(hex(out)).toBe(ossl.keyExpansion);
    });
});

describe("cross-check against the independent reference implementation", () => {
    it.each(PRF_HASHES)("tls12PHash === referencePHash for many lengths and seeds, %s", (hash) => {
        const hashName = referenceHashName(hash as HashId);
        const secrets = [
            provider.randomBytes(48),
            new Uint8Array(0), // empty secret is valid (RFC 5246 §5 HMAC key)
            Uint8Array.of(0x2c), // single byte: secret shorter than the block size
        ];
        const seeds = [
            provider.randomBytes(64),
            new Uint8Array(0), // empty seed: every block input is just A(i)
            new Uint8Array([0xde, 0xad, 0xbe, 0xef]),
        ];
        for (const secret of secrets) {
            for (const seed of seeds) {
                // 1..70 spans sub-block, exact-block (32) and multi-block-plus-one
                // (65) lengths for SHA-256 and sub-block lengths for SHA-384.
                for (let length = 1; length <= 70; length++) {
                    expect(hex(tls12PHash(secret, seed, length, hash as HashId, provider))).toBe(
                        hex(referencePHash(secret, seed, length, hashName)),
                    );
                }
            }
        }
    });

    it.each(PRF_HASHES)("tls12Prf === referencePrf across labels and seeds, %s", (hash) => {
        const hashName = referenceHashName(hash as HashId);
        const secret = provider.randomBytes(32);
        for (const label of ["master secret", "key expansion", "client finished", "x"]) {
            for (const seed of [provider.randomBytes(65), new Uint8Array(0)]) {
                for (const length of [1, 12, 47, 48, 49, 96, 128]) {
                    expect(hex(tls12Prf(secret, label, seed, length, hash as HashId, provider))).toBe(
                        hex(referencePrf(secret, label, seed, length, hashName)),
                    );
                }
            }
        }
    });

    it("empty label: tls12Prf === tls12PHash === reference (label contributes nothing)", () => {
        const secret = provider.randomBytes(16);
        const seed = provider.randomBytes(24);
        expect(hex(tls12Prf(secret, "", seed, 40, "SHA-256", provider))).toBe(
            hex(tls12PHash(secret, seed, 40, "SHA-256", provider)),
        );
        expect(hex(tls12Prf(secret, "", seed, 40, "SHA-256", provider))).toBe(
            hex(referencePHash(secret, seed, 40, "sha256")),
        );
    });

    it("truncation prefix invariant: PRF(n) is the n-byte prefix of PRF(n + hashLen)", () => {
        // RFC 5246 §5's truncation rule implies every shorter request is a
        // prefix of a longer one from the same inputs.
        const secret = provider.randomBytes(24);
        const seed = provider.randomBytes(8);
        for (const hash of PRF_HASHES) {
            const longer = tls12Prf(secret, "key expansion", seed, 200, hash as HashId, provider);
            for (const length of [1, 31, 32, 33, 48, 64, 65, 199]) {
                expect(hex(tls12Prf(secret, "key expansion", seed, length, hash as HashId, provider))).toBe(
                    hex(longer.subarray(0, length)),
                );
            }
        }
    });
});

describe("property checks", () => {
    it.each(PRF_HASHES)("output length is exact for every requested length 1..200, %s", (hash) => {
        const secret = provider.randomBytes(32);
        const seed = provider.randomBytes(16);
        for (let length = 1; length <= 200; length++) {
            const out = tls12Prf(secret, "key expansion", seed, length, hash as HashId, provider);
            expect(out.length).toBe(length);
        }
    });

    it("is deterministic for fixed inputs", () => {
        const secret = provider.randomBytes(32);
        const seed = provider.randomBytes(16);
        for (const hash of PRF_HASHES) {
            const a = tls12Prf(secret, "master secret", seed, 64, hash as HashId, provider);
            const b = tls12Prf(secret, "master secret", seed, 64, hash as HashId, provider);
            expect(hex(a)).toBe(hex(b));
        }
    });

    it("changing the secret, label or seed changes the output (no fixed points)", () => {
        const secret = provider.randomBytes(32);
        const seed = provider.randomBytes(16);
        const baseline = hex(tls12Prf(secret, "key expansion", seed, 48, "SHA-256", provider));
        // Flip one bit of the secret.
        const secret2 = Uint8Array.from(secret, (byte, index) => (index === 0 ? byte ^ 0x01 : byte));
        expect(hex(tls12Prf(secret2, "key expansion", seed, 48, "SHA-256", provider))).not.toBe(baseline);
        // Different label, same bytes otherwise.
        expect(hex(tls12Prf(secret, "master secret", seed, 48, "SHA-256", provider))).not.toBe(baseline);
        // Flip one bit of the seed.
        const seed2 = Uint8Array.from(seed, (byte, index) => (index === 0 ? byte ^ 0x80 : byte));
        expect(hex(tls12Prf(secret, "key expansion", seed2, 48, "SHA-256", provider))).not.toBe(baseline);
    });

    it("rejects PRF requests beyond the protocol's uint16 bound at 65535/65536", () => {
        // 65535 (2^16-1, the largest TLS vector bound) must succeed.
        const out = tls12Prf(new Uint8Array(4), "key expansion", new Uint8Array(8), 65535, "SHA-256", provider);
        expect(out.length).toBe(65535);
    });
});

describe("typed errors", () => {
    it.each([0, -1, 65536, 1.5])("rejects outputLength %p with Tls12PrfError", (length) => {
        expect(() =>
            tls12Prf(new Uint8Array(4), "key expansion", new Uint8Array(8), length, "SHA-256", provider),
        ).toThrow(Tls12PrfError);
        expect(() =>
            tls12PHash(new Uint8Array(4), new Uint8Array(8), length, "SHA-256", provider),
        ).toThrow(Tls12PrfError);
    });

    it("carries the hash and kind on the error", () => {
        try {
            tls12Prf(new Uint8Array(4), "key expansion", new Uint8Array(8), 0, "SHA-384", provider);
            expect.unreachable("must throw");
        } catch (e) {
            expect(e).toBeInstanceOf(Tls12PrfError);
            const prfError = e as Tls12PrfError;
            expect(prfError.kind).toBe("Tls12PrfError");
            expect(prfError.hash).toBe("SHA-384");
        }
    });

    it("rejects a non-ASCII label with Tls12PrfError (RFC 5246 §5: labels are ASCII)", () => {
        expect(() =>
            tls12Prf(new Uint8Array(4), "café", new Uint8Array(8), 16, "SHA-256", provider),
        ).toThrow(Tls12PrfError);
    });

    it("empty secret and empty seed are valid and hash-independent (not special-cased)", () => {
        // Both hashes accept an empty secret; output equals the reference
        // computed with a plain createHmac secret — proving no internal
        // substitution or padding happened.
        for (const hash of PRF_HASHES) {
            const hashName = referenceHashName(hash as HashId);
            const out = tls12Prf(new Uint8Array(0), "master secret", new Uint8Array(0), 48, hash as HashId, provider);
            expect(hex(out)).toBe(hex(referencePrf(new Uint8Array(0), "master secret", new Uint8Array(0), 48, hashName)));
            expect(out.length).toBe(48);
        }
    });
});
