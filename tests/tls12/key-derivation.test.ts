/**
 * Tests for TLS 1.2 key derivation (src/tls12/key-derivation.ts).
 *
 * Oracle strategy:
 * 1. Published vectors — NIST ACVP sample vector sets, hosted in
 *    usnistgov/ACVP-Server (the official NIST ACVP validation samples,
 *    https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files):
 *    - gen-val/json-files/kdf-components-tls-1.0/internalProjection.json
 *      (SP 800-135 TLS 1.2 KDF component; legacy master secret + key block,
 *      SHA2-256 and SHA2-384 groups, tcId 41/61/101/121),
 *    - gen-val/json-files/TLS-v1.2-KDF-RFC7627/internalProjection.json
 *      (extended master secret: sessionHash -> masterSecret -> keyBlock,
 *      SHA2-256 tgId 1 tcId 1 and SHA2-384 tgId 5 tcId 81).
 *    Per the ACVP KDF_TLS specification, the legacy master secret seeds
 *    PRF with clientHelloRandom + serverHelloRandom and the key block seeds
 *    PRF with serverRandom + clientRandom. No published TLS 1.2 vector set
 *    covers Finished verify_data — that function is checked against the
 *    independent reference PRF only (the brief permits exactly this).
 * 2. tests/tls12/reference-prf.ts — independent RFC 5246 §5 implementation
 *    (node:crypto HMACs, no shared code with src/) for the key-block slicing,
 *    the EMS/legacy definitions and the Finished verify_data.
 *
 * Every expected byte below is hard-coded from the cited source; nothing is
 * recomputed from the implementation under test.
 */

import { describe, expect, it } from "vitest";
import { createTestCryptoProvider } from "../test-helpers.js";
import { deriveTls12KeyBlock, deriveTls12MasterSecret, tls12FinishedVerifyData, TLS12_MASTER_SECRET_LENGTH } from "../../src/tls12/key-derivation.js";
import { lookupTls12CipherSuite, TLS12_SUPPORTED_CIPHER_SUITES } from "../../src/tls12/suites.js";
import { tls12Prf } from "../../src/tls12/prf.js";
import { Tls12KeyDerivationError } from "../../src/errors.js";
import type { Tls12MasterSecretInput } from "../../src/tls12/types.js";
import { hex, referencePrf, unhex } from "./reference-prf.js";
import type { HashId } from "@browsercore/contracts";

const provider = createTestCryptoProvider();

/**
 * The raw RFC 5246 §6.3 PRF expansion: PRF(master, "key expansion",
 * serverRandom + clientRandom) — used to check published key-block bytes
 * before/independent of the suite-table slicing.
 */
function keyExpansionPrf(
    masterSecret: Uint8Array,
    serverRandom: Uint8Array,
    clientRandom: Uint8Array,
    length: number,
    hash: HashId,
): Uint8Array {
    const seed = new Uint8Array(serverRandom.length + clientRandom.length);
    seed.set(serverRandom, 0);
    seed.set(clientRandom, serverRandom.length);
    return tls12Prf(masterSecret, "key expansion", seed, length, hash, provider);
}

/** Deterministic test bytes: an arithmetic pattern, stable across runs. */
function patternBytes(length: number, offsetByte: number): Uint8Array {
    const out = new Uint8Array(length);
    for (let i = 0; i < length; i++) {
        out[i] = (offsetByte + i) & 0xff;
    }
    return out;
}

/**
 * One NIST ACVP legacy (non-EMS) test. Sources, verbatim:
 * gen-val/json-files/kdf-components-tls-1.0/internalProjection.json —
 * SHA2-256 groups tgId 3 (keyBlockLength 512) and tgId 6 (1024);
 * SHA2-384 groups tgId 4 (512) and tgId 7 (1024).
 */
interface AcvpLegacyVector {
    readonly tgId: number;
    readonly tcId: number;
    readonly hash: HashId;
    /** Master-secret seed, client part (ACVP field clientHelloRandom). */
    readonly clientHelloRandom: string;
    /** Master-secret seed, server part (ACVP field serverHelloRandom). */
    readonly serverHelloRandom: string;
    /** Key-block seed, server part (ACVP field serverRandom). */
    readonly serverRandom: string;
    /** Key-block seed, client part (ACVP field clientRandom). */
    readonly clientRandom: string;
    readonly preMasterSecret: string;
    readonly masterSecret: string;
    readonly keyBlock: string;
}

// Field order below mirrors the JSON files: clientHelloRandom, serverHelloRandom,
// clientRandom, serverRandom, preMasterSecret, masterSecret, keyBlock.
const ACVP_LEGACY_VECTORS: readonly AcvpLegacyVector[] = [
    {
        tgId: 3, tcId: 41, hash: "SHA-256",
        clientHelloRandom: "FA7BF0695108C46C49F03A2A82B432058DD387BC6F242D64A6A3E222A373132B",
        serverHelloRandom: "743C51D95D372A23F110C06E6F304FE55B4CB90467C92BD424738732A3455302",
        clientRandom: "824A155008805442428B0CBF196BAC77B3448971FEAE90BE7D5A3041696C2AB1",
        serverRandom: "A92C52B0ED272A9FA5B423E52CE583E59A7F1212DEB0B2F4B519E34CD9B554EE",
        preMasterSecret: "3B4323A135DDB9E3092829942ED17706952BA5B7718E451D1D25460AECCD95728568FCF9BBC730338BF84AB5424B8AEC",
        masterSecret: "472D1863C4EDDCFE26B04559FBF85661CDF2A69745A40FAB7EB4156F5008A43A4CA670E5D36588B41A22863892A9E0C2",
        keyBlock: "3804A9FB08EA7A7B809C783EF1F9921B9FEC09B822763C8A9AED8039814CAF1B00750A8A5D8ADEB6C57DB00C12EBB9EF3017AF1ED1F98B9DCD172E1A01830FBA",
    },
    {
        tgId: 4, tcId: 61, hash: "SHA-384",
        clientHelloRandom: "49506DDAFC2D2FF3151422DE87A246144ABA3F6087E804FED10CBF9D2634F829",
        serverHelloRandom: "90F70F916D321EE4061666EAB1CD27CFE76E9F5710FFF7BC1FAEE61CA58F9545",
        clientRandom: "AC8D40B3FDC1887FDE5E9FA0B22D46C054BD0323E6CB83972D2E14B0CA429EB3",
        serverRandom: "56793153274B634014F044E24BACDE61E0E32F9B67199FF8BA37A35DB85D6E00",
        preMasterSecret: "F5ED8DF7E1728927CE264015FDC9C8DE4B0D509EB88B32D7484F4C8654FE19552920A8508191219B58F8ECB9BF4D4D1E",
        masterSecret: "F69B5BCCE94ECD17F1DB2C792E35C710E602884CF80C31C2BC638F2429C0D27AB9F6DC48C685C525E7219B5677C254A8",
        keyBlock: "D46EB50D142575A6B5BECAABAAF97239B13CAE6DD0745C87BE7781FAFEE9F926E9AD2ED60E82A2BB76E4F5C098BE81B9082F62EB7B3E55B343B6DEEDCFE192C6",
    },
    {
        tgId: 6, tcId: 101, hash: "SHA-256",
        clientHelloRandom: "102986ED8D794EFA6330C92DF3A8C5E085FE68B06AAF10107CBEAF1BC12902B3",
        serverHelloRandom: "898E3135CDC7C5D2EA19B421C8E9449C35B1532DC358D7B74DF3856E3BDD0AF0",
        clientRandom: "861726BDA869F3F03BEF609DA8F0449CA6366C70553B5AD15B17C28AA67A9EE7",
        serverRandom: "AA9E6E5996B53EAF87ECE640F130218F6579C378C6F78D2DD9AB0BD98EDBCF48",
        preMasterSecret: "46A7C98ECACA9B9E62BDDDD4685375FD0F46973E915097DAB751B72817B0B84004328169A5D4271C3DF9010189C86134",
        masterSecret: "11BCB278B1AB26DF57A282335F8AE734DAC8B942160C14A7C76047F9B2D2F2657F37D2AA62B0C837615EFF5C0D53F2E0",
        keyBlock: "0CD0D45590972A2FDD224BC7DB3D0D413645DC8409E4F2DC3CC8D6E63996B29F9112C9A48BD6EAA860DAE88B08094FC9E9EB069C0960942AAE4C7DEC273FF35DC3AA1933DBA7B66D325DD678CA38089D7004A6D31092B2F8F4BF845298D43725E214963F21611DEA317525B655B9F320A5301D42A9623EB91896A85C63ABECA2",
    },
    {
        tgId: 7, tcId: 121, hash: "SHA-384",
        clientHelloRandom: "E41DB26C37E336AF36861523EBD64A331A1BB74F35E5BBCC43FAA429B5EBAC03",
        serverHelloRandom: "1AD6C2C0F305B426EEDFD8492091D8A91A98ED86BA9216DF39F90533E8EC57D0",
        clientRandom: "1C7806FF7FC2FD78F79BFD20948EC99DC2AFCB830C0B9D502EE632CBF765009D",
        serverRandom: "492E6770CE7F6E65A0F94234F65542045A6AD2CCABCF62F1764EA087861D7740",
        preMasterSecret: "02C31F6AC4F3C4D1E8226C765E59DADD23BA1F95EF5A9304887660FCB51ED2A2FC747CC5B46DED3AB1A7A9C9EA4343A3",
        masterSecret: "509847C6246A1E75D571B8711B006A0D3961A559910EF6C96A800C5DB1E18D9F337C1DE0795DCF3A1575E8C5C9B12320",
        keyBlock: "C08CB21A29809D6D357FFBE4A864F7B3AAD15E8D6553314E5F64953E54504CBB1971B66432C900D44FB33A5214E86B5B3CFABE9E8A390F3569FA2C2F9338FB13D7EF1706F29D56D93D9CDD0A9F26E1CA05CC3E6CE98CF0FB571E4DF90193E9703125EF49ABAD6B4247976879B9635EB861B3C3D7A8930164E524546AC2DDCCE0",
    },
];

/**
 * NIST ACVP extended-master-secret vectors, verbatim from
 * gen-val/json-files/TLS-v1.2-KDF-RFC7627/internalProjection.json:
 * SHA2-256 group tgId 1 (keyBlockLength 512 bits) tcId 1 and SHA2-384 group
 * tgId 5 (keyBlockLength 1024 bits) tcId 81.
 */
const ACVP_EMS_VECTORS = [
    {
        tgId: 1, tcId: 1, hash: "SHA-256",
        preMasterSecret: "75BF0F2B5C2058813C4BF66EAE416C57CC05B7F7D631BC2400FE4372B2271C8D94947B0E380387D3B4DAC40F269DEB9D",
        sessionHash: "15D4A2221A31EBD09626E539A1E136811BBD039353019DEC59948B3C1865BCD8",
        clientRandom: "4A36795A5147CE96F33B1D2EF5DB049B7EA8F8F5D0C2E7D8CB8FEC513AFEBBFD",
        serverRandom: "5E703DA483A30B7FE0E7DEC61E7FB242D8A1552352C915A794CA8204D855EBC9",
        masterSecret: "4EC38663D2CEFE30EDA0F30957649953A5437D37CDBC409408DA44F30BD8D9F280E07EE55233AFA69E1C90D8A24239E3",
        keyBlock: "B75C260AB116592109AA4D11593AD9FFE9845D6B3CB2441FD5D932C649CD89DACA41B39E487C6B2BA0BA9DE993FE56B9ACFF6E9BFBFE16D9FD076204D6FBA2E4",
    },
    {
        tgId: 5, tcId: 81, hash: "SHA-384",
        preMasterSecret: "6F06FDC0897B5239950CCABD05879FE18494F4B8C070EC5DFBCF86B35D67F00C8ED640F172C9ADFAC930896EB009CE09",
        sessionHash: "C97C8A76AF0603A80A8308D7932900E55F3B450A6024D1E441D1D0B95290441905106F1981530EFF83F7D7008B1D2496",
        clientRandom: "5ACA21CAB5AA85C0102E7D45199BF4D2B97896B22EA6DB53C6B6B46C7B6F7541",
        serverRandom: "31FC000AE7BA5F46C48363EE82DC4C8B11575462FB40634931F2BFD5951F5A55",
        masterSecret: "BEEE798A6EFA76673D918BD05CF9134A90E3720451D2312BED15393892C11D96131F02A796400FC01056511D60568F19",
        keyBlock: "CC6D7DFD600CBAE5E4633899987965B2D84B30A647A8396A54BD0AB216E1661285C35636899C48D27751E50629778672D80591A27BF5B58BA38BAD58854245117940D3448CC634CD45013E84276776C87B7FBA11198C79823C4286BBA9DD3770EEB020336FF2C93B623A7C7553C4E55B76E5EFDD4D284049C4A52770E7F19390",
    },
] as const;

describe("published master-secret vectors (NIST ACVP, legacy RFC 5246 §8.1)", () => {
    for (const v of ACVP_LEGACY_VECTORS) {
        it(`tgId ${v.tgId} tcId ${v.tcId} (${v.hash}) derives the published master secret`, () => {
            const input: Tls12MasterSecretInput = {
                kind: "legacy",
                clientRandom: unhex(v.clientHelloRandom),
                serverRandom: unhex(v.serverHelloRandom),
            };
            const master = deriveTls12MasterSecret(unhex(v.preMasterSecret), input, v.hash, provider);
            expect(master.length).toBe(TLS12_MASTER_SECRET_LENGTH);
            expect(hex(master)).toBe(v.masterSecret.toLowerCase());
        });
    }
});

describe("published key-block vectors (NIST ACVP kdf-components-tls-1.0)", () => {
    for (const v of ACVP_LEGACY_VECTORS) {
        it(`tgId ${v.tgId} tcId ${v.tcId} (${v.hash}) expands the published key block`, () => {
            // The PRF expansion behind §6.3, seeded serverRandom + clientRandom
            // (the ACVP file's keyBlock uses the vector's own masterSecret).
            const keyBlock = keyExpansionPrf(unhex(v.masterSecret), unhex(v.serverRandom), unhex(v.clientRandom), v.keyBlock.length / 2, v.hash);
            expect(hex(keyBlock)).toBe(v.keyBlock.toLowerCase());
        });
    }
});

describe("published extended-master-secret vectors (NIST ACVP TLS-v1.2-KDF-RFC7627)", () => {
    for (const v of ACVP_EMS_VECTORS) {
        it(`tgId ${v.tgId} tcId ${v.tcId} (${v.hash}) derives the published EMS master secret and key block`, () => {
            const input: Tls12MasterSecretInput = { kind: "extended", sessionHash: unhex(v.sessionHash) };
            const master = deriveTls12MasterSecret(unhex(v.preMasterSecret), input, v.hash, provider);
            expect(master.length).toBe(TLS12_MASTER_SECRET_LENGTH);
            expect(hex(master)).toBe(v.masterSecret.toLowerCase());

            // Follow the vector set through to the key block of the derived master.
            const keyBlock = keyExpansionPrf(master, unhex(v.serverRandom), unhex(v.clientRandom), v.keyBlock.length / 2, v.hash);
            expect(hex(keyBlock)).toBe(v.keyBlock.toLowerCase());
        });
    }
});

describe("EMS versus legacy master secret", () => {
    it.each(["SHA-256", "SHA-384"] as const)("both flavours equal their RFC definitions byte-for-byte, %s", (hash) => {
        const preMasterSecret = patternBytes(48, 0x30);
        const clientRandom = patternBytes(32, 0x80);
        const serverRandom = patternBytes(32, 0xa0);
        // RFC 7627 §3: session_hash = Hash(handshake_messages) — a 32/48-byte
        // stand-in here; its provenance is the caller's concern (tested below).
        const sessionHash = patternBytes(hash === "SHA-256" ? 32 : 48, 0x11);
        const hashName = hash === "SHA-256" ? "sha256" : "sha384";

        const ems = deriveTls12MasterSecret(preMasterSecret, { kind: "extended", sessionHash }, hash, provider);
        expect(hex(ems)).toBe(hex(referencePrf(preMasterSecret, "extended master secret", sessionHash, 48, hashName)));

        const legacy = deriveTls12MasterSecret(preMasterSecret, { kind: "legacy", clientRandom, serverRandom }, hash, provider);
        const legacySeed = new Uint8Array([...clientRandom, ...serverRandom]);
        expect(hex(legacy)).toBe(hex(referencePrf(preMasterSecret, "master secret", legacySeed, 48, hashName)));
    });

    it("EMS and legacy derivations of the same handshake differ", () => {
        const preMasterSecret = patternBytes(48, 0x40);
        const clientRandom = patternBytes(32, 0x00);
        const serverRandom = patternBytes(32, 0x20);
        const legacy = deriveTls12MasterSecret(preMasterSecret, { kind: "legacy", clientRandom, serverRandom }, "SHA-256", provider);
        // RFC 7627 §3: sessionHash = Hash(handshake_messages); model it as the
        // hash of the same hello randoms the legacy seed uses, so both
        // derivations see related input yet must produce different secrets.
        const sessionHash = provider.sha256(new Uint8Array([...clientRandom, ...serverRandom]));
        const ems = deriveTls12MasterSecret(preMasterSecret, { kind: "extended", sessionHash }, "SHA-256", provider);
        expect(sessionHash.length).toBe(32);
        expect(hex(ems)).not.toBe(hex(legacy));
    });

    it("SHA-384 EMS master secret is exactly 48 bytes (RFC 7627 §4 '[0..47]')", () => {
        const preMasterSecret = patternBytes(48, 0x50);
        const sessionHash = patternBytes(48, 0x70);
        const ems = deriveTls12MasterSecret(preMasterSecret, { kind: "extended", sessionHash }, "SHA-384", provider);
        expect(ems.length).toBe(48);
        // ...and it is the 48-byte prefix of the full P_hash output, not a
        // re-hash: prefix property against the reference at 64 bytes.
        expect(hex(ems)).toBe(
            hex(referencePrf(preMasterSecret, "extended master secret", sessionHash, 64, "sha384").subarray(0, 48)),
        );
    });
});

describe("key block slicing (RFC 5246 §6.3)", () => {
    it.each(TLS12_SUPPORTED_CIPHER_SUITES)("splits a single PRF output at table-derived offsets: $name", (suite) => {
        // Fixed, deterministic inputs (no randomness so failures reproduce).
        const masterSecret = patternBytes(48, 0x60);
        const serverRandom = patternBytes(32, 0x01);
        const clientRandom = patternBytes(32, 0x02);

        const keyBlock = deriveTls12KeyBlock(masterSecret, serverRandom, clientRandom, suite, provider);

        // Expected total and offsets computed HERE from the table fields —
        // RFC 5246 §6.3 order: two MAC slots, then client key, server key,
        // client IV, server IV. AEAD rows have a zero MAC-key length; CBC rows
        // carry 20 bytes (HMAC-SHA1) and a 16-byte record IV.
        const macKeyLength = suite.kind === "AEAD" ? 0 : suite.macKeyLength;
        const ivLength = suite.kind === "AEAD" ? suite.fixedIvLength : suite.ivLength;
        const total = 2 * macKeyLength + 2 * suite.keyLength + 2 * ivLength;
        const serverMacStart = macKeyLength;
        const clientKeyStart = serverMacStart + macKeyLength;
        const serverKeyStart = clientKeyStart + suite.keyLength;
        const clientIvStart = serverKeyStart + suite.keyLength;
        const serverIvStart = clientIvStart + ivLength;

        // Reference PRF over the full block — the slices must match exactly.
        const seed = new Uint8Array([...serverRandom, ...clientRandom]);
        const full = referencePrf(masterSecret, "key expansion", seed, total, suite.prfHash === "SHA-256" ? "sha256" : "sha384");

        expect(keyBlock.clientWriteMacKey.length).toBe(macKeyLength);
        expect(keyBlock.serverWriteMacKey.length).toBe(macKeyLength);
        expect(hex(keyBlock.clientWriteMacKey)).toBe(hex(full.subarray(0, macKeyLength)));
        expect(hex(keyBlock.serverWriteMacKey)).toBe(hex(full.subarray(serverMacStart, clientKeyStart)));
        expect(hex(keyBlock.clientWriteKey)).toBe(hex(full.subarray(clientKeyStart, serverKeyStart)));
        expect(hex(keyBlock.serverWriteKey)).toBe(hex(full.subarray(serverKeyStart, clientIvStart)));
        expect(hex(keyBlock.clientWriteIv)).toBe(hex(full.subarray(clientIvStart, serverIvStart)));
        expect(hex(keyBlock.serverWriteIv)).toBe(hex(full.subarray(serverIvStart, total)));
        expect(keyBlock.clientWriteKey.length).toBe(suite.keyLength);
        expect(keyBlock.serverWriteKey.length).toBe(suite.keyLength);
        expect(keyBlock.clientWriteIv.length).toBe(ivLength);
        expect(keyBlock.serverWriteIv.length).toBe(ivLength);
    });

    it("CBC rows: 20-byte MAC keys at the exact RFC 5246 §6.3 offsets", () => {
        // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA (0xC013): the key block is
        // client_MAC(20) || server_MAC(20) || client_key(16) || server_key(16)
        // || client_IV(16) || server_IV(16) = 104 bytes. The MAC keys must be
        // the FIRST two slots, not appended after the keys.
        const masterSecret = patternBytes(48, 0x60);
        const serverRandom = patternBytes(32, 0x01);
        const clientRandom = patternBytes(32, 0x02);
        const suite = lookupTls12CipherSuite(0xc013);
        const keyBlock = deriveTls12KeyBlock(masterSecret, serverRandom, clientRandom, suite, provider);
        const seed = new Uint8Array([...serverRandom, ...clientRandom]);
        const full = referencePrf(masterSecret, "key expansion", seed, 104, "sha256");
        expect(hex(keyBlock.clientWriteMacKey)).toBe(hex(full.subarray(0, 20)));
        expect(hex(keyBlock.serverWriteMacKey)).toBe(hex(full.subarray(20, 40)));
        expect(hex(keyBlock.clientWriteKey)).toBe(hex(full.subarray(40, 56)));
        expect(hex(keyBlock.serverWriteKey)).toBe(hex(full.subarray(56, 72)));
        expect(hex(keyBlock.clientWriteIv)).toBe(hex(full.subarray(72, 88)));
        expect(hex(keyBlock.serverWriteIv)).toBe(hex(full.subarray(88, 104)));
    });

    it("server write key follows client write key (order pinned by distinct bytes)", () => {
        // With distinct field values the ordering is observable: derive from a
        // block whose halves differ and assert client/server assignment —
        // this is the property mutation (3) targets.
        const masterSecret = patternBytes(48, 0x60);
        const serverRandom = patternBytes(32, 0x01);
        const clientRandom = patternBytes(32, 0x02);
        const suite = lookupTls12CipherSuite(0xc02f);
        if (suite.kind !== "AEAD") {
            throw new Error("0xc02f is not an AEAD table row");
        }
        const keyBlock = deriveTls12KeyBlock(masterSecret, serverRandom, clientRandom, suite, provider);
        const seed = new Uint8Array([...serverRandom, ...clientRandom]);
        const full = referencePrf(masterSecret, "key expansion", seed, 2 * suite.keyLength + 2 * suite.fixedIvLength, "sha256");
        expect(hex(keyBlock.clientWriteKey)).toBe(hex(full.subarray(0, suite.keyLength)));
        expect(hex(keyBlock.serverWriteKey)).toBe(hex(full.subarray(suite.keyLength, 2 * suite.keyLength)));
    });
});

describe("Finished verify_data (RFC 5246 §7.4.9)", () => {
    it.each(["SHA-256", "SHA-384"] as const)("client and server verify_data equal the reference PRF truncated to 12 bytes, %s", (hash) => {
        const masterSecret = patternBytes(48, 0x90);
        const handshakeHash = patternBytes(hash === "SHA-256" ? 32 : 48, 0x0f);
        const hashName = hash === "SHA-256" ? "sha256" : "sha384";

        const client = tls12FinishedVerifyData(masterSecret, "client finished", handshakeHash, hash, provider);
        const server = tls12FinishedVerifyData(masterSecret, "server finished", handshakeHash, hash, provider);

        // The literal 12, NOT the implementation constant: RFC 5246 §7.4.9
        // fixes verify_data_length at 12 independently of
        // TLS12_VERIFY_DATA_LENGTH, so mutating the constant cannot make this
        // assertion pass vacuously.
        expect(client.length).toBe(12);
        expect(server.length).toBe(12);
        expect(hex(client)).toBe(hex(referencePrf(masterSecret, "client finished", handshakeHash, 12, hashName)));
        expect(hex(server)).toBe(hex(referencePrf(masterSecret, "server finished", handshakeHash, 12, hashName)));
        // The 12-byte output must be the truncation of the full expansion.
        expect(hex(client)).toBe(hex(referencePrf(masterSecret, "client finished", handshakeHash, 48, hashName).subarray(0, 12)));
    });

    it("client and server labels produce different verify_data", () => {
        const masterSecret = patternBytes(48, 0x90);
        const handshakeHash = patternBytes(32, 0x0f);
        const client = tls12FinishedVerifyData(masterSecret, "client finished", handshakeHash, "SHA-256", provider);
        const server = tls12FinishedVerifyData(masterSecret, "server finished", handshakeHash, "SHA-256", provider);
        expect(hex(client)).not.toBe(hex(server));
    });
});

describe("typed errors", () => {
    const preMasterSecret = patternBytes(48, 0x30);
    const masterSecret = patternBytes(48, 0x60);
    const clientRandom = patternBytes(32, 0x02);
    const serverRandom = patternBytes(32, 0x01);

    it("rejects an EMS session hash whose length does not match the PRF hash", () => {
        for (const wrongLength of [31, 33, 48]) {
            expect(() =>
                deriveTls12MasterSecret(preMasterSecret, { kind: "extended", sessionHash: patternBytes(wrongLength, 0x11) }, "SHA-256", provider),
            ).toThrow(Tls12KeyDerivationError);
        }
    });

    it("rejects a master secret that is not 48 bytes for key-block derivation", () => {
        const suite = lookupTls12CipherSuite(0xc02b);
        for (const wrongLength of [0, 47, 49, 64]) {
            expect(() =>
                deriveTls12KeyBlock(patternBytes(wrongLength, 0x60), serverRandom, clientRandom, suite, provider),
            ).toThrow(Tls12KeyDerivationError);
        }
    });

    it("rejects a wrong-length handshake hash for Finished verify_data", () => {
        for (const wrongLength of [0, 31, 48]) {
            expect(() =>
                tls12FinishedVerifyData(masterSecret, "client finished", patternBytes(wrongLength, 0x0f), "SHA-256", provider),
            ).toThrow(Tls12KeyDerivationError);
        }
    });

    it("rejects a non-48-byte master secret for Finished verify_data", () => {
        expect(() =>
            tls12FinishedVerifyData(patternBytes(32, 0x60), "server finished", patternBytes(32, 0x0f), "SHA-256", provider),
        ).toThrow(Tls12KeyDerivationError);
    });

    it("hits the assertNever default for an unrecognised master-secret input kind", () => {
        // Same pattern as tests/keySchedule-coverage.test.ts: a future union
        // member drives the default branch.
        const bogus = { kind: "TLS_FUTURE_FLAVOUR" } as unknown as Tls12MasterSecretInput;
        expect(() => deriveTls12MasterSecret(preMasterSecret, bogus, "SHA-256", provider)).toThrow();
    });

    it("carries kind and hash on derivation errors", () => {
        try {
            deriveTls12MasterSecret(preMasterSecret, { kind: "extended", sessionHash: patternBytes(31, 0x11) }, "SHA-384", provider);
            expect.unreachable("must throw");
        } catch (e) {
            expect(e).toBeInstanceOf(Tls12KeyDerivationError);
            const err = e as Tls12KeyDerivationError;
            expect(err.kind).toBe("Tls12KeyDerivationError");
            expect(err.hash).toBe("SHA-384");
        }
    });
});
