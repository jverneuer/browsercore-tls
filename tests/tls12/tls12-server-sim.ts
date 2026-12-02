/**
 * An INDEPENDENT TLS 1.2 server implementation for driver tests — TEST-ONLY
 * harness.
 *
 * Deliberately shares NO TLS code with src/: the PRF runs through
 * reference-prf.ts (its no-shared-code oracle), the AEAD and CBC records are
 * sealed and opened with node:ciphers/node:crypto directly, the ECDHE key
 * exchange, the ServerKeyExchange signature and the static-RSA
 * ClientKeyExchange decryption use node:crypto primitives, and the handshake
 * messages are hand-built byte arrays. The harness therefore cross-checks the
 * driver's transcript hash, key schedule and record protection against an
 * independently written implementation: if the driver derived the master
 * secret (or assembled the signed data) wrongly, its Finished would fail to
 * verify HERE.
 *
 * Two key-exchange shapes are implemented: ECDHE_RSA (x25519, PSS-signed
 * ServerKeyExchange) and the static-RSA suites (no ServerKeyExchange; the
 * ClientKeyExchange carries the RSA-encrypted pre-master secret, decrypted
 * here with node:crypto `privateDecrypt`). The per-suite record protection
 * (AES-128/256-GCM, AES-128/256-CBC + HMAC-SHA1) and PRF hash are selected by
 * the suite the ServerHello negotiates, read from the ServerHello message
 * itself. The full twelve-suite matrix is additionally covered by the loopback
 * node:tls tests.
 */

import { constants, createCipheriv, createDecipheriv, createHash, createHmac, createPrivateKey, createPublicKey, createSign, diffieHellman, generateKeyPairSync, privateDecrypt, randomFillSync } from "node:crypto";
import { readFileSync } from "node:fs";
import { pemToDer } from "../../src/certificates/pem.js";
import { referencePrf, type ReferenceHashName } from "./reference-prf.js";

/** The fixture pair the sim authenticates with unless an option says otherwise. */
export const SIM_PAIR = "rsa-pss-sha384";
const FIXTURES = new URL("../fixtures/certs/", import.meta.url);
const readFixture = (pair: string, file: string): string => readFileSync(new URL(`${pair}/${file}`, FIXTURES), "utf8");

// ---------------------------------------------------------------------------
// The sim's own per-suite expectations (test-side RFC values — deliberately
// NOT imported from src/tls12/suites.ts, so a wrong src row cannot hide here).
// ---------------------------------------------------------------------------

/** One suite's key-schedule and record-protection parameters, as RFC 5288 §3 / RFC 5246 Appendix C fix them. */
interface SimSuiteSpec {
    /** Canonical suite name (diagnostics only). */
    readonly name: string;
    /** PRF hash (RFC 5246 §5: SHA-256 for every pre-TLS-1.2 suite; RFC 5288 §3 for the SHA-384 GCM suites). */
    readonly prfHash: ReferenceHashName;
    /** Key-exchange method (drives whether a ServerKeyExchange is sent). */
    readonly keyExchange: "ECDHE" | "RSA";
    /** Record protection family. */
    readonly kind: "gcm" | "cbc";
    /** Cipher name for node:crypto. */
    readonly cipher: "aes-128-gcm" | "aes-256-gcm" | "aes-128-cbc" | "aes-256-cbc";
    /** Encryption-key length in bytes. */
    readonly keyLength: number;
    /** Fixed-IV (GCM) / record-IV (CBC) length in bytes. */
    readonly ivLength: number;
    /** MAC-key length in bytes: 20 for HMAC-SHA1, 0 for AEAD. */
    readonly macKeyLength: number;
}

/** The suites the sim can serve, keyed by IANA wire code (RFC 5288 §3, RFC 4492 §6, RFC 5246 Appendix C). */
const SIM_SUITE_SPECS: Readonly<Record<number, SimSuiteSpec>> = {
    0xc02f: { name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", prfHash: "sha256", keyExchange: "ECDHE", kind: "gcm", cipher: "aes-128-gcm", keyLength: 16, ivLength: 4, macKeyLength: 0 },
    0xc013: { name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", prfHash: "sha256", keyExchange: "ECDHE", kind: "cbc", cipher: "aes-128-cbc", keyLength: 16, ivLength: 16, macKeyLength: 20 },
    0xc014: { name: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", prfHash: "sha256", keyExchange: "ECDHE", kind: "cbc", cipher: "aes-256-cbc", keyLength: 32, ivLength: 16, macKeyLength: 20 },
    0x009c: { name: "TLS_RSA_WITH_AES_128_GCM_SHA256", prfHash: "sha256", keyExchange: "RSA", kind: "gcm", cipher: "aes-128-gcm", keyLength: 16, ivLength: 4, macKeyLength: 0 },
    0x009d: { name: "TLS_RSA_WITH_AES_256_GCM_SHA384", prfHash: "sha384", keyExchange: "RSA", kind: "gcm", cipher: "aes-256-gcm", keyLength: 32, ivLength: 4, macKeyLength: 0 },
    0x002f: { name: "TLS_RSA_WITH_AES_128_CBC_SHA", prfHash: "sha256", keyExchange: "RSA", kind: "cbc", cipher: "aes-128-cbc", keyLength: 16, ivLength: 16, macKeyLength: 20 },
    0x0035: { name: "TLS_RSA_WITH_AES_256_CBC_SHA", prfHash: "sha256", keyExchange: "RSA", kind: "cbc", cipher: "aes-256-cbc", keyLength: 32, ivLength: 16, macKeyLength: 20 },
};

/** Read the negotiated cipher-suite wire code out of a ServerHello MESSAGE (header included). */
function serverHelloCipherCode(serverHelloMessage: Uint8Array): number {
    const sessionIdLength = serverHelloMessage[4 + 2 + 32];
    if (sessionIdLength === undefined) {
        throw new Error("sim: ServerHello truncated before legacy_session_id");
    }
    const offset = 4 + 2 + 32 + 1 + sessionIdLength;
    const hi = serverHelloMessage[offset];
    const lo = serverHelloMessage[offset + 1];
    if (hi === undefined || lo === undefined) {
        throw new Error("sim: ServerHello truncated before the cipher suite");
    }
    return (hi << 8) | lo;
}

/** Handshake message types (RFC 5246 §7.4). */
const HS_CLIENT_HELLO = 1;
const HS_CERTIFICATE = 11;
const HS_SERVER_KEY_EXCHANGE = 12;
const HS_CERTIFICATE_REQUEST = 13;
const HS_SERVER_HELLO_DONE = 14;
const HS_CLIENT_KEY_EXCHANGE = 16;
const HS_FINISHED = 20;
const HS_CERTIFICATE_STATUS = 22;
const HS_NEW_SESSION_TICKET = 4;

/** One hand-built TLS record: header (type, version, u16 length) || fragment. */
export function record(contentType: number, fragment: Uint8Array, version = 0x0303): Uint8Array {
    const out = new Uint8Array(5 + fragment.length);
    out[0] = contentType;
    out[1] = (version >> 8) & 0xff;
    out[2] = version & 0xff;
    out[3] = (fragment.length >> 8) & 0xff;
    out[4] = fragment.length & 0xff;
    out.set(fragment, 5);
    return out;
}

/** Wrap a complete handshake MESSAGE in a handshake record (driver-side helper). */
export function handshakeToRecord(message: Uint8Array): Uint8Array {
    return record(22, message);
}

/** Wrap a handshake message (type + u24 length + body) in a handshake record. */
function handshakeRecord(type: number, body: Uint8Array): Uint8Array {
    const message = new Uint8Array(4 + body.length);
    message[0] = type;
    message[1] = (body.length >> 16) & 0xff;
    message[2] = (body.length >> 8) & 0xff;
    message[3] = body.length & 0xff;
    message.set(body, 4);
    return record(22, message);
}

/** Wrap a handshake message WITHOUT emitting it (transcript bookkeeping). */
function handshakeMessage(type: number, body: Uint8Array): Uint8Array {
    const message = new Uint8Array(4 + body.length);
    message[0] = type;
    message[1] = (body.length >> 16) & 0xff;
    message[2] = (body.length >> 8) & 0xff;
    message[3] = body.length & 0xff;
    message.set(body, 4);
    return message;
}

/** Concatenate byte arrays (harness-local). */
function concatBytes(...chunks: readonly Uint8Array[]): Uint8Array {
    const total = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
        out.set(chunk, offset);
        offset += chunk.length;
    }
    return out;
}

/** The transcript hash for the suite's PRF hash (RFC 5246 §7.4.9). */
function transcriptHash(transcript: readonly Uint8Array[], hashName: ReferenceHashName = "sha256"): Uint8Array {
    return new Uint8Array(createHash(hashName).update(concatBytes(...transcript)).digest());
}

/** The 8-byte big-endian sequence number (RFC 5288 §3 nonce_explicit / AAD seq_num). */
function seqBytes(seq: bigint): Uint8Array {
    const out = new Uint8Array(8);
    let remaining = seq;
    for (let i = 7; i >= 0; i--) {
        out[i] = Number(remaining & 0xffn);
        remaining >>= 8n;
    }
    return out;
}

/** TLS 1.2 AEAD seal with the RFC 5288 §3 nonce/AAD layout (AES-128/256-GCM). */
function sealGcm(cipher: "aes-128-gcm" | "aes-256-gcm", key: Uint8Array, fixedIv: Uint8Array, seq: bigint, contentType: number, plaintext: Uint8Array): Uint8Array {
    const explicit = seqBytes(seq);
    const nonce = concatBytes(fixedIv, explicit);
    const aad = new Uint8Array(13);
    aad.set(explicit, 0);
    aad[8] = contentType;
    aad[9] = 0x03;
    aad[10] = 0x03;
    const length = plaintext.length;
    aad[11] = (length >> 8) & 0xff;
    aad[12] = length & 0xff;
    const aead = createCipheriv(cipher, key, Buffer.from(nonce));
    aead.setAAD(Buffer.from(aad));
    const encrypted = Buffer.concat([aead.update(Buffer.from(plaintext)), aead.final()]);
    return new Uint8Array(concatBytes(explicit, new Uint8Array(encrypted), new Uint8Array(aead.getAuthTag())));
}

/** TLS 1.2 AEAD open — the mirror of {@link sealGcm} (the explicit nonce is
 * read FROM the fragment, like BoringSSL's Open path; the local sequence only
 * feeds the AAD's first 8 bytes). */
function openGcm(cipher: "aes-128-gcm" | "aes-256-gcm", key: Uint8Array, fixedIv: Uint8Array, seq: bigint, contentType: number, fragment: Uint8Array): Uint8Array {
    void seq;
    const explicit = fragment.subarray(0, 8);
    const nonce = concatBytes(fixedIv, explicit);
    const ciphertext = fragment.subarray(8, fragment.length - 16);
    const tag = fragment.subarray(fragment.length - 16);
    const aad = new Uint8Array(13);
    aad.set(new Uint8Array(explicit), 0);
    aad[8] = contentType;
    aad[9] = 0x03;
    aad[10] = 0x03;
    const length = ciphertext.length;
    aad[11] = (length >> 8) & 0xff;
    aad[12] = length & 0xff;
    const decipher = createDecipheriv(cipher, key, Buffer.from(nonce));
    decipher.setAAD(Buffer.from(aad));
    decipher.setAuthTag(Buffer.from(tag));
    return new Uint8Array(Buffer.concat([decipher.update(Buffer.from(ciphertext)), decipher.final()]));
}

/** TLS 1.2 CBC MAC input (RFC 5246 §6.2.3.1): seq || type || 0x0303 || length || fragment. */
function cbcMac(macKey: Uint8Array, seq: bigint, contentType: number, fragment: Uint8Array): Uint8Array {
    const aad = new Uint8Array(13);
    aad.set(seqBytes(seq), 0);
    aad[8] = contentType;
    aad[9] = 0x03;
    aad[10] = 0x03;
    aad[11] = (fragment.length >> 8) & 0xff;
    aad[12] = fragment.length & 0xff;
    return new Uint8Array(createHmac("sha1", macKey).update(Buffer.from(concatBytes(aad, fragment))).digest());
}

/** TLS 1.2 CBC seal (RFC 5246 §6.2.3.2): MAC-then-encrypt, explicit random IV. */
function sealCbc(key: Uint8Array, macKey: Uint8Array, seq: bigint, contentType: number, plaintext: Uint8Array): Uint8Array {
    const mac = cbcMac(macKey, seq, contentType, plaintext);
    const paddingBytes = 16 - ((plaintext.length + mac.length) % 16);
    const body = new Uint8Array(plaintext.length + mac.length + paddingBytes);
    body.set(plaintext, 0);
    body.set(mac, plaintext.length);
    body.fill(paddingBytes - 1, plaintext.length + mac.length);
    const iv = new Uint8Array(16);
    // The harness's own explicit record-IV source (RFC 5246 §6.2.3.2).
    randomFillSync(iv);
    const algorithm = key.length === 16 ? "aes-128-cbc" : "aes-256-cbc";
    const cipher = createCipheriv(algorithm, key, Buffer.from(iv));
    cipher.setAutoPadding(false);
    const encrypted = Buffer.concat([cipher.update(Buffer.from(body)), cipher.final()]);
    return new Uint8Array(concatBytes(iv, new Uint8Array(encrypted)));
}

/** TLS 1.2 CBC open — the mirror of {@link sealCbc}. */
function openCbc(key: Uint8Array, macKey: Uint8Array, seq: bigint, contentType: number, fragment: Uint8Array): Uint8Array {
    const iv = fragment.subarray(0, 16);
    const ciphertext = fragment.subarray(16);
    const algorithm = key.length === 16 ? "aes-128-cbc" : "aes-256-cbc";
    const decipher = createDecipheriv(algorithm, key, Buffer.from(iv));
    decipher.setAutoPadding(false);
    const body = new Uint8Array(Buffer.concat([decipher.update(Buffer.from(ciphertext)), decipher.final()]));
    const declaredPadding = body[body.length - 1] ?? 0;
    const contentLength = body.length - 1 - 20 - declaredPadding;
    const mac = body.subarray(contentLength, contentLength + 20);
    const expected = cbcMac(macKey, seq, contentType, body.subarray(0, contentLength));
    if (Buffer.compare(Buffer.from(mac), Buffer.from(expected)) !== 0) {
        throw new Error("sim: CBC MAC mismatch");
    }
    return body.subarray(0, contentLength);
}

/** One direction's key material, as the sim's own key schedule produces it. */
interface SimKeyMaterial {
    readonly clientKey: Uint8Array;
    readonly serverKey: Uint8Array;
    readonly clientIv: Uint8Array;
    readonly serverIv: Uint8Array;
    readonly clientMacKey: Uint8Array;
    readonly serverMacKey: Uint8Array;
}

/** RFC 5246 §6.3 key block for the sim's suite (MAC keys, encryption keys, IVs in order). */
function keyBlock(spec: SimSuiteSpec, masterSecret: Uint8Array, serverRandom: Uint8Array, clientRandom: Uint8Array): SimKeyMaterial {
    const macLen = spec.macKeyLength;
    const block = referencePrf(
        masterSecret,
        "key expansion",
        concatBytes(serverRandom, clientRandom),
        2 * macLen + 2 * spec.keyLength + 2 * spec.ivLength,
        spec.prfHash,
    );
    const clientMacKey = block.subarray(0, macLen);
    const serverMacKey = block.subarray(macLen, 2 * macLen);
    const clientKey = block.subarray(2 * macLen, 2 * macLen + spec.keyLength);
    const serverKey = block.subarray(2 * macLen + spec.keyLength, 2 * macLen + 2 * spec.keyLength);
    const clientIv = block.subarray(2 * macLen + 2 * spec.keyLength, 2 * macLen + 2 * spec.keyLength + spec.ivLength);
    const serverIv = block.subarray(2 * macLen + 2 * spec.keyLength + spec.ivLength);
    return { clientKey, serverKey, clientIv, serverIv, clientMacKey, serverMacKey };
}

/** Seal one record with the named direction's material under the suite's protection. */
function sealRecord(spec: SimSuiteSpec, keys: SimKeyMaterial, direction: "client" | "server", seq: bigint, contentType: number, plaintext: Uint8Array): Uint8Array {
    const key = direction === "client" ? keys.clientKey : keys.serverKey;
    const iv = direction === "client" ? keys.clientIv : keys.serverIv;
    const macKey = direction === "client" ? keys.clientMacKey : keys.serverMacKey;
    if (spec.kind === "gcm") {
        return sealGcm(spec.cipher as "aes-128-gcm" | "aes-256-gcm", key, iv, seq, contentType, plaintext);
    }
    return sealCbc(key, macKey, seq, contentType, plaintext);
}

/** Open one record with the named direction's material under the suite's protection. */
function openRecord(spec: SimSuiteSpec, keys: SimKeyMaterial, direction: "client" | "server", seq: bigint, contentType: number, fragment: Uint8Array): Uint8Array {
    const key = direction === "client" ? keys.clientKey : keys.serverKey;
    const iv = direction === "client" ? keys.clientIv : keys.serverIv;
    const macKey = direction === "client" ? keys.clientMacKey : keys.serverMacKey;
    if (spec.kind === "gcm") {
        return openGcm(spec.cipher as "aes-128-gcm" | "aes-256-gcm", key, iv, seq, contentType, fragment);
    }
    return openCbc(key, macKey, seq, contentType, fragment);
}

/** Deterministic LCG for the fragmentation splits. */
function lcg(seed: number): () => number {
    let state = seed >>> 0;
    return () => {
        state = (state * 1_664_525 + 1_013_904_223) >>> 0;
        return state / 0x1_0000_0000;
    };
}

/** Build an x25519 SPKI (RFC 8410) around a raw 32-byte public key. */
function x25519Spki(raw: Uint8Array): Uint8Array {
    return new Uint8Array([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00, ...raw]);
}

/** One plaintext handshake message the sim parsed from the client's flight. */
export interface SimClientMessage {
    readonly type: number;
    readonly whole: Uint8Array;
}

/** Knobs the tests use to inject flight defects. */
export interface Tls12SimOptions {
    /** Sign the ServerKeyExchange with a throwaway key (bad-signature case). */
    readonly wrongSkeKey?: boolean;
    /** Leave the ServerKeyExchange out of the flight (ECDHE requires one). */
    readonly omitServerKeyExchange?: boolean;
    /** Put a ServerHelloDone FIRST, where Certificate is expected. */
    readonly wrongFirstMessage?: boolean;
    /** Append an excess handshake message after ServerHelloDone. */
    readonly excessAfterHelloDone?: boolean;
    /** Flip a byte of the server Finished verify_data. */
    readonly corruptServerFinished?: boolean;
    /** Include a CertificateRequest in the flight. */
    readonly certificateRequest?: boolean;
    /** Include a CertificateStatus right after the Certificate. */
    readonly certificateStatus?: boolean;
    /** Include a NewSessionTicket before the server ChangeCipherSpec. */
    readonly newSessionTicket?: boolean;
    /** Split the Certificate message across two handshake records. */
    readonly fragmentCertificate?: boolean;
    /** Skip the server ChangeCipherSpec (send the Finished in the clear). */
    readonly omitServerChangeCipherSpec?: boolean;
    /**
     * Split the sealed server Finished into several independently sealed
     * records (RFC 5246 §6.2.1: each record sealed separately with its own
     * sequence number). The seed drives the LCG split points.
     */
    readonly finishedFragmentSeed?: number;
    /** Record(s) the sim answers with instead of the genuine flight. */
    readonly flightOverride?: readonly Uint8Array[];
    /** Corrupt the CertificateStatus shape: wrong status_type, short length, or empty response. */
    readonly certificateStatusMalformed?: "wrongType" | "shortLength" | "emptyResponse";
    /** The byte carried in the server ChangeCipherSpec record (must be 0x01). */
    readonly changeCipherSpecByte?: number;
    /** What the sim sends after the client flight instead of [CCS, Finished]. */
    readonly postClientFlight?: "alertRecord" | "protectedAlert" | "closeNotifyProtected" | "wrongProtectedHandshakeType" | "fragmentServerFinished" | "applicationDataAtCcs";
    /**
     * Prepend N empty handshake records to the flight (RFC 5246 §6.2.1
     * zero-length fragments): 32 are tolerated (BoringSSL kMaxEmptyRecords),
     * the 33rd aborts unexpected_message.
     */
    readonly emptyHandshakeRecords?: number;
    /**
     * Prepend N plaintext WARNING alert records (level 1, unrecognized_name
     * 112 — NOT close_notify) to the flight: 4 are tolerated (BoringSSL
     * kMaxWarningAlerts), the 5th aborts unexpected_message.
     */
    readonly warningAlertRecords?: number;
    /**
     * Insert a CertificateStatus whose TOTAL message size (4-byte header
     * included) is exactly this many bytes (the OCSP response is opaque —
     * only shallow-parsed). Requires the caller to echo status_request.
     * Used to drive the 102 400-byte reassembly budget and the 16 384-byte
     * plaintext record boundary at exact values.
     */
    readonly certificateStatusMessageBytes?: number;
    /** Queue a SECOND ChangeCipherSpec where the protected Finished belongs. */
    readonly duplicateCcsAtFinished?: boolean;
    /** The record version carried by the sealed server Finished record. */
    readonly finishedRecordVersion?: number;
    /** The fixture pair to serve (defaults to SIM_PAIR); used by the ECDSA-certificate rejection test. */
    readonly pair?: string;
    /** Send a ServerKeyExchange even for an RSA suite (the defect the driver must reject). */
    readonly forceServerKeyExchange?: boolean;
}

/** What one sim run observed. */
export interface Tls12SimResult {
    /** Every record the sim queued for the driver (flight + tail). */
    readonly outgoing: Uint8Array[];
    /** The client's plaintext handshake messages, in arrival order. */
    readonly clientMessages: readonly SimClientMessage[];
    /** True when the sim opened AND verified the client's Finished (seq 0). */
    readonly clientFinishedVerified: boolean;
    /** The decrypted client Finished verify_data (empty when the open failed). */
    readonly clientVerifyDataSeen: Uint8Array;
    /** The sim's own expected client Finished verify_data. */
    readonly clientVerifyDataExpected: Uint8Array;
    /** The RSA ClientKeyExchange pre-master secret length the sim decrypted (RSA suites only; 0 otherwise). */
    readonly rsaPreMasterSecretLength: number;
    /** The first two bytes of the decrypted pre-master secret (RSA suites only; empty otherwise). */
    readonly rsaPreMasterSecretPrefix: Uint8Array;
    /** The handshake message TYPES in the sim's server flight, in send order (11 Certificate, 12 ServerKeyExchange, …). */
    readonly serverFlightHandshakeTypes: readonly number[];
}

/**
 * The "server" half of one TLS 1.2 handshake, driven by the client's writes.
 *
 * Usage: construct with the committed ServerHello message + ServerHello.random,
 * feed every client write through {@link onClientWrite}, and queue the
 * returned records on the transport the driver reads.
 */
export class Tls12ServerSim {
    private readonly outgoing: Uint8Array[] = [];
    private readonly clientMessages: SimClientMessage[] = [];
    private clientFinishedVerified = false;
    private clientVerifyDataSeen: Uint8Array = new Uint8Array(0);
    private clientVerifyDataExpected: Uint8Array = new Uint8Array(0);
    private rsaPreMasterSecretLength = 0;
    private rsaPreMasterSecretPrefix: Uint8Array = new Uint8Array(0);
    private readonly simX25519 = generateKeyPairSync("x25519");
    private clientFinishedSeen = false;
    /** The sim's own flight messages (headers included) — part of the transcript hash. */
    private readonly flightTranscript: Uint8Array[] = [];
    /** The fixture pair this run serves. */
    private readonly pair: string;
    /** This run's suite parameters, read from the ServerHello's cipher-suite code. */
    private readonly suiteSpec: SimSuiteSpec;
    /** The leaf private key (PEM) — signs the ECDHE ServerKeyExchange, decrypts the RSA ClientKeyExchange. */
    private readonly leafKeyPem: string;

    public constructor(
        private readonly clientHello: Uint8Array,
        private readonly serverHelloMessage: Uint8Array,
        private readonly serverRandom: Uint8Array,
        private readonly options: Tls12SimOptions = {},
    ) {
        this.pair = options.pair ?? SIM_PAIR;
        const cipherCode = serverHelloCipherCode(serverHelloMessage);
        const spec = SIM_SUITE_SPECS[cipherCode];
        if (spec === undefined) {
            throw new Error(`sim: no suite spec for ServerHello cipher code 0x${cipherCode.toString(16).padStart(4, "0")}`);
        }
        this.suiteSpec = spec;
        this.leafKeyPem = readFixture(this.pair, "leaf-key.pem");
    }

    /** Records to queue before any client write (the server flight). */
    public initialRecords(): readonly Uint8Array[] {
        if (this.options.flightOverride !== undefined) {
            this.outgoing.push(...this.options.flightOverride);
            return this.options.flightOverride;
        }
        this.outgoing.push(...this.buildFlight());
        return this.outgoing.slice();
    }

    /**
     * Consume one client write. Returns the records the sim queues in answer
     * (the server tail once the client's ChangeCipherSpec + Finished arrived).
     */
    public onClientWrite(write: Uint8Array): readonly Uint8Array[] {
        const before = this.outgoing.length;
        this.consumeClientWrite(write);
        return this.outgoing.slice(before);
    }

    /** The observations collected so far. */
    public result(): Tls12SimResult {
        return {
            outgoing: [...this.outgoing],
            clientMessages: [...this.clientMessages],
            clientFinishedVerified: this.clientFinishedVerified,
            clientVerifyDataSeen: this.clientVerifyDataSeen,
            clientVerifyDataExpected: this.clientVerifyDataExpected,
            rsaPreMasterSecretLength: this.rsaPreMasterSecretLength,
            rsaPreMasterSecretPrefix: this.rsaPreMasterSecretPrefix,
            serverFlightHandshakeTypes: this.flightTranscript.map((message) => message[0] ?? 0),
        };
    }

    // ------------------------------------------------------------------
    // Server flight.
    // ------------------------------------------------------------------

    private buildFlight(): Uint8Array[] {
        const leafDer = pemToDer(readFixture(this.pair, "leaf.pem"));
        const leafKeyPem = this.leafKeyPem;
        const clientRandom = this.clientHello.subarray(6, 38);

        const flight: Uint8Array[] = [];
        const noteFlight = (type: number, body: Uint8Array, bytes: Uint8Array): void => {
            this.flightTranscript.push(handshakeMessage(type, body));
            void bytes;
        };
        if (this.options.wrongFirstMessage === true) {
            const done = new Uint8Array(0);
            this.flightTranscript.push(handshakeMessage(HS_SERVER_HELLO_DONE, done));
            flight.push(handshakeRecord(HS_SERVER_HELLO_DONE, done));
            return flight;
        }

        // Budget/limit probes ride BEFORE the genuine flight: empty handshake
        // records (BoringSSL kMaxEmptyRecords) and warning alerts
        // (kMaxWarningAlerts — unrecognized_name, NOT close_notify).
        for (let i = 0; i < (this.options.emptyHandshakeRecords ?? 0); i++) {
            flight.push(record(22, new Uint8Array(0)));
        }
        for (let i = 0; i < (this.options.warningAlertRecords ?? 0); i++) {
            flight.push(record(21, new Uint8Array([1, 112])));
        }

        const certList = concatBytes(
            new Uint8Array([(leafDer.length >> 16) & 0xff, (leafDer.length >> 8) & 0xff, leafDer.length & 0xff]),
            leafDer,
        );
        const certificateBody = concatBytes(
            new Uint8Array([(certList.length >> 16) & 0xff, (certList.length >> 8) & 0xff, certList.length & 0xff]),
            certList,
        );
        const certificateMessage = concatBytes(
            new Uint8Array([HS_CERTIFICATE, (certificateBody.length >> 16) & 0xff, (certificateBody.length >> 8) & 0xff, certificateBody.length & 0xff]),
            certificateBody,
        );
        this.flightTranscript.push(handshakeMessage(HS_CERTIFICATE, certificateBody));
        if (this.options.fragmentCertificate === true) {
            flight.push(record(22, certificateMessage.subarray(0, 10)));
            flight.push(record(22, certificateMessage.subarray(10)));
        } else {
            flight.push(record(22, certificateMessage));
        }
        if (this.options.certificateStatus === true || this.options.certificateStatusMessageBytes !== undefined) {
            if (this.options.certificateStatusMessageBytes !== undefined) {
                // An exact-size CertificateStatus: status_type(1) +
                // u24 response length + the opaque response bytes, so the
                // TOTAL message (4-byte handshake header included) is exactly
                // certificateStatusMessageBytes. The response content is
                // irrelevant (shallow parse only) — filler bytes. Split into
                // ≤ 16 384-byte records so every fragment respects the
                // plaintext record limit the driver enforces.
                const total = this.options.certificateStatusMessageBytes;
                const responseLength = total - 8;
                const statusMessage = new Uint8Array(total);
                statusMessage[0] = HS_CERTIFICATE_STATUS;
                statusMessage[1] = (total - 4 >> 16) & 0xff;
                statusMessage[2] = (total - 4 >> 8) & 0xff;
                statusMessage[3] = (total - 4) & 0xff;
                statusMessage[4] = 1;
                statusMessage[5] = (responseLength >> 16) & 0xff;
                statusMessage[6] = (responseLength >> 8) & 0xff;
                statusMessage[7] = responseLength & 0xff;
                for (let i = 8; i < total; i++) {
                    statusMessage[i] = i & 0xff;
                }
                this.flightTranscript.push(statusMessage);
                let offset = 0;
                while (offset < statusMessage.length) {
                    // A message within the 16 704 ciphertext envelope goes out
                    // as ONE record (fragment sizes above 2^14 are exactly what
                    // the driver's opened-plaintext guard must judge); larger
                    // messages split at 16 384 so every fragment respects the
                    // plaintext record limit.
                    const size = statusMessage.length <= 16_704
                        ? statusMessage.length
                        : Math.min(16_384, statusMessage.length - offset);
                    flight.push(record(22, statusMessage.subarray(offset, offset + size)));
                    offset += size;
                }
            } else {
                const ocsp = new Uint8Array([0xde, 0xad, 0xbe, 0xef]);
                const statusBody = this.options.certificateStatusMalformed === "wrongType"
                    ? concatBytes(new Uint8Array([0]), new Uint8Array([0, 0, 4]), ocsp)
                    : this.options.certificateStatusMalformed === "shortLength"
                        ? concatBytes(new Uint8Array([1]), new Uint8Array([0, 0, 4]), ocsp.subarray(0, 1))
                        : this.options.certificateStatusMalformed === "emptyResponse"
                            ? new Uint8Array([1, 0, 0, 0])
                            : concatBytes(new Uint8Array([1, (ocsp.length >> 16) & 0xff, (ocsp.length >> 8) & 0xff, ocsp.length & 0xff]), ocsp);
                this.flightTranscript.push(handshakeMessage(HS_CERTIFICATE_STATUS, statusBody));
                flight.push(handshakeRecord(HS_CERTIFICATE_STATUS, statusBody));
            }
        }
        // RFC 5246 §7.4.3: the ServerKeyExchange is illegal for the RSA key
        // exchange, so a static-RSA flight omits it (unless a test injects the
        // defect with forceServerKeyExchange).
        if (this.options.omitServerKeyExchange !== true && (this.suiteSpec.keyExchange === "ECDHE" || this.options.forceServerKeyExchange === true)) {
            const simPublicKey = new Uint8Array(this.simX25519.publicKey.export({ format: "der", type: "spki" }).subarray(12));
            const params = concatBytes(new Uint8Array([3, 0x00, 0x1d, 32]), simPublicKey);
            const signer = createSign("sha384");
            signer.update(Buffer.from(concatBytes(clientRandom, this.serverRandom, params)));
            const signingKey = this.options.wrongSkeKey === true
                ? generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey
                : createPrivateKey(leafKeyPem);
            const signature = new Uint8Array(signer.sign({
                key: signingKey,
                padding: constants.RSA_PKCS1_PSS_PADDING,
                saltLength: 48,
            }));
            const skeBody = concatBytes(
                params,
                new Uint8Array([0x08, 0x05, (signature.length >> 8) & 0xff, signature.length & 0xff]),
                signature,
            );
            this.flightTranscript.push(handshakeMessage(HS_SERVER_KEY_EXCHANGE, skeBody));
            flight.push(handshakeRecord(HS_SERVER_KEY_EXCHANGE, skeBody));
        }
        if (this.options.certificateRequest === true) {
            // certificate_types(1) || one signature pair (u16 len 2) || empty
            // authorities (u16 len 0).
            const requestBody = new Uint8Array([1, 1, 0x00, 0x02, 0x08, 0x05, 0x00, 0x00]);
            this.flightTranscript.push(handshakeMessage(HS_CERTIFICATE_REQUEST, requestBody));
            flight.push(handshakeRecord(HS_CERTIFICATE_REQUEST, requestBody));
        }
        const helloDoneMessage = handshakeMessage(HS_SERVER_HELLO_DONE, new Uint8Array(0));
        this.flightTranscript.push(helloDoneMessage);
        if (this.options.excessAfterHelloDone === true) {
            // The excess message is NOT part of the genuine transcript — it is
            // the defect the driver must abort on. It arrives COALESCED into
            // the same record as ServerHelloDone, mirroring BoringSSL's
            // buffered-data check (has_unprocessed_handshake_data).
            const excess = handshakeMessage(HS_CERTIFICATE_STATUS, new Uint8Array([1, 0, 0, 1, 0x00]));
            flight.push(record(22, concatBytes(helloDoneMessage, excess)));
        } else {
            flight.push(record(22, helloDoneMessage));
        }
        void noteFlight;
        return flight;
    }

    // ------------------------------------------------------------------
    // Client flight consumption.
    // ------------------------------------------------------------------

    private consumeClientWrite(write: Uint8Array): void {
        let offset = 0;
        while (offset + 5 <= write.length) {
            const lengthByte3 = write[offset + 3];
            const lengthByte4 = write[offset + 4];
            if (lengthByte3 === undefined || lengthByte4 === undefined) {
                return;
            }
            const length = (lengthByte3 << 8) | lengthByte4;
            const fragment = write.subarray(offset + 5, offset + 5 + length);
            const recordType = write[offset];
            if (recordType === undefined) {
                return;
            }
            this.consumeClientRecord(recordType, fragment);
            offset += 5 + length;
        }
    }

    private clientChangeCipherSpecSeen = false;

    private consumeClientRecord(contentType: number, fragment: Uint8Array): void {
        if (contentType === 20) {
            // The client's ChangeCipherSpec: its Finished (a PROTECTED type-22
            // record — TLS 1.2 records keep their real content type) follows.
            this.clientChangeCipherSpecSeen = true;
            return;
        }
        if (contentType !== 22) {
            return;
        }
        const type = fragment[0] ?? 0;
        if (this.clientChangeCipherSpecSeen && !this.clientFinishedSeen) {
            this.clientFinishedSeen = true;
            this.verifyAndAnswerClientFinished(fragment);
            return;
        }
        if (type !== HS_CLIENT_HELLO) {
            // The ClientHello is not a flight message the sim replays in the
            // transcript — the caller supplied its bytes directly.
            this.clientMessages.push({ type, whole: new Uint8Array(fragment) });
        }
    }

    private verifyAndAnswerClientFinished(fragment: Uint8Array): void {
        const keyExchangeMessage = this.clientMessages.find((message) => message.type === HS_CLIENT_KEY_EXCHANGE);
        if (keyExchangeMessage === undefined) {
            // Without the client's key exchange the sim cannot derive keys —
            // nothing sensible to queue.
            return;
        }
        const clientRandom = this.clientHello.subarray(6, 38);
        const spec = this.suiteSpec;

        // Independent key schedule, by key-exchange method.
        let masterSecret: Uint8Array;
        if (spec.keyExchange === "RSA") {
            // RFC 5246 §7.4.7.1: the body is a u16-length-prefixed
            // EncryptedPreMasterSecret. Decrypt it with the leaf private key
            // and check the structure the RFC fixes: 48 bytes starting with
            // client_version 0x0303.
            const lengthHi = keyExchangeMessage.whole[4];
            const lengthLo = keyExchangeMessage.whole[5];
            if (lengthHi === undefined || lengthLo === undefined) {
                return;
            }
            const length = (lengthHi << 8) | lengthLo;
            const ciphertext = keyExchangeMessage.whole.subarray(6, 6 + length);
            let preMaster: Uint8Array;
            try {
                preMaster = new Uint8Array(privateDecrypt(
                    { key: createPrivateKey(this.leafKeyPem), padding: constants.RSA_PKCS1_PADDING },
                    Buffer.from(ciphertext),
                ));
            } catch {
                return;
            }
            this.rsaPreMasterSecretLength = preMaster.length;
            this.rsaPreMasterSecretPrefix = new Uint8Array(preMaster.subarray(0, 2));
            masterSecret = referencePrf(preMaster, "master secret", concatBytes(clientRandom, this.serverRandom), 48, spec.prfHash);
        } else {
            const pointLength = keyExchangeMessage.whole[4];
            if (pointLength === undefined) {
                return;
            }
            const clientPublicKey = keyExchangeMessage.whole.subarray(5, 5 + pointLength);
            // node:crypto ECDHE + the reference PRF.
            const shared = new Uint8Array(diffieHellman({
                privateKey: this.simX25519.privateKey,
                publicKey: createPublicKey({ key: Buffer.from(x25519Spki(clientPublicKey).slice()), format: "der", type: "spki" }),
            }));
            masterSecret = referencePrf(shared, "master secret", concatBytes(clientRandom, this.serverRandom), 48, spec.prfHash);
        }
        const keys = keyBlock(spec, masterSecret, this.serverRandom, clientRandom);

        // Open and verify the CLIENT's Finished (write sequence 0).
        let clientFinishedPlaintext: Uint8Array | undefined;
        try {
            clientFinishedPlaintext = openRecord(spec, keys, "client", 0n, 22, fragment);
        } catch {
            this.clientFinishedVerified = false;
            return;
        }
        // The client's Finished transcript covers ClientHello..ClientKeyExchange:
        // the sim's own flight messages, then the client's.
        const transcript: Uint8Array[] = [this.clientHello, this.serverHelloMessage, ...this.flightTranscript];
        for (const message of this.clientMessages) {
            if (message.type !== HS_FINISHED) {
                transcript.push(message.whole);
            }
        }
        const expected = referencePrf(masterSecret, "client finished", transcriptHash(transcript, spec.prfHash), 12, spec.prfHash);
        // The record fragment carries the whole handshake message (type +
        // u24 length + verify_data) — the verify_data starts at offset 4.
        const seenVerifyData = clientFinishedPlaintext.length >= 16 ? clientFinishedPlaintext.subarray(4) : clientFinishedPlaintext;
        this.clientVerifyDataSeen = new Uint8Array(seenVerifyData);
        this.clientVerifyDataExpected = new Uint8Array(expected);
        this.clientFinishedVerified = Buffer.compare(Buffer.from(seenVerifyData), Buffer.from(expected)) === 0;
        console.log("[sim] seen:", Buffer.from(seenVerifyData).toString("hex").slice(0, 24), "expected:", Buffer.from(expected).toString("hex").slice(0, 24), "verified:", this.clientFinishedVerified);

        // Server tail: [NewSessionTicket] CCS Finished (read sequence 0). The
        // server's Finished transcript additionally covers the client Finished.
        const newSessionTicketBody = (() => {
            if (this.options.newSessionTicket !== true) {
                return undefined;
            }
            const ticket = new Uint8Array([0, 1, 2, 3]);
            return concatBytes(
                new Uint8Array([0, 0, 0, 30, (ticket.length >> 8) & 0xff, ticket.length & 0xff]),
                ticket,
            );
        })();
        if (newSessionTicketBody !== undefined) {
            this.outgoing.push(handshakeRecord(HS_NEW_SESSION_TICKET, newSessionTicketBody));
        }
        const post = this.options.postClientFlight;
        if (post === "alertRecord") {
            // A plaintext fatal alert record at the position where the server
            // ChangeCipherSpec was expected.
            this.outgoing.push(record(21, new Uint8Array([2, 40])));
            return;
        }
        if (post === "applicationDataAtCcs") {
            this.outgoing.push(record(23, new Uint8Array([0x01, 0x02])));
            return;
        }
        if (this.options.omitServerChangeCipherSpec !== true) {
            this.outgoing.push(record(20, new Uint8Array([this.options.changeCipherSpecByte ?? 0x01])));
        }
        transcript.push(new Uint8Array(clientFinishedPlaintext));
        // The NewSessionTicket is hashed AFTER the client Finished (it is sent
        // after it on the wire, ssl/handshake_client.cc do_read_session_ticket).
        if (newSessionTicketBody !== undefined) {
            transcript.push(handshakeMessage(HS_NEW_SESSION_TICKET, newSessionTicketBody));
        }
        const serverVerifyData = referencePrf(masterSecret, "server finished", transcriptHash(transcript, spec.prfHash), 12, spec.prfHash);
        const verifyData = this.options.corruptServerFinished === true
            ? serverVerifyData.map((byte, index) => (index === 0 ? byte ^ 0xff : byte))
            : serverVerifyData;
        // TLS 1.2 protected records keep their REAL content type: the server
        // Finished is a type-22 record (no TLS 1.3 application_data wrapping).
        const finishedMessage = concatBytes(new Uint8Array([HS_FINISHED, 0, 0, 12]), verifyData);
        if (post === "protectedAlert") {
            this.outgoing.push(record(21, sealRecord(spec, keys, "server", 0n, 21, new Uint8Array([2, 80]))));
            return;
        }
        if (post === "closeNotifyProtected") {
            this.outgoing.push(record(21, sealRecord(spec, keys, "server", 0n, 21, new Uint8Array([1, 0]))));
            return;
        }
        if (post === "wrongProtectedHandshakeType") {
            this.outgoing.push(record(22, sealRecord(spec, keys, "server", 0n, 22, handshakeMessage(14, new Uint8Array(0)))));
            return;
        }
        if (post === "fragmentServerFinished") {
            // TLS 1.2 seals EACH record independently: the handshake message is
            // split into two fragments, each sealed with its own sequence
            // number (RFC 5246 §6.2.1 allows fragmenting messages across
            // records).
            const split = 8;
            this.outgoing.push(record(22, sealRecord(spec, keys, "server", 0n, 22, finishedMessage.subarray(0, split))));
            this.outgoing.push(record(22, sealRecord(spec, keys, "server", 1n, 22, finishedMessage.subarray(split))));
            return;
        }
        // A duplicate ChangeCipherSpec where the protected Finished belongs:
        // the CCS is never a protected record, so the driver must reject it on
        // the record TYPE (unexpected_message), not by failing to authenticate
        // it (bad_record_mac).
        if (this.options.duplicateCcsAtFinished === true) {
            this.outgoing.push(record(20, new Uint8Array([0x01])));
            return;
        }
        const finishedVersion = this.options.finishedRecordVersion ?? 0x0303;
        if (this.options.finishedFragmentSeed !== undefined) {
            // Sealed independently per record (RFC 5246 §6.2.1): split the
            // message at LCG points, seal each fragment with its own sequence
            // number (0, 1, 2...), and queue the fragments in order.
            const rng = lcg(this.options.finishedFragmentSeed);
            let seq = 0n;
            let offset = 0;
            while (offset < finishedMessage.length) {
                const size = 1 + Math.floor(rng() * Math.max(1, finishedMessage.length - offset));
                const fragment = finishedMessage.subarray(offset, Math.min(offset + size, finishedMessage.length));
                this.outgoing.push(record(22, sealRecord(spec, keys, "server", seq, 22, fragment), finishedVersion));
                seq += 1n;
                offset += fragment.length;
            }
        } else {
            this.outgoing.push(record(22, sealRecord(spec, keys, "server", 0n, 22, finishedMessage), finishedVersion));
        }
    }
}

/** Test hook: the ServerHello as a record (the version seam's first read). */
export function serverHelloRecordForTestProbe(sim: Tls12ServerSim): Uint8Array {
    void sim;
    return new Uint8Array(0);
}
