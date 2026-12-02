/**
 * Domain types for the TLS 1.2 pseudorandom function and key derivation
 * ().
 *
 * WHY: the TLS 1.2 derivations (RFC 5246 §5, §6.3, §7.4.9, §8.1; RFC 7627 §4)
 * exchange structured inputs — master-secret flavour, key-block fields, suite
 * parameters — that must be typed so invalid states (e.g. a key block as a bare
 * array, or a "legacy" master secret missing the hello randoms) cannot be
 * expressed. These are internal building blocks only: nothing here is exported
 * from the package barrel; the integrating TLS 1.2 handshake commit wires and
 * documents them.
 */

import type { HashId } from "@browsercore/contracts";
import type { AeadAlgorithm, CipherSuite } from "../types.js";

/**
 * The Finished `finished_label` per RFC 5246 §7.4.9: "client finished" for
 * Finished messages sent by the client, "server finished" for the server.
 * A closed union, so a caller cannot pass an arbitrary label.
 */
export type Tls12FinishedLabel = "client finished" | "server finished";

/**
 * Input for the TLS 1.2 master-secret derivation (RFC 5246 §8.1, RFC 7627 §4).
 *
 * A discriminated union rather than a bare optional seed: the two derivations
 * need structurally different inputs, and this makes an EMS derivation without
 * a session hash (or a legacy derivation without the hello randoms)
 * unrepresentable.
 *
 * - `extended`: RFC 7627 §4 — the session hash
 *   (`session_hash = Hash(handshake_messages)`, RFC 7627 §3) is the seed.
 * - `legacy`: RFC 5246 §8.1 — `ClientHello.random + ServerHello.random` is the
 *   seed.
 */
export type Tls12MasterSecretInput =
    | { readonly kind: "extended"; readonly sessionHash: Uint8Array }
    | {
          readonly kind: "legacy";
          readonly clientRandom: Uint8Array;
          readonly serverRandom: Uint8Array;
      };

/**
 * The key block fields of RFC 5246 §6.3, already split into their six
 * partition slots. A typed object — never a bare array — so a consumer cannot
 * mis-slice; unused fields (the MAC keys for every AEAD suite) are empty
 * `Uint8Array`s.
 *
 * The fields are disjoint views into ONE underlying buffer (the single PRF
 * output), not per-field copies: safe to hand directly to AEAD
 * encrypt/decrypt, but zeroizing one field would need an explicit copy, and
 * each field's `.buffer` exposes the whole key block.
 */
export interface Tls12KeyBlock {
    readonly clientWriteMacKey: Uint8Array;
    readonly serverWriteMacKey: Uint8Array;
    readonly clientWriteKey: Uint8Array;
    readonly serverWriteKey: Uint8Array;
    readonly clientWriteIv: Uint8Array;
    readonly serverWriteIv: Uint8Array;
}

/**
 * Certificate public-key type a TLS 1.2 suite requires: `EC` for the ECDHE_ECDSA
 * suites, `RSA` for the ECDHE_RSA and static-RSA suites — the key-exchange
 * component of the suite name fixes the certificate key type (RFC 4492 §2.2:
 * with ECDHE_ECDSA "the server's certificate MUST contain an ECDSA-capable
 * public key"; RFC 4492 §2.4: with ECDHE_RSA an RSA-capable one; for the
 * static-RSA suites RFC 5246 §7.4.2 requires an RSA public key usable for
 * encryption and §7.4.7.1 encrypts the pre-master secret with it).
 */
export type Tls12CertificateKeyType = "EC" | "RSA";

/**
 * The TLS 1.2 key-exchange method of a suite row: `ECDHE` (ephemeral
 * Diffie-Hellman, RFC 4492 §5) or `RSA` (static RSA, RFC 5246 §7.4.7.1).
 *
 * A discriminator of its own, not inferred from the suite name, because the
 * handshake driver branches on it: an ECDHE row requires a ServerKeyExchange
 * (RFC 5246 §7.4.3 leaves it to [TLSECC]; BoringSSL's
 * `ssl_cipher_requires_server_key_exchange` is true exactly for SSL_kECDHE,
 * ssl/ssl_cipher.cc:1341-1345), while an RSA row MUST NOT receive one (RFC
 * 5246 §7.4.3: "It is not legal to send the ServerKeyExchange message for the
 * following key exchange methods: RSA …") and its ClientKeyExchange carries
 * the RSA-encrypted pre-master secret instead of an ephemeral point.
 */
export type Tls12KeyExchange = "ECDHE" | "RSA";

/**
 * AES-CBC cipher of a TLS 1.2 CBC suite row (RFC 5246 §6.2.3.2): the 16- and
 * 32-byte key sizes select AES-128-CBC / AES-256-CBC, named exactly as the
 * CryptoProvider's `aesCbcEncrypt`/`aesCbcDecrypt` select the key size.
 */
export type Tls12CbcCipher = "AES-128-CBC" | "AES-256-CBC";

/**
 * MAC algorithm of a TLS 1.2 CBC suite row: HMAC-SHA1 (RFC 5246 §6.2.3.1,
 * "HMAC-SHA1" in the suite name), 20 bytes. A type of its own rather than a
 * `HashId`: `HashId` selects the HKDF/PRF hash everywhere else, where SHA-1
 * is forbidden (see the CryptoProvider `hmacSha1` doc).
 */
export type Tls12CbcMacAlgorithm = "HMAC-SHA1";

/**
 * One AEAD row of the supported TLS 1.2 cipher-suite table (see suites.ts):
 * the per-suite key-derivation parameters the PRF and key-block derivation
 * need, plus the AEAD algorithm the record-protection layer dispatches to.
 *
 * `aeadAlgorithm` reuses the package-wide {@link AeadAlgorithm} names, which
 * are the names the CryptoProvider AEAD helpers are selected by — one
 * definition, no duplicate vocabulary.
 */
export interface Tls12AeadCipherSuiteInfo {
    /** Discriminator: AEAD record protection (RFC 5246 §6.2.3.3). */
    readonly kind: "AEAD";
    /** Canonical IANA suite name (a member of the package's CipherSuite union). */
    readonly name: CipherSuite;
    /**
     * IANA 16-bit suite code (RFC 5289 §3 / RFC 7905 §2 / RFC 5288 §3).
     *
     * Deliberately a plain `number`, not a branded type: the package has no
     * suite-code brand (types.ts brands only TlsSessionId), and the code is
     * the raw wire value a ServerHello carries — it arrives as 2 opaque bytes
     * from the peer and its IANA number IS its identity, so a brand would add
     * construction ceremony at exactly the one place where the unvalidated
     * wire value is what must be looked up (the lookup then fails closed via
     * Tls12UnsupportedSuiteError). Wire codes are cross-checked against
     * src/iana/cipher-suites.ts in tests/tls12/suites.test.ts.
     */
    readonly code: number;
    /** Hash of the suite's PRF (RFC 5246 §5; RFC 5288 §3 for the SHA-384 suites). */
    readonly prfHash: HashId;
    /** AEAD encryption key length in octets (RFC 5288 §3 / RFC 7905 §2). */
    readonly keyLength: number;
    /** Implicit-nonce ("fixed IV") length in octets (RFC 5288 §3 / RFC 7905 §2). */
    readonly fixedIvLength: number;
    /** AEAD algorithm, named exactly as the CryptoProvider expects. */
    readonly aeadAlgorithm: AeadAlgorithm;
    /** Certificate public-key type the suite requires. */
    readonly certificateKeyType: Tls12CertificateKeyType;
    /** Key-exchange method: ECDHE carries a ServerKeyExchange; RSA does not. */
    readonly keyExchange: Tls12KeyExchange;
}

/**
 * One CBC row of the supported TLS 1.2 cipher-suite table (see suites.ts):
 * MAC-then-encrypt record protection per RFC 5246 §6.2.3.1/§6.2.3.2. The
 * AEAD-only fields (`aeadAlgorithm`, `fixedIvLength`) are absent here — a CBC
 * row carries the block-cipher name, the MAC algorithm and the MAC-key /
 * record-IV lengths instead.
 */
export interface Tls12CbcCipherSuiteInfo {
    /** Discriminator: MAC-then-encrypt CBC record protection (RFC 5246 §6.2.3.2). */
    readonly kind: "CBC";
    /** Canonical IANA suite name (a member of the package's CipherSuite union). */
    readonly name: CipherSuite;
    /** IANA 16-bit suite code (RFC 4492 §6). */
    readonly code: number;
    /** Hash of the suite's PRF (RFC 5246 §5: SHA-256 for every suite that does not say otherwise). */
    readonly prfHash: HashId;
    /** Block cipher, named for the CryptoProvider CBC helpers. */
    readonly cipher: Tls12CbcCipher;
    /** MAC algorithm (RFC 5246 §6.2.3.1). */
    readonly macAlgorithm: Tls12CbcMacAlgorithm;
    /** MAC-key length in octets: 20 for HMAC-SHA1 (RFC 5246 Appendix C, MAC table). */
    readonly macKeyLength: number;
    /** Encryption-key length in octets (16 for AES-128, 32 for AES-256). */
    readonly keyLength: number;
    /** Record IV length in octets: the AES block size, 16 (RFC 5246 §6.2.3.2). */
    readonly ivLength: number;
    /** Certificate public-key type the suite requires. */
    readonly certificateKeyType: Tls12CertificateKeyType;
    /** Key-exchange method: ECDHE carries a ServerKeyExchange; RSA does not. */
    readonly keyExchange: Tls12KeyExchange;
}

/**
 * One row of the supported TLS 1.2 cipher-suite table, AEAD or CBC. The
 * discriminated union keeps the two parameter sets disjoint: a CBC row cannot
 * name an AEAD algorithm, an AEAD row cannot name a MAC key length, and the
 * consumers switch on `kind` exhaustively.
 */
export type Tls12CipherSuiteInfo = Tls12AeadCipherSuiteInfo | Tls12CbcCipherSuiteInfo;
