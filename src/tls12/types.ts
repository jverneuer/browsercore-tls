/**
 * Domain types for the TLS 1.2 pseudorandom function and key derivation
 * (programme subset L1).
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
 * suites, `RSA` for the ECDHE_RSA suites — the key-exchange component of the
 * suite name fixes the certificate key type (RFC 4492 §2.1: with ECDHE_ECDSA
 * "the server's certificate MUST contain an ECDSA-capable public key"; with
 * ECDHE_RSA an RSA-capable one).
 */
export type Tls12CertificateKeyType = "EC" | "RSA";

/**
 * One row of the supported TLS 1.2 cipher-suite table (see suites.ts): the
 * per-suite key-derivation parameters the PRF and key-block derivation need.
 *
 * `aeadAlgorithm` reuses the package-wide {@link AeadAlgorithm} names, which
 * are the names the CryptoProvider AEAD helpers are selected by — one
 * definition, no duplicate vocabulary.
 */
export interface Tls12CipherSuiteInfo {
    /** Canonical IANA suite name (a member of the package's CipherSuite union). */
    readonly name: CipherSuite;
    /**
     * IANA 16-bit suite code (RFC 5289 §5 / RFC 7905 §3).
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
    /** Hash of the suite's PRF (RFC 5246 §5; RFC 5288 §5 for the SHA-384 suites). */
    readonly prfHash: HashId;
    /** AEAD encryption key length in octets (RFC 5288 §3 / RFC 7905 §2). */
    readonly keyLength: number;
    /** Implicit-nonce ("fixed IV") length in octets (RFC 5288 §3 / RFC 7905 §3). */
    readonly fixedIvLength: number;
    /** AEAD algorithm, named exactly as the CryptoProvider expects. */
    readonly aeadAlgorithm: AeadAlgorithm;
    /** Certificate public-key type the suite requires. */
    readonly certificateKeyType: Tls12CertificateKeyType;
}
