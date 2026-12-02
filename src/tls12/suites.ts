/**
 * Supported TLS 1.2 cipher-suite table () — THE single
 * source of truth for the twelve TLS 1.2 suites this client accepts.
 *
 * WHY: the TLS 1.2 handshake needs per-suite key-derivation parameters (PRF
 * hash, key and IV lengths, record-protection algorithm, certificate key
 * type, key-exchange method), and the record-protection layer needs the same
 * suite vocabulary — previously the two building blocks each kept their own
 * copy of the suite list and could drift. This table is now the ONLY list:
 * every consumer (key-block derivation, record protection, the suite unions
 * and the guards) derives its view from this one definition.
 *
 * The table holds the six TLS 1.2 ECDHE AEAD suites Chrome offers, the two
 * ECDHE_RSA AES-CBC fallback suites (0xC013/0xC014) that real Chrome also
 * advertises and that servers such as Windows Server 2012 R2 / IIS 8.5 select,
 * and the four static-RSA suites (0x009C/0x009D AES-GCM, 0x002F/0x0035
 * AES-CBC) that Chrome 158 completes a handshake against on a server pinned
 * to each one (tls #54). Anything else — the other CBC suites (0xC027/0xC028
 * and the ECDSA/3DES ones) and the TLS 1.3 codes — is out of scope and must be
 * REJECTED, not accepted silently, so the lookup throws a typed error.
 *
 * Suite codes cross-check against src/iana/cipher-suites.ts (the package's
 * IANA registry) in tests/tls12/suites.test.ts so the two tables cannot drift.
 */

import { Tls12UnsupportedSuiteError } from "../errors.js";
import type { Tls12CipherSuiteInfo } from "./types.js";

/**
 * The twelve TLS 1.2 suites this client accepts, keyed by IANA code: the six
 * ECDHE AEAD suites, the two ECDHE_RSA AES-CBC fallback suites, and the four
 * static-RSA suites.
 *
 * AEAD rows (RFC 5289 §5 / RFC 7905 §3 / RFC 5288 §3): the four ECDHE
 * AES-GCM suites (0xC02B, 0xC02F, 0xC02C, 0xC030), the two
 * ChaCha20-Poly1305 suites (0xCCA9, 0xCCA8) and the two static-RSA AES-GCM
 * suites (0x009C, 0x009D).
 * - AES-GCM suites: PRF hash SHA-256 for the _SHA256 suites and SHA-384 for
 *   the _SHA384 suites with 16/32-byte keys per the suite names; fixed IV 4
 *   octets ("salt length (SecurityParameters.fixed_iv_length) is 4 octets",
 *   RFC 5288 §3, the AES-GCM parameter document RFC 5289 references).
 * - ChaCha20-Poly1305 suites: PRF hash SHA-256, 32-byte key, fixed IV 12
 *   bytes ("SecurityParameters.fixed_iv_length is twelve bytes", RFC 7905 §3;
 *   AEAD_CHACHA20_POLY1305 takes a 256-bit key, RFC 7905 §2).
 *
 * CBC rows — HMAC-SHA1 ("all of the RFC 4492 suites use HMAC-SHA1 as their
 * MAC algorithm", RFC 5289 §1; 20-byte key and 20-byte MAC, the `SHA` row of
 * RFC 5246 Appendix C's MAC table), 16/32-byte encryption key, 16-byte record
 * IV (the AES block size, RFC 5246 §6.2.3.2), PRF SHA-256 (RFC 5246 §5: the
 * SHA-256 PRF serves suites defined in documents published before it under
 * TLS 1.2). The two ECDHE_RSA rows are RFC 4492 §6
 * (TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA = {0xC0, 0x13},
 * TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA = {0xC0, 0x14}); the two static-RSA rows
 * are RFC 5246 Appendix C (TLS_RSA_WITH_AES_128_CBC_SHA = {0x00, 0x2F},
 * TLS_RSA_WITH_AES_256_CBC_SHA = {0x00, 0x35}).
 *
 * `keyExchange` is the discriminator the handshake driver branches on: an
 * ECDHE row reads and verifies a ServerKeyExchange; an RSA row reads none
 * (RFC 5246 §7.4.3: "It is not legal to send the ServerKeyExchange message
 * for the following key exchange methods: RSA …"; BoringSSL
 * `ssl_cipher_requires_server_key_exchange` is true exactly for SSL_kECDHE,
 * ssl/ssl_cipher.cc:1341-1345) and its ClientKeyExchange carries the
 * RSA-encrypted pre-master secret (RFC 5246 §7.4.7.1).
 *
 * Certificate key type follows the suite name: ECDHE_ECDSA_* requires an EC
 * certificate ("the server's certificate MUST contain an ECDSA-capable public
 * key", RFC 4492 §2.2), ECDHE_RSA_* an RSA certificate ("MUST contain an RSA
 * public key authorized for signing", RFC 4492 §2.4), and the static-RSA
 * suites an RSA certificate ("the certificate MUST allow the key to be used
 * for encryption", RFC 5246 §7.4.2; the pre-master secret is encrypted under
 * that key, RFC 5246 §7.4.7.1).
 *
 * The `as const satisfies` pair is load-bearing: `satisfies` type-checks every
 * row against {@link Tls12CipherSuiteInfo} while `as const` keeps the suite
 * NAMES as literal types, so the unions below are derived from this table and
 * can never name a suite the table does not contain.
 */
export const TLS12_SUPPORTED_CIPHER_SUITES = [
    {
        kind: "AEAD",
        name: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        code: 0xc02b,
        prfHash: "SHA-256",
        keyLength: 16,
        fixedIvLength: 4,
        aeadAlgorithm: "AES-128-GCM",
        certificateKeyType: "EC",
        keyExchange: "ECDHE",
    },
    {
        kind: "AEAD",
        name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        code: 0xc02f,
        prfHash: "SHA-256",
        keyLength: 16,
        fixedIvLength: 4,
        aeadAlgorithm: "AES-128-GCM",
        certificateKeyType: "RSA",
        keyExchange: "ECDHE",
    },
    {
        kind: "AEAD",
        name: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        code: 0xc02c,
        prfHash: "SHA-384",
        keyLength: 32,
        fixedIvLength: 4,
        aeadAlgorithm: "AES-256-GCM",
        certificateKeyType: "EC",
        keyExchange: "ECDHE",
    },
    {
        kind: "AEAD",
        name: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        code: 0xc030,
        prfHash: "SHA-384",
        keyLength: 32,
        fixedIvLength: 4,
        aeadAlgorithm: "AES-256-GCM",
        certificateKeyType: "RSA",
        keyExchange: "ECDHE",
    },
    {
        kind: "AEAD",
        name: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        code: 0xcca9,
        prfHash: "SHA-256",
        keyLength: 32,
        fixedIvLength: 12,
        aeadAlgorithm: "CHACHA20-POLY1305",
        certificateKeyType: "EC",
        keyExchange: "ECDHE",
    },
    {
        kind: "AEAD",
        name: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        code: 0xcca8,
        prfHash: "SHA-256",
        keyLength: 32,
        fixedIvLength: 12,
        aeadAlgorithm: "CHACHA20-POLY1305",
        certificateKeyType: "RSA",
        keyExchange: "ECDHE",
    },
    {
        kind: "AEAD",
        name: "TLS_RSA_WITH_AES_128_GCM_SHA256",
        code: 0x009c,
        prfHash: "SHA-256",
        keyLength: 16,
        fixedIvLength: 4,
        aeadAlgorithm: "AES-128-GCM",
        certificateKeyType: "RSA",
        keyExchange: "RSA",
    },
    {
        kind: "AEAD",
        name: "TLS_RSA_WITH_AES_256_GCM_SHA384",
        code: 0x009d,
        prfHash: "SHA-384",
        keyLength: 32,
        fixedIvLength: 4,
        aeadAlgorithm: "AES-256-GCM",
        certificateKeyType: "RSA",
        keyExchange: "RSA",
    },
    {
        kind: "CBC",
        name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        code: 0xc013,
        prfHash: "SHA-256",
        cipher: "AES-128-CBC",
        macAlgorithm: "HMAC-SHA1",
        macKeyLength: 20,
        keyLength: 16,
        ivLength: 16,
        certificateKeyType: "RSA",
        keyExchange: "ECDHE",
    },
    {
        kind: "CBC",
        name: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        code: 0xc014,
        prfHash: "SHA-256",
        cipher: "AES-256-CBC",
        macAlgorithm: "HMAC-SHA1",
        macKeyLength: 20,
        keyLength: 32,
        ivLength: 16,
        certificateKeyType: "RSA",
        keyExchange: "ECDHE",
    },
    {
        kind: "CBC",
        name: "TLS_RSA_WITH_AES_128_CBC_SHA",
        code: 0x002f,
        prfHash: "SHA-256",
        cipher: "AES-128-CBC",
        macAlgorithm: "HMAC-SHA1",
        macKeyLength: 20,
        keyLength: 16,
        ivLength: 16,
        certificateKeyType: "RSA",
        keyExchange: "RSA",
    },
    {
        kind: "CBC",
        name: "TLS_RSA_WITH_AES_256_CBC_SHA",
        code: 0x0035,
        prfHash: "SHA-256",
        cipher: "AES-256-CBC",
        macAlgorithm: "HMAC-SHA1",
        macKeyLength: 20,
        keyLength: 32,
        ivLength: 16,
        certificateKeyType: "RSA",
        keyExchange: "RSA",
    },
] as const satisfies readonly Tls12CipherSuiteInfo[];

/** One row of {@link TLS12_SUPPORTED_CIPHER_SUITES} (AEAD or CBC). */
export type Tls12SupportedCipherSuiteRow = (typeof TLS12_SUPPORTED_CIPHER_SUITES)[number];

/**
 * The TLS 1.2 AEAD suite names, DERIVED from the table above — the `name`
 * literals of the rows whose `kind` is "AEAD" (RFC 5288 §2, RFC 7905 §2: the
 * AES-GCM and ChaCha20-Poly1305 ECDHE suites). One definition: a suite can
 * only join the union by being added to the table with its full
 * derivation/protection parameter row, so the type, the guard and both
 * consumers cannot drift.
 */
export type Tls12AeadCipherSuite = Extract<Tls12SupportedCipherSuiteRow, { readonly kind: "AEAD" }>["name"];

/**
 * The TLS 1.2 CBC suite names, DERIVED from the table above — the `name`
 * literals of the rows whose `kind` is "CBC" (RFC 4492 §6: the ECDHE_RSA
 * AES-CBC fallback suites; RFC 5246 Appendix C: the static-RSA AES-CBC
 * suites).
 */
export type Tls12CbcCipherSuite = Extract<Tls12SupportedCipherSuiteRow, { readonly kind: "CBC" }>["name"];

/** Every suite name this client accepts: the AEAD and CBC unions together. */
export type Tls12SupportedCipherSuite = Tls12AeadCipherSuite | Tls12CbcCipherSuite;

/**
 * Look up a TLS 1.2 suite's derivation parameters by its 16-bit IANA code.
 *
 * The returned `name` is narrowed to {@link Tls12SupportedCipherSuite}: a
 * suite found in this table is by construction one of the twelve supported
 * TLS 1.2 suites, so callers (the handshake driver) may pass it to record
 * protection without re-running a type guard.
 *
 * @throws Tls12UnsupportedSuiteError for any code outside the twelve supported
 *         suites — including the other CBC suites (e.g. 0xC027), the ECDSA-CBC
 *         and 3DES suites, and the TLS 1.3 codes (0x13xx) which are not TLS 1.2
 *         suites at all. The static-RSA suites (0x009C/0x009D/0x002F/0x0035)
 *         ARE in the table and resolve normally.
 */
export function lookupTls12CipherSuite(code: number): Tls12SupportedCipherSuiteRow {
    const suite = TLS12_SUPPORTED_CIPHER_SUITES.find((s) => s.code === code);
    if (suite === undefined) {
        throw new Tls12UnsupportedSuiteError(code);
    }
    return suite;
}
