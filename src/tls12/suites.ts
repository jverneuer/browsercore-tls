/**
 * Supported TLS 1.2 cipher-suite table (programme subset L1).
 *
 * WHY: the TLS 1.2 handshake needs per-suite key-derivation parameters (PRF
 * hash, key and fixed-IV lengths, AEAD algorithm, certificate key type). This
 * table is exhaustive for exactly the six TLS 1.2 ECDHE AEAD suites Chrome
 * offers; anything else — notably the CBC and static-RSA suites Chrome also
 * advertises — is out of scope for this programme and must be REJECTED, not
 * accepted silently, so the lookup throws a typed error.
 *
 * Suite codes cross-check against src/iana/cipher-suites.ts (the package's
 * IANA registry) in tests/tls12/suites.test.ts so the two tables cannot drift.
 */

import { Tls12UnsupportedSuiteError } from "../errors.js";
import type { Tls12CipherSuiteInfo } from "./types.js";

/**
 * The six TLS 1.2 ECDHE AEAD suites this client accepts, keyed by IANA code:
 * the four RFC 5289 §5 ECDHE AES-GCM suites (0xC02B, 0xC02F, 0xC02C, 0xC030)
 * and the two RFC 7905 §3 ChaCha20-Poly1305 suites (0xCCA9, 0xCCA8).
 *
 * Parameter sources, per suite kind:
 * - AES-GCM suites: PRF hash SHA-256 for the _SHA256 suites and SHA-384 for
 *   the _SHA384 suites with 16/32-byte keys per the suite names; fixed IV 4
 *   octets ("salt length (SecurityParameters.fixed_iv_length) is 4 octets",
 *   RFC 5288 §3, the AES-GCM parameter document RFC 5289 references).
 * - ChaCha20-Poly1305 suites: PRF hash SHA-256, 32-byte key, fixed IV 12
 *   bytes ("SecurityParameters.fixed_iv_length is twelve bytes", RFC 7905 §3;
 *   AEAD_CHACHA20_POLY1305 takes a 256-bit key, RFC 7905 §2).
 *
 * Certificate key type follows the suite name: ECDHE_ECDSA_* requires an EC
 * certificate, ECDHE_RSA_* an RSA certificate (RFC 4492 §2.1 semantics of the
 * ECDHE_ECDSA/ECDHE_RSA key-exchange distinction).
 */
export const TLS12_SUPPORTED_CIPHER_SUITES: readonly Tls12CipherSuiteInfo[] = [
    {
        name: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        code: 0xc02b,
        prfHash: "SHA-256",
        keyLength: 16,
        fixedIvLength: 4,
        aeadAlgorithm: "AES-128-GCM",
        certificateKeyType: "EC",
    },
    {
        name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        code: 0xc02f,
        prfHash: "SHA-256",
        keyLength: 16,
        fixedIvLength: 4,
        aeadAlgorithm: "AES-128-GCM",
        certificateKeyType: "RSA",
    },
    {
        name: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        code: 0xc02c,
        prfHash: "SHA-384",
        keyLength: 32,
        fixedIvLength: 4,
        aeadAlgorithm: "AES-256-GCM",
        certificateKeyType: "EC",
    },
    {
        name: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        code: 0xc030,
        prfHash: "SHA-384",
        keyLength: 32,
        fixedIvLength: 4,
        aeadAlgorithm: "AES-256-GCM",
        certificateKeyType: "RSA",
    },
    {
        name: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        code: 0xcca9,
        prfHash: "SHA-256",
        keyLength: 32,
        fixedIvLength: 12,
        aeadAlgorithm: "CHACHA20-POLY1305",
        certificateKeyType: "EC",
    },
    {
        name: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        code: 0xcca8,
        prfHash: "SHA-256",
        keyLength: 32,
        fixedIvLength: 12,
        aeadAlgorithm: "CHACHA20-POLY1305",
        certificateKeyType: "RSA",
    },
] as const;

/**
 * Look up a TLS 1.2 suite's derivation parameters by its 16-bit IANA code.
 *
 * @throws Tls12UnsupportedSuiteError for any code outside the six supported
 *         ECDHE AEAD suites — including the CBC suites (e.g. 0xC013) and
 *         static-RSA suites (e.g. 0x002F) Chrome advertises for compatibility,
 *         and the TLS 1.3 codes (0x13xx) which are not TLS 1.2 suites at all.
 */
export function lookupTls12CipherSuite(code: number): Tls12CipherSuiteInfo {
    const suite = TLS12_SUPPORTED_CIPHER_SUITES.find((s) => s.code === code);
    if (suite === undefined) {
        throw new Tls12UnsupportedSuiteError(code);
    }
    return suite;
}
