/**
 * IANA TLS Signature Scheme registry — canonical name → 2-byte wire code.
 *
 * DUPLICATED IN @browsercore/profiles/src/codes.ts — update BOTH copies when
 * adding a new signature scheme. No dependency between the two packages by design.
 *
 * @see https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-16
 */

export const SIGNATURE_SCHEME_CODES: Readonly<Record<string, number>> = {
    ecdsa_secp256r1_sha256: 0x0403,
    ecdsa_secp384r1_sha384: 0x0503,
    ecdsa_secp521r1_sha512: 0x0603,
    ecdsa_sha1: 0x0203,
    rsa_pss_rsae_sha256: 0x0804,
    rsa_pss_rsae_sha384: 0x0805,
    rsa_pss_rsae_sha512: 0x0806,
    // ML-DSA (FIPS 204) post-quantum signature schemes. BoringSSL main
    // include/openssl/ssl.h:
    //     #define SSL_SIGN_ML_DSA_44 0x0904
    //     #define SSL_SIGN_ML_DSA_65 0x0905
    //     #define SSL_SIGN_ML_DSA_87 0x0906
    // and ssl/ssl_privkey.cc kSignatureAlgorithmNames lists them as "mldsa44",
    // "mldsa65", "mldsa87" with kSignatureAlgorithms rows
    // {SSL_SIGN_ML_DSA_44, EVP_PKEY_ML_DSA_44, …} (tls13_ok=true). These are the
    // three codes real Chrome 158.0.8127.91 leads its signature_algorithms list
    // with (capture ~/.zcode/handoff/2026-12-01/captures/chrome-158,
    // connection 0: `0018 8a8a 0904 0905 0906 …`). This package ADVERTISES them
    // for fingerprint parity but cannot VERIFY an ML-DSA signature (no ML-DSA
    // backend) — see the fail-closed rejection in key-algorithms.ts.
    mldsa44: 0x0904,
    mldsa65: 0x0905,
    mldsa87: 0x0906,
    rsa_pkcs1_sha256: 0x0401,
    rsa_pkcs1_sha384: 0x0501,
    rsa_pkcs1_sha512: 0x0601,
    rsa_pkcs1_sha1: 0x0201,
    ed25519: 0x0807,
};
