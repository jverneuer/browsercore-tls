/**
 * TLS 1.2 ServerKeyExchange signature verification ().
 *
 * Binds the server's ephemeral ECDHE parameters to its certificate: after this
 * check the client knows the ServerKeyExchange signature is (1) made with a
 * scheme this client offered AND compatible with the certificate's key for
 * this context, and (2) verifiable with the certificate's public key over
 * exactly `client_random || server_random || ServerECDHParams`. Without it, an
 * active attacker could substitute their own ECDHE point and impersonate the
 * server despite its certificate.
 *
 * The rule set is BoringSSL's, verbatim in structure: its TLS 1.2 client
 * (ssl/handshake_client.cc `do_read_server_key_exchange`) checks
 * `tls12_check_peer_sigalg(hs, &alert, signature_algorithm, hs->peer_pubkey)`
 * — "The peer must have selected an algorithm that is consistent with its
 * public key, the TLS version, and what we advertised" (ssl/extensions.cc) —
 * and then `ssl_public_key_verify(...)` over the same three-part transcript,
 * failing with SSL_AD_DECRYPT_ERROR on mismatch. The offered-list conjunct and
 * the key/scheme compatibility conjunct live in this package's
 * `peerHandshakeSignatureSchemeAcceptable` (certificates/key-algorithms.ts),
 * whose table rows carry the per-context citations.
 *
 * Pure and synchronous: signature verification goes through the injected
 * CryptoProvider (`verifySignature`), never node:crypto directly.
 */

import type { CryptoProvider } from "@browsercore/contracts";
// The package's OWN SignatureScheme union (src/types.ts) — see the note in
// connection/handshake-messages.ts.
import type { SignatureScheme } from "../types.js";
import type { Certificate } from "../certificates/certificates.js";
import {
    isMlDsaScheme,
    parseSubjectPublicKeyInfo,
    peerHandshakeSignatureSchemeAcceptable,
    type PeerKey,
} from "../certificates/key-algorithms.js";
import { TLS12_SUPPORTED_CIPHER_SUITES, type Tls12SupportedCipherSuite } from "./suites.js";
import type { Tls12ServerHelloAccepted } from "./server-hello.js";
import { serverKeyExchangeSignedData, type Tls12ParsedServerKeyExchange } from "./messages.js";
import { Tls12BadSignatureError, Tls12WrongSignatureSchemeError, TlsHandshakeError, TlsMlDsaUnsupportedError } from "../errors.js";
import { SIGNATURE_SCHEME_CODES } from "../iana/signature-schemes.js";
import { assertNever } from "../utils.js";

export type { Tls12ServerHelloAccepted };

/** Inputs for {@link verifyServerKeyExchange}. */
export interface VerifyServerKeyExchangeInput {
    /** The parsed ServerKeyExchange message. */
    readonly ske: Tls12ParsedServerKeyExchange;
    /** The server's leaf certificate (first entry of the Certificate message). */
    readonly serverCertificate: Certificate;
    /** The negotiated TLS 1.2 ECDHE suite (one of the twelve supported). */
    readonly negotiatedSuite: Tls12SupportedCipherSuite;
    /** This client's ClientHello.random (32 bytes). */
    readonly clientRandom: Uint8Array;
    /** The server's ServerHello.random (32 bytes). */
    readonly serverRandom: Uint8Array;
    /** The schemes THIS CLIENT offered in its signature_algorithms extension. */
    readonly offeredSchemes: readonly SignatureScheme[];
    /** The injected crypto provider (verifySignature — never node:crypto). */
    readonly provider: CryptoProvider;
}

/**
 * Verify a TLS 1.2 ServerKeyExchange against the server certificate
 * (RFC 5246 §7.4.3 + RFC 4492 §5.4/§5.10; BoringSSL
 * handshake_client.cc `do_read_server_key_exchange`). Returns void on success;
 * throws the server_key_exchange-phase typed error on any failure:
 *
 * (a) SUITE/CERTIFICATE KEY TYPE — the negotiated suite's authentication must
 *     match the certificate key: an ECDHE_ECDSA suite requires an EC
 *     certificate, an ECDHE_RSA suite an RSA certificate. RFC 5289 §3 defines
 *     the ECDHE_ECDSA GCM suites and §4 the ECDHE_RSA GCM suites, both "as
 *     defined in RFC 4492" (§3: "All use Elliptic Curve Cryptography for key
 *     exchange and digital signature"); RFC 4492 §2.2 (ECDHE_ECDSA): "the
 *     server's certificate MUST contain an ECDSA-capable public key", §2.4
 *     (ECDHE_RSA): "the server's certificate MUST contain an RSA public key
 *     authorized for signing". The suite table
 *     (TLS12_SUPPORTED_CIPHER_SUITES.certificateKeyType) carries the required
 *     type per suite — an RSA-PSS-restricted key (id-RSASSA-PSS SPKI) still
 *     counts as an RSA public key here (RFC 4055 §3.1); its unusable scheme
 *     set is then enforced by check (b)'s compatibility table, as in
 *     BoringSSL where the suite choice and the scheme check are separate
 *     gates. An Ed25519 certificate matches NEITHER suite family in TLS 1.2
 *     ECDHE — the in-scope suites are ECDHE_ECDSA/ECDHE_RSA only.
 *
 * (b) SCHEME ACCEPTABILITY — the SKE's SignatureAndHashAlgorithm must pass
 *     `peerHandshakeSignatureSchemeAcceptable` for context
 *     "server-key-exchange": the scheme must be one this client OFFERED and
 *     compatible with the certificate key in this context. BoringSSL's
 *     tls12_check_peer_sigalg (ssl/extensions.cc) makes the same two
 *     conjuncts and fails SSL_R_WRONG_SIGNATURE_TYPE → illegal_parameter —
 *     thrown here as the dedicated {@link Tls12WrongSignatureSchemeError} so
 *     the alert mapping can send illegal_parameter (47) by class.
 *
 * (c) SIGNATURE — `provider.verifySignature(scheme, certificate SPKI,
 *     signature, signedData)` must hold over
 *     {@link serverKeyExchangeSignedData}. BoringSSL verifies the same bytes
 *     (client_random || server_random || parameter, ssl/handshake_client.cc)
 *     and answers a bad signature with `OPENSSL_PUT_ERROR(SSL,
 *     SSL_R_BAD_SIGNATURE)` + `ssl_send_alert(ssl, SSL3_AL_FATAL,
 *     SSL_AD_DECRYPT_ERROR)` — the error-to-alert mapping routes
 *     {@link Tls12BadSignatureError} to decrypt_error (51) by class; the
 *     "decrypt_error" marker in the message is diagnostic only.
 */
export function verifyServerKeyExchange(input: VerifyServerKeyExchangeInput): void {
    const { ske, serverCertificate, negotiatedSuite, clientRandom, serverRandom, offeredSchemes, provider } = input;

    // (a) Suite/certificate key-type match.
    const suiteRow = TLS12_SUPPORTED_CIPHER_SUITES.find((suite) => suite.name === negotiatedSuite);
    /* v8 ignore next 4 -- negotiatedSuite is the Tls12SupportedCipherSuite
       union DERIVED from that table, so every member is a table row by
       construction; noUncheckedIndexedAccess/find cannot express that to the
       compiler. */
    if (suiteRow === undefined) {
        throw new TlsHandshakeError("server_key_exchange", {
            cause: new Error(`negotiated suite ${negotiatedSuite} is not in the supported suite table`),
        });
    }
    const peerKey = parseSubjectPublicKeyInfo(serverCertificate.subjectPublicKeyInfo);
    if (!suiteMatchesCertificateKey(suiteRow.certificateKeyType, peerKey)) {
        throw new TlsHandshakeError("server_key_exchange", {
            cause: new Error(
                `suite ${negotiatedSuite} requires a ${suiteRow.certificateKeyType} certificate (RFC 5289 §3/§4, RFC 4492 §2.2/§2.4) but the server certificate key is ${describePeerKey(peerKey)}`,
            ),
        });
    }

    // (b) Offered-list + key/scheme compatibility (tls12_check_peer_sigalg).
    // Dedicated class (not a bare TlsHandshakeError): BoringSSL fails BOTH
    // conjuncts — not in the advertised list, or not supported by the peer
    // key (ssl_pkey_supports_algorithm, which includes the RSA-PSS
    // key-too-small rule) — with SSL_R_WRONG_SIGNATURE_TYPE +
    // SSL_AD_ILLEGAL_PARAMETER (ssl/extensions.cc tls12_check_peer_sigalg,
    // sent from ssl/handshake_client.cc do_read_server_key_exchange), so the
    // error-to-alert mapping sends illegal_parameter for THIS class by type.
    if (!peerHandshakeSignatureSchemeAcceptable({
        peerKey,
        scheme: ske.scheme,
        context: "server-key-exchange",
        offeredSchemes,
    })) {
        // The wire pair exists for every scheme the typed union can name (the
        // union IS the registry's recognised subset); `?? 0` is unreachable
        // and only satisfies noUncheckedIndexedAccess.
        const schemeWire = SIGNATURE_SCHEME_CODES[ske.scheme] ?? 0;
        // ML-DSA is advertised but unverifiable (no ML-DSA backend): the gate
        // above is what rejects it, and the typed error names the scheme and
        // the missing backend. See TlsMlDsaUnsupportedError.
        if (isMlDsaScheme(ske.scheme) || peerKey.kind === "ml-dsa") {
            throw new TlsMlDsaUnsupportedError(
                "server_key_exchange",
                ske.scheme,
                schemeWire,
                peerKey.kind === "ml-dsa"
                    ? "ML-DSA certificate key (id-ML-DSA-44/65/87, draft-ietf-tls-mldsa-06 Table 1)"
                    : "non-ML-DSA certificate key",
            );
        }
        throw new Tls12WrongSignatureSchemeError(
            schemeWire,
            `ServerKeyExchange signature scheme ${ske.scheme} (0x${schemeWire.toString(16).padStart(4, "0")}) is not acceptable for the certificate key in context "server-key-exchange" (not offered by this client, or inconsistent with the key — BoringSSL SSL_R_WRONG_SIGNATURE_TYPE, tls12_check_peer_sigalg)`,
        );
    }

    // (c) The signature itself, over client_random || server_random || params.
    const signedData = serverKeyExchangeSignedData(ske, clientRandom, serverRandom);
    const signatureValid = provider.verifySignature(ske.scheme, serverCertificate.subjectPublicKeyInfo, ske.signature, signedData);
    if (!signatureValid) {
        // Dedicated class (not a bare TlsHandshakeError): BoringSSL answers a
        // bad ServerKeyExchange signature with SSL_R_BAD_SIGNATURE +
        // SSL_AD_DECRYPT_ERROR (ssl/handshake_client.cc), and the error-to-
        // alert mapping sends decrypt_error for THIS class by type. The
        // "decrypt_error" marker in the message is diagnostics only —
        // routing is by class.
        throw new Tls12BadSignatureError(
            "decrypt_error: ServerKeyExchange signature does not verify with the certificate public key over client_random || server_random || ServerECDHParams (BoringSSL SSL_R_BAD_SIGNATURE, SSL_AD_DECRYPT_ERROR)",
        );
    }
}

/**
 * Does the suite's required certificate key type match the parsed peer key?
 *
 * RSA suites accept both rsaEncryption and RSASSA-PSS keys — both SPKI OIDs
 * carry an RSA public key (RFC 4055 §3.1) — with the PSS key's (empty) usable
 * scheme set enforced later by the compatibility table, mirroring BoringSSL
 * where the suite-to-key-type gate (EVP_PKEY_RSA vs EVP_PKEY_EC) and the
 * per-scheme check (ssl_pkey_supports_algorithm) are distinct steps. An
 * Ed25519 or unsupported key matches neither suite family (the in-scope
 * suites are ECDHE_ECDSA/ECDHE_RSA only — RFC 4492 §2.2/§2.4).
 */
function suiteMatchesCertificateKey(requiredKeyType: "EC" | "RSA", peerKey: PeerKey): boolean {
    switch (requiredKeyType) {
        case "EC":
            return peerKey.kind === "ec";
        case "RSA":
            return peerKey.kind === "rsa" || peerKey.kind === "rsa-pss";
        // Exhaustiveness: Tls12CertificateKeyType has exactly these two
        // members; a new member must be handled here to compile.
        /* v8 ignore next 2 -- unreachable: exhaustive over the 2-member union */
        default:
            return assertNever(requiredKeyType);
    }
}

/** Describe a parsed peer key for the mismatch diagnostic. */
function describePeerKey(peerKey: PeerKey): string {
    switch (peerKey.kind) {
        case "ec":
            return `an EC key on ${peerKey.curve}`;
        case "rsa":
            return "an RSA key";
        case "rsa-pss":
            return "an RSA-PSS key";
        case "ed25519":
            return "an Ed25519 key";
        case "ml-dsa":
            return `an ML-DSA key (FIPS 204, algorithm OID ${peerKey.oid})`;
        case "unsupported":
            return `a key with unsupported algorithm OID ${peerKey.oid}`;
        /* v8 ignore next 2 -- unreachable: exhaustive over the PeerKey union */
        default:
            return assertNever(peerKey);
    }
}
