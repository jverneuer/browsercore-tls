/**
 * TLS 1.2 ECDHE key agreement (programme subset L3b) — key-share generation
 * and pre-master-secret recovery for the three curves Chrome's TLS 1.2 ECDHE
 * supports: x25519, secp256r1, secp384r1.
 *
 * WHY three curves: BoringSSL's default advertised group list is
 * `DefaultSupportedGroupIds()` = {X25519_MLKEM768, X25519, SECP256R1,
 * SECP384R1} (ssl/ssl_key_share.cc) — the only classical ECDHE groups Chrome
 * offers — and its TLS 1.2 ECDHE path runs through the SAME SSLKeyShare
 * objects as TLS 1.3 (ssl/handshake_client.cc `do_send_client_key_exchange`:
 * `SSLKeyShare::Create(hs->new_session->group_id)` + `kem->Encap(...)`), with
 * `tls1_check_group_id` (ssl/extensions.cc) rejecting the post-quantum groups
 * below TLS 1.3 ("Post-quantum 'groups' require TLS 1.3"). That leaves exactly
 * x25519, secp256r1, secp384r1 reachable in TLS 1.2.
 *
 * The ECDH MATH itself is not duplicated here: every operation goes through
 * the injected CryptoProvider (`x25519GenerateKeyPair`/`x25519SharedSecret`,
 * `ecdhGenerateKeyPair`/`ecdhSharedSecret`) — the same provider calls the
 * TLS 1.3 key-share generator (`generateKeyShares`, src/tls.ts) makes, so
 * there is ONE implementation of the ECDH math behind both protocol versions.
 * That generator is not called directly here only because it is an ASYNC,
 * TLS 1.3-shaped batch API (returns Promise<KeyPair[]>, silently skips
 * unsupported groups, and lives in the TLS 1.3 connection module); the TLS 1.2
 * message layer is synchronous and needs a single typed group per call.
 *
 * Pre-master secret definition (RFC 4492 §5.10): "the premaster secret is the
 * x-coordinate of the ECDH shared secret elliptic curve point represented as
 * an octet string … this octet string (Z in IEEE 1363 terminology) as output
 * by FE2OSP … has constant length for any given field; leading zeros found in
 * this octet string MUST NOT be truncated." The provider returns exactly that
 * (its test/prod implementations left-pad the x-coordinate to the curve's
 * field size), so the pre-master IS the provider's shared secret — with a
 * constant-length assertion below so a mis-padded backend fails typed instead
 * of corrupting the master-secret PRF input.
 *
 * Pure and synchronous: no I/O, no clock, no randomness of its own (key
 * generation randomness comes from the provider).
 */

import type { CryptoProvider } from "@browsercore/contracts";
import { Tls12BadEcdhePointError, TlsHandshakeError } from "../errors.js";
import { assertNever } from "../utils.js";

/**
 * The three TLS 1.2 ECDHE named groups and their 16-bit wire codes (RFC 4492
 * §5.4 / the IANA Supported Groups registry). The codes mirror the package
 * registry in src/iana/named-groups.ts — cross-checked in
 * tests/tls12/key-agreement.test.ts so the two tables cannot drift.
 */
export const TLS12_ECDHE_GROUP_CODES = {
    x25519: 0x001d,
    secp256r1: 0x0017,
    secp384r1: 0x0018,
} as const;

/** The TLS 1.2 ECDHE named-group union — exactly the three Chrome accepts. */
export type Tls12EcdheGroup = keyof typeof TLS12_ECDHE_GROUP_CODES;

/**
 * Pre-master-secret length per group (RFC 4492 §5.10: the x-coordinate in the
 * field's constant length — the curve order/field size in bytes): 32 for
 * x25519 (the X25519 function's 32-byte output, RFC 7748 §6.1), 32 for P-256
 * and 48 for P-384 (256/8 = 32, 384/8 = 48 — BoringSSL's ECKeyShare::Decap
 * sizes the secret `(EC_GROUP_get_degree(group_) + 7) / 8` and left-pads with
 * `BN_bn2bin_padded`).
 */
const PRE_MASTER_SECRET_LENGTH: Readonly<Record<Tls12EcdheGroup, number>> = {
    x25519: 32,
    secp256r1: 32,
    secp384r1: 48,
};

/**
 * The uncompressed EC point encoding's leading byte. Chrome sends ONLY the
 * uncompressed form: BoringSSL's client advertises a single point format,
 *     !CBB_add_u8(&formats, TLSEXT_ECPOINTFORMAT_uncompressed)
 * (ssl/extensions.cc `ext_ec_point_add_extension`), and its EC key share
 * serializes points with `EC_POINT_point2cbb(..., POINT_CONVERSION_UNCOMPRESSED,
 * ...)` (ssl/ssl_key_share.cc `ECKeyShare::Generate`), so the server's point
 * must start with 0x04.
 */
const POINT_CONVERSION_UNCOMPRESSED = 0x04;

/**
 * Peer public-key encoding rules per group, checked AT KEY AGREEMENT —
 * BoringSSL validates nothing at SKE parse and everything in the key share's
 * Decap (see tls12PreMasterSecret): `X25519KeyShare::Decap` requires
 * `ciphertext.size() != 32 → SSL_R_BAD_ECPOINT` — exactly 32 opaque bytes, NO
 * leading-byte rule (an X25519 public key is not an encoded EC point, so
 * 0x02/0x03 "compression" does not apply to it); `ECKeyShare::Decap` requires
 * `ciphertext[0] == POINT_CONVERSION_UNCOMPRESSED` (0x04) and then
 * `EC_POINT_oct2point`, which enforces the exact uncompressed encoding of
 * `1 + 2*coordSize` bytes — 65 for P-256 (32-byte coordinates) and 97 for
 * P-384 (48-byte coordinates). Compressed points fail the first-byte check:
 * Chrome advertises only the uncompressed point format, so the server has no
 * basis to send one.
 */
const POINT_LENGTH_BY_GROUP: Readonly<Record<Tls12EcdheGroup, number>> = {
    x25519: 32,
    secp256r1: 65,
    secp384r1: 97,
};

/** A TLS 1.2 ephemeral ECDHE key share for one of the three supported groups. */
export interface Tls12KeyShare {
    /** The group this share belongs to (drives the wire named_curve value). */
    readonly group: Tls12EcdheGroup;
    /** The public key, as it appears in ServerECDHParams/ClientKeyExchange. */
    readonly publicKey: Uint8Array;
    /** The private key (opaque bytes — only the provider interprets them). */
    readonly privateKey: Uint8Array;
}

/**
 * Generate a TLS 1.2 ephemeral ECDHE key share for `group`.
 *
 * Drives the SAME provider primitives as the TLS 1.3 key-share generator
 * (`x25519GenerateKeyPair` / `ecdhGenerateKeyPair`, the one ECDH-math
 * implementation this package has — see the module header for why the TLS 1.3
 * wrapper is not called directly). The public-key shapes are the ones the
 * ServerKeyExchange/ClientKeyExchange vectors carry: 32 raw bytes for x25519,
 * and the 65-/97-byte uncompressed point (0x04 || X || Y) for P-256/P-384 —
 * BoringSSL serializes its TLS 1.2 ECDHE public keys the same way
 * (`EC_POINT_point2cbb(..., POINT_CONVERSION_UNCOMPRESSED, ...)`, ssl/
 * ssl_key_share.cc `ECKeyShare::Generate`).
 *
 * Total function over the three supported groups: every Tls12EcdheGroup has a
 * provider backend by contract, so no failure path exists here — a provider
 * that cannot deliver throws its own error at the provider boundary.
 */
export function generateTls12KeyShare(group: Tls12EcdheGroup, provider: CryptoProvider): Tls12KeyShare {
    switch (group) {
        case "x25519": {
            const keyPair = provider.x25519GenerateKeyPair();
            return { group, publicKey: keyPair.publicKey, privateKey: keyPair.secretKey };
        }
        case "secp256r1":
        case "secp384r1": {
            const keyPair = provider.ecdhGenerateKeyPair(group);
            return { group, publicKey: keyPair.publicKey, privateKey: keyPair.secretKey };
        }
        // Exhaustiveness guard: adding a group to the union without a provider
        // branch must fail compilation (assertNever pattern, as in
        // connection/key-exchange.ts computeSharedSecret).
        /* v8 ignore next 2 -- unreachable: the switch is exhaustive over the 3-member union */
        default:
            return assertNever(group);
    }
}

/**
 * Compute the TLS 1.2 pre_master_secret: the ECDHE shared secret between OUR
 * key share (client side) and the server's ServerECDHParams public key.
 *
 * RFC 4492 §5.10: "the premaster secret is the x-coordinate of the ECDH shared
 * secret elliptic curve point represented as an octet string … leading zeros
 * … MUST NOT be truncated" — 32 bytes for x25519 (the raw X25519 output, RFC
 * 7748 §6.1), the 32-/48-byte left-padded x-coordinate for P-256/P-384. The
 * provider's shared-secret primitives return exactly that (BoringSSL's
 * ECKeyShare::Decap: "Encode the x-coordinate left-padded with zeros",
 * `secret.InitForOverwrite((EC_GROUP_get_degree(group_) + 7) / 8)`), and the
 * constant-length assertion below enforces the MUST NOT truncate rule on any
 * backend — a mis-padded secret would silently mis-derive the master secret.
 *
 * An off-curve or garbage `serverPublicKey` (structurally well-shaped but not
 * a curve point) is rejected by the provider backend — BoringSSL rejects it at
 * the same point (`EC_POINT_oct2point` in ECKeyShare::Decap → SSL_R_BAD_ECPOINT
 * + illegal_parameter); the backend exception is rethrown as this package's
 * typed client_key_exchange error so it can never surface as a raw
 * provider/runtime exception.
 *
 * @param keyPair      OUR key share from {@link generateTls12KeyShare}.
 * @param serverPublicKey The server's ServerECDHParams public key (shape
 *        validated at parse time; on-curve validated by the backend here).
 */
export function tls12PreMasterSecret(
    group: Tls12EcdheGroup,
    keyPair: Tls12KeyShare,
    serverPublicKey: Uint8Array,
    provider: CryptoProvider,
): Uint8Array {
    if (keyPair.group !== group) {
        throw new TlsHandshakeError("client_key_exchange", {
            cause: new Error(`key share is for group ${keyPair.group} but the negotiated group is ${group}`),
        });
    }
    // Key-agreement-time validation of the PEER public key — exactly where
    // BoringSSL does it (ssl/ssl_key_share.cc, the code TLS 1.2 ECDHE runs
    // through via SSLKeyShare::Create + Encap in handshake_client.cc).
    if (group === "x25519") {
        // X25519KeyShare::Decap: `if (ciphertext.size() != 32 || !X25519(...))
        // → SSL_R_BAD_ECPOINT` — exactly 32 bytes, no leading-byte rule (an
        // X25519 public key is not an encoded EC point).
        if (serverPublicKey.length !== POINT_LENGTH_BY_GROUP.x25519) {
            throw new Tls12BadEcdhePointError(
                `illegal TLS 1.2 ${group} public key: must be exactly ${POINT_LENGTH_BY_GROUP.x25519} bytes, got ${serverPublicKey.length} (BoringSSL X25519KeyShare::Decap, SSL_R_BAD_ECPOINT)`,
            );
        }
    } else {
        // ECKeyShare::Decap: `ciphertext.empty() || ciphertext[0] !=
        // POINT_CONVERSION_UNCOMPRESSED || !EC_POINT_oct2point(...)` →
        // SSL_R_BAD_ECPOINT — exact uncompressed length, 0x04 leading byte;
        // EC_POINT_oct2point additionally verifies the point is ON the curve,
        // which the provider computation below enforces for us.
        const expectedPointLength = POINT_LENGTH_BY_GROUP[group];
        if (serverPublicKey.length !== expectedPointLength) {
            throw new Tls12BadEcdhePointError(
                `illegal TLS 1.2 ${group} public key: must be exactly ${expectedPointLength} bytes (uncompressed point 0x04 || X || Y), got ${serverPublicKey.length} (BoringSSL ECKeyShare::Decap, SSL_R_BAD_ECPOINT)`,
            );
        }
        if (serverPublicKey[0] !== POINT_CONVERSION_UNCOMPRESSED) {
            throw new Tls12BadEcdhePointError(
                `illegal TLS 1.2 ${group} public key: must be an uncompressed point starting with 0x04 (Chrome advertises only the uncompressed point format, RFC 4492 §5.1.2; BoringSSL ECKeyShare::Decap, SSL_R_BAD_ECPOINT)`,
            );
        }
    }
    // The provider dispatch, outside the wrapping below so its own (typed)
    // exhaustiveness failure is never double-wrapped.
    const sharedSecretFor = (g: Tls12EcdheGroup): Uint8Array => {
        switch (g) {
            case "x25519":
                return provider.x25519SharedSecret(keyPair.privateKey, serverPublicKey);
            case "secp256r1":
            case "secp384r1":
                return provider.ecdhSharedSecret(g, keyPair.privateKey, serverPublicKey);
            /* v8 ignore next 2 -- unreachable: the switch is exhaustive over the 3-member union */
            default:
                return assertNever(g);
        }
    };
    let preMasterSecret: Uint8Array;
    try {
        preMasterSecret = sharedSecretFor(group);
    } catch (cause) {
        // The provider backend rejects a public key that is not a point on
        // the negotiated curve — the EC_POINT_oct2point failure. BoringSSL
        // fails the same input with SSL_R_BAD_ECPOINT → illegal_parameter,
        // so the wrap carries that classification, never a leaked backend
        // exception (provider errors are wrapped at the boundary — code
        // standard §21).
        const detail = new Error(
            `illegal TLS 1.2 ${group} peer public key: shared-secret computation failed (not a point on the curve) — BoringSSL EC_POINT_oct2point, SSL_R_BAD_ECPOINT${cause instanceof Error ? `; backend: ${cause.message}` : ""}`,
        );
        throw new Tls12BadEcdhePointError(detail.message, { cause: detail });
    }
    if (group === "x25519" && preMasterSecret.every((byte) => byte === 0)) {
        // The all-zero x25519 peer key (a small-order point) computes an
        // all-zero shared secret. BoringSSL's X25519 fails such an output
        // (crypto/curve25519 checks the result against zero and returns 0)
        // and X25519KeyShare::Decap maps it to SSL_R_BAD_ECPOINT →
        // illegal_parameter; the matching check here keeps the forbidden
        // degenerate secret out of the master-secret PRF.
        throw new Tls12BadEcdhePointError(
            "illegal TLS 1.2 x25519 peer public key: computed an all-zero shared secret (small-order peer point) — BoringSSL X25519, SSL_R_BAD_ECPOINT",
        );
    }
    // RFC 4492 §5.10: the pre-master is the x-coordinate at the field's
    // CONSTANT length — 32/32/48 bytes (see PRE_MASTER_SECRET_LENGTH). A
    // backend that truncates leading zeros or pads short would corrupt the
    // PRF input downstream; fail typed here instead.
    const expectedLength = PRE_MASTER_SECRET_LENGTH[group];
    if (preMasterSecret.length !== expectedLength) {
        throw new TlsHandshakeError("client_key_exchange", {
            cause: new Error(
                `TLS 1.2 pre_master_secret for ${group} must be exactly ${expectedLength} bytes (RFC 4492 §5.10), got ${preMasterSecret.length}`,
            ),
        });
    }
    return preMasterSecret;
}
