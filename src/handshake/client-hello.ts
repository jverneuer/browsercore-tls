/**
 * ClientHello construction (RFC 8446 §4.2).
 *
 * Serializes the client's opening handshake message: legacy version + random +
 * session id + cipher suites + the extensions that actually drive TLS 1.3
 * negotiation (SNI, supported_versions, key_share, signature_algorithms, ALPN).
 * This is the only place that knows the ClientHello wire layout; the rest of the
 * handshake module only consumes the bytes it produces.
 */

import type { CryptoProvider } from "@browsercore/contracts";
import type {
    CipherSuite,
    ClientHelloConfig,
    KeyPair,
    NamedGroup,
    PskIdentity,
    ProtocolVersion,
    SignatureScheme,
} from "../types.js";
import { TlsHandshakeError } from "../errors.js";
import { ExtensionType, isGreaseValue, namedGroupToWire, signatureSchemeToWire } from "../extensions/extensions.js";
export { isGreaseValue } from "../extensions/extensions.js";
// The wire-ready PSK identity is a domain type (types.ts one-source-of-truth);
// re-exported here so ClientHello consumers find it at the builder's surface.
export type { PskIdentity };
import { buildPskExtensionBody } from "../session/psk-extension.js";
import { HandshakeType } from "./handshake-types.js";
import { CIPHER_SUITE_CODES } from "../iana/index.js";
import { computePaddingExtensionBody } from "../record/record-padding.js";
import { classifyIpHost } from "../certificates/hostname.js";

/** TLS 1.2 wire version used as legacy_version in TLS 1.3 records/handshakes. */
const TLS_1_2_WIRE_VERSION = 0x0303;

/**
 * The 16 GREASE sentinels reserved by RFC 8701 §2 (0x?a?a set).
 *
 * Real browsers draw each GREASE slot (cipher suite, extension type, key-share
 * group, …) uniformly at random from this set — see the golden chrome-131
 * capture, which shows cipher 0x5a5a, leading ext 0x4a4a,
 * key_share/supported_groups 0xcaca in a single ClientHello. Most slots are
 * drawn independently; the two GROUP slots are structurally coupled (see
 * `drawGreaseSentinels` — key_share and supported_groups share one value).
 * `generateGreaseValue` draws from here; `isGreaseValue` validates against it.
 * Single source of truth for the reserved set.
 */
export const GREASE_VALUES: readonly number[] = Object.freeze([
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a,
    0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
    0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
]);

/**
 * Pick a uniform random GREASE value.
 *
 * The random source is a REQUIRED parameter (no singleton fallback) so the
 * caller — which already holds the injected CryptoProvider — controls every
 * source of randomness. Tests pin it deterministically; production passes a
 * crypto-backed uniform [0,1) so traffic never depends on Math.random.
 */
export function generateGreaseValue(random: () => number): number {
    const index = Math.floor(random() * GREASE_VALUES.length);
    const value = GREASE_VALUES[index];
    // GREASE_VALUES.length === 16 is a constant; this is an invariant guard.
    /* v8 ignore next 3 */
    if (value === undefined) {
        throw new TlsHandshakeError("client_hello", {
            cause: new Error("generateGreaseValue: unreachable — GREASE_VALUES is empty"),
        });
    }
    return value;
}

/**
 * The extension types the builder ENCODES ITSELF — the cases of
 * `encodeExtensionBody`'s switch plus the cookie the HelloRetryRequest path
 * appends. An opaque extension ({@link ClientHelloConfig.opaqueExtensions})
 * may not use one of these: the builder would either emit it twice or the
 * profile would be overriding bytes the builder owns.
 */
const BUILDER_ENCODED_EXTENSION_TYPES: ReadonlySet<number> = new Set([
    ExtensionType.SERVER_NAME,
    ExtensionType.STATUS_REQUEST,
    ExtensionType.SUPPORTED_GROUPS,
    ExtensionType.EC_POINT_FORMATS,
    ExtensionType.SIGNATURE_ALGORITHMS,
    ExtensionType.APPLICATION_LAYER_PROTOCOL_NEGOTIATION,
    ExtensionType.APPLICATION_SETTINGS,
    ExtensionType.APPLICATION_SETTINGS_OLD,
    ExtensionType.ENCRYPTED_CLIENT_HELLO,
    ExtensionType.SIGNED_CERTIFICATE_TIMESTAMP,
    ExtensionType.EXTENDED_MASTER_SECRET,
    ExtensionType.COMPRESS_CERTIFICATE,
    ExtensionType.SESSION_TICKET,
    ExtensionType.PRE_SHARED_KEY,
    ExtensionType.SUPPORTED_VERSIONS,
    ExtensionType.PSK_KEY_EXCHANGE_MODES,
    ExtensionType.KEY_SHARE,
    ExtensionType.PADDING,
    ExtensionType.RENEGOTIATION_INFO,
    // Not a switch case but still builder-owned: the HRR cookie is appended
    // verbatim (RFC 8446 §4.2.2).
    ExtensionType.COOKIE,
]);

/**
 * ECH GREASE payload lengths (bytes) BoringSSL can emit, from
 * `setup_ech_grease` (ssl/encrypted_client_hello.cc:770-771):
 *
 *     const size_t payload_len =
 *         32 * random_size(128 / 32, 224 / 32) + aead_overhead(aead);
 *
 * `random_size(4, 7)` is uniform over {4,5,6,7} (":729-735"), so the first term
 * is one of {128,160,192,224}; `aead_overhead` is `EVP_AEAD_max_overhead` over
 * the chosen AEAD (":719-727"), which is 16 for both AES-128-GCM and
 * ChaCha20-Poly1305, giving exactly {144,176,208,240}. The real Chrome 158
 * capture's distribution over 39 connections is 9/11/6/13 — the same four
 * values. BoringSSL's rule is therefore four values, not a continuous range.
 */
const ECH_GREASE_PAYLOAD_LENGTHS: readonly number[] = Object.freeze([144, 176, 208, 240]);

/**
 * Length (bytes) of the key-exchange blob we emit for a GREASE key-share entry.
 *
 * Real Chrome sends a 1-byte zero payload — golden chrome-131 key_share opens
 * with `caca 0001 00` (group 0xcaca, key_length 1, one 0x00 byte), followed by
 * X25519MLKEM768 (1216B) and x25519 (32B). A 32-byte GREASE blob (the old
 * value) is a fingerprint divergence.
 */
const GREASE_KEY_LENGTH = 1;

/**
 * Payload byte for the GREASE key-share entry — real Chrome sends a literal
 * 0x00, not random bytes (see the golden chrome-131 capture).
 */
const GREASE_KEY_PAYLOAD = new Uint8Array([0x00]);

/**
 * The per-slot GREASE sentinels drawn for one ClientHello.
 *
 * Most RFC 8701 slots are drawn independently (2026-11-15 fingerprint
 * diagnosis, D7): the golden chrome-131 capture shows cipher 0x5a5a, leading
 * ext 0x4a4a, supported_versions 0x4a4a, trailing ext 0x5a5a — equalities
 * between those slots are per-capture coincidence, not structure. The two
 * GROUP slots are the exception: `supportedGroups` is NOT drawn at all but
 * structurally reuses `keyShareGroup` (golden: key_share + supported_groups
 * 0xcaca — ONE grease-group value, not two). See `drawGreaseSentinels` for the
 * invariant this preserves.
 */
interface GreaseSentinels {
    /** GREASE cipher suite at the head of the offered list. */
    readonly cipherSuite: number;
    /** GREASE extension type prepended ahead of the profile's extension order. */
    readonly leadingExtension: number;
    /** GREASE group heading the key_share client_shares list. */
    readonly keyShareGroup: number;
    /**
     * GREASE group heading the supported_groups list. ALWAYS equal to
     * `keyShareGroup` — derived, never independently drawn.
     */
    readonly supportedGroups: number;
    /** GREASE version heading the supported_versions list. */
    readonly supportedVersions: number;
    /** GREASE extension type appended as the absolute last extension. */
    readonly trailingExtension: number;
}

/**
 * Draw one sentinel per GREASE slot, in this order (the sequence is a stable
 * contract — tests pin it with a fake `random` to assert the exact per-slot
 * values that reach the wire):
 *
 *   1. cipherSuite        2. leadingExtension      3. keyShareGroup
 *   4. supportedVersions  5. trailingExtension (redrawn while === leading)
 *
 * `supportedGroups` is DERIVED, not drawn: it reuses `keyShareGroup`. Real
 * Chrome/BoringSSL structurally shares ONE grease-group value across the
 * key_share and supported_groups slots (golden chrome-131: 0xcaca in BOTH).
 * Beyond fingerprint fidelity this preserves the wire invariant
 * key_share ⊆ supported_groups — RFC 8446 §4.2.8 requires every group offered
 * in key_share to appear in supported_groups. Drawing the two slots
 * independently yields a ClientHello whose GREASE key_share group is absent
 * from supported_groups; strict servers reject that with
 * `illegal_parameter (47)` (2026-11-15 incident: books.toscrape.com via Zyte
 * prod-01.gcp.infra.zyte.group — a 2-byte patch equating the two sentinels
 * flips the server from the alert to a ServerHello). A GREASE group is not a
 * real group, but servers that validate the inclusion over the raw wire list
 * cannot tell, so the shared sentinel is the only Chrome-compatible shape.
 *
 * `trailingExtension` is redrawn until it differs from `leadingExtension`:
 * RFC 8446 §4.2 forbids duplicate extension types, so the two GREASE extension
 * SLOTS must never carry the same value. All other slots live in different
 * namespaces (cipher list, version list) and may repeat freely.
 */
function drawGreaseSentinels(random: () => number): GreaseSentinels {
    const cipherSuite = generateGreaseValue(random);
    const leadingExtension = generateGreaseValue(random);
    const keyShareGroup = generateGreaseValue(random);
    // NOT drawn — one grease-group value serves both group slots (see above).
    const supportedGroups = keyShareGroup;
    const supportedVersions = generateGreaseValue(random);
    let trailingExtension = generateGreaseValue(random);
    for (let i = 0; i < 16 && trailingExtension === leadingExtension; i++) {
        trailingExtension = generateGreaseValue(random);
    }
    if (trailingExtension === leadingExtension) {
        // Deterministic escape from a stuck random source: step to the next
        // sentinel so the two extension slots never collide.
        const idx = GREASE_VALUES.indexOf(leadingExtension);
        /* v8 ignore next -- idx is always a valid GREASE_VALUES index; the guard only satisfies noUncheckedIndexedAccess */
        trailingExtension = GREASE_VALUES[(idx + 1) % GREASE_VALUES.length] ?? leadingExtension;
    }
    return { cipherSuite, leadingExtension, keyShareGroup, supportedGroups, supportedVersions, trailingExtension };
}

/**
 * Cipher suite IANA wire values.
 *
 * Covers every suite the shipped browser profiles offer: the four TLS 1.3 AEAD
 * suites (the only ones a TLS 1.3 handshake can *negotiate*) plus the TLS 1.2
 * suites and the GREASE placeholder that real Chrome places in the *offered*
 * ClientHello list for middlebox compatibility. Values come from the canonical
 * IANA table in `../iana/cipher-suites.ts`.
 */
export function cipherSuiteToWire(suite: CipherSuite): number {
    const code = CIPHER_SUITE_CODES[suite];
    if (code === undefined) {
        throw new TlsHandshakeError("client_hello", {
            cause: new Error(`unknown cipher suite: ${suite}`),
        });
    }
    return code;
}

/**
 * Build a ClientHello handshake message from the given config.
 *
 * Serializes the full handshake message (header + body) with extensions for SNI,
 * supported_versions, key_share, signature_algorithms, and (optionally) ALPN.
 * The (EC)DHE public keys come from `keyPairs` (already generated by the caller
 * via @browsercore/crypto).
 *
 * When `config.grease` is enabled, a random 0x?a?a sentinel is drawn per slot
 * (from `random`) — cipher list head, leading extension, key-share group,
 * supported_versions head, trailing extension — matching real Chrome (RFC 8701;
 * golden chrome-131: cipher 0x5a5a, ext 0x4a4a, keyshare/groups 0xcaca). The
 * supported_groups head is NOT drawn: it structurally reuses the key-share
 * group sentinel (key_share ⊆ supported_groups — see `drawGreaseSentinels`).
 * The `random` source and `provider` are required (no singleton
 * fallback) so callers control all randomness; tests pin `random` for
 * deterministic sentinels.
 *
 * When `psk` is supplied, the `pre_shared_key` extension (RFC 8446 §4.2.11) is
 * appended as the ABSOLUTE last extension — after the trailing GREASE and the
 * padding extension (BoringSSL: "The PSK extension must be last, including
 * after the padding", ssl/extensions.cc `ssl_add_clienthello_tlsext`). Its
 * binder is a ZERO placeholder of the ticket hash's length; the caller
 * computes the real binder over the truncated message afterwards (see
 * `session/binder.ts` — truncate → `computePskBinder` → `patchPskBinder`,
 * BoringSSL's build-then-patch order in ssl/handshake_client.cc
 * `ssl_add_client_hello`). The padding probe includes the PSK extension's
 * bytes (bssl:extensions.cc adds `psk_extension_len` into the header length
 * before choosing the padding). Without `psk` the output is byte-identical to
 * a non-resuming ClientHello (no ext 41 bytes anywhere).
 */
export function buildClientHello(
    config: ClientHelloConfig,
    keyPairs: readonly KeyPair[],
    random: () => number,
    provider: CryptoProvider,
    cookie?: Uint8Array,
    psk?: PskIdentity,
): Uint8Array {
    // Opaque extensions are validated BEFORE anything is built: a profile that
    // names a type the builder owns (or one absent from extensionOrder, or one
    // twice) is a configuration error, not a silently-dropped extension.
    const opaqueByType = validateOpaqueExtensions(config);
    const sentinels = config.grease ? drawGreaseSentinels(random) : undefined;
    // OPT-IN per profile (`greaseSignatureAlgorithms`, default false). Drawn
    // independently of every other GREASE slot — the capture's 39 connections
    // show it coinciding with another slot only at the random rate. Drawn even
    // when `grease` is false: the flag is its own switch (RFC 8701 §2: "A
    // client MAY select one or more GREASE signature algorithm values and
    // advertise them in the 'signature_algorithms' … extensions, if sent.").
    const greaseSignatureAlgorithm = config.greaseSignatureAlgorithms === true
        ? generateGreaseValue(random)
        : undefined;

    const randomBytes = provider.randomBytes(32);
    const sessionId = provider.randomBytes(32);
    const compressionMethods = new Uint8Array([0x00]);

    const cipherWires: number[] = config.cipherSuites.map((suite, i) => {
        if (suite === undefined) {
            throw new TlsHandshakeError("client_hello", {
                cause: new Error(`cipher suite at index ${i} is missing`),
            });
        }
        return cipherSuiteToWire(suite);
    });
    if (cipherWires.length > 0 && sentinels !== undefined) {
        // The length guard above narrows the element to `number`, so this read
        // satisfies noUncheckedIndexedAccess without a non-null assertion.
        const first = cipherWires[0];
        if (first !== undefined && isGreaseValue(first)) {
            cipherWires[0] = sentinels.cipherSuite;
        } else {
            cipherWires.unshift(sentinels.cipherSuite);
        }
    }
    const cipherSuitesBytes = new Uint8Array(cipherWires.length * 2);
    for (let i = 0; i < cipherWires.length; i++) {
        const wire = cipherWires[i];
        /* v8 ignore next 3 */
        if (wire === undefined) {
            throw new TlsHandshakeError("client_hello", {
                cause: new Error(`cipher suite wire at index ${i} is missing`),
            });
        }
        cipherSuitesBytes[i * 2] = (wire >> 8) & 0xff;
        cipherSuitesBytes[i * 2 + 1] = wire & 0xff;
    }

    // Build base extensions (with zero padding) to measure the ClientHello size.
    // The GREASE sentinels are drawn once above so the probe and the padded
    // rebuild emit byte-identical sentinel values. The PSK extension bytes
    // (zero-placeholder binder) are deterministic, so the probe and the padded
    // rebuild carry byte-identical pre_shared_key extensions.
    const pskExtensionBytes = psk === undefined
        ? undefined
        : wrapExtension(ExtensionType.PRE_SHARED_KEY, buildPskExtensionBody(psk));
    const baseExtensions = buildClientHelloExtensions(
        config, keyPairs, sentinels, provider, random, greaseSignatureAlgorithm, opaqueByType, cookie, 0, pskExtensionBytes,
    );

    // Record padding (RFC 7685 / RFC 8446 §4.1.2): measure the base ClientHello
    // (extensions built with zero padding), then rebuild with the computed
    // padding body so the total message hits `config.recordPadding` bytes.
    // `baseExtensions` already carries the appended PSK extension, so the
    // probe includes the PSK bytes — BoringSSL folds `psk_extension_len` into
    // the header length before choosing the padding (ssl/extensions.cc
    // `ssl_add_clienthello_tlsext`).
    let finalExtensions = baseExtensions;
    if (config.recordPadding !== undefined) {
        const bodyLenProbe =
            2 + randomBytes.length + 1 + sessionId.length +
            2 + cipherSuitesBytes.length +
            1 + compressionMethods.length +
            2 + baseExtensions.length;
        const probeMessageSize = 4 + bodyLenProbe;
        const paddingAmount = computePaddingExtensionBody(probeMessageSize, config);
        if (paddingAmount > 0) {
            finalExtensions = buildClientHelloExtensions(
                config, keyPairs, sentinels, provider, random, greaseSignatureAlgorithm, opaqueByType,
                cookie, paddingAmount, pskExtensionBytes,
            );
        }
    }

    const bodyLen =
        2 + randomBytes.length + 1 + sessionId.length +
        2 + cipherSuitesBytes.length +
        1 + compressionMethods.length +
        2 + finalExtensions.length;

    const message = new Uint8Array(1 + 3 + bodyLen);
    let o = 0;
    message[o++] = HandshakeType.CLIENT_HELLO;
    message[o++] = (bodyLen >> 16) & 0xff;
    message[o++] = (bodyLen >> 8) & 0xff;
    message[o++] = bodyLen & 0xff;
    message[o++] = (TLS_1_2_WIRE_VERSION >> 8) & 0xff;
    message[o++] = TLS_1_2_WIRE_VERSION & 0xff;
    message.set(randomBytes, o);
    o += randomBytes.length;
    message[o++] = sessionId.length & 0xff;
    message.set(sessionId, o);
    o += sessionId.length;
    message[o++] = (cipherSuitesBytes.length >> 8) & 0xff;
    message[o++] = cipherSuitesBytes.length & 0xff;
    message.set(cipherSuitesBytes, o);
    o += cipherSuitesBytes.length;
    message[o++] = compressionMethods.length & 0xff;
    message.set(compressionMethods, o);
    o += compressionMethods.length;
    message[o++] = (finalExtensions.length >> 8) & 0xff;
    message[o++] = finalExtensions.length & 0xff;
    message.set(finalExtensions, o);

    return message;
}

/**
 * One extension of a serialized ClientHello, split WITHOUT type validation.
 *
 * Deliberately NOT {@link parseExtensions}: profiles may carry opaque
 * extensions whose 16-bit type is outside the known set (BoringSSL's
 * provisional `trust_anchors`, 0xca34, is one), and ClientHello_2 must carry
 * those bytes over verbatim. Only the wire framing (type/length/data) is read.
 */
interface RawClientHelloExtension {
    readonly type: number;
    readonly data: Uint8Array;
}

/** The pieces of ClientHello_1 {@link deriveClientHelloAfterHelloRetryRequest} reuses. */
interface SplitClientHello {
    /**
     * Bytes from the 4-byte handshake header through the compression methods —
     * everything before the 2-byte extensions-length field, copied verbatim.
     */
    readonly prefix: Uint8Array;
    /** Extensions in wire order. */
    readonly extensions: readonly RawClientHelloExtension[];
}

/**
 * Split a serialized ClientHello into its carried-over prefix and raw
 * extensions (see {@link RawClientHelloExtension}). Throws a typed
 * `client_hello` error on truncation or a length that disagrees with the
 * message; the driver only ever feeds it bytes this module built, so these
 * guards exist for direct callers and tests.
 */
function malformedClientHelloForRetry(detail: string): TlsHandshakeError {
    return new TlsHandshakeError("client_hello", {
        cause: new Error(`cannot derive ClientHello_2 from a malformed ClientHello: ${detail}`),
    });
}

function splitClientHelloForRetry(clientHello: Uint8Array): SplitClientHello {
    if (clientHello.length < 4) {
        throw malformedClientHelloForRetry(`message shorter than a handshake header (${clientHello.length} bytes)`);
    }
    // The length guard above proves bytes 0..3 exist, so the reads need no
    // undefined fallback (a `?? 0` here would be an unreachable branch).
    const type = clientHello[0] as number;
    if (type !== HandshakeType.CLIENT_HELLO) {
        throw malformedClientHelloForRetry(`handshake type 0x${type.toString(16)} is not client_hello`);
    }
    const declaredLength = ((clientHello[1] as number) << 16) | ((clientHello[2] as number) << 8) | (clientHello[3] as number);
    if (declaredLength !== clientHello.length - 4) {
        throw malformedClientHelloForRetry(
            `handshake length ${declaredLength} does not match the ${clientHello.length - 4}-byte body`,
        );
    }

    const byteAt = (offset: number): number => {
        const value = clientHello[offset];
        if (value === undefined) {
            throw malformedClientHelloForRetry(`body truncated at offset ${offset}`);
        }
        return value;
    };

    // legacy_version(2) + random(32)
    let o = 4 + 2 + 32;
    const sessionIdLength = byteAt(o);
    o += 1 + sessionIdLength;
    const cipherSuitesLength = (byteAt(o) << 8) | byteAt(o + 1);
    o += 2 + cipherSuitesLength;
    const compressionMethodsLength = byteAt(o);
    o += 1 + compressionMethodsLength;
    const extensionsLengthOffset = o;
    const extensionsLength = (byteAt(o) << 8) | byteAt(o + 1);
    o += 2;
    if (o + extensionsLength > clientHello.length) {
        throw malformedClientHelloForRetry(
            `extensions length ${extensionsLength} exceeds the ${clientHello.length - o} bytes that follow`,
        );
    }
    const end = o + extensionsLength;
    const extensions: RawClientHelloExtension[] = [];
    while (o < end) {
        if (o + 4 > end) {
            throw malformedClientHelloForRetry(`extension header truncated at offset ${o}`);
        }
        const extType = (byteAt(o) << 8) | byteAt(o + 1);
        const dataLength = (byteAt(o + 2) << 8) | byteAt(o + 3);
        o += 4;
        if (o + dataLength > end) {
            throw malformedClientHelloForRetry(`extension type 0x${extType.toString(16)} data truncated at offset ${o}`);
        }
        extensions.push({ type: extType, data: clientHello.subarray(o, o + dataLength) });
        o += dataLength;
    }
    return { prefix: clientHello.subarray(0, extensionsLengthOffset), extensions };
}

/**
 * Where `buildClientHello` would place the HRR cookie among the carried-over
 * extensions: after every profile-ordered extension and BEFORE the tail the
 * builder appends itself (the appended PADDING, the trailing GREASE extension,
 * and the pre_shared_key, which RFC 8446 §4.2.11 requires to stay last).
 *
 * The tail items are recognised structurally: PSK by its type; the trailing
 * GREASE by a GREASE type whose body is the single 0x00 byte the builder
 * emits; PADDING by its type. An in-order PADDING at the very end of a profile
 * is indistinguishable from an appended one, so it is skipped too — the cookie
 * still lands after the profile's other extensions, which is what the wire
 * contract (cookie present, PSK last) requires.
 */
function cookieInsertionIndex(extensions: readonly RawClientHelloExtension[]): number {
    let index = extensions.length;
    const last = extensions[index - 1];
    if (last !== undefined && last.type === ExtensionType.PRE_SHARED_KEY) {
        index--;
    }
    const trailingGrease = extensions[index - 1];
    if (trailingGrease !== undefined && isGreaseValue(trailingGrease.type) && trailingGrease.data.length === 1) {
        index--;
    }
    const appendedPadding = extensions[index - 1];
    if (appendedPadding !== undefined && appendedPadding.type === ExtensionType.PADDING) {
        index--;
    }
    return index;
}

/**
 * Derive the second ClientHello of a HelloRetryRequest from the first one's
 * ENCODED BYTES (RFC 8446 §4.1.2).
 *
 * The RFC is literal: "the client MUST send the same ClientHello without
 * modification, except as follows: … replacing the list of shares with a list
 * containing a single KeyShareEntry from the indicated group … Removing the
 * early_data extension … Including a cookie extension if one was provided".
 * Rebuilding with fresh randomness (the pre-0.6.8 behaviour) regenerates the
 * `legacy_session_id`, every GREASE slot and the ECH GREASE payload, which
 * real servers reject — Chrome 158's captured CH2 is byte-identical to its
 * CH1 except the key_share body.
 *
 * Carried over unchanged: handshake random, session id, cipher suites,
 * compression methods, and every extension except key_share/early_data/cookie
 * — including all GREASE values, extension order and lengths, the ECH GREASE
 * bytes, ALPS/SCT/EMS, and any opaque profile extension. The 4-byte handshake
 * header and both length prefixes are re-encoded for the new size; the record
 * header is the caller's (`writeRecord`), unchanged.
 *
 * @param firstClientHello   The exact ClientHello_1 handshake message sent.
 * @param selectedGroup      The group named by the HRR key_share. When
 *                           undefined (a nonconformant HRR that omitted it),
 *                           the original share list is kept.
 * @param keyPairs           The fresh pair(s) for `selectedGroup`
 *                           (`generateKeyShares([selectedGroup])`); exactly
 *                           one KeyShareEntry is emitted — no GREASE entry.
 * @param cookie             The HRR cookie to echo, if one was provided.
 * @param dropPreSharedKey   Remove the carried `pre_shared_key` extension.
 *                           The driver sets this when the HRR selected a
 *                           cipher whose PRF hash differs from the ticket's:
 *                           the binder could never verify, so the offer must
 *                           not stay on the wire (bssl:extensions.cc
 *                           `should_offer_psk`). Without this the stale CH1
 *                           binder would draw a fatal `decrypt_error`.
 */
export function deriveClientHelloAfterHelloRetryRequest(
    firstClientHello: Uint8Array,
    selectedGroup: NamedGroup | undefined,
    keyPairs: readonly KeyPair[],
    cookie?: Uint8Array,
    dropPreSharedKey = false,
): Uint8Array {
    const { prefix, extensions } = splitClientHelloForRetry(firstClientHello);

    const carried: RawClientHelloExtension[] = [];
    for (const extension of extensions) {
        // RFC 8446 §4.1.2: remove early_data from the retry ClientHello. This
        // client offers none today; the branch keeps the rule explicit.
        if (extension.type === ExtensionType.EARLY_DATA) {
            continue;
        }
        if (extension.type === ExtensionType.PRE_SHARED_KEY && dropPreSharedKey) {
            continue;
        }
        if (extension.type === ExtensionType.KEY_SHARE && selectedGroup !== undefined) {
            const pair = keyPairs[0];
            if (pair === undefined) {
                throw new TlsHandshakeError("client_hello", {
                    cause: new Error("no key share was generated for the HelloRetryRequest-selected group"),
                });
            }
            // Single KeyShareEntry for the indicated group — no GREASE entry.
            carried.push({ type: extension.type, data: encodeKeyShareClient([pair]) });
            continue;
        }
        carried.push(extension);
    }

    // RFC 8446 §4.2.2: echo the cookie when the HRR carried one. Zero-length
    // cookies are ignored, matching buildClientHello's own guard.
    if (cookie !== undefined && cookie.length > 0) {
        carried.splice(cookieInsertionIndex(carried), 0, {
            type: ExtensionType.COOKIE,
            data: encodeCookie(cookie),
        });
    }

    const wrapped = carried.map((extension) => wrapExtension(extension.type, extension.data));
    let extensionsTotal = 0;
    for (const part of wrapped) {
        extensionsTotal += part.length;
    }
    const extensionBlock = new Uint8Array(2 + extensionsTotal);
    extensionBlock[0] = (extensionsTotal >> 8) & 0xff;
    extensionBlock[1] = extensionsTotal & 0xff;
    let offset = 2;
    for (const part of wrapped) {
        extensionBlock.set(part, offset);
        offset += part.length;
    }

    const bodyLength = prefix.length - 4 + extensionBlock.length;
    const message = new Uint8Array(4 + bodyLength);
    message[0] = HandshakeType.CLIENT_HELLO;
    message[1] = (bodyLength >> 16) & 0xff;
    message[2] = (bodyLength >> 8) & 0xff;
    message[3] = bodyLength & 0xff;
    message.set(prefix.subarray(4), 4);
    message.set(extensionBlock, prefix.length);
    return message;
}

/**
 * Validate {@link ClientHelloConfig.opaqueExtensions} and return them as a
 * type → body map for the emission loop.
 *
 * Fail loudly (the builder's `client_hello` typed error) on the three profile
 * mistakes the brief calls out:
 * - a type that is NOT in `extensionOrder` — the builder emits each opaque
 *   extension at the position its type has in `extensionOrder`, so a type
 *   absent from the order has no position and would be silently dropped;
 * - a type the builder ENCODES ITSELF (the `encodeExtensionBody` switch plus
 *   the HRR cookie) — emitting both would duplicate the extension and let a
 *   profile override bytes the builder owns;
 * - the same type listed twice — RFC 8446 §4.2 forbids duplicate extension
 *   types, and the emission loop's map would silently keep only the last.
 */
function validateOpaqueExtensions(config: ClientHelloConfig): ReadonlyMap<number, Uint8Array> {
    const opaque = config.opaqueExtensions;
    if (opaque === undefined) {
        return new Map();
    }
    const byType = new Map<number, Uint8Array>();
    for (const extension of opaque) {
        const typeHex = `0x${extension.type.toString(16).padStart(4, "0")}`;
        if (byType.has(extension.type)) {
            throw new TlsHandshakeError("client_hello", {
                cause: new Error(`opaque extension type ${typeHex} is listed twice in opaqueExtensions`),
            });
        }
        if (!config.extensionOrder.includes(extension.type)) {
            throw new TlsHandshakeError("client_hello", {
                cause: new Error(
                    `opaque extension type ${typeHex} is not in extensionOrder — the builder emits opaque extensions at their extensionOrder position, so it would be dropped`,
                ),
            });
        }
        if (BUILDER_ENCODED_EXTENSION_TYPES.has(extension.type)) {
            throw new TlsHandshakeError("client_hello", {
                cause: new Error(
                    `opaque extension type ${typeHex} is encoded by the builder itself — pass its value through the matching ClientHelloConfig field instead of opaqueExtensions`,
                ),
            });
        }
        byType.set(extension.type, extension.body);
    }
    return byType;
}

function buildClientHelloExtensions(
    config: ClientHelloConfig,
    keyPairs: readonly KeyPair[],
    sentinels: GreaseSentinels | undefined,
    provider: CryptoProvider,
    random: () => number,
    greaseSignatureAlgorithm: number | undefined,
    opaqueByType: ReadonlyMap<number, Uint8Array>,
    cookie?: Uint8Array,
    paddingAmount = 0,
    pskExtensionBytes?: Uint8Array,
): Uint8Array {
    const order = sentinels === undefined
        ? [...config.extensionOrder]
        : [sentinels.leadingExtension, ...config.extensionOrder];

    const parts: Uint8Array[] = [];
    let paddingInOrder = false;
    for (const type of order) {
        if (type === ExtensionType.PADDING) {
            paddingInOrder = true;
        }
        // An OPAQUE extension's bytes come from the profile verbatim; the
        // builder must NOT run its own encoder for that type (validation has
        // already rejected any type the builder owns). Emitted at the position
        // `type` has in extensionOrder — the loop's order.
        const opaqueBody = opaqueByType.get(type);
        if (opaqueBody !== undefined) {
            parts.push(wrapExtension(type, opaqueBody));
            continue;
        }
        const body = encodeExtensionBody(type, config, keyPairs, sentinels, provider, paddingAmount, random, greaseSignatureAlgorithm);
        // Unknown extension types return undefined (no encoder). Skip them so
        // they don't bloat the ClientHello. GREASE, padding, SCT, EMS, etc. all
        // legitimately produce zero-length bodies — they must still be emitted.
        if (body === undefined) { continue; }
        parts.push(wrapExtension(type, body));
    }

    // RFC 8446 §4.2.2: when the server sent a cookie in HelloRetryRequest, the
    // client MUST echo it in the new ClientHello. The cookie extension is
    // appended after the profile's extensions so the original fingerprint order
    // is preserved.
    if (cookie !== undefined && cookie.length > 0) {
        parts.push(wrapExtension(ExtensionType.COOKIE, encodeCookie(cookie)));
    }

    // When padding is needed and the PADDING extension was not in the profile's
    // extension order, append it at the very end (real browsers place it last).
    if (!paddingInOrder && paddingAmount > 0) {
        parts.push(wrapExtension(ExtensionType.PADDING, new Uint8Array(paddingAmount)));
    }

    // RFC 8701: Chrome appends a trailing GREASE extension as the absolute last
    // extension on the wire (after padding), with an INDEPENDENTLY drawn
    // 0x?a?a type (never equal to the leading GREASE extension — RFC 8446 §4.2
    // forbids duplicate extension types). Its body is a single 0x00 byte:
    // golden chrome-131 terminates with `5a5a 0001 00`.
    if (sentinels !== undefined) {
        parts.push(wrapExtension(sentinels.trailingExtension, new Uint8Array(1)));
    }

    // RFC 8446 §4.2.11: the pre_shared_key extension MUST be the last
    // extension on the wire — after the padding extension AND after the
    // trailing GREASE ("The PSK extension must be last, including after the
    // padding", bssl:extensions.cc `ssl_add_clienthello_tlsext`; servers
    // reject otherwise with SSL_R_PRE_SHARED_KEY_MUST_BE_LAST →
    // illegal_parameter). The body carries a zero placeholder binder; the
    // caller patches the real binder post-serialization (session/binder.ts).
    if (pskExtensionBytes !== undefined) {
        parts.push(pskExtensionBytes);
    }

    let total = 0;
    for (const p of parts) {
        total += p.length;
    }
    const out = new Uint8Array(total);
    let o = 0;
    for (const p of parts) {
        out.set(p, o);
        o += p.length;
    }
    return out;
}

function encodeExtensionBody(
    type: number,
    config: ClientHelloConfig,
    keyPairs: readonly KeyPair[],
    sentinels: GreaseSentinels | undefined,
    provider: CryptoProvider,
    paddingAmount = 0,
    random: () => number,
    greaseSignatureAlgorithm?: number,
): Uint8Array | undefined {
    switch (type) {
        case ExtensionType.SERVER_NAME:
            // RFC 6066 §3: "Literal IPv4 and IPv6 addresses are not permitted
            // in 'HostName'"; Chrome sends NO server_name extension for an
            // IP-literal host. The gate Chrome uses is HostIsIPAddressNoBrackets
            // (net/socket/ssl_client_socket_impl.cc:144-150), which calls
            // IPAddress::AssignFromIPLiteral → internal::ParseIPLiteralToBytes
            // (net/base/ip_address.h:124-153) — the SAME url::IPv4/IPv6
            // parsers the certificate matcher's canonicalizer runs; Chrome
            // never sees non-canonical spellings there because GURL rewrites
            // them at URL level. classifyIpHost is that one shared
            // classification (see certificates/hostname.ts): an IPv4/IPv6
            // literal — bare or bracketed — suppresses the extension, and a
            // BROKEN (IP-like but invalid) name is suppressed too, FAIL
            // CLOSED: in Chrome such a URL never reaches TLS at all
            // (CanonicalizeHost clears a BROKEN host, net/base/url_util.cc —
            // navigation fails before any socket), so there is no Chrome SNI
            // datum to copy for it. Returning undefined omits the extension
            // (the builder skips undefined bodies). The name still drives the
            // certificate identity check — only the WIRE extension is
            // suppressed.
            return classifyIpHost(config.serverName) === undefined
                ? encodeServerNameList(config.serverName)
                : undefined;
        case ExtensionType.STATUS_REQUEST:
            return encodeStatusRequest();
        case ExtensionType.SUPPORTED_GROUPS:
            return encodeSupportedGroups(config.supportedGroups ?? config.keyShareGroups, sentinels?.supportedGroups);
        case ExtensionType.EC_POINT_FORMATS:
            return encodeEcPointFormats(config.ecPointFormats);
        case ExtensionType.SIGNATURE_ALGORITHMS:
            return encodeSignatureAlgorithms(config.signatureAlgorithms, greaseSignatureAlgorithm);
        case ExtensionType.APPLICATION_LAYER_PROTOCOL_NEGOTIATION:
            // RFC 7301 §3.1: the ALPN extension body is a ProtocolNameList,
            // which carries AT LEAST one ProtocolName — an empty list is
            // rejected by peers with decode_error (OpenSSL
            // tls_parse_ctos_alpn "bad extension"). A profile that lists ext
            // 16 without protocols cannot advertise a valid empty list, so
            // the extension is OMITTED instead.
            return config.alpnProtocols !== undefined && config.alpnProtocols.length > 0
                ? encodeAlpn(config.alpnProtocols)
                : undefined;
        case ExtensionType.APPLICATION_SETTINGS:
            return encodeApplicationSettings(config.alpnProtocols);
        case ExtensionType.APPLICATION_SETTINGS_OLD:
            return encodeApplicationSettings(config.alpnProtocols);
        case ExtensionType.ENCRYPTED_CLIENT_HELLO:
            return encodeEchGrease(provider, random);
        case ExtensionType.SIGNED_CERTIFICATE_TIMESTAMP:
            return new Uint8Array(0);
        case ExtensionType.EXTENDED_MASTER_SECRET:
            return new Uint8Array(0);
        case ExtensionType.COMPRESS_CERTIFICATE:
            return encodeCompressCertificate();
        case ExtensionType.SESSION_TICKET:
            return new Uint8Array(0);
        case ExtensionType.PRE_SHARED_KEY:
            // No PSK identities to offer — skip the extension entirely.
            // RFC 8446 §4.2.11 requires PSK to have ≥7 bytes and be the LAST
            // extension. Sending an empty body mid-order causes server rejection.
            return undefined;
        case ExtensionType.SUPPORTED_VERSIONS:
            return encodeSupportedVersionsClient(
                config.supportedVersions,
                sentinels?.supportedVersions,
            );
        case ExtensionType.PSK_KEY_EXCHANGE_MODES:
            return encodePskKeyExchangeModes();
        case ExtensionType.KEY_SHARE:
            return encodeKeyShareClient(keyPairs, sentinels?.keyShareGroup);
        case ExtensionType.PADDING:
            // RFC 7685: the body is a run of zero bytes. The length is computed
            // by the caller via computePaddingExtensionBody and threaded through.
            return new Uint8Array(paddingAmount);
        case ExtensionType.RENEGOTIATION_INFO:
            return encodeRenegotiationInfo();
        default:
            if (isGreaseValue(type)) {
                return new Uint8Array(0);
            }
            // Unknown extension type (e.g. extended_random 0x1c, or 0x22 in the
            // firefox-128 profile): return undefined so the caller skips it.
            return undefined;
    }
}

function encodeSupportedGroups(groups: readonly NamedGroup[], greaseValue?: number): Uint8Array {
    // Emit ALL offered groups verbatim — including post-quantum hybrids like
    // X25519MLKEM768 (0x11ec). They must appear in supported_groups for the
    // JA3/JA4 fingerprint to match real browsers. The crypto backend falls back
    // to the classical X25519 half if a server actually selects a hybrid.
    // Chrome prepends a GREASE group when grease is enabled.
    const totalGroups = greaseValue === undefined ? groups.length : groups.length + 1;
    const out = new Uint8Array(2 + totalGroups * 2);
    out[0] = ((totalGroups * 2) >> 8) & 0xff;
    out[1] = (totalGroups * 2) & 0xff;
    let offset = 2;
    if (greaseValue !== undefined) {
        out[0 + offset - 2] = ((totalGroups * 2) >> 8) & 0xff; // already set above
        out[offset] = (greaseValue >> 8) & 0xff;
        out[offset + 1] = greaseValue & 0xff;
        offset += 2;
    }
    for (let i = 0; i < groups.length; i++) {
        const group = groups[i];
        if (group === undefined) {
            throw new TlsHandshakeError("client_hello", {
                cause: new Error(`supported group at index ${i} is missing`),
            });
        }
        const wire = namedGroupToWire(group);
        out[offset + i * 2] = (wire >> 8) & 0xff;
        out[offset + i * 2 + 1] = wire & 0xff;
    }
    return out;
}

/** Default EC point formats: uncompressed (0x00) only. */
const DEFAULT_EC_POINT_FORMATS: readonly number[] = [0x00];

/**
 * Encode the `ec_point_formats` extension body from config.
 *
 * Defaults to `[0x00]` (uncompressed) when the profile omits the field. Real
 * browsers list `[0x01, 0x00]` (ansiX962_compressed_prime + uncompressed) — the
 * exact ordering is a fingerprint signal, so it flows from the profile.
 */
function encodeEcPointFormats(formats: readonly number[] | undefined): Uint8Array {
    const list = formats ?? DEFAULT_EC_POINT_FORMATS;
    const out = new Uint8Array(1 + list.length);
    out[0] = list.length & 0xff;
    for (let i = 0; i < list.length; i++) {
        const fmt = list[i];
        /* v8 ignore next 3 */
        if (fmt === undefined) {
            throw new TlsHandshakeError("client_hello", {
                cause: new Error(`EC point format at index ${i} is missing`),
            });
        }
        out[1 + i] = fmt & 0xff;
    }
    return out;
}

/**
 * Encode the ALPS (application_settings) extension body.
 *
 * ALPS is h2-specific by design (the settings travel in HTTP/2 SETTINGS), so
 * real Chrome advertises ONLY "h2" here even though the ALPN extension carries
 * the full h2+http/1.1 list — golden chrome-131 sends `00 03 02 'h2'` (5B).
 * When the offered ALPN list contains no h2, the extension is omitted
 * entirely (returning undefined makes the caller skip it).
 */
function encodeApplicationSettings(alpnProtocols: readonly string[] | undefined): Uint8Array | undefined {
    const offered = alpnProtocols !== undefined && alpnProtocols.length > 0 ? alpnProtocols : ["h2"];
    if (!offered.includes("h2")) {
        return undefined;
    }
    return encodeAlpn(["h2"]);
}

/** Default compress_certificate algorithms: brotli (0x02) only. */
// DEFAULT_COMPRESS_ALGORITHMS removed — compress_certificate is now skipped.

/**
 * Encode the `compress_certificate` extension body (RFC 8879) from config.
 *
 * Defaults to `[0x02]` (brotli) when the profile omits the field. Real Chrome
 * lists `[0x02, 0x01, 0x03]` (brotli, zlib, zstd) — the exact ordering and set
 * are fingerprint signals, so they flow from the profile.
 */
// encodeCompressCertificate removed — we skip the compress_certificate extension
// because we have no certificate decompression implementation. See the
// COMPRESS_CERTIFICATE case in encodeExtensionBody above.

function encodePskKeyExchangeModes(): Uint8Array {
    return new Uint8Array([0x01, 0x01]);
}

function encodeStatusRequest(): Uint8Array {
    return new Uint8Array([0x01, 0x00, 0x00, 0x00, 0x00]);
}

/**
 * ECH GREASE — byte-shape replicated from real Chrome 131 and Firefox 133
 * wire captures (browsercore-testing captures, tls/client_hello.bin per profile):
 *
 *   00 00 01 00 01 <1 random> | 00 20 <32 random enc> | <2B len> <random payload>
 *
 * Both browsers emit exactly this shape (218 bytes total for Chrome, 186 for
 * Firefox — only the payload length differs). The middle fields are opaque to
 * any observer: a real client HPKE-seals a dummy inner ClientHello with an
 * ephemeral key, so the enc/payload bytes are ciphertext that never repeats.
 * Matching the observed shape is what strict ECH-aware edges
 * (Cloudflare/BoringSSL) accept; a spec-shaped body with an empty enc gets
 * the ClientHello rejected with decode_error. JA3/JA4 hash only the extension
 * type code, so the goal here is server acceptance with fresh randomness.
 *
 * The PAYLOAD LENGTH is drawn uniformly from {@link ECH_GREASE_PAYLOAD_LENGTHS}
 * = {144,176,208,240} — BoringSSL `setup_ech_grease`'s rule (see the constant
 * for the citation), which matches the real Chrome 158 capture's four observed
 * lengths. It applies to EVERY profile that sends ECH GREASE; there is no
 * per-profile switch. The draw uses the injected `random` source (like every
 * other GREASE slot), so tests can pin it and production traffic never depends
 * on Math.random.
 */
function encodeEchGrease(provider: CryptoProvider, random: () => number): Uint8Array {
    const enc = provider.randomBytes(32);
    const lengthIndex = Math.floor(random() * ECH_GREASE_PAYLOAD_LENGTHS.length);
    const payloadLength = ECH_GREASE_PAYLOAD_LENGTHS[lengthIndex];
    /* v8 ignore next 3 -- ECH_GREASE_PAYLOAD_LENGTHS.length === 4 is a constant; the guard only satisfies noUncheckedIndexedAccess */
    if (payloadLength === undefined) {
        throw new TlsHandshakeError("client_hello", {
            cause: new Error("encodeEchGrease: unreachable — ECH_GREASE_PAYLOAD_LENGTHS is empty"),
        });
    }
    const payload = provider.randomBytes(payloadLength);
    const body = new Uint8Array(6 + 2 + enc.length + 2 + payload.length);
    body.set([0x00, 0x00, 0x01, 0x00, 0x01], 0);
    const jitter = provider.randomBytes(1)[0];
    /* v8 ignore next -- randomBytes(1) always yields a byte */
    body[5] = jitter ?? 0x00;
    body[6] = 0x00; // enc length: 32
    body[7] = 0x20;
    body.set(enc, 8);
    const o = 8 + enc.length;
    body[o] = (payload.length >> 8) & 0xff;
    body[o + 1] = payload.length & 0xff;
    body.set(payload, o + 2);
    return body;
}

/**
 * compress_certificate (RFC 8879) — advertise exactly what real Chrome
 * advertises: one algorithm, brotli (0x0002). Byte-identical to the golden
 * chrome-131 capture (`02 00 02`). Honored at the Certificate stage via the
 * injected CompressionProvider (see CompressedCertificate handling); the
 * caller strips ext 27 when no provider is injected.
 */
function encodeCompressCertificate(): Uint8Array {
    return new Uint8Array([0x02, 0x00, 0x02]);
}

function encodeRenegotiationInfo(): Uint8Array {
    return new Uint8Array([0x00]);
}

/**
 * Encode a cookie extension body (RFC 8446 §4.2.2).
 *
 * Layout: `cookie_length(2) || cookie`. The cookie is an opaque blob the server
 * sent in HelloRetryRequest; the client echoes it verbatim.
 */
function encodeCookie(cookie: Uint8Array): Uint8Array {
    const out = new Uint8Array(2 + cookie.length);
    out[0] = (cookie.length >> 8) & 0xff;
    out[1] = cookie.length & 0xff;
    out.set(cookie, 2);
    return out;
}

function wrapExtension(type: number, data: Uint8Array): Uint8Array {
    const out = new Uint8Array(2 + 2 + data.length);
    out[0] = (type >> 8) & 0xff;
    out[1] = type & 0xff;
    out[2] = (data.length >> 8) & 0xff;
    out[3] = data.length & 0xff;
    out.set(data, 4);
    return out;
}

function encodeServerNameList(serverName: string): Uint8Array {
    const nameBytes = new TextEncoder().encode(serverName);
    if (nameBytes.length > 0xffff) {
        throw new TlsHandshakeError("client_hello", {
            cause: new Error("SNI server_name exceeds 65535 bytes"),
        });
    }
    const entry = new Uint8Array(1 + 2 + nameBytes.length);
    entry[0] = 0;
    entry[1] = (nameBytes.length >> 8) & 0xff;
    entry[2] = nameBytes.length & 0xff;
    entry.set(nameBytes, 3);
    const out = new Uint8Array(2 + entry.length);
    out[0] = (entry.length >> 8) & 0xff;
    out[1] = entry.length & 0xff;
    out.set(entry, 2);
    return out;
}

function encodeSupportedVersionsClient(versions: readonly ProtocolVersion[], greaseValue?: number): Uint8Array {
    // Chrome advertises [GREASE, TLS 1.3, TLS 1.2] in supported_versions. The
    // leading GREASE version (0x?a?a) is drawn independently for this slot
    // (golden chrome-131: supported_versions 0x4a4a while the cipher list
    // carries 0x5a5a). TLS 1.2 (0x0303) is appended for
    // middlebox compatibility even though the handshake only negotiates TLS 1.3:
    // omitting it is a fingerprint signal that distinguishes this client from
    // real Chrome, and some middleboxes force a downgrade when 1.2 is absent.
    const allVersions: number[] = [];
    if (greaseValue !== undefined) {
        allVersions.push(greaseValue);
    }
    for (let i = 0; i < versions.length; i++) {
        const version = versions[i];
        if (version === undefined) {
            throw new TlsHandshakeError("client_hello", {
                cause: new Error(`supported version at index ${i} is missing`),
            });
        }
        allVersions.push(version.wire);
    }
    if (!allVersions.includes(TLS_1_2_WIRE_VERSION)) {
        allVersions.push(TLS_1_2_WIRE_VERSION);
    }
    const out = new Uint8Array(1 + allVersions.length * 2);
    out[0] = (allVersions.length * 2) & 0xff;
    for (let i = 0; i < allVersions.length; i++) {
        const wire = allVersions[i];
        /* v8 ignore next 3 */
        if (wire === undefined) {
            throw new TlsHandshakeError("client_hello", {
                cause: new Error(`supported version wire at index ${i} is missing`),
            });
        }
        out[1 + i * 2] = (wire >> 8) & 0xff;
        out[1 + i * 2 + 1] = wire & 0xff;
    }
    return out;
}

function encodeKeyShareClient(
    keyPairs: readonly KeyPair[],
    greaseGroup?: number,
): Uint8Array {
    // Emit ALL offered key pairs — including post-quantum hybrid groups like
    // X25519MLKEM768 (0x11ec). They must appear in the key_share extension for
    // the JA3/JA4 fingerprint to match real browsers. The crypto backend
    // generates an X25519 key tagged with the hybrid name; the server will
    // typically select the classical X25519 group for the actual exchange.
    const greaseEntry = greaseGroup === undefined ? 0 : 2 + 2 + GREASE_KEY_LENGTH;
    let entriesLen = greaseEntry;
    for (const kp of keyPairs) {
        entriesLen += 2 + 2 + kp.publicKey.length;
    }
    const out = new Uint8Array(2 + entriesLen);
    out[0] = (entriesLen >> 8) & 0xff;
    out[1] = entriesLen & 0xff;
    let o = 2;
    if (greaseGroup !== undefined) {
        out[o++] = (greaseGroup >> 8) & 0xff;
        out[o++] = greaseGroup & 0xff;
        out[o++] = (GREASE_KEY_LENGTH >> 8) & 0xff;
        out[o++] = GREASE_KEY_LENGTH & 0xff;
        // Real Chrome sends a literal 0x00 byte here (golden chrome-131:
        // `caca 0001 00`), not random bytes.
        out.set(GREASE_KEY_PAYLOAD, o);
        o += GREASE_KEY_LENGTH;
    }
    for (const kp of keyPairs) {
        const groupWire = namedGroupToWire(kp.algorithm);
        out[o++] = (groupWire >> 8) & 0xff;
        out[o++] = groupWire & 0xff;
        out[o++] = (kp.publicKey.length >> 8) & 0xff;
        out[o++] = kp.publicKey.length & 0xff;
        out.set(kp.publicKey, o);
        o += kp.publicKey.length;
    }
    return out;
}

/**
 * Encode the `signature_algorithms` body (RFC 8446 §4.2.3).
 *
 * When `greaseValue` is supplied (profile opt-in `greaseSignatureAlgorithms`),
 * a GREASE value heads the list — RFC 8701 §2: "A client MAY select one or more
 * GREASE signature algorithm values and advertise them in the
 * 'signature_algorithms' or 'signature_algorithms_cert' extensions, if sent."
 * BoringSSL does the same whenever its `grease_enabled` is set
 * (ssl/extensions.cc `ext_sigalgs_add_clienthello`, "Add a fake signature
 * algorithm. See RFC 8701."). The remaining entries keep the profile's order.
 */
function encodeSignatureAlgorithms(algorithms: readonly SignatureScheme[], greaseValue?: number): Uint8Array {
    const total = greaseValue === undefined ? algorithms.length : algorithms.length + 1;
    const out = new Uint8Array(2 + total * 2);
    out[0] = ((total * 2) >> 8) & 0xff;
    out[1] = (total * 2) & 0xff;
    let offset = 2;
    if (greaseValue !== undefined) {
        out[offset] = (greaseValue >> 8) & 0xff;
        out[offset + 1] = greaseValue & 0xff;
        offset += 2;
    }
    for (let i = 0; i < algorithms.length; i++) {
        const scheme = algorithms[i];
        if (scheme === undefined) {
            throw new TlsHandshakeError("client_hello", {
                cause: new Error(`signature algorithm at index ${i} is missing`),
            });
        }
        const wire = signatureSchemeToWire(scheme);
        out[offset + i * 2] = (wire >> 8) & 0xff;
        out[offset + i * 2 + 1] = wire & 0xff;
    }
    return out;
}

function encodeAlpn(protocols: readonly string[]): Uint8Array {
    let entriesLen = 0;
    for (const proto of protocols) {
        const encoded = new TextEncoder().encode(proto);
        if (encoded.length === 0 || encoded.length > 0xff) {
            throw new TlsHandshakeError("client_hello", {
                cause: new Error(`ALPN protocol must be 1..255 bytes: "${proto}"`),
            });
        }
        entriesLen += 1 + encoded.length;
    }
    const out = new Uint8Array(2 + entriesLen);
    out[0] = (entriesLen >> 8) & 0xff;
    out[1] = entriesLen & 0xff;
    let o = 2;
    for (const proto of protocols) {
        const encoded = new TextEncoder().encode(proto);
        out[o++] = encoded.length & 0xff;
        out.set(encoded, o);
        o += encoded.length;
    }
    return out;
}
