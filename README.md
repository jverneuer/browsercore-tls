# @browsercore/tls

[![npm version](https://img.shields.io/npm/v/@browsercore/tls)](https://www.npmjs.com/package/@browsercore/tls)
[![CI](https://img.shields.io/github/actions/workflow/status/jverneuer/browsercore-tls/ci.yml?label=ci)](https://github.com/jverneuer/browsercore-tls/actions/workflows/ci.yml)

A TLS 1.3 client implemented entirely in TypeScript (RFC 8446), with an
RFC 5246 TLS 1.2 fallback the server selects: the handshake driver branches
to `runTls12Handshake()` when the ServerHello negotiates TLS 1.2. A
downgrade sentinel in ServerHello.random still aborts with a typed
`TlsHandshakeError`, and requesting a TLS 1.2-only handshake (a profile that
cannot negotiate TLS 1.3) is rejected up front. Full TLS 1.2 feature parity
is tracked in #59.

## Why use it

It owns the full TLS handshake, record layer, key schedule, and X.509
certificate validation. Higher layers get an encrypted byte stream over an
existing `@browsercore/transport` connection and never touch plaintext on the
wire. Crypto and events are injected, so the backend stays replaceable.

## Install

```sh
npm install @browsercore/tls
```

Requires Node >= 26.

## Public API

```ts
import { connect } from "@browsercore/transport";
import { connectTls, TLS_1_3, type ClientHelloConfig, type CryptoProvider } from "@browsercore/tls";
import type { DnsResolver, EventProvider, Net } from "@browsercore/contracts";

// Injected by the composition root (browsersmith assembles the Platform):
// the TCP + DNS adapters and the EventProvider backend. `crypto` and
// `events` are REQUIRED injections with no fallback: the composition root
// also supplies the Node-backed CryptoProvider.
declare const platform: {
    network: { tcp: Net; dns: DnsResolver };
    events: EventProvider;
};
declare const crypto: CryptoProvider;

const transport = await connect({
    host: "example.com",
    port: 443,
    net: platform.network.tcp,
    dns: platform.network.dns,
    events: platform.events,
});

// A browser profile translated into a ClientHelloConfig: cipher suites,
// extension order, key shares, signature algorithms.
const profile: ClientHelloConfig = {
    cipherSuites: [
        "TLS_AES_128_GCM_SHA256",
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256",
    ],
    extensionOrder: [0, 10, 11, 13, 16, 23, 27, 35, 43, 45, 5, 51, 65281],
    keyShareGroups: ["X25519MLKEM768", "x25519"],
    signatureAlgorithms: [
        "ecdsa_secp256r1_sha256",
        "rsa_pss_rsae_sha256",
        "rsa_pss_rsae_sha384",
        "rsa_pss_rsae_sha512",
        "ed25519",
    ],
    supportedVersions: [TLS_1_3],
    serverName: "example.com",
    grease: true,
};

const tls = await connectTls({
    transport,
    serverName: "example.com",
    profile,
    alpnProtocols: ["h2", "http/1.1"],
    handshakeTimeoutMs: 10_000,
    crypto,
    events: platform.events,
});

await tls.write(new TextEncoder().encode("GET / HTTP/1.1\r\n"));
const response = await tls.read();
await tls.close();
```

## What it does NOT know about

- HTTP (any version)
- Browser fingerprints
- Cookies

It knows about byte streams (`@browsercore/transport`) and cryptographic primitives
(`@browsercore/crypto`). It never imports `node:crypto` directly, and that boundary
is `@browsercore/crypto`'s job, which keeps the crypto backend replaceable.

## Types

| Export | Kind | Purpose |
| --- | --- | --- |
| `TlsConnection` | interface | Public contract higher layers depend on |
| `connectTls()` | function | Perform the TLS handshake over a transport |
| `TlsOptions` | interface | Options for `connectTls`: `transport`, `serverName`, `profile`, `crypto` (required), `events` (required), optional `alpnProtocols`, `handshakeTimeoutMs` (default 10 000), `trustAnchors`, `certificateVerification`, `certificatePolicy`, `clock`, `compression`, `onDebug`, `resumptionTicket` (caller-supplied ticket to offer) |
| `CertificateVerificationMode` | string-literal union | The certificate-authentication big switch. ABSENT (the default) = Chrome-style verification over `trustAnchors`, exactly the `"chrome"` policy (required anchors: with no anchors anywhere the connection fails with a typed `TlsOptionsError` before any I/O); `"none"` (no checks: parse + CertificateVerify only) and `"custom"` (the same engine, each sub-policy overridable) disable or loosen it |
| `CertificatePolicy` | interface | Sub-policy for `"chrome"`/`"custom"`: every field defaults to its Chrome 140 value (see [Certificate verification modes](#certificate-verification-modes)); rejected when non-empty in `"chrome"` mode and without an explicit mode (an empty object carries no field and is accepted); a key outside the interface is a typed `TlsOptionsError` naming the key, thrown at option resolution before any transport I/O |
| `TlsLeafKeyUsageError` | class | The leaf's keyUsage lacks the digitalSignature bit. It carries the RFC 8446 §6 `alert` BoringSSL sends (fatal `illegal_parameter` 47, ssl/tls13_both.cc:206-213; extends `TlsCertificateError`, reason `missing-digital-signature`) |
| `TlsConnectionImpl` | class | Concrete connection (thin coordinator over `./connection/` modules) |
| `TlsState` | discriminated union | `connecting \| handshaking \| open \| closed` |
| `CloseReason` | discriminated union | Why a TLS connection closed |
| `ProtocolVersion` | discriminated union | `TLS 1.2` / `TLS 1.3` with wire codes |
| `CipherSuite` | string-literal union | Offered + negotiated cipher suites (AEAD + hash); TLS 1.3 negotiates one of the four AEAD suites |
| `ClientHelloConfig` | interface | ClientHello configuration. Browser profiles (e.g. from `@browsercore/profiles`) translate into this shape. 0.6.4 adds `opaqueExtensions` (profile bytes emitted verbatim at their `extensionOrder` position) and `greaseSignatureAlgorithms` (opt-in GREASE head of `signature_algorithms`) — see [ClientHello profile surface](#clienthello-profile-surface) |
| `PskIdentity` | interface | Wire-ready PSK identity consumed by `buildClientHello`'s optional `psk` parameter: verbatim ticket bytes, `obfuscatedTicketAge` (u32), the resumption PSK (binder input, never on the wire), and the TICKET suite's hash (sizes the binder). Emitted as the `pre_shared_key` extension, always the LAST ClientHello extension, after the trailing GREASE (RFC 8446 §4.2.11) |
| `TlsResumptionTicket` | interface (re-export) | The canonical contracts record for one NewSessionTicket (ticket bytes, resumption PSK, `ticketAgeAdd`, issuing `cipherSuite`, `receivedAt`, server `lifetimeSeconds`, `maxEarlyDataSize`): the shape `TlsOptions.resumptionTicket` consumes and `getResumptionTicket` returns; `ResumptionTicket` is the same record under its historical local name |
| `TlsPskSelectionError` | class | The ServerHello's `pre_shared_key` selection violated an acceptance rule; carries the typed `reason` and the RFC 8446 §6 `alert` BoringSSL sends for that rule (extends `TlsHandshakeError`, phase `"server_hello"`) |
| `PskSelectionFailureReason` | string-literal union | `unsolicited`, `duplicate`, `malformed`, `unknown-identity`, `missing-key-share`, `prf-hash-mismatch` |
| `Tls13ServerHelloError` | class | A TLS 1.3 ServerHello policy violation (unoffered cipher suite, unoffered/unsupported version, downgrade sentinel, non-null compression, missing/malformed `supported_versions`); carries the typed `reason` and the RFC 8446 §6 `alert` BoringSSL sends for that violation (extends `TlsHandshakeError`, phase `"server_hello"`), so the teardown forwards the wire truth instead of `handshake_failure` (40). Enforced by `tests/tls13-serverhello-alerts.test.ts` |
| `Tls13ServerHelloFailureReason` | string-literal union | `cipher-suite-not-offered`, `version-not-offered`, `unsupported-version`, `downgrade-sentinel`, `compression-method`, `missing-supported-versions`, `malformed-supported-versions` |
| `TlsUnexpectedMessageError` | class | A handshake message the negotiated flight shape forbids (e.g. a Certificate in a resumed handshake); `expected`/`received` names and the `unexpected_message` alert (extends `TlsHandshakeError`) |
| `TlsError` | class | Base typed error |
| `TlsHandshakeError` | class | Handshake failure at a specific phase; when the failure was a received alert record, `receivedAlert` carries the structured level/description/RFC name (see `ReceivedAlert`) |
| `TlsOptionsError` | class | Contradictory or unsatisfiable `TlsOptions` (e.g. an explicit mode without anchors, `"chrome"` with a policy override, double anchors), thrown at option resolution, before any transport I/O |
| `TlsCertificateError` | class | Certificate validation failure with a typed `reason` (extends `TlsHandshakeError`, phase `"certificate"`) |
| `TlsMlDsaUnsupportedError` | class | A peer used an ML-DSA scheme (`mldsa44/65/87`) this stack advertises but cannot verify (no ML-DSA backend); carries `scheme` + `schemeWire`, phase `"certificate_verify"` or `"server_key_exchange"`, routes to `illegal_parameter` (extends `TlsHandshakeError`) — see [TLS signature algorithms](#tls-signature-algorithms-signature_algorithms) |
| `TlsMalformedExtensionError` | class | A known extension whose VALUE is structurally malformed; carries `extensionOid` (extends `TlsHandshakeError`, phase `"certificate"`) |
| `ensureTlsError()` | function | Narrow a caught error to a typed `TlsError`, wrapping foreign errors |
| `CertificateFailureReason` | string-literal union | Why certificate validation failed: `no-anchors`, `no-issuer`, `bad-signature`, `expired`, `not-yet-valid`, `not-a-ca`, `missing-key-cert-sign`, `path-too-long`, `unsupported-critical-extension`, `missing-server-auth-eku`, `name-constraint-violation`, `hostname-mismatch`, `weak-signature`, `weak-key`, `missing-digital-signature`, `self-signed`, `untrusted-root` |
| `TlsDecryptError` | class | Record decryption / auth failure |
| `TlsAlertError` | class | TLS alert with level + description |
| `ReceivedAlert` | interface | A peer alert carried on `TlsHandshakeError.receivedAlert`: `level`, numeric `description`, and the RFC 8446 Appendix B.2 `name` where known (e.g. `no_application_protocol`) |
| `ALERT_DESCRIPTION_NAMES` / `alertDescriptionLabel()` | const / function | The RFC 8446 Appendix B.2 alert-description table keyed by wire value, and its `name` or `unknown(<code>)` renderer |
| `Certificate` | interface | Parsed X.509 certificate (validation-relevant fields; the canonical contract type) |
| `ParsedCertificate` | interface | tls-internal superset of `Certificate` carrying the subject/issuer DN byte spans (plus the RDNSequence value spans for DN matching), keyUsage presence + keyCertSign bit, `pathLenConstraint`, the ordered extension inventory (`extensions`: `{ oid, critical, value }` per RFC 5280 §4.1.2.9), the parsed extendedKeyUsage OID list (`extendedKeyUsagePresent` + `extendedKeyUsage`), the parsed SAN (`sanNames`) and nameConstraints (`nameConstraints`) |
| `CertificateChain` | interface | The server-sent list: `leaf` first, `intermediates` = every following entry in wire order; there is no `root` field |
| `TrustAnchor` | type alias | A parsed certificate trusted a priori (= `ParsedCertificate`) |
| `CertificatePath` | discriminated union | `buildCertificatePath` result: `anchored` (path + anchor) or `unanchored`; `reason` is every `CertificateFailureReason` except `no-anchors` (which `verifyChain` raises before building), plus the fully rendered `message` and the certificate the failure names |
| `buildCertificatePath()` / `parseCertificateDetails()` | functions | The pure RFC 5280 §6.1 path builder; the full internal parse behind `parseCertificate` |
| `CertificateSignatureAlgorithm` | discriminated union | The certificate's signature algorithm: `supported` (with TLS scheme) or `rejected` (with reason + OID) |
| `SessionCache` | class | In-memory store of parsed NewSessionTickets keyed by server name |
| `ResumptionTicket` | interface (alias) | The contracts `TlsResumptionTicket` under its historical local name: what `TlsConnection.getResumptionTicket` returns, with the server's `lifetimeSeconds` from the NewSessionTicket |
| `runHandshake()` / `HandshakeContext` | function + interface | The engine SPI `TlsHandshakeEngine` consumers drive directly: the driver mutates the context's state and returns the application secrets |
| `generateKeyShares()` | function | Key shares for the requested groups (delegates to `CryptoProvider`; unsupported groups are skipped) |
| `hkdfExpandLabel()` / `deriveHandshakeSecrets()` / `deriveHandshakeTrafficSecrets()` / `deriveApplicationSecrets()` | functions | TLS 1.3 key schedule primitives (RFC 8446 §7.1) |
| `Clock` | interface (re-export) | Canonical time source from `@browsercore/contracts`, injected via `TlsOptions.clock` |
| `systemClock` | const | Default `Clock` over the plain JS globals (`Date.now`, `performance.now`, `setTimeout`) |

## ClientHello profile surface

`ClientHelloConfig` (src/types.ts) is what a `@browsercore/profiles` browser
profile translates into; the builder (`buildClientHello`,
src/handshake/client-hello.ts) is the only place that knows the ClientHello wire
layout. Three profile fields were added in 0.6.4 to send what real Chrome 158
sends (`tests/clienthello-chrome158-capture.test.ts` builds a ClientHello from
the chrome-140 profile plus these fields and compares it field by field with
connection 0 of the Chrome 158 capture, `tests/fixtures/chrome-158/connection-0.json`).

**Opaque extensions.** `opaqueExtensions?: { type: number; body: Uint8Array }[]`
carries profile bytes the builder does not parse — BoringSSL's provisional
`trust_anchors` (0xCA34) is the first user. Each entry is emitted as
`uint16 type || uint16 length || body` at the position its `type` has in
`extensionOrder`; the field names are a cross-repo contract consumed by
`@browsercore/profiles` >= 0.2.10 (which carries `tls.opaqueExtensions` and
`tls.greaseSignatureAlgorithms`) and forwarded by `@browsercore/fetch` >= 0.5.3,
while a caller of `connectTls` can set either field directly — see
`tests/clienthello-opaque-extensions.test.ts` and
`tests/clienthello-grease-signature-algorithms.test.ts`. A type absent
from `extensionOrder`, a type the builder encodes itself (server_name,
supported_versions, ECH, ALPS, …), or a duplicated type is a typed
`TlsHandshakeError` (phase `client_hello`) — see
`tests/clienthello-opaque-extensions.test.ts`.

**GREASE in `signature_algorithms` (opt-in).** `greaseSignatureAlgorithms?: boolean`
(default false) prepends a GREASE value to the `signature_algorithms` list, per
RFC 8701 §2 ("A client MAY select one or more GREASE signature algorithm values
and advertise them in the 'signature_algorithms' or
'signature_algorithms_cert' extensions, if sent."). The value is drawn
independently of every other GREASE slot; the real Chrome 158 capture coincides
with another slot only at the random rate. Off, the body is byte-identical to
0.6.3 — see `tests/clienthello-grease-signature-algorithms.test.ts`.

**ECH GREASE payload length.** `encodeEchGrease` draws the payload length
uniformly from {144, 176, 208, 240}, the rule BoringSSL's `setup_ech_grease`
implements (`ssl/encrypted_client_hello.cc:770-771`,
`32 * random_size(128/32, 224/32) + aead_overhead(aead)`, with
`aead_overhead` = 16 for AES-128-GCM and ChaCha20-Poly1305). The rule was
captured on Chrome 158 only — Firefox and Safari were not captured for this
field — and it applies to EVERY profile that sends ECH GREASE; there is no
per-profile switch — see `tests/clienthello-ech-grease-length.test.ts`.

## TLS signature algorithms (`signature_algorithms`)

The offered list (`ClientHelloConfig.signatureAlgorithms`) accepts
`mldsa44` (0x0904), `mldsa65` (0x0905) and `mldsa87` (0x0906) — the ML-DSA
(FIPS 204) SignatureSchemes of `draft-ietf-tls-mldsa-06` §3 Table 1 (mapped to
id-ML-DSA-44/65/87, 2.16.840.1.101.3.4.3.17/.18/.19) and of BoringSSL main
`include/openssl/ssl.h` (`SSL_SIGN_ML_DSA_44/65/87`). They are encoded in the
order the profile gives, and real Chrome 158 leads its list with them — see
`tests/mldsa-schemes.test.ts` and `tests/clienthello-chrome158-capture.test.ts`.

**ML-DSA verification is NOT implemented.** No `CryptoProvider` in this stack
has an ML-DSA backend (`jverneuer/browsercore-crypto#74`): a peer that signs
with ML-DSA is rejected fail-closed with the typed `TlsMlDsaUnsupportedError`
(phase `certificate_verify` or `server_key_exchange`, carried on
`TlsHandshakeError`), which names the scheme and the missing backend, and the
error-to-alert mapping routes it to `illegal_parameter` (47) — enforced by
`tests/mldsa-schemes.test.ts` (rejection) and
`tests/alert-mapping-coverage.test.ts` (alert). This covers a server
certificate whose SPKI is an ML-DSA key and a CertificateVerify / TLS 1.2
ServerKeyExchange whose scheme is one of the three (both exercised in
`tests/mldsa-schemes.test.ts`).

**Key-type rule.** A signature scheme is only compatible with a key of its own
type, mirroring BoringSSL `ssl_pkey_supports_algorithm`
(ssl/ssl_privkey.cc:145-149, `EVP_PKEY_id(pkey) != alg->pkey_type`): an ML-DSA
scheme requires an ML-DSA key, and an `id-RSASSA-PSS` (PSS-restricted) key
signs none of this package's schemes (BoringSSL's table has no `rsa_pss_pss_*`
rows either). The full key × scheme × context matrix is written out
independently in `tests/certificate-key-algorithms.test.ts`.

## Certificate signature algorithms

`parseCertificate` never rejects a structurally valid certificate because of
its signature algorithm. Instead it reports the parsed SignatureAlgorithm
Identifier (OID and parameters, RFC 5280 §4.1.1.2 / RFC 4055 §3.1) as a
`Certificate.signatureAlgorithm` discriminated union:

- `{ kind: "supported", scheme }`: maps to a TLS `SignatureScheme` usable for
  chain-signature verification.
- `{ kind: "rejected", reason, oid }`: `reason` is one of `"sha1"`, `"md5"`,
  `"pss-parameters"` (missing/non-conforming RSA-PSS parameters) or `"unknown"`.

Supported mappings: RSA PKCS#1 v1.5 SHA-256/384/512 (`rsa_pkcs1_*`), RSA-PSS
SHA-256/384/512 with MGF1 using the same hash and salt = digest length
(`rsa_pss_rsae_*`; the rsae/pss split only exists for TLS CertificateVerify;
certificate signatures are verified with the issuer's key, so only the hash
matters), ECDSA with SHA-256/384/512 (`ecdsa_secp256r1_sha256`,
`ecdsa_secp384r1_sha384`, `ecdsa_secp521r1_sha512`; the curve in the name is
the conventional pairing; verification uses the issuer's actual key), and
Ed25519 (parameters absent).

### Rejection policy

`validateCertificateChain` enforces signature-algorithm policy in every
VERIFYING mode (the default and `"chrome"`/`"custom"`, not `"none"`), the
way Chrome does: a chain certificate whose
signature algorithm is `rejected` fails the handshake with a typed
`TlsHandshakeError` (phase `"certificate"`) naming the certificate (index +
issuer), the reason, and the OID. Self-signed certificates are EXEMPT: their
signature covers nothing the client relies on, and old trust anchors are
commonly self-signed with SHA-1, so a SHA-1-self-signed root parses, can sit
in `trustAnchors`, and is never refused. When trust anchors are supplied,
`verifyChain` verifies each signature with the certificate's real scheme and
fails with a typed error for a rejected scheme before touching the crypto
provider.

Related diagnostics: the "certificate data may be compressed (RFC 8879)" hint
in a `Certificate`-message parse failure appears only when the offending entry
does not start with a DER SEQUENCE tag (0x30); a 0x30-prefixed entry surfaces
the parser's own error unchanged.

## Certificate verification modes

`TlsOptions.certificateVerification` is the certificate-authentication big
switch. The DEFAULT root store is whatever the caller supplies; this package
never resolves a platform store itself (the composition root hands it over,
tracked in #96/#97). Conflict rules are enforced where the options are
resolved (`resolveCertificatePolicy`) and throw `TlsOptionsError` BEFORE any
transport I/O. Every key inside `certificatePolicy` must be one of the
`CertificatePolicy` fields: an unknown key (a misspelled `trustAnchors`, for
example) is rejected naming the key rather than silently dropped, so a typo can
never change which anchors verification uses.

| Mode | Verifies against | Checks |
| --- | --- | --- |
| absent (default) | `trustAnchors` (required, else `TlsOptionsError`) | exactly the `"chrome"` policy: the Chromium-parity hostname matcher (IP-literal hosts match iPAddress SANs byte-exactly), the signature-algorithm sweep, anchored path validation with every sub-policy pinned at its Chrome 140 value |
| `"none"` | n/a | NOTHING: no hostname check, no signature-algorithm sweep, no path validation, no policy. The Certificate message must still parse (a structurally invalid list aborts) and the CertificateVerify signature over the transcript is still verified (proof of possession of the leaf key is protocol, not policy) |
| `"chrome"` | `trustAnchors` (required, else `TlsOptionsError`) | the Chromium-parity hostname matcher, the signature-algorithm sweep, anchored path validation with every sub-policy pinned at its Chrome 140 value; `certificatePolicy` must be absent or empty: chrome pins every field |
| `"custom"` | `certificatePolicy.trustAnchors ?? trustAnchors` (required; both set = `TlsOptionsError`) | the same engine with the same defaults, each sub-policy overridable below |

`"chrome"` mode means Chrome's verification policy against the platform's root
store. It does not ship Google's root-store bytes (the anchors are data the
caller passes in). The DEFAULT mode is the same policy: verification
needs anchors, and this package never resolves a root store itself; the
caller supplies whatever store its runtime offers:

```ts
import { rootCertificates } from "node:tls";
import { connectTls } from "@browsercore/tls";

const anchors = rootCertificates.map((pem) => pemToDer(pem)); // the runtime's store
const conn = await connectTls({
    transport, // a connected Transport
    crypto,    // the composition root's CryptoProvider
    events,    // the composition root's EventProvider
    serverName: "example.com",
    profile,
    trustAnchors: anchors, // the default verifies against these
});
```

A caller who previously relied on the unverified default now chooses the
strictness explicitly: pass `trustAnchors` (the default then verifies the
chain), set `certificateVerification: "custom"` with a `certificatePolicy`
(for example `allowSelfSigned` / `allowUntrustedRoot` for a private PKI), or
set `certificateVerification: "none"` to verify nothing.

### Sub-policy flags

Defaults = Chrome 140 (BoringSSL `0a0009998fa180695f3e2071805dc03c9a5f3124` /
Chromium `140.0.7339.207`).

| Flag | Kind | Default | Effect |
| --- | --- | --- | --- |
| `trustAnchors` | anchors | none (falls back to `trustAnchors`) | raw DER root certificates for `"custom"` mode; required there |
| `verifyHostname` | custom-only | `true` | verifies the leaf against `serverName` with the Chromium-parity matcher; `false` skips the check entirely (unsafe) |
| `allowCommonNameFallback` | leniency | `false` | falls back to the subject CommonName when no SAN dNSName matched, the pre-parity matcher's behaviour, for old internal appliances |
| `validityToleranceSeconds` | leniency | `0` | tolerates notBefore/notAfter skew by this many seconds, whole path; a non-negative integer. A fractional or non-finite value (NaN, Infinity) would disable the window entirely and is rejected |
| `allowUntrustedRoot` | leniency | `false` | accepts a chain that terminates in a server-sent self-signed root (a private PKI) |
| `allowSelfSigned` | leniency | `false` | accepts a self-signed leaf (it is then pinned as its own anchor; the path checks still run on it) |
| `allowSha1Signatures` | leniency | `false` | accepts SHA-1 certificate signatures (the sweep skips them and the path builder verifies them with the provider's sha1 scheme); MD5 and non-conforming PSS parameters stay rejected |
| `minimumRsaKeyBits` | strictness | `1024` | RSA modulus floor (Chrome's `kMinRsaModulusLengthBits`); raising is free, lowering below 1024 is a `TlsOptionsError` |
| `enforceNameConstraints` | custom-only strictness | `true` | `false` skips RFC 5280 nameConstraints enforcement |
| `enforceServerAuthEku` | custom-only strictness | `true` | `false` skips the serverAuth/anyExtendedKeyUsage EKU rule |
| `enforceCriticalExtensions` | custom-only strictness | `true` | `false` skips the unrecognized-critical-extension rejection |
| `requireSct` | strictness | `false` | setting it to `true` is a `TlsOptionsError`: enforcing a valid SCT list needs Certificate-Transparency infrastructure this package does not have |
| `maxIntermediates` | strictness | `8` | maximum intermediates in a built path (stricter than Chrome, which bounds the search by iteration count instead) |

In addition to the toggles above, every verifying mode (the default and
`"chrome"`/`"custom"`) enforces two more checks: the leaf must carry a keyUsage
extension WITH the digitalSignature bit when it carries keyUsage at all
(`missing-digital-signature`, thrown as `TlsLeafKeyUsageError`; BoringSSL
enforces the same on every TLS 1.3 leaf, ssl/tls13_both.cc "TLS 1.3 always
uses certificate keys for signing thus the correct keyUsage is enforced", and
sends fatal `illegal_parameter` (47), which this client forwards instead of
the default `bad_certificate`), and a public key below the strength floor
fails with `weak-key` (RSA modulus ≥ `minimumRsaKeyBits`; ECDSA restricted to
P-256/P-384/P-521; the anchor is checked like any other certificate).

### Hostname matching (IP-literal hosts)

An IP-LITERAL reference identity follows Chromium's IP rule in EVERY mode that
checks the hostname: every verifying mode runs the Chromium-parity matcher,
which applies it
(`X509Certificate::VerifyHostname`, net/cert/x509_certificate.cc:462-467): the
host is compared ONLY against the leaf's `iPAddress` SAN entries, byte-exact
within the address family (IPv4 = 4 octets, IPv6 = 16 octets, network order;
the IPv4-mapped textual form `::ffff:a.b.c.d` is a 16-octet IPv6 comparison
and never folds to 4 octets). The subject CommonName is never consulted for an
IP host (even a CN holding the literal itself), and dNSNames (wildcards
included) never match one. No matching IP SAN is the typed
`hostname-mismatch` failure (Chrome: `ERR_CERT_COMMON_NAME_INVALID`). The
IPv6 reference is accepted bare (`::1`) and in the bracketed WHATWG URL form
(`[::1]`); both canonicalize identically
(CanonicalizeHostSupportsBareIPV6, net/base/url_util.cc:360-366). An
`iPAddress` SAN whose octet length is not 4 or 16 is a parse-time rejection
(kFailedParsingIp) and can never match.

### Hostname matching (DNS hosts)

Every verifying mode (the default and explicit `"chrome"`/`"custom"`) runs
Chromium 140's matcher
(`X509Certificate::VerifyHostname`, net/cert/x509_certificate.cc), which
BoringSSL matches with `X509_CHECK_FLAG_NEVER_CHECK_SUBJECT`
(crypto/x509/v3_utl.cc:975): the subject CommonName is NEVER consulted: an
empty SAN set fails outright (unless `allowCommonNameFallback` restores the
fallback). dNSNames are compared ASCII-case-insensitively with one trailing
dot stripped from both sides. A wildcard is the WHOLE left-most label
(`*.example.com` matches `a.example.com`, not `a.b.example.com` and not
`example.com`); partial-label patterns (`w*.example.com`) never match; a
wildcard is refused when the reference host's domain is registry-controlled
or the host is purely numeric. The public-suffix DATASET is not shipped: the
registry-controlled rule is enforced through its structural consequence: the
reference host must carry at least three labels for any wildcard to match
(`*.com` never matches; a multi-label public suffix like `co.uk` is not
recognized, tracked in #98). The RFC 6125 matcher (SAN dNSNames, then
CommonName, one-label wildcard without these restrictions) remains available
as the exported `validateHostname` utility; no verification mode runs it.

### ClientHello: no SNI for IP-literal hosts

The `server_name` extension is OMITTED from the ClientHello when the
connected host is an IP literal: IPv4 dotted-quad, IPv6 bare, or the
bracketed WHATWG form. RFC 6066 §3 forbids IP literals in `HostName`, and
Chrome sends no SNI for an IP-literal host
(`SSLClientSocketImpl::Init`, net/socket/ssl_client_socket_impl.cc:667-676;
`HostIsIPAddressNoBrackets` gates `SSL_set_tlsext_host_name` off). The name
still drives the certificate identity check; only the wire extension is
suppressed.

## Certificate chain validation

`parseCertificateMessage` keeps the server-sent list VERBATIM (`leaf` +
`intermediates` in wire order); there is no forced `root` field, because
servers almost always omit the root and whether the last entry is a root, an
intermediate, or an unrelated certificate is decided by path building, never by
wire position. When trust anchors are supplied (`TlsOptions.trustAnchors`, raw
DER), `verifyChain` builds the certification path per RFC 5280 §6.1 with a
DEPTH-FIRST SEARCH WITH BACKTRACKING: at each step the candidates for the
current certificate's issuer are tried anchors-first, then the remaining
server-sent certificates in wire order. A candidate matches when its subject
DN equals the current certificate's issuer DN byte-for-byte (the same
comparison the parser uses for `selfSigned`; the DN is only the candidate
filter, and the signature check with the candidate's public key is what actually
binds issuer to subject) and its key verifies the current certificate's
signature over its TBSCertificate using the certificate's own
`signatureAlgorithm` scheme. Every completed candidate path is then checked
(validity window, basicConstraints/keyCertSign, pathLenConstraint); the
result is the FIRST FULLY VALID path, and a candidate whose completed path
fails a check is abandoned for the next candidate, so the outcome never
depends on the order the server happened to choose (e.g. a cross-signed
intermediate sent in a pathlen-constrained and an unconstrained variant).
Only when every candidate is exhausted is the path reported unanchored, with
the failure observed at the DEEPEST search depth (the attempt that got
closest to acceptance; a completed-but-invalid path outranks a dead end at
the same prefix; ties resolve to the first attempt in search order). Every
signature verification performed while building IS the chain verification;
no pair is verified twice (the number of verifications is bounded by
candidates × path length). A certificate is never used twice on one path
(cycles terminate) and at most 8 intermediates are accepted
(`MAX_PATH_INTERMEDIATES`).

PINNED ANCHORS, matched by identity, never signature-verified: a certificate
that is itself an anchor (self-signed, subject DN bytes AND
subjectPublicKeyInfo bytes equal to the anchor's) ends the path immediately
WITHOUT any signature verification, because there is no issuer edge left to
verify, so a pinned leaf verifies regardless of its own signature algorithm
(a SHA-1 or unknown-OID self-signature is accepted). A pinned leaf is still a
WIRE certificate, and wire certificates are always validity-checked: an
EXPIRED pinned leaf fails with reason `expired` (the outcome is identical
whether the pinned match reuses the same parsed object or a second parse of
the same DER; there is no object-identity exemption). Only the trust anchor
ITSELF, in its position as the ISSUER of the top certificate (the parsed
anchor object, which is never part of the built path), is exempt from the
validity and CA checks: this matches BoringSSL, which checks the target's
validity unconditionally even for a directly trusted leaf. A NON-self-signed
certificate whose issuer is an anchor is a real edge and stays
signature-verified. A self-signed certificate that merely SHARES the anchor's
subject DN but not its SPKI is a name collision: it is not the anchor and has
no (real) issuer, so it fails with `no-issuer`.

Exactly what is checked, and when:

1. **Hostname**, always, first. An IP-literal host is matched against the
   leaf's iPAddress SAN entries byte-exactly, in every verifying mode (see
   [Hostname matching (IP-literal hosts)](#hostname-matching-ip-literal-hosts)).
   DNS hosts: every verifying mode (the default and `"chrome"`/`"custom"`)
   runs the Chromium-parity matcher. A mismatch fails before anything
   else (before even the no-anchors guard in `verifyChain`) with the typed
   reason `hostname-mismatch`; `certificatePolicy.verifyHostname: false`
   (custom only) skips the check entirely.
2. **Signature-algorithm policy**, always: a `rejected` algorithm on a
   non-self-signed chain certificate fails the handshake (see the previous
   section). Self-signed certificates are exempt.
3. **Chain building + signatures**, only when trust anchors are supplied:
   the path must reach an anchor, by issuer-edge verification or by pinned
   identity, and be fully valid.
4. **Validity window**, on EVERY wire certificate of the built path (leaf +
   intermediates, a pinned leaf included) at the injected `now`; only the
   trust anchor itself is exempt (RFC 5280 §6.1: an anchor is trusted a
   priori and, as the issuer of the top certificate, is not part of the
   built path), so a chain under an EXPIRED anchor still verifies while an
   expired intermediate or an expired pinned leaf fails.
5. **Issuer authorization**, on the built path: every intermediate must
   carry basicConstraints cA=TRUE (RFC 5280 §6.1.3 (k)) and, when it carries
   a keyUsage extension, the keyCertSign bit (§4.2.1.3). Absence of keyUsage
   is tolerated; absence of the cA flag is not.
6. **pathLenConstraint**, on the built path: every issuer (each
   intermediate, and the anchor as issuer of the top intermediate; RFC 5280
   §6.1.1 (h) seeds the limit from the anchor) may have at most its
   `pathLenConstraint` non-self-issued intermediates below it.
7. **extendedKeyUsage (SERVER_AUTH)**, on the built path, exactly as Chrome
   140 enforces it (BoringSSL `VerifyExtendedKeyUsage` with
   `KeyPurpose::SERVER_AUTH`, the value cert_verify_proc_builtin.cc passes for
   every TLS-server verification, "Legacy compatible" branch): every path
   certificate that CARRIES an EKU extension must include id-kp-serverAuth
   (1.3.6.1.5.5.7.3.1) or anyExtendedKeyUsage (2.5.29.37.0), or the path fails
   with `missing-server-auth-eku` (BoringSSL: `if (cert.has_extended_key_usage()
   && !has_server_auth_eku && !has_any_eku) errors->AddError(kEkuLacksServerAuth)`,
   raised for the target AND every issuer alike). An ABSENT extension is
   accepted (on a leaf it is only Chrome's `kEkuNotPresent` warning; on
   intermediates "we allow the noEKU case to permit everything"); an EMPTY EKU
   sequence is present-but-permitting-nothing and fails; codeSigning /
   timeStamping / OCSP-signing EKUs alongside serverAuth are warnings-only in
   this mode (`add_error_if_strict`). The trust anchor is exempt (BoringSSL's
   verification loop: "Don't do any other checks for root certificates").
8. **Unrecognized critical extensions**, on the built path (RFC 5280 §4.2: "A
   certificate-using system MUST reject the certificate if it encounters a
   critical extension it does not recognize or a critical extension that
   contains information that it cannot process"), mirroring BoringSSL's
   `VerifyNoUnconsumedCriticalExtensions` + `IsHandledCriticalExtension` at the
   BoringSSL revision Chromium 140 pins (0a0009998fa180695f3e2071805dc03c9a5f3124):
   a CRITICAL extension fails the path with `unsupported-critical-extension`
   (naming the OID and the certificate) unless it is in the recognized set,
   exactly BoringSSL's: basicConstraints (2.5.29.19, processed),
   keyUsage (2.5.29.15, keyCertSign processed; BoringSSL's own comment: "Key
   Usage is NOT processed for end-entity certificates … however it is
   considered 'handled' here in order to allow being marked as critical"),
   extendedKeyUsage (2.5.29.37, processed; rule 7), subjectAltName
   (2.5.29.17, processed, the hostname check), nameConstraints (2.5.29.30,
   processed, rule 9; BoringSSL's branch is unconditional `return true`
   BECAUSE it processes the constraints), policyMappings (2.5.29.33),
   policyConstraints (2.5.29.36) and inhibitAnyPolicy (2.5.29.54) (accepted
   like BoringSSL's unconditional `return true`; policy ENFORCEMENT is a
   documented limitation below), certificatePolicies (2.5.29.32) when the
   value parses with only CPS (1.3.6.1.5.5.7.2.1) or userNotice
   (1.3.6.1.5.5.7.2.2) qualifiers. BoringSSL: "if the extension is marked
   critical need to ensure there weren't any qualifiers other than User Notice
   / CPS", and MSApplicationPolicies (1.3.6.1.4.1.311.21.10) when an EKU
   extension is also present (crbug.com/1439638). Everything else critical,
   including cRLDistributionPoints (2.5.29.31), authorityInfoAccess
   (1.3.6.1.5.5.7.1.1), the embedded SCT list (1.3.6.1.4.1.11129.2.4.2), the
   CT poison extension (1.3.6.1.4.1.11129.2.4.3; Chrome never accepts
   pre-certificates here: `SimplePathBuilderDelegate::AcceptPreCertificates()`
   returns false), and the Netscape certificate-type extension
   (2.16.840.1.113730.1.1), is rejected. The trust anchor is exempt in every
   position (issuer or pinned identity, since Chrome's loop skips the root), and
   the checks run ONLY when trust anchors are supplied: hostname-only mode
   performs no chain validation at all. The extension STRUCTURE is validated
   at parse time like BoringSSL's `ParseExtensions`: at least one extension
   when the block is present, every entry a SEQUENCE { OID, critical?,
   OCTET STRING } with no trailing data, an explicit critical=FALSE rejected
   (DER requires DEFAULT values be omitted, X.690 §11.5), duplicate OIDs
   rejected, and a present-but-malformed EKU value rejected
   (`kFailedParsingEku`).

9. **nameConstraints (RFC 5280 §4.2.1.10)**, on the built path, processed
   EXACTLY as BoringSSL pki/name_constraints.cc processes it for TLS server
   authentication at the pinned revision. The extension VALUE is parsed for
   EVERY certificate carrying it, critical or not (`kFailedParsingName
   Constraints` rejects the certificate): the extnValue is one SEQUENCE {
   permittedSubtrees [0] OPTIONAL, excludedSubtrees [1] OPTIONAL }, at least
   one side present ("Conforming CAs MUST NOT issue certificates where name
   constraints is an empty sequence"), each side SEQUENCE SIZE (1..MAX) OF
   GeneralSubtree { base } with NO minimum/maximum (name_constraints.cc
   179-181 rejects any element after the base, including an explicitly
   encoded DEFAULT minimum), an iPAddress base of exactly 8 or 32 octets with
   a contiguous-ones CIDR netmask, ASCII dNSName/rfc822Name bases, and no
   unknown GeneralName tag. CONSTRAINTS apply to every certificate BELOW the
   carrier: the trust anchor's included (Chrome arms caller-supplied
   constrained anchors with `.WithEnforceAnchorConstraints()`) and never the
   carrier itself ("Don't do any other checks for root certificates";
   name_constraints_list_ is consumed by the NEXT certificates). A
   SELF-ISSUED non-target certificate is skipped ("If certificate i is
   self-issued and it is not the final certificate in the path, skip this
   step for certificate i"). The per-name rules: dNSName suffix matching,
   case-insensitive, label-boundary enforced ("foobar.com is not a match for
   bar.com"), a leading-dot constraint permits SUBDOMAINS ONLY ("foo.bar.com
   matches constraint .bar.com, but bar.com doesn't"), one trailing dot
   stripped from BOTH sides, the EMPTY constraint matches everything,
   wildcards are literal strings with BoringSSL's two special cases
   (exclusions: "*.bar.com" matches constraint "foo.bar.com", any expansion;
   permissions: it matches only a constraint matching EVERY expansion);
   iPAddress by netmask with no cross-family matching (an IPv6 SAN under
   IPv4-only permitted subtrees is not permitted); directoryName by
   RFC 5280 §7.1 subtree match (prefix-of-RDNs-in-order, per-attribute
   normalization, see verify_name_match.cc) applied to SAN directoryNames AND
   the subject DN (unless the subject is empty with a SAN, RFC 5280 §4.1.2.6);
   rfc822Name mailbox/domain forms plus the subject's emailAddress attributes
   when NO SAN exists (RFC 5280 §4.2.1.10 legacy rule). commonName is NEVER
   consulted: "this method does not check hostname or IP address in
   commonName, which is deprecated (crbug.com/308330)"
   (name_constraints.h:59-60), and there is NO empty-SAN rejection rule at
   the pinned revision (every check iterates the names actually present).
   Constraints on forms BoringSSL does not process (URI, otherName,
   x400Address, ediPartyName, registeredID) are ignored when the extension is
   NON-critical (`constrained_name_types_ & kSupportedNameTypes` mask); when
   critical, it rejects any certificate whose SAN carries that form
   (name_constraints.cc:450-454, RFC 5280's MUST-process-or-reject). A DoS
   ceiling caps name × constraint combinations at 2^20
   (`kMaxChecks = 1048576`). Violations fail with
   `name-constraint-violation`, naming the constrained certificate (wire
   index + issuer DN), the constraint holder, the offending name and whether
   it matched an excludedSubtrees entry or no permittedSubtrees entry. The
   thrown error's `details.nameConstraint` carries the discriminated outcome:
   `excluded` (matched an excludedSubtrees entry), `not-permitted` (matched
   no permittedSubtrees entry), `unsupported-name-form`,
   `subject-email-unreadable`, or `too-many-checks` (the DoS guard).

10. **Malformed NON-critical extension values are rejected**.
    BoringSSL's ParsedCertificate::Create parses the VALUE of basic
    Constraints, keyUsage, extendedKeyUsage, subjectAltName, nameConstraints,
    authorityInfoAccess, certificatePolicies, policyConstraints,
    policyMappings, inhibitAnyPolicy, subjectKeyIdentifier and
    authorityKeyIdentifier at certificate-parse time, critical or NOT, and
    rejects the whole certificate on a malformed value (`kFailedParsing…`).
    This verifier does the same with a typed `TlsMalformedExtensionError`
    naming the extension OID. Faults per extension follow BoringSSL exactly
    (e.g. an empty AIA list, an empty certificatePolicies sequence, duplicate
    policy OIDs, qualifiers under anyPolicy restricted to CPS/userNotice;
    unknown qualifier OIDs under OTHER policies are TOLERATED at parse time;
    an empty policyConstraints sequence, an inhibitAnyPolicy that is not one
    uint8 INTEGER, an authorityKeyIdentifier with only one of [1]/[2]);
    explicitly-encoded cA=FALSE in basicConstraints is tolerated (BoringSSL's
    own TODO: real certificates use the broken encoding), and an EMPTY
    AuthorityKeyIdentifier SEQUENCE is legal. cRLDistributionPoints is
    deliberately NOT value-parsed: `ParseCrlDistributionPoints` has no caller
    in the parse path at the pinned revision, so a malformed value does not
    reject the certificate in Chrome, and does not here.

Every certificate-phase failure is a `TlsCertificateError` (a
`TlsHandshakeError` with phase `"certificate"`) carrying a discriminated
`reason`: `no-anchors` (verifyChain called with an empty anchor list, never a
vacuous success), `no-issuer`, `bad-signature`, `expired`, `not-yet-valid`,
`not-a-ca`, `missing-key-cert-sign`, `path-too-long`,
`unsupported-critical-extension`, `missing-server-auth-eku`,
`name-constraint-violation`, `hostname-mismatch` (the leaf does not match the
server name), `weak-signature` (a rejected signature algorithm on a chain
certificate), `weak-key` (a public key below the policy's strength floor),
`missing-digital-signature` (a leaf keyUsage without the digitalSignature
bit), `self-signed` (a self-signed leaf that is not an anchor) and
`untrusted-root` (a chain ending at a self-signed non-anchor; the last four
plus `weak-key` arise in the `"chrome"`/`"custom"` modes). The message names the offending certificate (wire
index + issuer DN, and, for the extension, EKU and name-constraint failures,
the offending OID / offending name) so an operator can identify it without
re-running the handshake. A malformed extension VALUE at PARSE time throws a
`TlsMalformedExtensionError` (a `TlsHandshakeError` subclass with phase
"certificate" carrying the `extensionOid`).

Explicit limitations of the current implementation: no revocation checking of any kind (no
CRL, no OCSP, neither stapled nor fetched); no AIA fetching (a server that
sends its intermediate only via AIA fails where Chrome succeeds); no CT/SCT
verification (`certificatePolicy.requireSct` rejects with `TlsOptionsError`;
the certificate entry's SCT list is not parsed); no public-suffix dataset:
the wildcard gate is structural (see [Certificate verification
modes](#certificate-verification-modes)); no policy
constraints / policy mappings / certificate-policies ENFORCEMENT (the
critical-acceptance of those OIDs mirrors BoringSSL's parseability bar and the
values are parsed per rule 10, but the policy GRAPH is not evaluated, exactly
like BoringSSL's own policy processing which this verifier does not implement;
under Chrome's SERVER_AUTH verification the initial policy set is {anyPolicy},
so these cannot make Chrome reject a path this verifier would accept); no
verifying mode consults the CommonName unless `allowCommonNameFallback` is
set (IP-literal hosts match iPAddress SANs byte-exactly in EVERY mode;
name-constraint iPAddress checking is implemented, rule 9). DN comparison for path
BUILDING is byte-exact: a path whose issuer/subject encodings differ for the
same DN (rare; real CAs copy the DER bytes) fails with `no-issuer` rather than
being leniently matched (the name-constraint DN matcher, by contrast, is
BoringSSL's normalized per-attribute comparison, rule 9), and the
inner/outer AlgorithmIdentifier equality of RFC 5280 §4.1.2.3 is not enforced
(the TBSCertificate identifier is authoritative).

## Dependency graph

```
@browsercore/tls
  ├─ @browsercore/contracts
  ├─ @browsercore/transport
  └─ @browsercore/crypto
```

`@browsercore/contracts` provides the `EventProvider` interface the connection
composes (dependency injection, no `node:events` import), the canonical
`Clock` (see [Time](#time-the-canonical-clock)), and the `TlsHandshakeEngine`
contract tls satisfies (see
[TlsHandshakeEngine conformance](#tlshandshakeengine-conformance)). Event
delivery is scoped per connection: registrations and emissions are namespaced
onto the injected provider under a connection-unique channel, so a
process-wide provider (e.g. browsersmith's `nodeEventProvider` singleton)
never cross-delivers `close`/`error` events between connections. Every
connection ends in the terminal `"closed"` state with exactly one `"close"`
emission (warning alerts may surface `"error"` while the connection stays
open, so several can precede the end; a terminal failure emits its one
`"error"` before that single `"close"`): local `close()`, the transport
dying underneath it, a peer `close_notify`, a received fatal alert, a
record-layer abort, and the handshake budget all included. The state lands
before the emissions, and the channels detach only after they have been
delivered. A closed connection therefore leaves the shared provider's
listener counts exactly where they were before it connected, and listener
registrations on a closed connection are no-ops.

## Architecture

The package is a thin coordinator + focused pure-function modules. The
connection class (`TlsConnectionImpl`) owns mutable state (read buffer,
transcript, traffic secrets, sequence counters) and the public surface
(`handshake` / `read` / `write` / `close` / `on`). Every byte-level computation
lives in a module under `src/connection/` and is written as functions over
explicit inputs, so the protocol logic is unit-testable without a live
connection.

| Module | Responsibility |
| --- | --- |
| `src/record/record.ts` | Record header parse/serialize, AEAD encrypt/decrypt (delegates to `@browsercore/crypto`) |
| `src/handshake/client-hello.ts` | ClientHello builder (SNI, supported_versions, key_share, signature_algorithms, ALPN) |
| `src/handshake/server-hello.ts` | ServerHello parser, validates cipher suite + version |
| `src/handshake/state-machine.ts` | Handshake phase state machine with phase-tagged errors |
| `src/crypto/keySchedule.ts` | TLS 1.3 key schedule (RFC 8446 §7.1): HKDF-Expand-Label, traffic secrets |
| `src/certificates/` | X.509 DER parse, hostname validation (Chromium-parity matcher; the RFC 6125 matcher is exported as `validateHostname`), chain verification |
| `src/extensions/` | Extension types, parsers, and wire encoders |
| `src/connection/handshake-driver.ts` | Handshake choreography (what to send, what to read, when to derive) |
| `src/connection/record-layer.ts` | TLS 1.3 inner-content-type stripping/wrapping, nonce XOR, record framing, record size limits |
| `src/connection/key-exchange.ts` | (EC)DHE shared secret, transcript hash, server Finished verification, CertificateVerify verification |
| `src/connection/handshake-messages.ts` | EncryptedExtensions/Certificate/Finished parsing, handshake-message reassembly across records, client Finished builder, client application_settings (ALPS) builder |
| `src/handshake/hello-retry-request.ts` | HelloRetryRequest detection (RFC 8446 §4.1.3 sentinel) and cookie handling |
| `src/connection/lifecycle.ts` | Timeouts (with phase-attributed errors), alerts, state transitions, post-handshake record dispatch |
| `src/session/session-cache.ts` | NewSessionTicket parsing, resumption-PSK derivation, per-server ticket store |
| `src/iana/` | Wire-code tables for cipher suites, named groups, signature schemes, and versions |

Errors all carry a `kind` discriminator so callers can narrow and inspect
without leaking backend specifics (`TlsHandshakeError(phase)`,
`TlsDecryptError`, `TlsAlertError(level, description)`). Extension-block
parsing takes the message being read as its phase argument, so a failure is
attributed to the message whose bytes were malformed — an EncryptedExtensions
truncation reports phase `"encrypted_extensions"`, never a fixed
`"server_hello"`. A handshake that aborts on a peer alert carries it as
structured data: `TlsHandshakeError.receivedAlert` holds the alert's `level`,
numeric `description`, and RFC 8446 Appendix B.2 `name` (`no_application_protocol`
for an ALPN mismatch), so a consumer identifies the cause without parsing the
rendered message; the human-readable diagnostic names the same code via
`alertDescriptionLabel()`.

## Handshake messages across records

RFC 8446 §5.1 lets a sender coalesce several handshake messages into one
record or fragment one message across several records; the client handles
both everywhere it reads handshake messages: the plaintext ServerHello /
HelloRetryRequest (plus the TLS 1.2 flight coalesced behind it, RFC 5246
§6.2.1), the server's encrypted flight, and post-handshake messages
(NewSessionTicket, KeyUpdate). A reassembly buffer
(`HandshakeMessageReassembler` in `src/connection/handshake-messages.ts`)
retains the trailing partial message between records, splices the next
decrypted record onto it, and only ever hands complete messages to the parser,
so the transcript hashes the reassembled stream byte-identically to a
non-fragmented delivery. On the plaintext path a coalesced sibling message is
queued for its next consumer rather than dropped with the consumed record.
Every decrypted record consumes one AEAD sequence number; change_cipher_spec
records are skipped anywhere in the handshake without consuming one. No-progress records (skipped change_cipher_spec
records and empty handshake records, one shared counter) are tolerated up to
32 consecutive (BoringSSL `kMaxEmptyRecords`; a non-empty record resets the
count, a skipped CCS never does). The buffer is bounded: a message
whose declared length exceeds 102 400 bytes, BoringSSL's
`ssl_max_handshake_message_len` for a TLS 1.3 client, is rejected before its
bytes are buffered, with the alerts BoringSSL sends for the same faults:
`illegal_parameter` for the oversized message, `record_overflow` for records
above the 16 704-byte ciphertext / 16 385-byte plaintext limits,
`unexpected_message` for records interleaved with an incomplete handshake
message, `decode_error` for a protected record whose outer type is not
application_data. These faults throw `TlsHandshakeFramingError` (a
`TlsHandshakeError` subclass) carrying the IANA alert description the
connection sends before teardown.

## Handshake flow

When the server acknowledges `application_settings` (ALPS) in
EncryptedExtensions, the client sends its application_settings message (an
EncryptedExtensions message carrying the offered codepoint with empty HTTP/2
settings, byte-identical to Chrome) as the first message of its second flight,
before Finished; servers that do not acknowledge it get the two-record flight
unchanged. An ack without a ClientHello offer (or an ack in both codepoints)
aborts with fatal `unsupported_extension`, and an ack without a matching h2
ALPN aborts with fatal `illegal_parameter`.

### Compatibility ChangeCipherSpec (RFC 8446 Appendix D.4)

The ClientHello always carries a 32-byte `legacy_session_id`, i.e. it claims
compatibility mode (RFC 8446 §4.1.2: "In compatibility mode (see Appendix D.4),
this field MUST be non-empty"), so the client sends the dummy
`change_cipher_spec` record Appendix D.4 pairs with it: "If not offering early
data, the client sends a dummy change_cipher_spec record (see the third
paragraph of Section 5) immediately before its second flight. This may either
be before its second ClientHello or before its encrypted handshake flight."
This client offers no early data, so the record (`14 03 03 00 01 01`,
RFC 8446 §5 third paragraph: "an unencrypted record of type change_cipher_spec
consisting of the single byte value 0x01") is written in
`runClientHandshake` (`src/connection/handshake-driver.ts`,
`writeCompatibilityChangeCipherSpec`) as soon as the first
ServerHello/HelloRetryRequest has been read and the version seam has selected
TLS 1.3, BEFORE `parseServerHello` validates it. That mirrors BoringSSL, whose
first ServerHello read (`do_read_hello_retry_request`, ssl/tls13_client.cc
:184) queues `ssl->method->add_change_cipher_spec(ssl)` at :192-198 — "Queue up
a ChangeCipherSpec for whenever we next send something. This will be before
the second ClientHello. If we offered early data, this was already done." —
before `parse_server_hello_tls13` (:202-203); because it is queued before the
parse, it precedes the second ClientHello after a HelloRetryRequest, the
encrypted second flight, or the fatal alert answering a TLS 1.3 rejection
after the seam (`tests/tls13-compat-ccs.test.ts` cases a, b, c). A ServerHello
rejected at the seam itself sends the alert with no CCS first — exactly what
real Chrome 158.0.8127.91 does: a truncated ServerHello draws just
`15 03 01 00 02 02 32` (fatal decode_error) and an unoffered version just
`15 03 01 00 02 02 46` (fatal protocol_version), while only a rejection after
the seam draws `14 03 03 00 01 01` first (an unoffered cipher suite: `14 03 03
00 01 01` then `15 03 03 00 02 02 2f`). The plaintext alert's
`legacy_record_version` follows the same seam (tls#139): BoringSSL's
`tls_record_version` (ssl/tls_record.cc:78-88) returns TLS 1.0 (`0x0301`)
while `ssl->s3->version` is unset — the assignment happens at
`ssl/handshake_client.cc:608`, after `ssl_supports_version` and BEFORE the TLS
1.2 policy gates — and freezes TLS 1.3 at TLS 1.2 (`0x0303`). A TLS 1.2
ServerHello therefore selects its version at the seam too: a rejection after
that (an unoffered TLS 1.2 cipher suite, the CBC provider check) sends
`15 03 03 …`, and only a rejection at the seam itself (truncated ServerHello,
unoffered/unsupported version) sends `15 03 01 …`. The record is written exactly
ONCE — a normal ServerHello transitions to `state_read_server_hello` (:245-248)
and the real ServerHello after an HRR is read by `do_read_server_hello` (:431),
which does not queue
again — as the real-headless-Chrome captures confirm: after a HelloRetryRequest
Chrome sends `14 03 03 00 01 01` then the second ClientHello, with no second
CCS after the real ServerHello (`tests/tls13-compat-ccs.test.ts` case b). The
record is not encrypted, so it consumes no AEAD sequence number and leaves
`clientHsSeq` unchanged; the loopback `node:tls` TLS 1.3 server in
`tests/tls13-compat-ccs.test.ts` case (e) completes the handshake and echoes
data, which would fail if the record consumed a sequence number.

The second ClientHello is derived, not rebuilt. RFC 8446 §4.1.2 requires that
after a HelloRetryRequest "the client MUST send the same ClientHello without
modification, except as follows": replace `key_share` with a single
KeyShareEntry for the indicated group, include the `cookie` extension if one
was provided, and remove `early_data`. Rebuilding with fresh randomness (the
pre-0.6.8 behaviour) regenerated the `legacy_session_id`, every GREASE value
and the ECH GREASE payload, which real servers reject — Chrome 158's captured
ClientHello_2 is byte-identical to its first except the `key_share` body
(tls#145). `runClientHandshake` therefore keeps the first ClientHello's
encoded bytes and calls `deriveClientHelloAfterHelloRetryRequest`
(`src/handshake/client-hello.ts`), which carries the session id, cipher
suites, compression methods, all GREASE values, the ECH GREASE bytes,
extension order and lengths, ALPS/SCT/EMS and any opaque profile extension
over unchanged, re-encodes the handshake header/lengths, and leaves the PSK
identity in place (only its binder moves, being recomputed over the
message_hash-rewritten transcript); when the HRR-selected cipher's PRF hash no
longer matches the ticket's, the offer is dropped and the carried
`pre_shared_key` extension is removed instead of left with a stale binder.
The transcript hashes the bytes actually sent. The identity rule, the cookie
echo, the builder unit shapes and the malformed-input guards are asserted in
`tests/clienthello-hrr-identity.test.ts`
(loopback forced-HRR server) together with the existing HRR coverage in
`tests/hello-retry-request.test.ts` and `tests/resumed-handshake.test.ts`.

The same §5 rule governs the reverse direction: a compatibility-mode server
sends its own dummy `change_cipher_spec` immediately after its first handshake
message (bing.com sends `HelloRetryRequest + ChangeCipherSpec` in one flight,
Appendix D.4), and this client drops it wherever it appears — in the plaintext
ServerHello/HelloRetryRequest reads and, detected by outer content type before
any deprotection attempt, in the encrypted-flight and post-handshake readers —
without feeding it to the reassembler or consuming an AEAD sequence number. A
CCS whose body is not exactly the single byte `01` (wrong value or wrong
length) aborts with fatal `unexpected_message` (10), never `handshake_failure`.
The enforcing tests are `tests/tls13-server-ccs.test.ts` (the bing.com wire
shape and the alert bytes) together with `tests/ccs-filter.test.ts` and
`tests/handshake-reassembly.test.ts`.

### TLS 1.3 ServerHello alerts

A rejected TLS 1.3 ServerHello is the typed `Tls13ServerHelloError` carrying
the RFC 8446 §6 alert BoringSSL sends for that violation, so the teardown
forwards the wire truth instead of the phase default `handshake_failure` (40)
(`tests/tls13-serverhello-alerts.test.ts`). The mapping, each row cited to the
BoringSSL function and line that sends it:

| violation (`reason`) | alert | BoringSSL |
| --- | --- | --- |
| `cipher-suite-not-offered` | `illegal_parameter` (47) | `SSL_R_WRONG_CIPHER_RETURNED` + `SSL_AD_ILLEGAL_PARAMETER`, `do_read_hello_retry_request` (ssl/tls13_client.cc:208-216); rechecked in `do_read_server_hello` (:452-456) |
| `version-not-offered` / `unsupported-version` | `protocol_version` (70) | `ssl_supports_version` failure → `SSL_R_UNSUPPORTED_PROTOCOL` + `SSL_AD_PROTOCOL_VERSION` (ssl/handshake_client.cc:573-576) |
| `downgrade-sentinel` | `illegal_parameter` (47) | `SSL_R_TLS13_DOWNGRADE` + `SSL_AD_ILLEGAL_PARAMETER` (ssl/handshake_client.cc:658-675) |
| `compression-method` | `decode_error` (50) | `parse_server_hello_tls13`'s fixed-legacy-values gate (ssl/tls13_client.cc:125-131) |
| `missing-supported-versions` | `illegal_parameter` (47) | `SSL_R_SECOND_SERVERHELLO_VERSION_MISMATCH` + `SSL_AD_ILLEGAL_PARAMETER` (ssl/tls13_client.cc:498-507) |
| `malformed-supported-versions` | `decode_error` (50) | `parse_server_version` CBS read failure → `SSL_R_DECODE_ERROR` + `SSL_AD_DECODE_ERROR` (ssl/handshake_client.cc:229-232) |

The pre-existing `Tls13ServerHelloDecodeError` (truncated grammar) and
`Tls13ServerHelloLegacyVersionError` (legacy_version != 0x0303) keep their
informative names and also map to `decode_error` (50)
(`tests/tls13-serverhello-alerts.test.ts`). The wire alert bytes are asserted
in the same file: unoffered cipher suite → `… 02 2f`, unoffered version →
`… 02 46`, truncated ServerHello → `… 02 32`.

## Time: the canonical Clock

`TlsOptions.clock` accepts the canonical `Clock` from `@browsercore/contracts`
(`src/time.ts`), the single time contract for the entire stack. The default
`systemClock` implements the FULL
contract (`now` / `monotonic` / `sleep` / `setTimeout` / `clearTimeout`) over
the plain JS globals, so the same object can be the whole stack's
`Platform.time` without a second adapter.

tls itself calls `now` and `sleep`:

- handshake timeout: `withTimeout` races the handshake against `clock.sleep`
- certificate `notBefore`/`notAfter` validation via `now()` (epoch seconds)
- NewSessionTicket timestamps and connection-id generation via `now()`

`monotonic()` is available on the same seam for deadline math immune to
wall-clock jumps; the handshake timeout is computed from a single `sleep(ms)`
race (`src/connection/lifecycle.ts`). Unit contract:
`now()` is wall time (epoch ms, can jump); `monotonic()` is elapsed-time ms
and never goes backwards, so never compare the two.

## TlsHandshakeEngine conformance

`@browsercore/tls` is formally an implementation of the contracts handshake
engine: `runHandshake`, `generateKeyShares`, and `cipherSuiteToAead`, wired
from the public barrel, satisfy `TlsHandshakeEngine`
(`@browsercore/contracts` `src/tls-engine.ts`) with zero adaptation.

Conformance is type-level, checked in
`tests/tls-engine-conformance.test.ts`: the real functions are assigned to a
`TlsHandshakeEngine`-typed object (plus a negative `@ts-expect-error` control),
compiled under the repo's strict compiler options. `@browsercore/quic` consumes
this interface: the engine is injected via its options (`handshakeEngine`),
with a deprecated dynamic-import default loader for back-compat.

## Session resumption offer (wire level)

`buildClientHello` takes an optional `psk` argument (`PskIdentity`) that turns
the ClientHello into a TLS 1.3 resumption offer (RFC 8446 §4.2.11). The caller
supplies the identity: the ticket bytes verbatim, the ticket's resumption PSK
(the binder input, never on the wire), the hash of the TICKET's
cipher suite (it sizes the binder), and the `obfuscatedTicketAge` u32. The
`src/session/` helpers (package-internal) cover the rest of the caller's job:
`mayOfferTicket` gates the offer on the ticket's suite being among the offered
suites, `obfuscatedTicketAge` computes the u32 age
(`(nowMs − receivedAt + ticketAgeAdd) mod 2^32`), and `buildPskIdentity`
converts a stored ticket into the wire-ready identity.

On the wire, a PSK-offering ClientHello carries:

- `psk_key_exchange_modes` with the single `psk_dhe_ke` value;
- `pre_shared_key` as the last extension, after the trailing GREASE and the
  padding extension, with ONE identity (`ticket<16>` +
  `obfuscated_ticket_age` u32) and ONE zero-placeholder binder sized by the
  ticket hash. The padding probe counts the PSK bytes, and servers reject a
  `pre_shared_key` that is not last with `illegal_parameter`.
- the placeholder binder is then computed (`computePskBinder`,
  RFC 8446 §4.2.11.2) as `HMAC(finished_key, Hash(transcript ‖ truncated
  ClientHello))`, keyed through `HKDF-Extract(0, psk)` → `"res binder"` →
  `"finished"`, and patched over the last `Hash.length` bytes of the message
  (`truncateClientHelloForBinder` + `patchPskBinder`).

Invalid inputs fail with the typed `TlsPskError`: a ticket outside the u16
identity range, a binder longer than the ClientHello, or a ClientHello
shorter than the binder tail. Without the `psk` argument no `pre_shared_key`
extension is emitted and the ClientHello is byte-identical to the
non-resuming build.

## TLS 1.2 support (server-negotiated fallback)

When the ServerHello negotiates TLS 1.2, the handshake driver branches to
`runTls12Handshake()` and completes the full RFC 5246 flight through the same
`connectTls` API:

- The twelve supported suites: the six ECDHE AEAD suites (RFC 5289 §3 /
  RFC 7905 §2: ECDHE_RSA and ECDHE_ECDSA × AES-128-GCM, AES-256-GCM,
  ChaCha20-Poly1305), the two ECDHE_RSA AES-CBC fallback suites
  (RFC 4492 §6: 0xC013/0xC014; HMAC-SHA1, RFC 5246 §6.2.3.1), and the four
  static-RSA suites Chrome advertises (RFC 5288 §3: 0x009C/0x009D AES-GCM;
  RFC 5246 Appendix C: 0x002F/0x0035 AES-CBC + HMAC-SHA1). The AES-GCM
  records carry the RFC 5288 §3 nonce and the RFC 5246 §6.2.3.3 additional
  data, ChaCha20-Poly1305 records follow RFC 7905 §2, and the CBC records use
  HMAC-SHA1 (RFC 5246 §6.2.3.1) with the RFC 5246 §6.2.3.2 padding and record
  IV.
- The static-RSA key exchange (RFC 5246 §7.4.7.1): the server sends
  Certificate then ServerHelloDone — NO ServerKeyExchange ("It is not legal
  to send the ServerKeyExchange message for the following key exchange
  methods: RSA …", RFC 5246 §7.4.3) — and the client's ClientKeyExchange
  carries a `uint16 length ||` RSA-encrypted 48-byte pre-master secret
  (`client_version 0x0303 || 46 random bytes`, the version offered in the
  ClientHello, not the negotiated one). The provider method is
  `rsaEncryptPkcs1` (contracts 0.2.12): a provider without it fails at the
  ServerHello with `TlsHandshakeError` at phase `server_hello`, naming the
  method, before another byte is read or sent — exactly where the CBC
  primitives are checked.
- The CBC suites need three optional provider methods (contracts 0.2.12:
  `aesCbcEncrypt`, `aesCbcDecrypt`, `hmacSha1`). A provider that does not
  carry them fails at the ServerHello with `TlsHandshakeError` at phase
  `server_hello`, before another byte is read or sent — where the
  unsupported-suite rejection happened before the suites existed. The error
  maps to the handshake_failure alert. Like every early handshake failure of
  this client it is written as ONE plaintext record (`15 03 03 00 02 02 28`)
  before the transport closes: `sendAlert` sends a fatal alert in clear while
  no record protection is active on the write side (tls#130).
- CBC records are opened by BoringSSL's rules. The padding scan is
  `EVP_tls_cbc_remove_padding` (crypto/cipher/tls_cbc.cc): a fixed number of
  positions whatever the padding_length says, masks instead of branches. The
  MAC check follows the CBC open in crypto/cipher/e_tls.cc as far as a
  provider-level HMAC allows: both readings are MAC'd before the verdict is
  consulted, a failed padding check rejects the record whatever the other MAC
  says, and "bad padding" and "bad MAC" end in the same error after the same
  computation. What BoringSSL hides further with
  `EVP_sha1_final_with_secret_suffix` stays visible here: the declared
  reading's HMAC input length follows the padding byte, so its cost moves in
  64-byte steps with it. The second HMAC costs about 12–20 µs per record for
  1–16 KiB under node:crypto.
- The RFC 5246 §6.3 key block and the RFC 7627 extended master secret (the
  `extended_master_secret` echo switches the derivation). The CBC rows derive
  the key-block client/server write IV bytes even though each record carries
  an explicit random IV (RFC 5246 §6.2.3.2): BoringSSL models the CBC suites
  as stateful AEADs whose key material includes a 16-byte implicit IV per
  direction (`get_key_block_lengths` and `SSL_get_key_block_len`,
  ssl/t1_enc.cc — "the key length ... will include the MAC key bytes and
  initial implicit IV"), so deriving the same bytes keeps the key block
  identical to BoringSSL's. RFC 5246 §6.3 says those IVs "are only generated
  for implicit nonce techniques"; they are never used on the wire.
- ServerKeyExchange signatures verified against the certificate key with the
  offered-scheme gate (BoringSSL `tls12_check_peer_sigalg`); SHA-1
  ServerKeyExchange signatures are accepted as a last resort (BoringSSL's
  default verify list ends with them, ssl/extensions.cc:277-294) while SHA-1
  certificate signatures stay rejected.
- The downgrade sentinel (RFC 8446 §4.1.3), the empty client `Certificate`
  reply when the server requests a client certificate (BoringSSL
  `ssl_send_tls12_certificate`), session tickets received and discarded, and
  bad_record_mac/record_overflow teardowns (ssl/tls_record.cc:188-192,
  :134-136).
- Record limits and record versions, enforced exactly where BoringSSL's
  `tls_open_record` enforces them (ssl/tls_record.cc): a ciphertext fragment
  over 16 704 is record_overflow before decryption (:134-136); an opened
  plaintext over 16 384 is record_overflow after it (:203-209), on the
  plaintext server flight and the protected records alike. While the null
  cipher is installed only the record-version MAJOR byte is checked (so
  version-negotiation failure alerts stay decodable); once keys are active,
  every protected record (Finished, alerts, application data) must carry
  exactly 0x0303 or the connection aborts protocol_version (:117-125).
- BoringSSL's record-layer budgets (ssl/tls_record.cc:30-46, :475-481): 32
  consecutive empty handshake records are tolerated (kMaxEmptyRecords) and
  the 33rd aborts unexpected_message; 4 consecutive warning alerts other than
  close_notify are tolerated while the handshake continues (kMaxWarningAlerts)
  and the 5th aborts unexpected_message; an alert record carries EXACTLY 2
  bytes and anything else is decode_error (`ssl_process_alert`, :446-450).
  Sequence numbers are uint64 and never wrap: at 2^64−1 the read side fails
  locally with internal_error 80 and the write side refuses to seal without
  an alert (:177-181, :300-304).
- ChangeCipherSpec per RFC 5246 §7.1: exactly the single byte 0x01; any
  other payload is illegal_parameter (ssl/s3_pkt.cc:305-309), and a second
  CCS where the protected Finished belongs aborts unexpected_message: a CCS
  is never a protected record, so its type is checked before opening
  (SSL_R_UNEXPECTED_RECORD, ssl/s3_both.cc:490-495).

Where it stops (tracked in #59): no TLS 1.2 session resumption (session
tickets are parsed and discarded), no client certificates, no DHE suites and
none of the other CBC suites (the ECDHE_ECDSA and ECDH CBC suites of RFC 4492
section 6, the AES-CBC-SHA256/384 suites of RFC 5289 section 3.1 such as
0xC027/0xC028 and the static-RSA 0x003C/0x003D, and the 3DES CBC suites), no
renegotiation (a post-handshake HelloRequest is answered fatal
no_renegotiation, ssl_lib.cc:773-797), no record splitting for CBC.

## Resumed handshake (PSK + DHE)

`connectTls` accepts `resumptionTicket` (`TlsResumptionTicket`): when the
caller supplies a ticket from an earlier connection (the intended source is
`getResumptionTicket(serverName)` of a still-cached connection) and the
ClientHello offers it as the single PSK identity, and the handshake driver
drives the outcome end to end:

- The ServerHello's answer is validated rule-for-rule in BoringSSL's order
  (RFC 8446 §2.2, §4.2.11): the extension may appear only in response to an
  offer (`unsupported_extension`, 110), only once (`illegal_parameter`, 47),
  with a
  body of exactly one uint16 (`decode_error`, 50), selecting identity 0, the
  only identity we advertise (`unknown_psk_identity`, 115), alongside the
  `key_share` psk_dhe_ke requires (`missing_extension`, 109), with the
  ticket's PRF hash equal to the selected cipher's (`illegal_parameter`, 47). RFC 8446
  §4.2 lets the ServerHello carry the extension in ANY position (must-be-last
  binds the ClientHello only), so position is not checked. Every violation is
  the typed `TlsPskSelectionError` carrying that alert. These failures abort
  before any handshake traffic key exists, so the alert is written as ONE
  plaintext record (`15 03 03 00 02 02 <description>`) — BoringSSL sends the
  same verdicts as plaintext alerts before its write cipher state is installed
  (tls#130). An unsolicited `pre_shared_key` inside a HelloRetryRequest aborts
  the same way.
- No `pre_shared_key` in the ServerHello means the server declined: the full
  handshake proceeds unchanged.
- On acceptance, the key schedule mixes the ticket PSK as the early secret's
  HKDF-Extract IKM (RFC 8446 §7.1) and still folds the (EC)DHE shared secret
  into the handshake secret, and psk_dhe_ke keeps forward secrecy. The resumed
  flight is EncryptedExtensions → Finished; a Certificate-family message
  there is rejected with `unexpected_message` (`TlsUnexpectedMessageError`),
  `peerCertificate` stays undefined, and NewSessionTickets are processed as
  on any connection.
- After a HelloRetryRequest the offer is re-sent only while the newly
  selected cipher's PRF hash still matches the ticket's; on a mismatch the
  PSK is dropped and the handshake continues full.
- The outcome is exposed as `TlsConnection.sessionReused`, optional on the
  interface (so external implementations stay source-compatible) and always
  set by `connectTls`: false after every full handshake, including a declined
  offer; the negotiated suite of the resumed session is
  `TlsConnection.cipherSuite` as always.
- A resumed connection gets the same post-ServerHello machinery as a full
  one: the server flight is consumed through the reassembly buffer
  (coalesced or fragmented records alike), an ALPS ack in the resumed
  EncryptedExtensions obligates the client's application_settings message
  before its Finished exactly as on a full handshake (BoringSSL carries
  `has_application_settings` across the resume: ssl/tls13_client.cc
  `do_send_client_encrypted_extensions` has no session_reused guard), and
  post-handshake NewSessionTickets are reassembled, parsed, and cached the
  same way.

What the client does not do: it never obtains tickets across connections by
itself: the per-connection `SessionCache` holds only what THIS connection
received (a resumed connection's NewSessionTickets land there too), and
there is no cross-connection store and no offer policy (when-to-offer,
expiry, single-use pop). The caller supplies the ticket; plumbing a store
through `TlsOptions` is tracked in #91.

## Not implemented

- Cross-connection resumption wiring: a caller can offer a ticket it holds
  (`TlsOptions.resumptionTicket`), but the client never obtains tickets
  across connections by itself and has no offer policy (when-to-offer,
  expiry, single-use pop); a shared store through `TlsOptions` is tracked in
  #91
- 0-RTT early data: never offered; `max_early_data_size` from a ticket is
  stored informationally only
- Mutual TLS (client certificate): a TLS 1.2 server that requests a client
  certificate gets the empty-Certificate reply (no CertificateVerify) and the
  handshake completes; configuring a client certificate is not supported yet
- Certificate-Transparency: the SCT list inside a certificate entry is not
  parsed and no CT policy is enforced (`certificatePolicy.requireSct` is
  rejected with `TlsOptionsError`). Chrome enforces CT for publicly trusted
  certificates
- AIA fetching: a chain whose intermediate is only reachable via an AIA
  issuer URL fails with `no-issuer`
- A bundled root store: the trust anchors are whatever the caller supplies
  (the composition root provides the runtime's store); no public-suffix
  dataset: the hostname wildcard gate is structural (three-label minimum)
  and does not recognize multi-label public suffixes like `co.uk` (tracked
  in #98)
- Key-share groups beyond X25519, secp256r1, secp384r1, X25519MLKEM768, Secp256r1MLKEM768 and Secp384r1MLKEM1024: groups without a crypto backend (secp521r1, x448, FFDHE) are skipped, supported_groups keeps the full profile list, and only a profile whose key-share groups are ALL unsupported fails the handshake with a typed error. X25519Kyber768 sends a classical-only X25519 share under the hybrid group id (strict peers may reject it)

## Development

This repo owns its tooling configs directly:

- `tsconfig.json` sets the strict compiler flags (`strict`,
  `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, and more), no
  shared base config; `tsconfig.test.json` mirrors them for `tests/`
- `vitest.config.ts` configures vitest with v8 coverage (thresholds: 94%
  statements / 92% branches / 94% functions / 94% lines)
- `oxlint.config.ts` holds the lint ruleset (type-aware oxlint)

### Scripts

```sh
npm run typecheck   # tsc --noEmit for src (tsconfig.json) and tests (tsconfig.test.json)
npm run lint        # oxlint --type-aware src/ (tests excluded)
npm test            # vitest run; in-process fixture server; live tests run only with RUN_LIVE_TESTS=1
npm run build       # tsc -p tsconfig.json → dist/
```

Run a single test file:

```sh
npx vitest run tests/handshake.test.ts
```

Run tests by name pattern:

```sh
npx vitest run -t "skips groups the crypto backend cannot generate"
```

### Lint config

Linting is type-aware oxlint via `oxlint.config.ts`. It enables the
`typescript`, `unicorn`, `import`, `promise`, and `node` plugins with
`correctness`/`suspicious`/`pedantic` as errors and style rules off.

Private fields use the native TypeScript `private` keyword; the `_` prefix
survives only on intentionally-unused parameters.

Requires **Node >= 26**. ESM only (`"type": "module"`).

## Contributing

Contributions are welcome: bug reports, reproductions, docs and code alike. Start with [CONTRIBUTING.md](CONTRIBUTING.md); the full guide lives in the [browsersmith repo](https://github.com/jverneuer/browsersmith/blob/main/CONTRIBUTING.md). For a first task, check the [`good first issue`](https://github.com/jverneuer/browsercore-tls/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) label. Security issues: [SECURITY.md](SECURITY.md), never a public issue.
