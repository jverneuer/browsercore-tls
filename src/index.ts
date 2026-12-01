/**
 * @browsercore/tls — public API surface.
 *
 * A TLS 1.3-only client (RFC 8446; a server negotiating TLS 1.2 is rejected
 * with a typed error) implemented entirely in TypeScript.
 * Depends on @browsercore/transport and @browsercore/crypto — never node:crypto directly.
 * Higher layers (http1, http2, fetch) compose exclusively through these exports.
 */

export { connectTls, TlsConnectionImpl, generateKeyShares } from "./tls.js";
export type { TlsConnection } from "./types.js";

// Re-export the canonical CryptoProvider and Clock types so consumers can
// inject a custom provider / clock via TlsOptions without importing
// @browsercore/contracts directly (crypto re-exports CryptoProvider too; the
// Clock here is THE canonical time contract tls's options.clock accepts — the
// package-local Clock shape was deleted in 0.4.17).
export type { Clock, CryptoProvider } from "@browsercore/contracts";

export {
    TlsError,
    TlsHandshakeError,
    TlsHandshakeFramingError,
    TlsCertificateError,
    TlsLeafKeyUsageError,
    TlsMalformedExtensionError,
    TlsOptionsError,
    TlsPskError,
    TlsPskSelectionError,
    TlsUnexpectedMessageError,
    TlsDecryptError,
    TlsAlertError,
    ensureTlsError,
    AlertDescription,
    ALERT_DESCRIPTION_NAMES,
    alertDescriptionLabel,
} from "./errors.js";
export type {
    HandshakePhase,
    AlertLevel,
    CertificateFailureReason,
    PskSelectionFailureReason,
    ReceivedAlert,
} from "./errors.js";

export {
    type ApplicationData,
    type ApplicationTrafficSecrets,
    type CertificatePolicy,
    type CertificateVerificationMode,
    type CipherSuite,
    type ClientHelloConfig,
    type CloseReason,
    type KeyPair,
    type NamedGroup,
    type ProtocolVersion,
    type SignatureScheme,
    type TlsOptions,
    type TlsSessionId,
    type TlsState,
    type TrafficSecrets,
    TLS_1_2,
    TLS_1_3,
    systemClock,
} from "./types.js";

// Re-exported for downstream consumers (e.g. @browsercore/quic) that map TLS
// cipher suites to QUIC AEAD algorithms.
export type { AeadAlgorithm } from "./types.js";

export {
    ContentType,
    parseRecordHeader,
    serializeRecordHeader,
    cipherSuiteToAead,
    CLIENT_HELLO_RECORD_VERSION,
    RECORD_HEADER_SIZE,
} from "./record/record.js";
export type { ContentType as TlsContentType, RecordHeader, TlsRecord } from "./record/record.js";

export {
    HandshakeType,
    buildClientHello,
    parseServerHello,
    cipherSuiteToWire,
    GREASE_VALUES,
    generateGreaseValue,
    isGreaseValue,
} from "./handshake/handshake.js";
export type {
    ClientHello,
    ServerHello,
    ServerHelloValidation,
    HandshakeType as TlsHandshakeType,
    PskIdentity,
} from "./handshake/handshake.js";

export {
    acceptServerHelloPsk,
    type PskAcceptance,
    type PskAcceptanceInput,
} from "./session/psk-accept.js";

export { ExtensionType, parseExtensions, findExtension, wireToNamedGroup } from "./extensions/extensions.js";
export type { TlsExtension } from "./extensions/extensions.js";

export {
    parseCertificate,
    parseCertificateDetails,
    pemToDer,
    rejectedAlgorithmMessage,
    validateHostname,
    verifyChain,
} from "./certificates/certificates.js";
export { buildCertificatePath, MAX_PATH_INTERMEDIATES } from "./certificates/certificate-path.js";
export type {
    Certificate,
    CertificateChain,
    CertificateExtension,
    CertificatePath,
    CertificatePathFailureReason,
    ParsedCertificate,
    RejectedSignatureAlgorithm,
    TrustAnchor,
} from "./certificates/certificates.js";
export type { CertificateSignatureAlgorithm } from "./certificates/signature-algorithm.js";

export { SessionCache } from "./session/session-cache.js";
// ResumptionTicket is the contracts TlsResumptionTicket under its historical
// local name (alias in types.ts) — the same record TlsOptions.resumptionTicket
// consumes and getResumptionTicket returns, server lifetime hint included.
export type { ResumptionTicket, TlsResumptionTicket } from "./types.js";

export {
    hkdfExpandLabel,
    deriveHandshakeSecrets,
    deriveHandshakeTrafficSecrets,
    deriveApplicationSecrets,
} from "./crypto/keySchedule.js";

export { assertNever } from "./utils.js";

// Re-exported for downstream consumers (e.g. @browsercore/quic) that run the
// TLS handshake over a non-TLS transport (QUIC stream 0).
export { runHandshake, type HandshakeContext } from "./connection/index.js";

// IANA TLS parameter registries — canonical wire code tables.
export {
    CIPHER_GREASE_PLACEHOLDER,
    CIPHER_SUITE_CODES,
    NAMED_GROUP_CODES,
    SIGNATURE_SCHEME_CODES,
    VERSION_CODES,
} from "./iana/index.js";
