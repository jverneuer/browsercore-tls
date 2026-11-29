/**
 * Pure-function surface of the connection subsystem.
 *
 * These modules hold every byte-level computation the TLS connection performs —
 * record framing, key exchange, server-flight message handling, and lifecycle
 * bookkeeping. They are written as functions over explicit inputs (the read
 * buffer, traffic secrets, sequence numbers) rather than as methods reaching into
 * private connection state, so the connection class (`../tls.js`) stays a thin
 * coordinator that owns the mutable fields and threads them through.
 *
 * This barrel is the single boundary across which the connection class depends on
 * its internals: tls.ts imports from here, never from the individual modules.
 */

export { ensureOpen, handleAlert, handlePostHandshakeRecord, withTimeout } from "./lifecycle.js";
export { computeSharedSecret, transcriptHash, verifyServerFinished } from "./key-exchange.js";
export {
    buildClientFinishedMessage,
    parseAlpnFromEncryptedExtensions,
    readEncryptedHandshakeMessage,
    splitHandshakeMessages,
    HandshakeMessageReassembler,
    MAX_HANDSHAKE_MESSAGE_LEN,
    MAX_EMPTY_HANDSHAKE_RECORDS,
    validateCertificateChain,
    validateCertificateChainForPolicy,
} from "./handshake-messages.js";
export {
    readEncryptedRecord,
    readHeaderBytes,
    readRawRecord,
    stripInnerContentType,
    writeEncryptedRecord,
    writeRecord,
    MAX_ENCRYPTED_RECORD_LENGTH,
    MAX_TLS13_PLAINTEXT_RECORD,
    CLIENT_HELLO_RECORD_VERSION,
    cipherSuiteToAead,
    ContentType,
    MAX_PLAINTEXT_FRAGMENT,
    serializeRecordHeader,
    type encryptRecord,
} from "./record-layer.js";
export { runHandshake, runClientHandshake, type HandshakeContext, type HandshakeOutcome } from "./handshake-driver.js";
export type { ResumptionOffer } from "./handshake-driver.js";
export { updateTrafficSecrets } from "../crypto/keySchedule.js";
// Re-export the Certificate type so tls.ts (which imports only through this
// barrel) does not need a direct dependency on certificates.js — the connection
// module already depends on it transitively via handshake-messages.ts.
export type { Certificate } from "../certificates/certificates.js";
