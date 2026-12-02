/**
 * Tests for parseTls12ServerHello (src/tls12/server-hello.ts) — the TLS 1.2
 * ServerHello policy ().
 *
 * Every fixture is a hand-built ServerHello byte string (deterministic; no
 * wall clock, no network). Each BoringSSL rule is pinned by a named test, and
 * the alert OUTCOME is asserted through the error class (the alert mapping
 * routes each class by type — see tests/alert-mapping-coverage.test.ts, which
 * pins every class-to-alert edge used here).
 */

import { describe, expect, it } from "vitest";
import { ExtensionType } from "../../src/extensions/extensions.js";
import { TLS12_SUPPORTED_CIPHER_SUITES } from "../../src/tls12/suites.js";
import { parseTls12ServerHello, type Tls12ServerHelloAccepted, type Tls12ServerHelloOffered } from "../../src/tls12/server-hello.js";
import {
    Tls12IllegalParameterError,
    Tls12ProtocolVersionError,
    Tls12ServerHelloDecodeError,
    Tls12UnsupportedExtensionError,
    TlsHandshakeError,
} from "../../src/errors.js";

/** The full twelve-suite offer (the profile default for TLS 1.2). */
const OFFERED_SUITES = TLS12_SUPPORTED_CIPHER_SUITES.map((suite) => suite.name);
const ECDHE_RSA_AES128 = TLS12_SUPPORTED_CIPHER_SUITES.find((suite) => suite.code === 0xc02f)!.name;
const ECDHE_ECDSA_AES128 = TLS12_SUPPORTED_CIPHER_SUITES.find((suite) => suite.code === 0xc02b)!.name;
const ECDHE_RSA_CBC128 = TLS12_SUPPORTED_CIPHER_SUITES.find((suite) => suite.code === 0xc013)!.name;
const ECDHE_RSA_CBC256 = TLS12_SUPPORTED_CIPHER_SUITES.find((suite) => suite.code === 0xc014)!.name;

const OFFERED: Tls12ServerHelloOffered = {
    cipherSuites: OFFERED_SUITES,
    alpnProtocols: ["h2", "http/1.1"],
    clientHelloSessionId: new Uint8Array(32).fill(0x11),
    sessionOffered: false,
};

// ---------------------------------------------------------------------------
// Fixture builders (hand-built ServerHello bodies, deterministic).
// ---------------------------------------------------------------------------

interface ServerHelloFixture {
    /** legacy_version field (default 0x0303). */
    legacyVersion?: number;
    /** 32-byte random (default 32 bytes of 0x5a; pass `sentinel` to append a downgrade marker). */
    random?: Uint8Array;
    /** Append these 8 bytes to the random (downgrade sentinel fixtures). */
    sentinel?: readonly number[];
    /** session_id bytes (default none). */
    sessionId?: Uint8Array;
    /** 16-bit cipher suite (default ECDHE_RSA_AES128 = 0xC02F). */
    cipherSuite?: number;
    /** compression byte (default 0). */
    compression?: number;
    /** Extension records to encode; `undefined` means NO extensions block at all. */
    extensions?: readonly { readonly type: number; readonly data: Uint8Array }[];
    /** When true, emit an extensions block with length 0 (absent block is the default). */
    emptyExtensionsBlock?: boolean;
    /** Truncate the final body to this many bytes (grammar-truncation fixtures). */
    truncateTo?: number;
}

const EMPTY = new Uint8Array(0);

function extension(type: number, data: Uint8Array): { type: number; data: Uint8Array } {
    return { type, data };
}

/** supported_versions extension selecting `version` (2-byte body). */
function supportedVersions(version: number): { type: number; data: Uint8Array } {
    return extension(ExtensionType.SUPPORTED_VERSIONS, new Uint8Array([(version >> 8) & 0xff, version & 0xff]));
}

/** Build a ServerHello BODY (without the 4-byte handshake header). */
function buildServerHello(fixture: ServerHelloFixture = {}): Uint8Array {
    const random = fixture.sentinel
        ? Uint8Array.from([...new Uint8Array(24).fill(0x5a), ...fixture.sentinel])
        : fixture.random ?? new Uint8Array(32).fill(0x5a);
    const sessionId = fixture.sessionId ?? EMPTY;
    const extensions = fixture.extensions;

    let extensionsBlock = EMPTY;
    if (extensions !== undefined || fixture.emptyExtensionsBlock === true) {
        let entriesLength = 0;
        for (const ext of extensions ?? []) {
            entriesLength += 4 + ext.data.length;
        }
        extensionsBlock = new Uint8Array(2 + entriesLength);
        extensionsBlock[0] = (entriesLength >> 8) & 0xff;
        extensionsBlock[1] = entriesLength & 0xff;
        let o = 2;
        for (const ext of extensions ?? []) {
            extensionsBlock[o++] = (ext.type >> 8) & 0xff;
            extensionsBlock[o++] = ext.type & 0xff;
            extensionsBlock[o++] = (ext.data.length >> 8) & 0xff;
            extensionsBlock[o++] = ext.data.length & 0xff;
            extensionsBlock.set(ext.data, o);
            o += ext.data.length;
        }
    }

    const body = new Uint8Array(2 + 32 + 1 + sessionId.length + 2 + 1 + extensionsBlock.length);
    let o = 0;
    const legacy = fixture.legacyVersion ?? 0x0303;
    body[o++] = (legacy >> 8) & 0xff;
    body[o++] = legacy & 0xff;
    body.set(random, o);
    o += 32;
    body[o++] = sessionId.length;
    body.set(sessionId, o);
    o += sessionId.length;
    const cipher = fixture.cipherSuite ?? 0xc02f;
    body[o++] = (cipher >> 8) & 0xff;
    body[o++] = cipher & 0xff;
    body[o++] = fixture.compression ?? 0x00;
    // extensionsBlock already carries its own 2-byte length prefix.
    body.set(extensionsBlock, o);

    if (fixture.truncateTo !== undefined) {
        return body.subarray(0, fixture.truncateTo);
    }
    return body;
}

/** A plain valid TLS 1.2 ServerHello body (no extensions). */
function validBody(): Uint8Array {
    return buildServerHello();
}

/** Parse, asserting the TLS 1.2 outcome (helper keeps the tests one-line). */
function parseAccepted(body: Uint8Array, offered: Tls12ServerHelloOffered = OFFERED): Tls12ServerHelloAccepted {
    const result = parseTls12ServerHello(body, offered);
    expect(result.kind).toBe("tls12");
    return result as Tls12ServerHelloAccepted;
}

/** Parse, returning the thrown value. */
function parseThrows(body: Uint8Array, offered: Tls12ServerHelloOffered = OFFERED): unknown {
    try {
        parseTls12ServerHello(body, offered);
        return undefined;
    } catch (error) {
        return error;
    }
}

// ---------------------------------------------------------------------------
// Structure: a valid ServerHello round-trips into the typed result.
// ---------------------------------------------------------------------------

describe("parseTls12ServerHello — accepted TLS 1.2 structure", () => {
    it("parses a minimal ServerHello (no extensions block) into the accepted shape", () => {
        const accepted = parseAccepted(validBody());
        expect(accepted.legacyVersionWire).toBe(0x0303);
        expect(accepted.compressionMethod).toBe(0);
        expect(accepted.cipherSuite).toBe(ECDHE_RSA_AES128);
        expect(accepted.random).toEqual(new Uint8Array(32).fill(0x5a));
        expect(accepted.sessionId).toEqual(EMPTY);
        expect(accepted.extendedMasterSecret).toBe(false);
        expect(accepted.secureRenegotiation).toBe(false);
        expect(accepted.sessionTicket).toBe(false);
        expect(accepted.ocspExpected).toBe(false);
        expect(accepted.signedCertTimestamps).toBeUndefined();
        expect(accepted.alpn).toBeUndefined();
    });

    it("keeps the session_id verbatim", () => {
        const sessionId = new Uint8Array([1, 2, 3, 4]);
        const accepted = parseAccepted(buildServerHello({ sessionId }));
        expect(accepted.sessionId).toEqual(sessionId);
    });

    it("accepts a supported_versions extension selecting TLS 1.2 as a TLS 1.2 ServerHello... via the tls13-candidate seam when it selects 1.3", () => {
        // supported_versions selecting 0x0304 routes to the TLS 1.3 path —
        // BoringSSL's state_tls13 seam (do_read_server_hello:648-657).
        const result = parseTls12ServerHello(buildServerHello({ extensions: [supportedVersions(0x0304)] }), OFFERED);
        expect(result.kind).toBe("tls13-candidate");
        if (result.kind === "tls13-candidate") {
            expect(result.body).toEqual(buildServerHello({ extensions: [supportedVersions(0x0304)] }));
        }
    });

    it("routes legacy_version 0x0304 to the TLS 1.3 seam before any extension scan", () => {
        // parse_server_version:260-263 — a legacy_version other than 0x0303 IS
        // the negotiated version, so 0x0304 is a TLS 1.3 candidate even with a
        // garbage extensions block (the TLS 1.3 parser re-validates).
        const result = parseTls12ServerHello(buildServerHello({ legacyVersion: 0x0304 }), OFFERED);
        expect(result.kind).toBe("tls13-candidate");
    });
});

// ---------------------------------------------------------------------------
// Version policy.
// ---------------------------------------------------------------------------

describe("parseTls12ServerHello — version selection (protocol_version alerts)", () => {
    it.each([0x0302, 0x0301, 0x0300, 0x0305, 0x0399])("rejects legacy_version 0x%04x with Tls12ProtocolVersionError", (legacy) => {
        const thrown = parseThrows(buildServerHello({ legacyVersion: legacy }));
        expect(thrown).toBeInstanceOf(Tls12ProtocolVersionError);
        expect((thrown as Tls12ProtocolVersionError).versionWire).toBe(legacy);
        // The class routes to protocol_version (70), BoringSSL's
        // SSL_R_UNSUPPORTED_PROTOCOL alert (do_read_server_hello:596-600).
    });

    it("rejects supported_versions selecting a version below the floor (0x0302)", () => {
        const thrown = parseThrows(buildServerHello({ extensions: [supportedVersions(0x0302)] }));
        expect(thrown).toBeInstanceOf(Tls12ProtocolVersionError);
        expect((thrown as Tls12ProtocolVersionError).versionWire).toBe(0x0302);
    });

    it("rejects supported_versions selecting an unknown version (0x0399)", () => {
        const thrown = parseThrows(buildServerHello({ extensions: [supportedVersions(0x0399)] }));
        expect(thrown).toBeInstanceOf(Tls12ProtocolVersionError);
    });
});

// ---------------------------------------------------------------------------
// Downgrade sentinel.
// ---------------------------------------------------------------------------

describe("parseTls12ServerHello — downgrade sentinels (illegal_parameter)", () => {
    it.each([
        ["TLS 1.2 sentinel DOWNGRD\\x01", [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01]],
        ["TLS 1.1 sentinel DOWNGRD\\x00", [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x00]],
        ["JDK 11 workaround sentinel", [0xed, 0xbf, 0xb4, 0xa8, 0xc2, 0x47, 0x10, 0xff]],
    ])("rejects a ServerHello.random ending in the %s", (_name, sentinel) => {
        const thrown = parseThrows(buildServerHello({ sentinel }));
        expect(thrown).toBeInstanceOf(Tls12IllegalParameterError);
        expect((thrown as Tls12IllegalParameterError).message).toContain("downgrade");
    });

    it("rejects the sentinel even when every other field is acceptable", () => {
        const thrown = parseThrows(buildServerHello({
            sentinel: [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01],
            extensions: [extension(ExtensionType.EXTENDED_MASTER_SECRET, EMPTY)],
        }));
        expect(thrown).toBeInstanceOf(Tls12IllegalParameterError);
    });
});

// ---------------------------------------------------------------------------
// Cipher suite policy.
// ---------------------------------------------------------------------------

describe("parseTls12ServerHello — cipher suite (illegal_parameter)", () => {
    it("rejects a suite outside the supported TLS 1.2 table (static-RSA CBC256 0x003C)", () => {
        const thrown = parseThrows(buildServerHello({ cipherSuite: 0x003c }));
        expect(thrown).toBeInstanceOf(Tls12IllegalParameterError);
        expect((thrown as Tls12IllegalParameterError).message).toContain("not one this client supports");
    });

    it("rejects a TLS 1.3 suite code (0x1301) on the TLS 1.2 path", () => {
        const thrown = parseThrows(buildServerHello({ cipherSuite: 0x1301 }));
        expect(thrown).toBeInstanceOf(Tls12IllegalParameterError);
    });

    it("rejects a supported suite that this client did NOT offer", () => {
        const thrown = parseThrows(buildServerHello({ cipherSuite: 0xc02f }), {
            ...OFFERED,
            cipherSuites: [ECDHE_ECDSA_AES128],
        });
        expect(thrown).toBeInstanceOf(Tls12IllegalParameterError);
        expect((thrown as Tls12IllegalParameterError).message).toContain("was not offered");
    });

    it.each([
        [0xc013, ECDHE_RSA_CBC128],
        [0xc014, ECDHE_RSA_CBC256],
    ] as const)("accepts the CBC fallback suite 0x%s when it was offered", (code, name) => {
        const accepted = parseTls12ServerHello(buildServerHello({ cipherSuite: code }), OFFERED);
        expect(accepted.kind).toBe("tls12");
        if (accepted.kind !== "tls12") {
            throw new Error("expected an accepted TLS 1.2 ServerHello");
        }
        expect(accepted.cipherSuite).toBe(name);
    });

    it.each([
        [0x009c, "TLS_RSA_WITH_AES_128_GCM_SHA256"],
        [0x009d, "TLS_RSA_WITH_AES_256_GCM_SHA384"],
        [0x002f, "TLS_RSA_WITH_AES_128_CBC_SHA"],
        [0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA"],
    ] as const)("accepts the static-RSA suite 0x%s when it was offered", (code, name) => {
        const accepted = parseTls12ServerHello(buildServerHello({ cipherSuite: code }), OFFERED);
        expect(accepted.kind).toBe("tls12");
        if (accepted.kind !== "tls12") {
            throw new Error("expected an accepted TLS 1.2 ServerHello");
        }
        expect(accepted.cipherSuite).toBe(name);
    });

    it.each([
        [0x009c, "TLS_RSA_WITH_AES_128_GCM_SHA256"],
        [0x009d, "TLS_RSA_WITH_AES_256_GCM_SHA384"],
        [0x002f, "TLS_RSA_WITH_AES_128_CBC_SHA"],
        [0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA"],
    ] as const)("rejects the static-RSA suite 0x%s when it was NOT offered", (code, name) => {
        // The offered list deliberately names a different suite, so the
        // "supported AND offered" conjunction must fail on the offered side.
        const thrown = parseThrows(buildServerHello({ cipherSuite: code }), {
            ...OFFERED,
            cipherSuites: [ECDHE_RSA_AES128],
        });
        expect(thrown).toBeInstanceOf(Tls12IllegalParameterError);
        expect((thrown as Tls12IllegalParameterError).message).toContain("was not offered");
        expect((thrown as Tls12IllegalParameterError).message).toContain(name);
    });

    it("rejects a CBC suite this client did NOT offer", () => {
        const thrown = parseThrows(buildServerHello({ cipherSuite: 0xc014 }), {
            ...OFFERED,
            cipherSuites: [ECDHE_RSA_CBC128],
        });
        expect(thrown).toBeInstanceOf(Tls12IllegalParameterError);
        expect((thrown as Tls12IllegalParameterError).message).toContain("was not offered");
    });
});

// ---------------------------------------------------------------------------
// Session-id echo and compression.
// ---------------------------------------------------------------------------

describe("parseTls12ServerHello — session_id echo and compression", () => {
    it("rejects an exact echo of the client's session_id with no session offered", () => {
        const thrown = parseThrows(buildServerHello({ sessionId: new Uint8Array(32).fill(0x11) }));
        expect(thrown).toBeInstanceOf(Tls12IllegalParameterError);
        expect((thrown as Tls12IllegalParameterError).message).toContain("SSL_R_SERVER_ECHOED_INVALID_SESSION_ID");
    });

    it("accepts a session_id that merely collides in length but not content", () => {
        const accepted = parseAccepted(buildServerHello({ sessionId: new Uint8Array(32).fill(0x22) }));
        expect(accepted.sessionId).toEqual(new Uint8Array(32).fill(0x22));
    });

    it("rejects a session_id longer than 32 bytes (decode_error)", () => {
        // Grammar cap: RFC 5246 §7.4.1.2 session_id<0..32>. Hand-build a body
        // whose session_id vector actually CARRIES 33 bytes — the cap check
        // (BoringSSL ssl_parse_server_hello:549-550) must reject it before the
        // vector read ever succeeds.
        const overlong = new Uint8Array(2 + 32 + 1 + 33 + 2 + 1 + 2);
        let o = 0;
        overlong[o++] = 0x03;
        overlong[o++] = 0x03;
        overlong.set(new Uint8Array(32).fill(0x5a), o);
        o += 32;
        overlong[o++] = 33; // session_id length — one past the wire maximum
        overlong.set(new Uint8Array(33).fill(0x77), o);
        o += 33;
        overlong[o++] = 0xc0;
        overlong[o++] = 0x2f;
        overlong[o++] = 0x00;
        overlong[o++] = 0x00;
        overlong[o++] = 0x00;
        const thrown = parseThrows(overlong);
        expect(thrown).toBeInstanceOf(Tls12ServerHelloDecodeError);
        expect((thrown as Tls12ServerHelloDecodeError).message).toContain("maximum of 32");
    });

    it("rejects a non-zero compression method (illegal_parameter)", () => {
        const thrown = parseThrows(buildServerHello({ compression: 1 }));
        expect(thrown).toBeInstanceOf(Tls12IllegalParameterError);
        expect((thrown as Tls12IllegalParameterError).message).toContain("compression");
    });

    it("accepts a ServerHello when the optional offered fields are absent (defaults: no session, no echo rule)", () => {
        const accepted = parseAccepted(validBody(), {
            cipherSuites: OFFERED_SUITES,
            alpnProtocols: ["h2"],
        });
        expect(accepted.kind).toBe("tls12");
    });

    it("an EMPTY clientHelloSessionId never triggers the echo rule (empty ids are not resumption signals)", () => {
        const accepted = parseAccepted(buildServerHello({ sessionId: EMPTY }), {
            ...OFFERED,
            clientHelloSessionId: EMPTY,
        });
        expect(accepted.kind).toBe("tls12");
    });
});

// ---------------------------------------------------------------------------
// Grammar: truncation and trailing bytes.
// ---------------------------------------------------------------------------

describe("parseTls12ServerHello — grammar (decode_error)", () => {
    it.each([2, 20, 34, 36, 37])("rejects a body truncated to %i bytes with Tls12ServerHelloDecodeError", (length) => {
        const thrown = parseThrows(validBody().subarray(0, length));
        expect(thrown).toBeInstanceOf(Tls12ServerHelloDecodeError);
    });

    it("rejects trailing bytes after the extensions block (decode_error)", () => {
        const withExtensions = buildServerHello({ extensions: [extension(ExtensionType.EXTENDED_MASTER_SECRET, EMPTY)] });
        const trailing = new Uint8Array(withExtensions.length + 1);
        trailing.set(withExtensions, 0);
        trailing[withExtensions.length] = 0xff;
        const thrown = parseThrows(trailing);
        expect(thrown).toBeInstanceOf(Tls12ServerHelloDecodeError);
    });

    it("rejects an extensions block length beyond the body (decode_error)", () => {
        const body = buildServerHello({ emptyExtensionsBlock: true });
        // The last two bytes are the (empty) block length 0x0000 — overwrite
        // them to 0x0100 so the take() fails.
        const mutated = Uint8Array.from(body);
        mutated[body.length - 2] = 0x01;
        mutated[body.length - 1] = 0x00;
        const thrown = parseThrows(mutated);
        expect(thrown).toBeInstanceOf(Tls12ServerHelloDecodeError);
    });

    it("rejects a supported_versions extension whose body is not 2 bytes (decode_error)", () => {
        // One byte short: the length rule rejects it before any read.
        const short = parseThrows(buildServerHello({
            extensions: [extension(ExtensionType.SUPPORTED_VERSIONS, new Uint8Array([0x03]))],
        }));
        expect(short).toBeInstanceOf(Tls12ServerHelloDecodeError);
        // One byte long would otherwise silently parse as 0x0303 — the length
        // rule is what rejects it (BoringSSL parse_server_version:277-281).
        const long = parseThrows(buildServerHello({
            extensions: [extension(ExtensionType.SUPPORTED_VERSIONS, new Uint8Array([0x03, 0x03, 0x03]))],
        }));
        expect(long).toBeInstanceOf(Tls12ServerHelloDecodeError);
    });

    it("rejects duplicate supported_versions with Tls12IllegalParameterError (handshake.cc ssl_parse_extensions)", () => {
        const thrown = parseThrows(buildServerHello({
            extensions: [supportedVersions(0x0303), supportedVersions(0x0303)],
        }));
        expect(thrown).toBeInstanceOf(Tls12IllegalParameterError);
        expect((thrown as Tls12IllegalParameterError).message).toContain("duplicate");
    });
});

// ---------------------------------------------------------------------------
// Extension policy.
// ---------------------------------------------------------------------------

describe("parseTls12ServerHello — extension flags (accepted)", () => {
    it("extended_master_secret: empty echo sets the flag; drives the RFC 7627 derivation", () => {
        const accepted = parseAccepted(buildServerHello({
            extensions: [extension(ExtensionType.EXTENDED_MASTER_SECRET, EMPTY)],
        }));
        expect(accepted.extendedMasterSecret).toBe(true);
    });

    it("extended_master_secret: absent is ACCEPTED with the flag false (BoringSSL ext_ems:859-866)", () => {
        const accepted = parseAccepted(validBody());
        expect(accepted.extendedMasterSecret).toBe(false);
    });

    it("extended_master_secret: non-empty body is decode_error", () => {
        const thrown = parseThrows(buildServerHello({
            extensions: [extension(ExtensionType.EXTENDED_MASTER_SECRET, new Uint8Array([0x00]))],
        }));
        expect(thrown).toBeInstanceOf(Tls12ServerHelloDecodeError);
    });

    it("renegotiation_info: absent keeps secureRenegotiation false (ext_ri:724-733)", () => {
        const accepted = parseAccepted(validBody());
        expect(accepted.secureRenegotiation).toBe(false);
    });

    it("renegotiation_info: empty payload signals secure renegotiation (ext_ri:776)", () => {
        const accepted = parseAccepted(buildServerHello({
            extensions: [extension(ExtensionType.RENEGOTIATION_INFO, new Uint8Array([0x00]))],
        }));
        expect(accepted.secureRenegotiation).toBe(true);
    });

    it("renegotiation_info: non-empty payload on the initial handshake is handshake_failure (SSL_R_RENEGOTIATION_MISMATCH)", () => {
        const thrown = parseThrows(buildServerHello({
            extensions: [extension(ExtensionType.RENEGOTIATION_INFO, new Uint8Array([0x02, 0xaa, 0xbb]))],
        }));
        // The bare TlsHandshakeError (not one of the dedicated classes) keeps
        // the alert mapping's handshake_failure default for server_hello.
        expect(thrown).toBeInstanceOf(TlsHandshakeError);
        expect(thrown).not.toBeInstanceOf(Tls12IllegalParameterError);
        expect(thrown).not.toBeInstanceOf(Tls12ServerHelloDecodeError);
    });

    it("renegotiation_info: malformed encoding (trailing byte after the u8 vector) is illegal_parameter (SSL_R_RENEGOTIATION_ENCODING_ERR)", () => {
        const thrown = parseThrows(buildServerHello({
            extensions: [extension(ExtensionType.RENEGOTIATION_INFO, new Uint8Array([0x00, 0xff]))],
        }));
        expect(thrown).toBeInstanceOf(Tls12IllegalParameterError);
    });

    it("renegotiation_info: a declared payload length OVERRUNING the body is illegal_parameter (same CBS_get_u8 branch as trailing bytes)", () => {
        // Declares 2 payload bytes, 1 present: BoringSSL's single conjunct
        // `!CBS_get_u8_length_prefixed(...) || CBS_len(contents) != 0`
        // (ext_ri_parse_serverhello:743-748) answers
        // SSL_R_RENEGOTIATION_ENCODING_ERR + illegal_parameter — the take()
        // decode-error must not fire first.
        const thrown = parseThrows(buildServerHello({
            extensions: [extension(ExtensionType.RENEGOTIATION_INFO, new Uint8Array([0x02, 0xaa]))],
        }));
        expect(thrown).toBeInstanceOf(Tls12IllegalParameterError);
        expect(thrown).not.toBeInstanceOf(Tls12ServerHelloDecodeError);
        expect((thrown as Tls12IllegalParameterError).message).toContain("RENEGOTIATION_ENCODING_ERR");
    });

    it("renegotiation_info: a body too short for the length byte is illegal_parameter (CBS_get_u8 failure)", () => {
        const thrown = parseThrows(buildServerHello({
            extensions: [extension(ExtensionType.RENEGOTIATION_INFO, EMPTY)],
        }));
        expect(thrown).toBeInstanceOf(Tls12IllegalParameterError);
    });

    it("session_ticket: empty echo sets the flag (RFC 5077)", () => {
        const accepted = parseAccepted(buildServerHello({
            extensions: [extension(ExtensionType.SESSION_TICKET, EMPTY)],
        }));
        expect(accepted.sessionTicket).toBe(true);
    });

    it("session_ticket: non-empty body is decode_error", () => {
        const thrown = parseThrows(buildServerHello({
            extensions: [extension(ExtensionType.SESSION_TICKET, new Uint8Array([0x01]))],
        }));
        expect(thrown).toBeInstanceOf(Tls12ServerHelloDecodeError);
    });

    it("status_request: empty echo sets ocspExpected (RFC 6961)", () => {
        const accepted = parseAccepted(buildServerHello({
            extensions: [extension(ExtensionType.STATUS_REQUEST, EMPTY)],
        }));
        expect(accepted.ocspExpected).toBe(true);
    });

    it("status_request: non-empty body is decode_error", () => {
        const thrown = parseThrows(buildServerHello({
            extensions: [extension(ExtensionType.STATUS_REQUEST, new Uint8Array([0x01, 0x01, 0x00]))],
        }));
        expect(thrown).toBeInstanceOf(Tls12ServerHelloDecodeError);
    });

    it("server_name: empty acknowledgement accepted (ext_sni:533-538)", () => {
        const accepted = parseAccepted(buildServerHello({
            extensions: [extension(ExtensionType.SERVER_NAME, EMPTY)],
        }));
        expect(accepted.kind).toBe("tls12");
    });

    it("server_name: non-empty body is decode_error", () => {
        const thrown = parseThrows(buildServerHello({
            extensions: [extension(ExtensionType.SERVER_NAME, new Uint8Array([0x00]))],
        }));
        expect(thrown).toBeInstanceOf(Tls12ServerHelloDecodeError);
    });

    it("supported_groups: tolerated unconditionally (BigIP servers, ext:2535-2540)", () => {
        const accepted = parseAccepted(buildServerHello({
            extensions: [extension(ExtensionType.SUPPORTED_GROUPS, new Uint8Array([0x00, 0x02, 0x00, 0x1d]))],
        }));
        expect(accepted.kind).toBe("tls12");
    });

    it("ec_point_formats: a list containing uncompressed (0) is accepted", () => {
        const accepted = parseAccepted(buildServerHello({
            extensions: [extension(ExtensionType.EC_POINT_FORMATS, new Uint8Array([0x02, 0x01, 0x00]))],
        }));
        // The list itself is NOT retained (BoringSSL ext_ec_point keeps no state).
        expect(accepted.kind).toBe("tls12");
    });

    it("ec_point_formats: a list without uncompressed is illegal_parameter (ext_ec_point:1826-1833)", () => {
        const thrown = parseThrows(buildServerHello({
            extensions: [extension(ExtensionType.EC_POINT_FORMATS, new Uint8Array([0x01, 0x01]))],
        }));
        expect(thrown).toBeInstanceOf(Tls12IllegalParameterError);
    });

    it("ec_point_formats: trailing bytes after the list are decode_error", () => {
        const thrown = parseThrows(buildServerHello({
            extensions: [extension(ExtensionType.EC_POINT_FORMATS, new Uint8Array([0x01, 0x00, 0xff]))],
        }));
        expect(thrown).toBeInstanceOf(Tls12ServerHelloDecodeError);
    });

    it("ALPN: selects the advertised protocol and keeps it (ssl->s3->alpn_selected)", () => {
        const accepted = parseAccepted(buildServerHello({
            extensions: [extension(ExtensionType.APPLICATION_LAYER_PROTOCOL_NEGOTIATION, new Uint8Array([
                0x00, 0x03, 0x02, 0x68, 0x32, // ProtocolNameList { "h2" }
            ]))],
        }));
        expect(accepted.alpn).toBe("h2");
    });

    it("ALPN: a protocol outside the advertised list is illegal_parameter (SSL_R_INVALID_ALPN_PROTOCOL)", () => {
        const thrown = parseThrows(buildServerHello({
            extensions: [extension(ExtensionType.APPLICATION_LAYER_PROTOCOL_NEGOTIATION, new Uint8Array([
                0x00, 0x03, 0x02, 0x68, 0x33, // "h3" — not offered
            ]))],
        }));
        expect(thrown).toBeInstanceOf(Tls12IllegalParameterError);
    });

    it("ALPN: two protocols in the list are decode_error (exactly one is required)", () => {
        const thrown = parseThrows(buildServerHello({
            extensions: [extension(ExtensionType.APPLICATION_LAYER_PROTOCOL_NEGOTIATION, new Uint8Array([
                0x00, 0x06, 0x02, 0x68, 0x32, 0x02, 0x68, 0x32,
            ]))],
        }));
        expect(thrown).toBeInstanceOf(Tls12ServerHelloDecodeError);
    });

    it("ALPN: an empty protocol name is decode_error", () => {
        const thrown = parseThrows(buildServerHello({
            extensions: [extension(ExtensionType.APPLICATION_LAYER_PROTOCOL_NEGOTIATION, new Uint8Array([
                0x00, 0x01, 0x00,
            ]))],
        }));
        expect(thrown).toBeInstanceOf(Tls12ServerHelloDecodeError);
    });

    it("SCT: a well-formed list is kept verbatim (ssl_is_sct_list_valid)", () => {
        const sctList = new Uint8Array([
            0x00, 0x06, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef, // list { SCT[4] }
        ]);
        const accepted = parseAccepted(buildServerHello({
            extensions: [extension(ExtensionType.SIGNED_CERTIFICATE_TIMESTAMP, sctList)],
        }));
        expect(accepted.signedCertTimestamps).toEqual(sctList);
    });

    it("SCT: an empty entry inside the list is decode_error", () => {
        const thrown = parseThrows(buildServerHello({
            extensions: [extension(ExtensionType.SIGNED_CERTIFICATE_TIMESTAMP, new Uint8Array([
                0x00, 0x02, 0x00, 0x00, // list { SCT[0] }
            ]))],
        }));
        expect(thrown).toBeInstanceOf(Tls12ServerHelloDecodeError);
    });

    it("SCT: an empty list (`00 00`) is decode_error (ssl_is_sct_list_valid rejects CBS_len == 0)", () => {
        // "neither the list nor any of the SCTs may be empty" — the list-length
        // check is in the SAME conjunction as the grammar reads
        // (ssl/extensions.cc:4749-4754), so a zero-length list is not a
        // tolerated empty echo but a decode_error.
        const thrown = parseThrows(buildServerHello({
            extensions: [extension(ExtensionType.SIGNED_CERTIFICATE_TIMESTAMP, new Uint8Array([
                0x00, 0x00, // list {}
            ]))],
        }));
        expect(thrown).toBeInstanceOf(Tls12ServerHelloDecodeError);
        expect((thrown as Tls12ServerHelloDecodeError).message).toContain("empty");
    });
});

describe("parseTls12ServerHello — rejected extension types (unsupported_extension)", () => {
    it.each([
        ["key_share (TLS 1.3 only)", ExtensionType.KEY_SHARE, EMPTY],
        ["pre_shared_key (not in BoringSSL's ServerHello table)", ExtensionType.PRE_SHARED_KEY, EMPTY],
        ["psk_key_exchange_modes (TLS 1.3 only)", ExtensionType.PSK_KEY_EXCHANGE_MODES, EMPTY],
        ["signature_algorithms (forbid_parse_serverhello)", ExtensionType.SIGNATURE_ALGORITHMS, EMPTY],
        ["supported_versions selecting 1.2 (forbid_parse_serverhello)", ExtensionType.SUPPORTED_VERSIONS, new Uint8Array([0x03, 0x03])],
        ["early_data (never resumed)", ExtensionType.EARLY_DATA, EMPTY],
        ["application_settings (ALPS requires TLS 1.3)", ExtensionType.APPLICATION_SETTINGS, EMPTY],
        ["application_settings old codepoint", ExtensionType.APPLICATION_SETTINGS_OLD, EMPTY],
        ["encrypted_client_hello (TLS 1.3 EncryptedExtensions only)", ExtensionType.ENCRYPTED_CLIENT_HELLO, EMPTY],
        ["padding (never echoed)", ExtensionType.PADDING, EMPTY],
        ["GREASE value 0x0a0a", 0x0a0a, EMPTY],
        ["completely unknown type 0x1234", 0x1234, EMPTY],
    ] as const)("rejects %s with Tls12UnsupportedExtensionError", (_name, type, data) => {
        const thrown = parseThrows(buildServerHello({ extensions: [extension(type, data)] }));
        expect(thrown).toBeInstanceOf(Tls12UnsupportedExtensionError);
        expect((thrown as Tls12UnsupportedExtensionError).extensionTypeWire).toBe(type);
    });

    it("compress_certificate: a server echo is decode_error, NOT unsupported_extension (cert_compression_parse_serverhello)", () => {
        // This client's ClientHello SENDS compress_certificate (ext 27), so the
        // echo is reachable; BoringSSL's handler (ssl/extensions.cc:3002-3011)
        // rejects every echo WITHOUT setting *out_alert, so the scanner's
        // decode_error default applies — a different alert than the
        // whitelist's unsupported_extension default arm.
        const thrown = parseThrows(buildServerHello({
            extensions: [extension(ExtensionType.COMPRESS_CERTIFICATE, EMPTY)],
        }));
        expect(thrown).toBeInstanceOf(Tls12ServerHelloDecodeError);
        expect(thrown).not.toBeInstanceOf(Tls12UnsupportedExtensionError);
        expect((thrown as Tls12ServerHelloDecodeError).message).toContain("compress_certificate");
    });

    it("duplicate session_ticket extensions are decode_error (tls1_check_duplicate_extensions)", () => {
        const thrown = parseThrows(buildServerHello({
            extensions: [extension(ExtensionType.SESSION_TICKET, EMPTY), extension(ExtensionType.SESSION_TICKET, EMPTY)],
        }));
        expect(thrown).toBeInstanceOf(Tls12ServerHelloDecodeError);
        expect((thrown as Tls12ServerHelloDecodeError).message).toContain("duplicate");
    });

    it("duplicate UNKNOWN extensions are decode_error from the pre-pass, before the type scan answers unsupported_extension", () => {
        // BoringSSL runs tls1_check_duplicate_extensions over the WHOLE block
        // BEFORE any per-type handler (ssl_scan_serverhello_tlsext:4121-4125),
        // so the duplicate outcome wins over the type outcome even for types
        // that would individually answer unsupported_extension.
        const thrown = parseThrows(buildServerHello({
            extensions: [extension(0x1234, EMPTY), extension(0x1234, EMPTY)],
        }));
        expect(thrown).toBeInstanceOf(Tls12ServerHelloDecodeError);
        expect(thrown).not.toBeInstanceOf(Tls12UnsupportedExtensionError);
        expect((thrown as Tls12ServerHelloDecodeError).message).toContain("duplicate");
    });

    it("an extension body crossing the block boundary is decode_error", () => {
        // Hand-build a block whose last extension declares more data than the
        // block contains: type session_ticket, data length 0x0002, no bytes.
        const block = new Uint8Array(2 + 4 + 2);
        block[0] = 0x00;
        block[1] = 0x06; // claimed entries length
        block[2] = (ExtensionType.SESSION_TICKET >> 8) & 0xff;
        block[3] = ExtensionType.SESSION_TICKET & 0xff;
        block[4] = 0x00;
        block[5] = 0x02; // declares 2 data bytes that do not exist
        // Build the ServerHello body manually around the malformed block.
        const body = new Uint8Array(2 + 32 + 1 + 2 + 1 + 2 + block.length);
        let o = 0;
        body[o++] = 0x03;
        body[o++] = 0x03;
        body.set(new Uint8Array(32).fill(0x5a), o);
        o += 32;
        body[o++] = 0; // empty session id
        body[o++] = 0xc0;
        body[o++] = 0x2f;
        body[o++] = 0x00;
        body[o++] = (block.length >> 8) & 0xff;
        body[o++] = block.length & 0xff;
        body.set(block, o);
        const thrown = parseThrows(body);
        expect(thrown).toBeInstanceOf(Tls12ServerHelloDecodeError);
    });
});
