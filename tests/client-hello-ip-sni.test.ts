/**
 * ClientHello server_name suppression (#114) — the ClientHello carries NO
 * server_name extension for an IP-literal host.
 *
 * Oracle (tag 140.0.7339.207): RFC 6066 §3 forbids IP literals in
 * `HostName`; Chrome sends no SNI for an IP-literal host
 * (`SSLClientSocketImpl::Init`, net/socket/ssl_client_socket_impl.cc:667-676 —
 * `HostIsIPAddressNoBrackets` (:144-150) gates `SSL_set_tlsext_host_name`
 * off; "By the time hosts reach SSLClientSocket, brackets have been
 * removed", so the bare and bracketed forms must both be detected).
 *
 * One builder serves BOTH handshake versions: the TLS 1.2 path reuses the
 * same ClientHello message the TLS 1.3 path sent, so a single builder change
 * covers both.
 */

import { describe, it, expect } from "vitest";
import { buildClientHello } from "../src/handshake/client-hello.js";
import { ExtensionType } from "../src/extensions/extensions.js";
import { TLS_1_3 } from "../src/types.js";
import type { ClientHelloConfig, KeyPair } from "../src/types.js";
import { createTestCryptoProvider } from "./test-helpers.js";

const crypto = createTestCryptoProvider();

const BASE_CONFIG: ClientHelloConfig = {
    cipherSuites: ["TLS_AES_128_GCM_SHA256"],
    extensionOrder: [
        0, 10, 11, 13, 16, 17613, 18, 23, 27, 35, 41, 43, 45, 5, 51, 65281,
    ],
    keyShareGroups: ["x25519"],
    signatureAlgorithms: ["ecdsa_secp256r1_sha256"],
    supportedVersions: [TLS_1_3],
    serverName: "example.com",
    grease: false,
};

/** Scan a ClientHello message's extension block for a server_name (0x0000). */
function clientHelloHasServerName(hello: Uint8Array): boolean {
    // header(4) + legacy_version(2) + random(32) + session_id(1+n)
    let o = 4 + 2 + 32;
    const sessionIdLen = hello[o]!;
    o += 1 + sessionIdLen;
    const cipherSuitesLen = (hello[o]! << 8) | hello[o + 1]!;
    o += 2 + cipherSuitesLen;
    const compressionLen = hello[o]!;
    o += 1 + compressionLen;
    const extensionsLen = (hello[o]! << 8) | hello[o + 1]!;
    o += 2;
    const end = o + extensionsLen;
    while (o + 4 <= end) {
        const type = (hello[o]! << 8) | hello[o + 1]!;
        const len = (hello[o + 2]! << 8) | hello[o + 3]!;
        if (type === ExtensionType.SERVER_NAME) {
            return true;
        }
        o += 4 + len;
    }
    return false;
}

describe("ClientHello server_name suppression for IP-literal hosts", () => {
    it("keeps server_name for a DNS host", async () => {
        const kps = await keyPairsFor(["x25519"]);
        const hello = buildClientHello({ ...BASE_CONFIG, serverName: "example.com" }, kps, () => 0.5, crypto);
        expect(clientHelloHasServerName(hello)).toBe(true);
    });

    it("omits server_name for an IPv4 literal", async () => {
        const kps = await keyPairsFor(["x25519"]);
        for (const serverName of ["127.0.0.1", "192.0.2.5"]) {
            const hello = buildClientHello({ ...BASE_CONFIG, serverName }, kps, () => 0.5, crypto);
            expect(clientHelloHasServerName(hello), serverName).toBe(false);
        }
    });

    it("omits server_name for the non-canonical IPv4 spellings (Chrome rewrites them before TLS)", async () => {
        // GURL rewrites hex/octal/short/trailing-dot IPv4 to dotted decimal at
        // URL level (url/url_canon_ip.h IPv4ComponentToNumber), so Chrome's
        // SNI gate sees an IP address and sends no server_name.
        const kps = await keyPairsFor(["x25519"]);
        for (const serverName of ["0x7f.1", "127.0.0.1.", "127.1", "2130706433"]) {
            const hello = buildClientHello({ ...BASE_CONFIG, serverName }, kps, () => 0.5, crypto);
            expect(clientHelloHasServerName(hello), serverName).toBe(false);
        }
    });

    it("omits server_name for a BROKEN IP-like name, too — fail closed", async () => {
        // In Chrome such a URL never reaches TLS at all (CanonicalizeHost
        // clears a BROKEN host, net/base/url_util.cc), so there is no Chrome
        // SNI datum to copy for the class — no server_name is the safe
        // behavior, shared with the matchers' empty-reference outcome.
        const kps = await keyPairsFor(["x25519"]);
        for (const serverName of ["0190.1.1.1", "1:2:3:4:5:6::1.2.3.4", "[::1", "[1.2.3.4]"]) {
            const hello = buildClientHello({ ...BASE_CONFIG, serverName }, kps, () => 0.5, crypto);
            expect(clientHelloHasServerName(hello), serverName).toBe(false);
        }
    });

    it("omits server_name for an IPv6 literal, bare and bracketed", async () => {
        const kps = await keyPairsFor(["x25519"]);
        for (const serverName of ["::1", "[::1]", "[2001:db8::1]", "::ffff:192.0.2.9"]) {
            const hello = buildClientHello({ ...BASE_CONFIG, serverName }, kps, () => 0.5, crypto);
            expect(clientHelloHasServerName(hello), serverName).toBe(false);
        }
    });

    it("does not disturb the other extensions", async () => {
        const kps = await keyPairsFor(["x25519"]);
        const dns = buildClientHello({ ...BASE_CONFIG, serverName: "example.com" }, kps, () => 0.5, crypto);
        const literal = buildClientHello({ ...BASE_CONFIG, serverName: "127.0.0.1" }, kps, () => 0.5, crypto);
        // The whole difference is the server_name extension itself:
        // header (4) + list length (2) + entry header (3) + the name bytes.
        expect(dns.length - literal.length).toBe(4 + 2 + 3 + "example.com".length);
    });
});

async function keyPairsFor(groups: readonly string[]): Promise<readonly KeyPair[]> {
    const out: KeyPair[] = [];
    for (const g of groups) {
        const kp = crypto.x25519GenerateKeyPair();
        out.push({ algorithm: g as KeyPair["algorithm"], privateKey: kp.secretKey, publicKey: kp.publicKey });
    }
    return out;
}
