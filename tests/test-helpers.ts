/**
 * Shared test helpers for TLS tests — an in-memory EventProvider mock and a
 * node:crypto-backed CryptoProvider factory.
 *
 * The TLS connection requires an injected EventProvider (no fallback); every
 * test must inject one. This mock implements the full EventProvider interface
 * so tests can construct connections without pulling in node:events.
 *
 * `createTestCryptoProvider()` returns a COMPLETE `CryptoProvider` backed by
 * `node:crypto` — TLS uses AEAD encryption, HKDF, X25519 key exchange, and
 * hashing, so a throw-on-unimplemented stub (like http2's mock) is not enough.
 * The production Node-backed provider was extracted to browsersmith; this
 * test-local replica mirrors it so protocol packages never import a runtime
 * crypto instance.
 */

import {
    randomBytes as nodeRandomBytes,
    createHash,
    createHmac,
    hkdfSync,
    createCipheriv,
    createDecipheriv,
    createECDH,
    createPublicKey,
    createVerify,
    verify as nodeVerify,
    publicEncrypt,
    constants,
} from "node:crypto";
import type {
    CipherCCM,
    CipherChaCha20Poly1305,
    CipherGCM,
    DecipherCCM,
    DecipherChaCha20Poly1305,
    DecipherGCM,
} from "node:crypto";

import {
    NobleX25519Backend,
    assertNever,
    DecryptError,
    UnsupportedAlgorithmError,
} from "@browsercore/crypto";
import { NobleMlKem768Backend, type MLKEM768KeyPair, type X25519Backend } from "@browsercore/crypto";
import type {
    CryptoProvider,
    EcdhCurve,
    EcdhKeyPair,
    EventProvider,
    HashId,
    X25519KeyPair,
} from "@browsercore/contracts";

/**
 * Create a minimal in-memory EventProvider. Stand-in for the Node
 * EventEmitter-backed provider that browsersmith injects in production.
 *
 * @returns A fresh EventProvider backed by an in-memory listener map.
 */
export function createMockEventProvider(): EventProvider {
    const listeners = new Map<string, Set<(...args: unknown[]) => void>>();
    return {
        on(event, listener) {
            if (!listeners.has(event)) listeners.set(event, new Set());
            listeners.get(event)!.add(listener);
        },
        once(event, listener) {
            const wrapped = (...args: unknown[]) => {
                listeners.get(event)?.delete(wrapped);
                listener(...args);
            };
            this.on(event, wrapped);
        },
        off(event, listener) {
            listeners.get(event)?.delete(listener);
        },
        removeListener(event, listener) {
            listeners.get(event)?.delete(listener);
        },
        emit(event, ...args) {
            const set = listeners.get(event);
            if (!set || set.size === 0) return false;
            for (const l of [...set]) l(...args);
            return true;
        },
        listenerCount(event) {
            return listeners.get(event)?.size ?? 0;
        },
        removeAllListeners(event) {
            if (event) listeners.delete(event);
            else listeners.clear();
        },
    };
}

// ---------------------------------------------------------------------------
// CryptoProvider — node:crypto-backed test implementation
// ---------------------------------------------------------------------------

/** AEAD authentication tag length for every cipher TLS uses (bytes). */
const AEAD_TAG_LENGTH = 16;

/** The four AEAD ciphers this provider supports. */
type TestAeadCipher = "AES-128-GCM" | "AES-256-GCM" | "AES-128-CCM" | "ChaCha20-Poly1305";

/**
 * Map a branded {@link HashId} to the algorithm string `node:crypto` expects.
 */
function hashAlgorithmName(hash: HashId): string {
    switch (hash) {
        case "SHA-256":
            return "sha256";
        case "SHA-384":
            return "sha384";
        default:
            return assertNever(hash);
    }
}

/** node:crypto cipher classes with the AEAD tag surface (setAAD/getAuthTag). */
type AeadCipher = CipherGCM | CipherCCM | CipherChaCha20Poly1305;
/** node:crypto decipher classes with the AEAD tag surface (setAAD/setAuthTag). */
type AeadDecipher = DecipherGCM | DecipherCCM | DecipherChaCha20Poly1305;

/**
 * Construct the node:crypto AEAD cipher for a branded cipher id.
 *
 * Each branch passes a LITERAL algorithm string so the compiler resolves the
 * typed createCipheriv overload (CipherGCM / CipherCCM / CipherChaCha20Poly1305
 * — the classes carrying setAAD/getAuthTag) rather than the stringly-typed
 * fallback that returns the bare `Cipheriv` base. A previously shared
 * `{ algorithm: string }` config table defeated exactly that resolution.
 * AES-CCM requires an explicit authTagLength; GCM and ChaCha20-Poly1305
 * default to 16 bytes.
 */
function makeAeadCipher(cipher: TestAeadCipher, key: Uint8Array, nonce: Uint8Array): AeadCipher {
    switch (cipher) {
        case "AES-128-GCM":
            return createCipheriv("aes-128-gcm", key, nonce);
        case "AES-256-GCM":
            return createCipheriv("aes-256-gcm", key, nonce);
        case "AES-128-CCM":
            return createCipheriv("aes-128-ccm", key, nonce, { authTagLength: AEAD_TAG_LENGTH });
        case "ChaCha20-Poly1305":
            return createCipheriv("chacha20-poly1305", key, nonce);
        default:
            return assertNever(cipher);
    }
}

/** Decipher counterpart of {@link makeAeadCipher}. */
function makeAeadDecipher(cipher: TestAeadCipher, key: Uint8Array, nonce: Uint8Array): AeadDecipher {
    switch (cipher) {
        case "AES-128-GCM":
            return createDecipheriv("aes-128-gcm", key, nonce);
        case "AES-256-GCM":
            return createDecipheriv("aes-256-gcm", key, nonce);
        case "AES-128-CCM":
            return createDecipheriv("aes-128-ccm", key, nonce, { authTagLength: AEAD_TAG_LENGTH });
        case "ChaCha20-Poly1305":
            return createDecipheriv("chacha20-poly1305", key, nonce);
        default:
            return assertNever(cipher);
    }
}

/**
 * AEAD-encrypt with a `node:crypto` cipher. Returns ciphertext with the
 * 16-byte authentication tag appended, matching the CryptoProvider contract.
 */
function aeadEncrypt(
    cipher: TestAeadCipher,
    key: Uint8Array,
    nonce: Uint8Array,
    plaintext: Uint8Array,
    aad: Uint8Array,
): Uint8Array {
    const enc = makeAeadCipher(cipher, key, nonce);
    enc.setAAD(aad, { plaintextLength: plaintext.length });
    const out = new Uint8Array(enc.update(plaintext));
    const final = new Uint8Array(enc.final());
    const tag = new Uint8Array(enc.getAuthTag());
    const result = new Uint8Array(out.length + final.length + tag.length);
    result.set(out, 0);
    result.set(final, out.length);
    result.set(tag, out.length + final.length);
    return result;
}

/**
 * AEAD-decrypt with a `node:crypto` cipher. Expects ciphertext with the
 * 16-byte tag appended. Throws {@link DecryptError} on authentication failure.
 */
function aeadDecrypt(
    cipher: TestAeadCipher,
    key: Uint8Array,
    nonce: Uint8Array,
    ciphertextAndTag: Uint8Array,
    aad: Uint8Array,
): Uint8Array {
    if (ciphertextAndTag.length < AEAD_TAG_LENGTH) {
        throw new DecryptError(cipher);
    }
    const tagStart = ciphertextAndTag.length - AEAD_TAG_LENGTH;
    const ciphertext = ciphertextAndTag.subarray(0, tagStart);
    const tag = ciphertextAndTag.subarray(tagStart);
    const dec = makeAeadDecipher(cipher, key, nonce);
    dec.setAuthTag(tag);
    dec.setAAD(aad, { plaintextLength: ciphertext.length });
    try {
        const plaintext = new Uint8Array(dec.update(ciphertext));
        const final = new Uint8Array(dec.final());
        const out = new Uint8Array(plaintext.length + final.length);
        out.set(plaintext, 0);
        out.set(final, plaintext.length);
        return out;
    } catch (cause) {
        throw new DecryptError(cipher, { cause: cause as Error });
    }
}

/** Map a branded {@link EcdhCurve} to the `node:crypto` curve name. */
function ecdhCurveToNode(curve: EcdhCurve): string {
    switch (curve) {
        case "secp256r1":
            return "prime256v1";
        case "secp384r1":
            return "secp384r1";
        default:
            return assertNever(curve);
    }
}

/**
 * Create a COMPLETE `CryptoProvider` backed by `node:crypto`.
 *
 * TLS uses crypto for AEAD encryption (AES-GCM/CCM, ChaCha20-Poly1305), CBC
 * encryption (AES-128/256-CBC for the TLS 1.2 fallback suites), HMAC-SHA1,
 * HKDF key derivation, X25519 key exchange, ECDH, hashing (SHA-256/384), and
 * signature verification — so every method is implemented, not stubbed. This
 * mirrors the production `NodeCryptoProvider` that was extracted to browsersmith.
 *
 * @param x25519Backend Optional X25519 backend (defaults to NobleX25519Backend,
 *   the same reference implementation used in production).
 * @returns A fresh CryptoProvider backed by `node:crypto`.
 */
export function createTestCryptoProvider(
    x25519Backend: X25519Backend = new NobleX25519Backend(),
    mlkem768Backend: NobleMlKem768Backend = new NobleMlKem768Backend(),
): CryptoProvider {
    return {
        randomBytes(length: number): Uint8Array {
            return nodeRandomBytes(length);
        },
        sha256(data: Uint8Array): Uint8Array {
            return new Uint8Array(createHash("sha256").update(data).digest());
        },
        sha384(data: Uint8Array): Uint8Array {
            return new Uint8Array(createHash("sha384").update(data).digest());
        },
        hkdf(hash: HashId, salt: Uint8Array, ikm: Uint8Array, info: Uint8Array, length: number): Uint8Array {
            // node:crypto.hkdfSync(digest, ikm, salt, info, keylen)
            const digest = hashAlgorithmName(hash);
            const key = hkdfSync(digest, ikm, salt, info, length);
            // hkdfSync returns a fresh ArrayBuffer (@types/node 26) — wrap it
            // in a view; no shared-buffer offset arithmetic needed.
            return new Uint8Array(key);
        },
        hmac(hash: HashId, key: Uint8Array, data: Uint8Array): Uint8Array {
            const algorithm = hashAlgorithmName(hash);
            return new Uint8Array(createHmac(algorithm, key).update(data).digest());
        },
        aes128GcmEncrypt(key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Uint8Array {
            return aeadEncrypt("AES-128-GCM", key, nonce, plaintext, aad);
        },
        aes128GcmDecrypt(key: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array, aad: Uint8Array): Uint8Array {
            return aeadDecrypt("AES-128-GCM", key, nonce, ciphertext, aad);
        },
        aes256GcmEncrypt(key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Uint8Array {
            return aeadEncrypt("AES-256-GCM", key, nonce, plaintext, aad);
        },
        aes256GcmDecrypt(key: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array, aad: Uint8Array): Uint8Array {
            return aeadDecrypt("AES-256-GCM", key, nonce, ciphertext, aad);
        },
        aes128CcmEncrypt(key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Uint8Array {
            return aeadEncrypt("AES-128-CCM", key, nonce, plaintext, aad);
        },
        aes128CcmDecrypt(key: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array, aad: Uint8Array): Uint8Array {
            return aeadDecrypt("AES-128-CCM", key, nonce, ciphertext, aad);
        },
        chacha20Poly1305Encrypt(key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Uint8Array {
            return aeadEncrypt("ChaCha20-Poly1305", key, nonce, plaintext, aad);
        },
        chacha20Poly1305Decrypt(key: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array, aad: Uint8Array): Uint8Array {
            return aeadDecrypt("ChaCha20-Poly1305", key, nonce, ciphertext, aad);
        },
        x25519GenerateKeyPair(): X25519KeyPair {
            const secretKey = nodeRandomBytes(32);
            const publicKey = x25519Backend.publicKey(secretKey);
            return { publicKey, secretKey };
        },
        x25519SharedSecret(secretKey: Uint8Array, peerPublicKey: Uint8Array): Uint8Array {
            return x25519Backend.sharedSecret(secretKey, peerPublicKey);
        },
        mlkem768GenerateKeyPair(): MLKEM768KeyPair {
            return mlkem768Backend.generateKeyPair();
        },
        mlkem768Decapsulate(secretKey: Uint8Array, ciphertext: Uint8Array): Uint8Array {
            return mlkem768Backend.decapsulate(secretKey, ciphertext);
        },
        x25519MLKEM768SharedSecret(
            x25519SecretKey: Uint8Array,
            x25519PeerPublicKey: Uint8Array,
            mlkemSecretKey: Uint8Array,
            mlkemCiphertext: Uint8Array,
        ): Uint8Array {
            // draft-ietf-tls-ecdhe-mlkem: ML-KEM shared secret || X25519
            // shared secret (post-quantum first).
            const postQuantum = mlkem768Backend.decapsulate(mlkemSecretKey, mlkemCiphertext);
            const classical = x25519Backend.sharedSecret(x25519SecretKey, x25519PeerPublicKey);
            const hybrid = new Uint8Array(classical.length + postQuantum.length);
            hybrid.set(postQuantum, 0);
            hybrid.set(classical, postQuantum.length);
            return hybrid;
        },
        ecdhGenerateKeyPair(curve: EcdhCurve): EcdhKeyPair {
            const ecdh = createECDH(ecdhCurveToNode(curve));
            ecdh.generateKeys();
            // getPrivateKey() strips leading zeros — left-pad to fixed width.
            const scalarLength = curve === "secp256r1" ? 32 : 48;
            const rawScalar = ecdh.getPrivateKey();
            const secretKey = new Uint8Array(scalarLength);
            secretKey.set(rawScalar, scalarLength - rawScalar.length);
            return {
                curve,
                publicKey: new Uint8Array(ecdh.getPublicKey()),
                secretKey,
            };
        },
        ecdhSharedSecret(curve: EcdhCurve, secretKey: Uint8Array, peerPublicKey: Uint8Array): Uint8Array {
            const ecdh = createECDH(ecdhCurveToNode(curve));
            ecdh.setPrivateKey(secretKey);
            return new Uint8Array(ecdh.computeSecret(peerPublicKey));
        },
        verifySignature(scheme: string, publicKey: Uint8Array, signature: Uint8Array, data: Uint8Array): boolean {
            const key = createPublicKey({ key: Buffer.from(publicKey), format: "der", type: "spki" });
            switch (scheme) {
                case "ecdsa_secp256r1_sha256":
                    return createVerify("sha256").update(data).verify(key, signature);
                case "ecdsa_secp384r1_sha384":
                    return createVerify("sha384").update(data).verify(key, signature);
                case "ecdsa_secp521r1_sha512":
                    return createVerify("sha512").update(data).verify(key, signature);
                case "ed25519":
                    // PureEdDSA: node:crypto takes a null digest — the signature
                    // algorithm hashes internally (RFC 8410). Certificate chain
                    // verification needs this now that id-Ed25519 parses to a
                    // supported scheme.
                    return nodeVerify(null, data, key, signature);
                case "rsa_pss_rsae_sha256":
                    return createVerify("sha256").update(data).verify(
                        { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 },
                        signature,
                    );
                case "rsa_pss_rsae_sha384":
                    return createVerify("sha384").update(data).verify(
                        { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 48 },
                        signature,
                    );
                case "rsa_pss_rsae_sha512":
                    return createVerify("sha512").update(data).verify(
                        { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 64 },
                        signature,
                    );
                case "rsa_pkcs1_sha256":
                    return createVerify("sha256").update(data).verify(
                        { key, padding: constants.RSA_PKCS1_PADDING },
                        signature,
                    );
                case "rsa_pkcs1_sha384":
                    return createVerify("sha384").update(data).verify(
                        { key, padding: constants.RSA_PKCS1_PADDING },
                        signature,
                    );
                case "rsa_pkcs1_sha512":
                    return createVerify("sha512").update(data).verify(
                        { key, padding: constants.RSA_PKCS1_PADDING },
                        signature,
                    );
                case "rsa_pkcs1_sha1":
                    // Certificate-signature verification only (the sha1
                    // leniency flag's scheme — no TLS 1.3 CertificateVerify
                    // ever uses sha1): PKCS#1 v1.5 with SHA-1.
                    return createVerify("sha1").update(data).verify(
                        { key, padding: constants.RSA_PKCS1_PADDING },
                        signature,
                    );
                case "ecdsa_sha1":
                    // Same role as rsa_pkcs1_sha1 — the ecdsa-with-SHA1
                    // certificate signature scheme for the sha1 leniency.
                    return createVerify("sha1").update(data).verify(key, signature);
                default:
                    throw new UnsupportedAlgorithmError(`unsupported signature scheme: ${scheme}`);
            }
        },
        aesEcbEncrypt(key: Uint8Array, block: Uint8Array): Uint8Array {
            const algorithm = key.length === 16 ? "aes-128-ecb" : "aes-256-ecb";
            const cipher = createCipheriv(algorithm, key, new Uint8Array(0));
            cipher.setAutoPadding(false);
            const out = new Uint8Array(cipher.update(block));
            const final = new Uint8Array(cipher.final());
            const result = new Uint8Array(out.length + final.length);
            result.set(out, 0);
            result.set(final, out.length);
            return result;
        },
        // TLS 1.2 CBC record protection (RFC 5246 §6.2.3.2): raw AES-CBC with
        // NO padding of its own — TLS pads the plaintext before calling (the
        // contracts 0.2.12 optional primitives). `setAutoPadding(false)` is
        // load-bearing: node:crypto's PKCS#7 would add a second padding layer.
        aesCbcEncrypt(key: Uint8Array, iv: Uint8Array, plaintext: Uint8Array): Uint8Array {
            const algorithm = key.length === 16 ? "aes-128-cbc" : "aes-256-cbc";
            const cipher = createCipheriv(algorithm, key, iv);
            cipher.setAutoPadding(false);
            const out = new Uint8Array(cipher.update(plaintext));
            const final = new Uint8Array(cipher.final());
            const result = new Uint8Array(out.length + final.length);
            result.set(out, 0);
            result.set(final, out.length);
            return result;
        },
        aesCbcDecrypt(key: Uint8Array, iv: Uint8Array, ciphertext: Uint8Array): Uint8Array {
            const algorithm = key.length === 16 ? "aes-128-cbc" : "aes-256-cbc";
            const decipher = createDecipheriv(algorithm, key, iv);
            decipher.setAutoPadding(false);
            const out = new Uint8Array(decipher.update(ciphertext));
            const final = new Uint8Array(decipher.final());
            const result = new Uint8Array(out.length + final.length);
            result.set(out, 0);
            result.set(final, out.length);
            return result;
        },
        hmacSha1(key: Uint8Array, data: Uint8Array): Uint8Array {
            return new Uint8Array(createHmac("sha1", key).update(data).digest());
        },
        // Static-RSA ClientKeyExchange (RFC 5246 §7.4.7.1): RSA PKCS#1 v1.5
        // encryption of the 48-byte pre-master secret under the DER SPKI of
        // the server certificate (contracts 0.2.12 optional primitive).
        rsaEncryptPkcs1(publicKey: Uint8Array, plaintext: Uint8Array): Uint8Array {
            const key = createPublicKey({ key: Buffer.from(publicKey), format: "der", type: "spki" });
            return new Uint8Array(publicEncrypt({ key, padding: constants.RSA_PKCS1_PADDING }, plaintext));
        },
    };
}
