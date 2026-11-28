# Certificate fixtures — tests/fixtures/certs/

Throwaway certificates used by the certificate signature-algorithm tests
(`tests/certificate-signature-algorithms.test.ts`) and the certificate
path-building tests (`tests/certificate-path.test.ts`,
`tests/certificate-chain-validation.test.ts`).

Every supported-family directory holds a CA + leaf PAIR and a CA → intermediate
→ chain-leaf CHAIN sharing that one CA:

- `ca.pem` / `ca-key.pem` — self-signed root
- `leaf.pem` / `leaf-key.pem` — leaf with SAN `DNS:example.com`, signed by the CA
- `intermediate.pem` / `intermediate-key.pem` — CA under the root
  (basicConstraints cA=TRUE, pathlen:0 — satisfied above the chain leaf)
- `chain-leaf.pem` / `chain-leaf-key.pem` — leaf with SAN `DNS:example.com`,
  signed by the intermediate

The rejection families (sha1/md5/ecdsa-sha1) have no chain variant: their leaf
fails the signature-algorithm policy sweep before any path exists. Validity is
100 years so fixtures never expire mid-run.

Path-building special cases (one directory each, real keys and signatures):

| Directory | Shape | Exercised failure/behaviour |
| --- | --- | --- |
| `cross-signed/` | anchor root + a sub-root key with TWO certificates (self-signed and cross-signed by the anchor) + intermediate + leaf | path building consumes both sub-root certificates and anchors at the cross-signing root; without the cross variant → no-issuer |
| `no-ca-intermediate/` | intermediate WITHOUT basicConstraints (keyUsage present) | `not-a-ca` |
| `no-keycertsign/` | intermediate with cA=TRUE but keyUsage without keyCertSign | `missing-key-cert-sign` |
| `pathlen-violated/` | root with pathlen:0 above a real intermediate | `path-too-long` (openssl must also reject it — asserted in the generator) |
| `expired-intermediate/` | root/leaf 100-year valid, intermediate 2020..2021 | `expired` naming the intermediate |
| `cycle/` | two CAs that signed EACH OTHER (real mutual signatures) + leaf | path building terminates with `no-issuer`, never loops |
| `pinned/` | self-signed server certificate with SAN `DNS:example.com`, plus `decoy.pem` (same subject DN, different key) | pinning: chain == anchor succeeds; name collision → no-issuer |
| `pinned-sha1/` | the pinned shape, self-signed WITH SHA-1 | a certificate that IS the anchor is matched by identity, never signature-verified |
| `expired-anchor/` | root expired 2020..2021 above a valid intermediate + leaf | anchor expiry is exempt: the chain verifies |
| `backtrack/` | anchor + ONE sub-root key with THREE certificates (self-signed pathlen:0, signed by unknown X, cross-signed by the anchor) + K + leaf | backtracking: the fully valid path is found in any variant order; dead ends and constraint failures are abandoned |
| `long-chain/` | root + 9 intermediates + leaf | exceeds the 8-intermediate limit → `path-too-long` |
| `unrelated-ca/` | standalone CA matching no other DN | the "wrong anchor" material for no-issuer tests |

| Directory | Signature algorithm | Parsed outcome |
| --- | --- | --- |
| `rsa-pkcs1-sha256` / `-sha384` / `-sha512` | sha256/384/512WithRSAEncryption | `rsa_pkcs1_sha256/384/512` |
| `rsa-pss-sha256` / `-sha384` / `-sha512` | id-RSASSA-PSS, salt = digest length, MGF1 = same hash | `rsa_pss_rsae_sha256/384/512` |
| `rsa-1024` | sha256WithRSAEncryption on a 1024-bit RSA key | `rsa_pkcs1_sha256` — real-key fixture for the PSS minimum-key-size rule (128 < 130 bytes → `rsa_pss_rsae_sha512` rejected) |
| `ecdsa-p256` / `ecdsa-p384` / `ecdsa-p521` | ecdsa-with-SHA256/384/512 | `ecdsa_secp256r1_sha256` / `ecdsa_secp384r1_sha384` / `ecdsa_secp521r1_sha512` |
| `ed25519` | id-Ed25519 (parameters absent) | `ed25519` |
| `sha1` | sha1WithRSAEncryption | rejected (`sha1`) — the CA is self-signed and exempt from policy; the leaf is not |
| `md5` | md5WithRSAEncryption | rejected (`md5`) |
| `ecdsa-sha1` | ecdsa-with-SHA1 (OID 1.2.840.10045.4.1) | rejected (`sha1`) |

Regenerate with:

```sh
tests/fixtures/certs/generate.sh
```

The script drives `/opt/homebrew/opt/openssl@3/bin/openssl` (override with
`OPENSSL=...`) and verifies every pair and chain with `openssl verify` at the
end — the generator exits non-zero if any chain it believes valid fails, or if
the pathlen-violated fixture unexpectedly VERIFIES (both are generator-bug
alarms). Keys are generated fresh on every run — they are throwaway test
material, never use them anywhere real; re-running only changes the bytes, not
the parsed signature-algorithm or path-building outcomes.

One implementation note lives in the generator's header comment: OpenSSL 3.6's
certificate signing commands always encode the DEFAULT PSS parameters
(saltLength 20) and ignore `rsa_pss_saltlen` for the encoded form, so for the
`rsa-pss-*` pairs the generator rewrites the saltLength element in both
AlgorithmIdentifiers and re-signs the TBSCertificate with
`openssl pkeyutl -rawin`, which honors the requested salt length. The result is
verified by `openssl verify` inside the script.
