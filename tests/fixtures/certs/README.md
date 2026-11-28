# Certificate fixtures — tests/fixtures/certs/

Throwaway CA + leaf certificate pairs used by the certificate signature-algorithm
tests (`tests/certificate-signature-algorithms.test.ts`). Every pair is one
directory: `ca.pem` / `ca-key.pem` (self-signed root) and `leaf.pem` /
`leaf-key.pem` (leaf with SAN `DNS:example.com`, signed by that CA). Validity is
100 years so fixtures never expire mid-run.

| Directory | Signature algorithm | Parsed outcome |
| --- | --- | --- |
| `rsa-pkcs1-sha256` / `-sha384` / `-sha512` | sha256/384/512WithRSAEncryption | `rsa_pkcs1_sha256/384/512` |
| `rsa-pss-sha256` / `-sha384` / `-sha512` | id-RSASSA-PSS, salt = digest length, MGF1 = same hash | `rsa_pss_rsae_sha256/384/512` |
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
`OPENSSL=...`) and is verified by `openssl verify` at the end. Keys are
generated fresh on every run — they are throwaway test material, never use them
anywhere real; re-running only changes the bytes, not the parsed
signature-algorithm outcomes.

One implementation note lives in the generator's header comment: OpenSSL 3.6's
certificate signing commands always encode the DEFAULT PSS parameters
(saltLength 20) and ignore `rsa_pss_saltlen` for the encoded form, so for the
`rsa-pss-*` pairs the generator rewrites the saltLength element in both
AlgorithmIdentifiers and re-signs the TBSCertificate with
`openssl pkeyutl -rawin`, which honors the requested salt length. The result is
verified by `openssl verify` inside the script.
