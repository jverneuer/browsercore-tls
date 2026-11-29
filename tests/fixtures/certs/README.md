# Certificate fixtures — tests/fixtures/certs/

Throwaway certificates used by the certificate signature-algorithm tests
(`tests/certificate-signature-algorithms.test.ts`), the certificate
path-building tests (`tests/certificate-path.test.ts`,
`tests/certificate-chain-validation.test.ts`), the extension-policy tests
(`tests/certificate-extension-policy.test.ts`), and the
certificate-verification-mode/policy/hostname tests
(`tests/certificate-verification-mode.test.ts`,
`tests/certificate-policy.test.ts`, `tests/hostname-verification.test.ts`,
`tests/certificate-mode-live.test.ts`).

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
| `no-keyusage/` | CA WITHOUT the keyUsage extension (only basicConstraints cA=TRUE) + the leaf it signed | keyUsage presence:false parsing; the CA check tolerates an issuer with no keyUsage extension (openssl verifies — RFC 5280 §4.2.1.3 makes the extension optional) |
| `pathlen-violated/` | root with pathlen:0 above a real intermediate | `path-too-long` (openssl must also reject it — asserted in the generator) |
| `expired-intermediate/` | root/leaf 100-year valid, intermediate 2020..2021 | `expired` naming the intermediate |
| `cycle/` | two CAs that signed EACH OTHER (real mutual signatures) + leaf | path building terminates with `no-issuer`, never loops |
| `pinned/` | self-signed server certificate with SAN `DNS:example.com`, plus `decoy.pem` (same subject DN, different key) | pinning: chain == anchor succeeds; name collision → no-issuer |
| `pinned-sha1/` | the pinned shape, self-signed WITH SHA-1 | a certificate that IS the anchor is matched by identity, never signature-verified |
| `expired-anchor/` | root expired 2020..2021 above a valid intermediate + leaf | anchor expiry is exempt: the chain verifies |
| `backtrack/` | anchor + ONE sub-root key with THREE certificates (self-signed pathlen:0, signed by unknown X, cross-signed by the anchor) + K + leaf | backtracking: the fully valid path is found in any variant order; dead ends and constraint failures are abandoned |
| `long-chain/` | root + 9 intermediates + leaf | exceeds the 8-intermediate limit → `path-too-long` |
| `unrelated-ca/` | standalone CA matching no other DN | the "wrong anchor" material for no-issuer tests |
| `unknown-critical/` | root; a leaf adding critical OID 1.2.3.4.5.6.7.8 (`leaf.pem`); the same OID NON-critical (`leaf-noncritical.pem`); an intermediate with the critical OID and a clean leaf under it (`intermediate.pem`, `leaf-under-int.pem`) | `unsupported-critical-extension` at index 0 / index 1; the non-critical variant is accepted. openssl agrees on all three polarities (asserted in the generator) |
| `recognized-critical/<family>/` | one CA + leaf pair per OID family BoringSSL handles when critical: `basic-constraints`, `key-usage`, `ext-key-usage`, `subject-alt-name`, `certificate-policies` (CPS qualifier), `policy-mappings`, `policy-constraints`, `inhibit-any-policy`, `ms-application-policies` (raw-DER value; the leaf also carries EKU) | each chain must VERIFY — Chrome accepts every one of these critical. openssl verifies all EXCEPT `ms-application-policies` (it does not know the OID, error 34; Chrome ignores it when an EKU extension is present) — the generator pins BOTH verdicts |
| `nameconstraints-critical/` | leaf with critical nameConstraints (permitted;DNS:example.com, covering its own SAN) | the critical extension is recognized and its constraints are ENFORCED per BoringSSL pki/name_constraints.cc; the chain verifies (openssl also verifies — asserted in the generator) |
| `name-constraints/` | one root CA (`nc-root.example`), one constraint carrier per shape (permitted/excluded dNSName, multi-subtree, iPAddress, NON-critical, critical URI, malformed excluded rfc822 `a@b@c`, wildcard-target `foo.example.com`), two constrained ROOT anchors, a self-issued intermediate, and one leaf per pairing (all certificates from the generator, fixed serials, shared throwaway leaf key) | the pairings the name-constraints chain tests (`tests/name-constraints-chains.test.ts`) assert end to end; the generator's NC-VERDICT records pin openssl's verdict per pairing next to Chrome's, including the five documented divergences (trailing-dot SAN accepted, IP-only/no-SAN leaves accepted under a dNSName constraint, wildcard-partial exclusion rejecting `*.example.com`, malformed excluded rfc822 `a@b@c` rejecting) |
| `eku/` | root → intermediate WITHOUT EKU → six leaf variants sharing one key (`leaf.pem` serverAuth, `leaf-anyeku.pem`, `leaf-serverauth-clientauth.pem`, `leaf-clientauth.pem`, `leaf-empty.pem` EMPTY SEQUENCE, `leaf-noeku.pem` absent) + `int-clientauth.pem` (intermediate, clientAuth-only EKU) above `int-clientauth-leaf.pem` | Chrome's SERVER_AUTH rule: a PRESENT EKU needs serverAuth or anyEKU; an absent extension is fine; empty and clientAuth-only fail (leaf → index 0, the clientAuth intermediate → index 1). Plain `openssl verify` checks no purpose, so it accepts every variant — the generator only proves the chains are structurally verifiable |
| `anchor-critical/` | root carrying a critical unknown OID above a standard intermediate + leaf | the anchor is exempt in issuer position (Chrome checks no extensions on a trust anchor; openssl does and rejects — divergence, not openssl-verified). The root also doubles as PINNED-anchor material: sent as the whole chain and used as its own anchor |

Certificate-verification-mode fixtures (one directory each, structurally
verifiable — openssl verifies every chain; the rejection comes from the
mode's policy, never from a broken certificate):

| Directory | Shape | Exercised behaviour |
| --- | --- | --- |
| `weak-rsa-512/` | standard root + a leaf whose KEY is RSA-512 | `weak-key` in chrome mode (below Chrome's 1024-bit floor under every policy) |
| `weak-rsa-1024/` | same shape with an RSA-1024 leaf key | ON the floor: accepted at the default, rejected with `minimumRsaKeyBits: 2048` |
| `no-digitalsignature/` | leaf with keyUsage = critical, keyEncipherment only | `missing-digital-signature` (BoringSSL's leaf keyUsage check) |
| `cn-only/` | leaf with NO subjectAltName (CN=example.com) | rejected by the Chromium matcher (an empty SAN set fails outright); accepted with `allowCommonNameFallback`; the legacy matcher still matches the CN |
| `wildcard/` | leaf with SAN `DNS:*.wild.example.com` | the legitimate whole-leftmost-label wildcard |
| `wildcard-public-suffix/` | leaf with SAN `DNS:*.com` | the registry-controlled-reference rule: never matched |
| `wildcard-partial/` | leaf with SAN `DNS:w*.wild.example.com` | a partial-label wildcard: never matched |
| `ip-san/` | leaf with SAN `IP:192.0.2.5` | iPAddress SAN matched for the IP-literal host (and only there) |
| `san-email-only/` | leaf with SAN `email:admin@example.com` only | a SAN with no dNSName/iPAddress: no CommonName fallback by default |
| `sha1-intermediate/` | SHA-1 self-signed root + a SHA-1-signed intermediate + a SHA-256 chain-leaf | `weak-signature` at index 1 by default; accepted with `allowSha1Signatures` (the sweep exempts the self-signed root) |
| `short-validity/` | root (100-year window) + `expired.pem` (2048..2049) + `not-yet-valid.pem` (2051..2061) around the suite's fixed 2050 test epoch | `expired` / `not-yet-valid` by default; accepted with `validityToleranceSeconds` wide enough to cover the skew |
| `live-expired/` | standard leaf valid 2020..2021 | the RUN_LIVE_TESTS live check: a node:tls server serves it and the client reports `expired` against the real clock |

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
alarms). Where openssl's verdict DIVERGES from Chrome's (the
ms-application-policies and anchor-critical chains openssl rejects, the
clientAuth-EKU chains plain `openssl verify` accepts), the expected verdict is
pinned per fixture with a comment — a behavior change on either side breaks the
generator loudly. Keys are generated fresh on every run — they are throwaway
test material, never use them anywhere real; re-running only changes the bytes,
not the parsed signature-algorithm, path-building, or extension-policy
outcomes.

One implementation note lives in the generator's header comment: OpenSSL 3.6's
certificate signing commands always encode the DEFAULT PSS parameters
(saltLength 20) and ignore `rsa_pss_saltlen` for the encoded form, so for the
`rsa-pss-*` pairs the generator rewrites the saltLength element in both
AlgorithmIdentifiers and re-signs the TBSCertificate with
`openssl pkeyutl -rawin`, which honors the requested salt length. The result is
verified by `openssl verify` inside the script.
