# FN-DSA signing (provisional)

[Back to the README](../README.md)

FN-DSA is the lattice-based post-quantum signature scheme that NIST is
standardizing as FIPS 206, derived from Falcon. It is stateless: keys can be
backed up and used from several deployments like ECDSA or RSA-PSS keys.

**FIPS 206 has not been published.** The `-prov` algorithms implement the
[rust-fn-dsa](https://github.com/pornin/rust-fn-dsa) crate's best guess at
the draft. Keys and signatures may not interoperate with the final standard,
with other implementations, or with later versions of this signer. When the
standard is final, it will be supported under new algorithm names; `-prov`
keys will not be migrated. Do not use them as long-lived production trust
anchors. The crate has not been independently audited.

These algorithms were previously named `fn-dsa-512-exp` and
`fn-dsa-1024-exp`. The old names are still accepted as deprecated aliases in
`config.toml` and on the command line, and existing keys keep working
unchanged; output and logs use the `-prov` names.

## Algorithms

| Algorithm | NIST level | Public key | Private key | Signature |
| --- | --- | ---: | ---: | ---: |
| `fn-dsa-512-prov` | I | 897 bytes | 1345 bytes | 666 bytes |
| `fn-dsa-1024-prov` | V | 1793 bytes | 2369 bytes | 1280 bytes |

## Provisioning

Follow [Provision signing keys](../README.md#provision-signing-keys),
using the identifier for the selected degree. FN-DSA keys can join keyrings.

For [local development](../README.md#local-development-keys), keys can be
generated or imported. Imports require an unencrypted PKCS#8 `PRIVATE KEY`
PEM using the signer-specific encoding below and the matching provisional
algorithm OID.

## Key encodings

NIST has not assigned FN-DSA OIDs yet, so this signer uses provisional,
unregistered OIDs that are only meaningful to it and its verifiers:

| Algorithm | OID |
| --- | --- |
| `fn-dsa-512-prov` | `1.3.9999.206.512` |
| `fn-dsa-1024-prov` | `1.3.9999.206.1024` |

The `AlgorithmIdentifier` parameters are absent.

- **Private key:** PKCS#8 `PrivateKeyInfo` whose `privateKey` OCTET STRING
  holds the crate's raw signing-key encoding (no inner ASN.1 wrapping). Service
  keys are encrypted with PBES2 under the same policy as every other key.
- **Public key:** SubjectPublicKeyInfo whose BIT STRING holds the raw
  verifying-key encoding (897 or 1793 bytes). The first byte encodes the
  degree (`0x09` or `0x0a`).

OpenSSL and other generic tools will not recognize these keys.

## Verification

The service API is digest-only: callers send a 32-byte SHA-256 firmware
digest. FN-DSA signs that digest in pre-hash mode (HashFN-DSA) with the
SHA-256 hash identifier (`2.16.840.1.101.3.4.2.1`) and the fixed domain
separation context **`microtun-firmware-v1`** (20 ASCII bytes, without a
trailing NUL). Both provisional degrees use this context, which is not
configurable. Verify against the same digest, the SHA-256 identifier, and
the exact context bytes. Verification with an empty or different context,
or with the digest treated as a raw message, fails.

With the `fn-dsa` crate, pass `&DomainContext(b"microtun-firmware-v1")`
as the context and `&HASH_ID_SHA256` as the hash identifier. Signatures
produced with the former empty context are not compatible with this profile;
the key encodings are unchanged.

The CLI returns base64 signatures; decode them before verification.
Extract the BIT STRING payload from the exported SubjectPublicKeyInfo
(not the whole DER or PEM).

Follow [Sign firmware](../README.md#sign-firmware) and
[Get a public key](../README.md#get-a-public-key) for the CLI workflow.

Use a compatible implementation, such as the repository's `fn-dsa` 0.4
crate, with the verifying key for the selected degree. Generic OpenSSL
verification does not support these provisional key identifiers.
Check the expected OID and key and signature sizes, use a trusted public
key, and recompute the SHA-256 digest from the actual firmware bytes.

Signatures use the fixed-size encoding (666 or 1280 bytes) and are randomized,
so signing the same digest twice can yield different signatures.
