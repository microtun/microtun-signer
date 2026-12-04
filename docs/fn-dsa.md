# FN-DSA signing (experimental)

[Back to the README](../README.md)

FN-DSA is the lattice-based post-quantum signature scheme that NIST is
standardizing as FIPS 206, derived from Falcon. It is stateless: keys can be
backed up and used from several deployments like ECDSA or RSA-PSS keys.

**FIPS 206 has not been published.** The `-exp` algorithms implement the
[rust-fn-dsa](https://github.com/pornin/rust-fn-dsa) crate's best guess at
the draft. Keys and signatures may not interoperate with the final standard,
with other implementations, or with later versions of this signer. When the
standard is final, it will be supported under new algorithm names; `-exp`
keys will not be migrated. Do not use them as long-lived production trust
anchors. The crate has not been independently audited.

## Algorithms

| Algorithm | NIST level | Public key | Private key | Signature |
| --- | --- | ---: | ---: | ---: |
| `fn-dsa-512-exp` | I | 897 bytes | 1345 bytes | 666 bytes |
| `fn-dsa-1024-exp` | V | 1793 bytes | 2369 bytes | 1280 bytes |

## Provisioning

```bash
microtun-signer generate -a fn-dsa-512-exp -o firmware-fn-dsa.encrypted.pem
```

```toml
[[Key]]
ID = "firmware-fn-dsa"
Algorithm = "fn-dsa-512-exp"
PEMPath = "/etc/microtun-signer/firmware-fn-dsa.encrypted.pem"
State = "active"
```

Install, unlock, authorize, and sign exactly as for other keys. FN-DSA keys
can join keyrings and are supported by `local init` and `local import`.

## Key encodings

NIST has not assigned FN-DSA OIDs yet, so this signer uses provisional,
unregistered OIDs that are only meaningful to it and its verifiers:

| Algorithm | OID |
| --- | --- |
| `fn-dsa-512-exp` | `1.3.9999.206.512` |
| `fn-dsa-1024-exp` | `1.3.9999.206.1024` |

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
SHA-256 hash identifier (`2.16.840.1.101.3.4.2.1`) and an **empty context
string**. Verify against the same digest, the SHA-256 identifier, and an
empty context; verifying the digest as a raw message fails.

With the same crate:

```rust
use fn_dsa::{VerifyingKey, VerifyingKey512, DOMAIN_NONE, HASH_ID_SHA256};

let key = VerifyingKey512::decode(&public_key_bit_string).expect("valid key");
let valid = key.verify(&signature, &DOMAIN_NONE, &HASH_ID_SHA256, &sha256_digest);
```

Signatures use the fixed-size encoding (666 or 1280 bytes) and are randomized,
so signing the same digest twice yields different signatures.
