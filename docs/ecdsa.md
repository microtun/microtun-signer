# ECDSA signing

[Back to the README](../README.md)

ECDSA (Elliptic Curve Digital Signature Algorithm) is a stateless,
classical public-key signature scheme. This signer implements two 256-bit
curves using the RustCrypto `p256` and `k256` crates. The curves are not
interchangeable, even though their signatures have the same size.

## Algorithms

| Algorithm | Curve | Curve OID | Signature |
| --- | --- | --- | ---: |
| `p256` (alias `secp256r1`) | NIST P-256 (`prime256v1`) | `1.2.840.10045.3.1.7` | 64 bytes |
| `secp256k1` | secp256k1 | `1.3.132.0.10` | 64 bytes |

`secp256r1` is accepted in configuration and CLI algorithm options; `p256`
is the canonical identifier reported by the signer. `prime256v1` is an
OpenSSL curve name, not a signer algorithm identifier.

Select the curve required by the firmware verifier, for example
`secp256k1` for the Raspberry Pi Pico 2 signing workflow. This service
returns a signature, not a device-specific signed firmware image. Neither
curve is post-quantum secure.

## Provisioning

Follow [Provision signing keys](../README.md#provision-signing-keys),
using the selected curve as the algorithm. The configured algorithm must
match the private key's curve; a mismatched key cannot be unlocked.
ECDSA keys can join keyrings.

For [local development](../README.md#local-development-keys), keys can be
generated or imported. Imports accept unencrypted PKCS#8 or traditional
SEC1 (`EC PRIVATE KEY`) PEM for the selected curve and are stored as
PKCS#8.

## Key encodings

- **Private key:** PKCS#8 PEM. Service keys are `ENCRYPTED PRIVATE KEY`
  blocks encrypted with PBES2 under the common
  [key encryption policy](../config.example.toml). Local development keys
  are unencrypted `PRIVATE KEY` blocks.
- **Public key:** PEM-encoded SubjectPublicKeyInfo (`PUBLIC KEY`), using
  `id-ecPublicKey` (`1.2.840.10045.2.1`) with the named-curve OID in the
  `AlgorithmIdentifier` parameters. The BIT STRING contains the SEC1
  elliptic-curve point, not just its X coordinate or the whole PEM file.

Use the public key for the same curve as the signing key. Unlike the
experimental [FN-DSA](fn-dsa.md) encodings, these are conventional EC keys.

## Verification

The API accepts a base64-encoded, 32-byte SHA-256 firmware digest. ECDSA
signs these bytes directly as a prehash, without hashing them again.
The signature returned by `sign` is base64-encoded; after decoding it is
exactly 64 bytes:

| Offset | Length | Contents |
| ---: | ---: | --- |
| 0 | 32 bytes | `r`, unsigned big-endian integer |
| 32 | 32 bytes | `s`, unsigned big-endian integer |

The encoding is fixed-width `r || s` (including leading zero bytes where
needed), not an ASN.1 DER sequence and not a recoverable signature with a
recovery ID.

Follow [Sign firmware](../README.md#sign-firmware) and
[Get a public key](../README.md#get-a-public-key) for the CLI workflow.

The verifier must use the matching curve and a trusted public key, and
recompute the SHA-256 digest from the actual firmware bytes. Use a prehash
verification API rather than a message-verification API. If the library
expects DER signatures, convert the two raw integers to an ASN.1 sequence
before verification.
