# RSA-PSS signing

[Back to the README](../README.md)

RSA-PSS (RSA Probabilistic Signature Scheme) is a stateless, classical
public-key signature scheme. This signer uses the RustCrypto `rsa` crate
with SHA-256, MGF1-SHA-256 and a 32-byte salt for every supported RSA size.
It does not implement RSA PKCS#1 v1.5 signatures.

## Algorithms

| Algorithm | RSA modulus | Signature |
| --- | ---: | ---: |
| `rsa-pss-2048` | 2048 bits | 256 bytes |
| `rsa-pss-3072` | 3072 bits | 384 bytes |
| `rsa-pss-4096` | 4096 bits | 512 bytes |

The identifier must match the actual bit length of the private key's
modulus. Other modulus sizes are not supported. The former `rsa-pss`
identifier is no longer accepted; see
[Upgrading older configurations](../README.md#upgrading-older-configurations).

Choose the size required by the target verifier. For example,
`rsa-pss-3072` provides the signing primitive for Espressif ESP32 Secure
Boot V2 RSA signing workflows. The signer does not assemble secure-boot
signature blocks, transform their byte order, or provision device trust
anchors. RSA-PSS is not post-quantum secure.

## Provisioning

Follow [Provision signing keys](../README.md#provision-signing-keys),
using the identifier for the selected modulus size. Unlocking fails if the
key type or modulus size does not match the configured algorithm.
RSA-PSS keys can join keyrings.

For [local development](../README.md#local-development-keys), keys can be
generated or imported. Imports accept unencrypted PKCS#8 or traditional
PKCS#1 (`RSA PRIVATE KEY`) PEM of the requested modulus size and are stored
as PKCS#8.

## Key encodings

- **Private key:** PKCS#8 PEM containing ordinary RSA private-key material.
  Service keys are `ENCRYPTED PRIVATE KEY` blocks encrypted with PBES2
  under the common [key encryption policy](../config.example.toml). Local
  development keys are unencrypted `PRIVATE KEY` blocks.
- **Public key:** PEM-encoded SubjectPublicKeyInfo (`PUBLIC KEY`), with the
  ordinary `rsaEncryption` OID (`1.2.840.113549.1.1.1`) and NULL parameters.
  Its BIT STRING contains the DER-encoded PKCS#1 RSA public key (modulus
  and public exponent).

The signer generates and exports ordinary RSA keys, not keys with an
`id-RSASSA-PSS` AlgorithmIdentifier and embedded PSS parameter restrictions.
For imported keys, use ordinary RSA material as well. The verifier must
select PSS and its parameters explicitly; the PEM alone does not specify
this signer's signature scheme.

## Verification

The API accepts a base64-encoded, 32-byte SHA-256 firmware digest. RSA-PSS
signs that prehash using the following parameters:

| Parameter | Value |
| --- | --- |
| Scheme | RSASSA-PSS |
| Message hash | SHA-256 |
| Mask generation | MGF1 with SHA-256 |
| Salt length | 32 bytes |
| Signature encoding | Fixed-width, unsigned big-endian bytes |

The signature is as long as the modulus in bytes, including any leading
zero bytes. The base64 returned by `sign` must be decoded before
verification. It is not ASN.1 DER. PSS uses a fresh random salt, so two
signatures of the same digest with the same key can differ and both verify.
Do not hash the supplied digest again before PSS encoding or verification.

Follow [Sign firmware](../README.md#sign-firmware) and
[Get a public key](../README.md#get-a-public-key) for the CLI workflow.

The verifier must explicitly select PSS with the parameters above, use a
trusted public key of the expected modulus size, and recompute the SHA-256
digest from the actual firmware bytes. OpenSSL supports verification with
`pkeyutl` in prehash mode; do not use `-rawin` with a precomputed digest.
