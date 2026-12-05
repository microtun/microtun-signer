# SLH-DSA signing

[Back to the README](../README.md)

SLH-DSA is the stateless hash-based post-quantum signature scheme
standardized in [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)
(formerly SPHINCS+). Its security rests only on the hash function, which makes
it a conservative choice for long-lived firmware trust anchors. It is
stateless: keys can be backed up and used from several deployments like
ECDSA or RSA-PSS keys, unlike LMS or XMSS.

The signer supports one parameter set, chosen for firmware: small signatures
and fast verification, built on SHA-256, which many microcontrollers
accelerate in hardware. Signing is slow, which a signing service can afford.

## Algorithm

| Algorithm | Parameter set | NIST level | Public key | Private key | Signature |
| --- | --- | --- | ---: | ---: | ---: |
| `slh-dsa-sha2-128s` | SLH-DSA-SHA2-128s | I | 32 bytes | 64 bytes | 7856 bytes |

The API accepts a SHA-256 digest, so the overall scheme cannot be stronger
than SHA-256's 128-bit collision resistance. That matches level I; larger
parameter sets would cost much larger signatures without adding security
under a digest-only API.

Signing takes about 150 ms on one modern x86-64 core with a release build.
The service signs on a blocking thread pool so concurrent requests do not
stall each other. Unoptimized debug builds are much slower (seconds per
signature), including for `--url local:`.

Every signature is verified before it is returned. This costs well under a
millisecond and keeps a fault during signing (a hardware glitch, for example)
from releasing a corrupted signature, which for hash-based schemes can leak
one-time key material.

Signing and verification use the RustCrypto
[`slh-dsa`](https://github.com/RustCrypto/signatures/tree/master/slh-dsa)
crate. Neither the crate nor this signer has been independently audited.

## Provisioning

Follow [Provision signing keys](../README.md#provision-signing-keys):

```bash
microtun-signer generate -a slh-dsa-sha2-128s -o firmware-slh-dsa.encrypted.pem
```

```toml
[[Key]]
ID = "microtun-firmware-slh-dsa"
Algorithm = "slh-dsa-sha2-128s"
PEMPath = "/etc/microtun-signer/firmware-slh-dsa.encrypted.pem"
```

SLH-DSA keys can join keyrings. For
[local development](../README.md#local-development-keys), keys can be
generated with `local init` or imported with `local import` using the
encoding below.

## Key encodings

Keys follow [RFC 9909](https://www.rfc-editor.org/rfc/rfc9909):

| Algorithm | OID |
| --- | --- |
| `slh-dsa-sha2-128s` | `2.16.840.1.101.3.4.3.20` (`id-slh-dsa-sha2-128s`) |

The `AlgorithmIdentifier` parameters are absent. In RFC 9909 this OID marks a
key for pure SLH-DSA; keys identified for pre-hash mode
(`id-hash-slh-dsa-*`) or other parameter sets are refused.

- **Private key:** PKCS#8 `PrivateKeyInfo` whose `privateKey` OCTET STRING
  holds `SK.seed || SK.prf || PK.seed || PK.root` (64 bytes) directly, with
  no inner ASN.1 wrapping. The optional public key field is not written; if
  present on import, it must match. `PK.root` is recomputed from the seeds
  when a key is loaded, and a key whose parts do not belong together is
  refused. Service keys are encrypted with PBES2 under the same policy as
  every other key.
- **Public key:** SubjectPublicKeyInfo whose BIT STRING holds
  `PK.seed || PK.root` (32 bytes).

These are the standard encodings, so FIPS 205 libraries and tools that read
RFC 9909 keys should accept them; check yours before relying on it.

## Verification

The service API is digest-only: callers send a 32-byte SHA-256 firmware
digest. SLH-DSA signs those 32 bytes as the message in pure mode
(FIPS 205 `slh_sign`, algorithm 22), with the fixed domain separation context
**`microtun-firmware-v1`** (20 ASCII bytes, without a trailing NUL), the same
context as the [FN-DSA](fn-dsa.md) profile. The context is not configurable.
This is not HashSLH-DSA: the signature does not name the hash function, so
the verifier must know to hash the firmware with SHA-256 first.

To verify, recompute the SHA-256 digest of the firmware and pass it to a
FIPS 205 pure-mode verifier (`slh_verify`) as the message, with the same
context. Verification with an empty or different context, in pre-hash mode,
or over the firmware bytes instead of their digest, fails. Signatures are not
RFC 9909 X.509 signatures, which use the empty context.

The CLI returns base64 signatures; decode them before verification.
Extract the 32-byte BIT STRING payload from the exported
SubjectPublicKeyInfo (not the whole DER or PEM). Check the OID and the key
and signature sizes, and use a trusted public key.

Signatures use the hedged variant, FIPS 205's default (randomized with fresh
randomness), so signing the same digest twice yields different signatures.

Follow [Sign firmware](../README.md#sign-firmware) and
[Get a public key](../README.md#get-a-public-key) for the CLI workflow.
