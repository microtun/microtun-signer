# LMS signing

[Back to the README](../README.md)

LMS is a stateful, post-quantum hash-based signature scheme ([RFC 8554](https://www.rfc-editor.org/rfc/rfc8554)).
Unlike ECDSA and RSA-PSS, it has a finite number of one-time signing leaves.
Reusing a leaf can compromise the security of the key.

**Never clone, roll back, or restore LMS signing state.** Retire a key if its
state is lost, uncertain, or exhausted. The software implementation has not been independently audited and does not
meet the non-exporting hardware-module requirements of [NIST SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final).
Production trust roots warrant independent review and, where SP 800-208
compliance is required, a suitable hardware-backed implementation.

## Algorithms

Both parameter sets use LMOTS_SHA256_N32_W4 and single-level HSS framing.

| Algorithm | Signing capacity | HSS signature size |
| --- | ---: | ---: |
| `lms-sha256-m32-h5-w4` | 32 | 2352 bytes |
| `lms-sha256-m32-h10-w4` (alias `lms`) | 1024 | 2512 bytes |

## Provisioning

Generate once on a trusted machine, in a protected directory:

```bash
microtun-signer generate -a lms-sha256-m32-h10-w4 -o firmware-lms.pem
```

This produces `firmware-lms.pem` and `firmware-lms.pem.state`, both mode 0600.
Move the encrypted PEM to the read-only key directory and move (do not copy)
the journal to a persistent local filesystem accessible exclusively to the
service user. The packaged systemd unit creates `/var/lib/microtun-signer`
(mode 0700), which is writable by the service. Arrange PEM ownership as for
other keys and set the state file owner to `microtun-signer` and mode to 0600.
The journal must be a regular file with exactly one hard link. Do not
overwrite an existing destination when provisioning the files.

```toml
[[Key]]
ID = "firmware-lms"
Algorithm = "lms-sha256-m32-h10-w4"
PEMPath = "/etc/microtun-signer/firmware-lms.pem"
LMSStatePath = "/var/lib/microtun-signer/firmware-lms.pem.state"
State = "active"
```

`LMSStatePath` must be a distinct absolute path for each LMS key and is not
valid for other algorithms. Configure authorization policies as for any other
service key, then unlock and sign using the normal workflow. LMS is not
supported by `local init` or `local import`. Generic OpenSSL LMS import/export
is not supported.

## State management

Use a single authoritative journal on a local filesystem with reliable
advisory locking and fsync. Both the original encrypted PEM and the current
journal are required for signing.

- Never clone the private key and state or use the same LMS key in multiple
  deployments.
- Never truncate, replace, reset, or restore the journal, including by
  rolling back a VM or disk snapshot. In-process rollback checks cannot
  detect a previously restored valid journal after a restart.
- A failed signing operation may consume a leaf. A transaction failure
  disables the state handle; restart the service and unlock the key before
  retrying, and only do so if the authoritative state is still trustworthy.
- If state is lost, uncertain, or exhausted, retire the key and provision a
  new key and verifier trust anchor. The service never recreates a missing
  journal during unlock or signing.

## Implementation

Cryptographic operations are provided by the
[microtun/lms-signature](https://github.com/microtun/lms-signature) crate.
The dependency tracks the Git repository; `Cargo.lock` pins the resolved
commit. The signer handles the encrypted PKCS#8 envelope and durable state
storage rather than implementing LMS or LM-OTS cryptography itself.

The private PEM holds the crate's initial private checkpoint inside PKCS#8.
The state journal stores opaque checkpoints encrypted and authenticated with
AES-256-GCM using a separate key derived from the initial private checkpoint.
Each record is bound to the public key and its sequence number. The service
never parses or edits the crate's serialized private-key internals.

An exclusive file lock covers loading the current checkpoint, signing, and
committing. The crate's required commit callback encrypts, appends, and fsyncs
the updated checkpoint **before releasing a signature**. Each signing
transaction restores the latest authenticated checkpoint, avoiding manual
leaf-index manipulation or reconstruction of the entire Merkle tree. Missing,
malformed, mismatched, or exhausted state prevents signing.

## Verification and wire format

The existing digest-only signing API is retained. LMS signs the exact supplied
32 digest bytes as its *message* (including RFC 8554's internal message hash),
not as an LM-OTS prehash. Verify against those same 32 digest bytes, not the
original firmware or a separately rehashed digest.

The returned signature uses single-level HSS framing:
`u32be(0) || LMS_signature`.

The public-key PEM is [RFC 9708](https://www.rfc-editor.org/rfc/rfc9708)
SubjectPublicKeyInfo with HSS/LMS OID `1.2.840.113549.1.9.16.3.17`, absent
parameters, and a 60-byte BIT STRING payload `u32be(1) || LMS_public_key`.
A verifier expecting raw LMS rather than HSS must remove the four-byte prefix
from the decoded signature and the public key’s BIT STRING payload. This is not a CMS container.