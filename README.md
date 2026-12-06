# microtun-signer

A small Rust service and CLI for signing firmware digests with ECDSA, RSA-PSS,
post-quantum SLH-DSA, and experimental post-quantum FN-DSA.

<p align="center">
  <img src="assets/microtun-signer-mascot.png" alt="microtun-signer mascot: a superhero microchip signing firmware" width="420">
</p>

- GitHub user sign-in (OAuth with PKCE and refresh tokens) and GitHub Actions
  sign-in (OIDC)
- Per-key access policies based on identity
- Encrypted service keys that an operator unlocks after every restart
- Offline development signing with local keys (`--url local:`), no service needed

## Supported algorithms

Use these identifiers for `Algorithm` in `[[Key]]` and for `--algorithm` on
the CLI.

| Algorithm | Scheme | Signature size |
| --- | --- | ---: |
| `p256` (alias `secp256r1`) | [ECDSA P-256 (prime256v1)](docs/ecdsa.md) | 64 bytes |
| `secp256k1` | [ECDSA secp256k1 (RPi Pico 2)](docs/ecdsa.md) | 64 bytes |
| `rsa-pss-2048` | [RSA-PSS-2048](docs/rsa-pss.md) | 256 bytes |
| `rsa-pss-3072` | [RSA-PSS-3072 (Espressif ESP32 SBV2)](docs/rsa-pss.md) | 384 bytes |
| `rsa-pss-4096` | [RSA-PSS-4096](docs/rsa-pss.md) | 512 bytes |
| `slh-dsa-sha2-128s` | [SLH-DSA-SHA2-128s](docs/slh-dsa.md) | 7856 bytes |
| `fn-dsa-512-exp` | [FN-DSA-512 (experimental)](docs/fn-dsa.md) | 666 bytes |
| `fn-dsa-1024-exp` | [FN-DSA-1024 (experimental)](docs/fn-dsa.md) | 1280 bytes |

All algorithms are stateless and work the same way across the service, the CLI
and local development keys. The `-exp` algorithms implement a pre-standard
FN-DSA draft; read [FN-DSA signing](docs/fn-dsa.md) before using them.

## Build

Requires Rust 1.98+.

```bash
cargo build --release --locked
cp config.example.toml config.toml
```

The binary is `target/release/microtun-signer`; the Debian package installs it
as `/usr/bin/microtun-signer`. The examples below call it `microtun-signer`.
Most options can also be set through environment variables such as
`MICROTUN_SIGNER_URL` and `MICROTUN_SIGNER_KEY_ID`; `--help` lists them.

## Set up the service

### 1. Generate an encrypted key

`generate` runs offline and needs no configuration:

```bash
microtun-signer generate --algorithm p256 --output firmware-signing-key.encrypted.pem
microtun-signer generate --algorithm rsa-pss-3072 --output esp32.encrypted.pem
```

It prompts twice for a passphrase and writes an encrypted PKCS#8 PEM
(PBES2/AES-256-CBC, scrypt `N=16384, r=8, p=8`) with mode `0600`. No
unencrypted key touches the disk, and an existing file (or symlink) at the
destination is never overwritten. The destination's directory must already
exist and support hard links. Short options are `-a` and `-o` (`--out` also
works).

You can also bring your own key, encrypted with PBES2/AES-256 and either scrypt
(`r >= 8`, `N*p >= 2^17`) or PBKDF2-HMAC-SHA-256/512 with at least 600000
iterations; [`config.example.toml`](config.example.toml) shows the OpenSSL
command.

### 2. Configure it

Start from [`config.example.toml`](config.example.toml), which documents every
setting. Install the key so the service can read it (on Debian,
`root:microtun-signer`, mode `0640`) and add it:

```toml
[[Key]]
ID = "microtun-firmware-prod"
Algorithm = "p256"   # must match the key, including the RSA size
PEMPath = "/etc/microtun-signer/firmware-signing-key.encrypted.pem"
State = "active"     # default; "disabled" and "retired" keys cannot be unlocked or used
```

Then add the `[[Identity]]` and `[[Policy]]` entries that may sign with it.

### 3. Run it

```bash
microtun-signer --config config.toml serve
```

Without `--config`, `serve` reads `/etc/microtun-signer/config.toml`.

- **Public URL.** Set `[Server] PublicURL` to the URL users reach the signer
  at, and set the GitHub OAuth App's **Authorization callback URL** to
  `<PublicURL>/v1/auth/github/callback`.
- **OAuth client secret.** It is not stored in `config.toml`; the service reads
  it from the systemd credential `$CREDENTIALS_DIRECTORY/<credential-name>`. For
  local development, point `CREDENTIALS_DIRECTORY` at a private directory
  holding the secret.
- **TLS.** The service speaks plain HTTP. For anything other than loopback, put
  a trusted TLS reverse proxy in front of it.

### 4. Unlock keys

Every key starts locked, including after each restart. On the signer host, an
operator unlocks it over the local admin socket:

```bash
microtun-signer unlock --key-id microtun-firmware-prod
```

The passphrase is read from the terminal only, never from arguments or
environment variables. `unlock` connects to `/run/microtun-signer/admin.sock`
by default (override with `--socket`, or with `--config` to use the socket from
that file). Operators need access to that socket, not to the configuration or
key files; [`debian/README.Debian`](debian/README.Debian) explains the group
setup.

#### Keyrings

Keys that share a passphrase can be grouped in a `[[Keyring]]` and unlocked with
one prompt:

```toml
[[Keyring]]
ID = "firmware-prod"
Keys = ["microtun-p256-prod", "microtun-esp32-prod"]
```

```bash
microtun-signer unlock --keyring firmware-prod
```

The unlock is all-or-nothing: if the passphrase fails for any locked, active
member, nothing is unlocked and the command names the keys that didn't match.
Already-unlocked keys are left alone, and disabled or retired keys are skipped.
A key can belong to at most one keyring, and every key can still be unlocked on
its own with `--key-id`.

## Sign firmware

`sign` takes a base64-encoded 32-byte SHA-256 digest and, on success, prints
only the base64 signature to stdout.

### As a GitHub user

```bash
microtun-signer sign \
  --url https://signer.example.com/ \
  --github-login \
  --key-id microtun-firmware-prod \
  --digest "$DIGEST_BASE64"
```

The first run prints a sign-in URL and a verification code and opens the URL in
your browser (`--no-browser` only prints it). On the signer's page, check that
the code matches your terminal and confirm. After you sign in with GitHub, the
browser returns to a temporary listener the CLI opened on `127.0.0.1`, so the
browser must run on the same machine as the CLI and accept cookies from the
signer.

**Never confirm a sign-in page you reached through someone else's link, or
whose code none of your terminals is showing.** That sign-in belongs to whoever
made the link.

How it works:

- The signer is a small OAuth 2.0 authorization server for the CLI, which uses
  the authorization code flow with PKCE and a loopback redirect
  ([RFC 8252](https://www.rfc-editor.org/rfc/rfc8252)).
- Because GitHub doesn't ask again once the OAuth App is authorized, the signer
  does nothing until you confirm on its own page, and finishes GitHub's redirect
  only in the browser that confirmed. Opening a link someone else prepared, to
  the signer or to GitHub, signs no one in.
- The signer exchanges GitHub's code itself, checks that the account is a
  configured identity with two-factor authentication enabled, and revokes the
  GitHub token. GitHub credentials never reach the CLI.
- The CLI gets a short-lived access token (`OAuthSessionTTLSeconds`, default
  15 minutes) and a refresh token. Later runs reuse or silently refresh them
  until `OAuthRefreshTTLSeconds` (default 8 hours; `0` disables refresh tokens)
  has passed since the GitHub sign-in.
- Refresh tokens are single-use; reusing one revokes the whole login.
  Refreshing doesn't contact GitHub, so account changes (such as 2FA being
  turned off) apply at the next browser sign-in.

The session is cached in the OS credential store (Keychain on macOS, Secret
Service on Linux). Without one, typically on a headless machine, it goes in a
file readable only by you under `$XDG_RUNTIME_DIR` (or the user cache
directory). Set `MICROTUN_SIGNER_SESSION_CACHE_DIR` to an absolute path to
always use a file there.

To end the session on the signer and locally:

```bash
microtun-signer logout --url https://signer.example.com/
```

### From GitHub Actions

The job needs `id-token: write` and must run in the GitHub Environment named by
the identity's `RequiredEnvironment`, which sign policies require. With the
example configuration, the job must also be in `.github/workflows/release.yml`
and triggered by pushing a protected tag:

```yaml
jobs:
  sign:
    runs-on: ubuntu-latest
    environment: firmware-signing
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@v4
      # Build the firmware and set DIGEST_BASE64 in an earlier step.
      - name: Sign firmware
        run: |
          microtun-signer sign \
            --url https://signer.example.com/ \
            --github-actions \
            --key-id microtun-firmware-prod \
            --digest "$DIGEST_BASE64"
```

Each `sign` requests a fresh OIDC token and uses it as the bearer token; nothing
is cached or printed. `--audience` defaults to `microtun-signer`, matching the
server's default `[GitHubActions] Audience`.

### With an existing bearer token

```bash
MICROTUN_SIGNER_TOKEN="$TOKEN" microtun-signer sign \
  --url https://signer.example.com/ \
  --key-id microtun-firmware-prod \
  --digest "$DIGEST_BASE64"
```

`--token` also works, but the environment variable keeps the token out of the
process list.

### How the credential is chosen

1. `--github-login` or `--github-actions`, if given (not both).
2. Otherwise `--token` / `MICROTUN_SIGNER_TOKEN`, if set.
3. Otherwise GitHub Actions OIDC, if `ACTIONS_ID_TOKEN_REQUEST_URL` is set, so
   `--github-actions` can be left out inside a job.

## Signature formats

- **ECDSA:** signs the digest as a prehash (not hashed again). The signature
  is fixed-width `r || s` (two 32-byte big-endian integers), not ASN.1 DER.
  See [ECDSA verification](docs/ecdsa.md#verification).
- **RSA-PSS:** signs the digest as a SHA-256 prehash with MGF1-SHA-256 and a
  32-byte salt. See [RSA-PSS verification](docs/rsa-pss.md#verification).
- **SLH-DSA:** signs the 32 digest bytes as the message with pure SLH-DSA (not
  HashSLH-DSA) and the context `microtun-firmware-v1`. Each signature takes
  about 150 ms. See [SLH-DSA verification](docs/slh-dsa.md#verification).
- **FN-DSA:** signs the digest as a SHA-256 prehash (HashFN-DSA) with the
  context `microtun-firmware-v1`, using the fixed-size signature encoding. See
  [FN-DSA verification](docs/fn-dsa.md#verification).

Signature sizes are in the [algorithm table](#supported-algorithms).

## Get a public key

```bash
microtun-signer public-key \
  --url https://signer.example.com/ \
  --key-id microtun-firmware-prod
```

Prints the PEM-encoded SubjectPublicKeyInfo. The key must be unlocked.

## Fingerprint a public key or certificate

`fingerprint` prints the SHA-256 of the DER-encoded SubjectPublicKeyInfo as 64
lowercase hex characters. It identifies the signing key, not the signer's TLS
certificate or the whole X.509 certificate, so a certificate and its bare public
key have the same fingerprint.

```bash
# From a signer (no sign-in needed; the key must be unlocked).
microtun-signer fingerprint --url https://signer.example.com/ \
  --key-id microtun-firmware-prod

# From a local PUBLIC KEY or CERTIFICATE PEM, fully offline.
microtun-signer fingerprint --pem firmware.pub.pem
microtun-signer fingerprint --pem firmware-cert.pem

# From a local development key.
microtun-signer fingerprint --url local: --key-id my-project-p256
```

`--pem` takes a single public key or certificate (not a private key or a
bundle), works with every algorithm, and cannot be combined with `--key-id`.
Certificates are only parsed, not checked for trust or validity.

To cross-check with OpenSSL (for a certificate, extract the key first with
`openssl x509 -in firmware-cert.pem -pubkey -noout`):

```bash
openssl pkey -pubin -in firmware.pub.pem -outform DER | openssl dgst -sha256
```

A fingerprint fetched from a signer only means something once you compare it
with a reference you already trust.

## Local development keys

With `--url local:`, `sign`, `public-key` and `fingerprint` use an unencrypted
key on this machine: no service, no sign-in, no unlocking. Inputs and outputs
are identical to a remote signer, so a build system only has to change the URL.

```bash
# Once per machine and key:
microtun-signer local init --key-id my-project-p256 --algorithm p256

microtun-signer public-key --url local: --key-id my-project-p256
microtun-signer sign --url local: --key-id my-project-p256 --digest "$DIGEST_BASE64"
```

`local init` supports every algorithm. It does nothing if the key already exists
with the same algorithm and fails if the algorithm (including RSA size)
differs, so it is safe in setup scripts and CI.

Never ship anything signed with a development key. A device provisioned to
trust one (for example through eFuses or OTP) depends on that key file from
then on, so back it up like any key you can't replace.

### Where the keys are

Each key is `<key-id>.pem` (unencrypted PKCS#8, mode `0600`) with a derived
`<key-id>.pub.pem` beside it, in the first of:

1. `--dir` (`local` subcommands only)
2. the URL's directory: `--url local:/absolute/dir`
3. `MICROTUN_SIGNER_LOCAL_DIR` (an absolute path)
4. `microtun-signer/local` in the user data directory (`$XDG_DATA_HOME` or
   `~/.local/share` on Linux, `~/Library/Application Support` on macOS)

The default lives outside any source tree, so keys survive `git clean` and are
shared by all checkouts. Use `local:/absolute/dir` for a throwaway store, such
as one per CI job. The directory is created with mode `0700` and refused if
others can write to it; key files are refused if anyone but the owner can read
them.

```bash
microtun-signer local list                          # <key-id><TAB><algorithm>
microtun-signer local path                          # the store directory
microtun-signer local path --key-id my-project-p256 # that key's .pub.pem
```

The `.pub.pem` file is there for build systems that want a file to depend on;
`public-key` always derives its output from the private key.

### Import an existing development key

```bash
microtun-signer local import \
  --key-id my-project-k1 --algorithm secp256k1 --pem old-dev-key.pem
```

The file must be an unencrypted PEM private key: PKCS#8 for any algorithm, or
OpenSSL's traditional `EC PRIVATE KEY` / `RSA PRIVATE KEY`. SLH-DSA keys use
the [RFC 9909 encoding](docs/slh-dsa.md#key-encodings) and FN-DSA keys the
[signer-specific encoding](docs/fn-dsa.md#key-encodings). The key must match
`--algorithm` (including RSA size or FN-DSA degree) and is copied into the
store, leaving the original in place. Re-importing the same key does nothing;
importing a different key under an existing ID is refused.

## API

```text
GET  /healthz
GET  /version                    {"version": "<package version>"}
GET  /v1/auth/authorize          OAuth 2.0 authorization endpoint (confirmation page)
POST /v1/auth/authorize          Confirmation form (redirects to GitHub)
GET  /v1/auth/github/callback    GitHub's redirect back to the signer
POST /v1/auth/token              OAuth 2.0 token endpoint (authorization_code, refresh_token)
POST /v1/auth/revoke             OAuth 2.0 token revocation
GET  /v1/public-key/{key_id}
POST /v1/sign/{key_id}           {"digest": "<base64 SHA-256>"} -> {"signature": "<base64>"}
```

Unlocking uses a separate admin API on the local Unix socket only; never
expose or reverse-proxy it.

## Development

```bash
cargo fmt --all -- --check
cargo check --all-targets --locked
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
```

## Deployment notes

- Debian/systemd files are in `debian/` and `deploy/`; see
  [`debian/README.Debian`](debian/README.Debian).
- Restarting the service locks all keys and ends all GitHub user sessions,
  including refresh tokens.
- Release tags must be `vX.Y.Z` and match both `Cargo.toml` and
  `debian/changelog`.

### Upgrading older configurations

- Replace the `rsa-pss` algorithm with the size-specific identifier matching
  the key (`rsa-pss-2048`, `-3072` or `-4096`). Keys don't need to be
  regenerated or re-encrypted, and existing local RSA keys are recognized
  automatically. `--rsa-bits` is gone.
- Move `Keyring = "..."` from each `[[Key]]` into a top-level `[[Keyring]]`
  with a `Keys` list.
- Remove `PassphraseCredential` from `[[Key]]`; keys are now always unlocked
  with `microtun-signer unlock`.
- The GitHub OAuth App no longer needs Device Flow enabled, but it does need
  the callback URL described in [Run it](#3-run-it).

## Contributing

Contributions are welcome. Before a contribution can be merged, the contributor
must complete the applicable Contributor License Agreement (CLA). Contributions
made on behalf of an employer or other organization may also require an entity
CLA or equivalent authorization. See [`CONTRIBUTING.md`](CONTRIBUTING.md), the
[Individual CLA](https://github.com/microtun/legal/blob/main/CLA-INDIVIDUAL.md),
and the [Entity CLA](https://github.com/microtun/legal/blob/main/CLA-ENTITY.md)
for details.

## License

microtun is **dual-licensed**:

- **Noncommercial license:** the [PolyForm Noncommercial License
  1.0.0](LICENSE), including its provisions for qualifying noncommercial
  organizations. This is a source-available license, **not an open-source
  license**.
- **Commercial license:** a separate written agreement, available on request.
  Commercial rights come only from that agreement, not from the PolyForm
  Noncommercial License and not merely from making a request.
