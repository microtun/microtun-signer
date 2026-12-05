# microtun-signer

A small Rust service and CLI for signing firmware digests with ECDSA, RSA-PSS,
post-quantum SLH-DSA, and experimental post-quantum FN-DSA.

<p align="center">
  <img src="assets/microtun-signer-mascot.png" alt="microtun-signer mascot: a superhero microchip signing firmware" width="420">
</p>

- GitHub user authentication via OAuth (browser sign-in, PKCE, refresh tokens)
  and GitHub Actions authentication via OIDC
- Identity-based access policies for individual signing keys
- Encrypted service keys, manually unlocked after every restart
- Offline development signing with local keys (`--url local:`), without a service

## Supported algorithms

Use the algorithm identifier for the `Algorithm` field in `[[Key]]` and
the `--algorithm` CLI option.

| Algorithm | Scheme | Signature size |
| --- | --- | ---: |
| `p256` (alias `secp256r1`) | [ECDSA P-256 (prime256v1)](docs/ecdsa.md) | 64 bytes |
| `secp256k1` | [ECDSA (RPi Pico 2)](docs/ecdsa.md) | 64 bytes |
| `rsa-pss-2048` | [RSA-PSS-2048](docs/rsa-pss.md) | 256 bytes |
| `rsa-pss-3072` | [RSA-PSS-3072 (Espressif ESP32 SBV2)](docs/rsa-pss.md) | 384 bytes |
| `rsa-pss-4096` | [RSA-PSS-4096](docs/rsa-pss.md) | 512 bytes |
| `slh-dsa-sha2-128s` | [SLH-DSA-SHA2-128s](docs/slh-dsa.md) | 7856 bytes |
| `fn-dsa-512-exp` | [FN-DSA-512 (experimental)](docs/fn-dsa.md) | 666 bytes |
| `fn-dsa-1024-exp` | [FN-DSA-1024 (experimental)](docs/fn-dsa.md) | 1280 bytes |

All algorithms are stateless and use the same service API, CLI, and local
development store. The `-exp` algorithms track an unpublished FN-DSA draft;
see [FN-DSA keys](#fn-dsa-keys) before using them.

## Build

Requires Rust 1.98+.

```bash
cargo build --release --locked
cp config.example.toml config.toml
```

Edit `config.toml` with your server, GitHub, access-policy, and signing-key settings.

## Provision signing keys

Each service key requires an encrypted PKCS#8 private key and a `[[Key]]`
entry with an explicit `Algorithm` matching the key. RSA-PSS identifiers
include the exact RSA modulus size; other sizes are not supported.

### Generate an encrypted key

The offline `generate` subcommand requires no configuration, signer URL,
or running service. Choose an algorithm from the table above:

```bash
microtun-signer generate -a p256 -o firmware-signing-key.encrypted.pem
microtun-signer generate -a rsa-pss-3072 -o esp32.encrypted.pem
microtun-signer generate -a slh-dsa-sha2-128s -o firmware-slh-dsa.encrypted.pem
microtun-signer generate -a fn-dsa-512-exp -o firmware-fn-dsa.encrypted.pem
```

The command prompts twice for a nonempty passphrase with hidden terminal
input. Passphrases are not accepted as command-line arguments or environment
variables. Use a strong passphrase.

The output is an `ENCRYPTED PRIVATE KEY` PKCS#8 PEM using PBES2/AES-256-CBC
and scrypt (`N=16384`, `r=8`, `p=8`), with a fresh random salt and IV. No
unencrypted private key is written to disk. The destination must not exist
(including symlinks); its parent directory must exist and support hard links.
Files are created with mode `0600`.

The long options are `--algorithm` and `--output` (`--out` is also accepted).
For unencrypted development keys, use [`local init`](#local-development-keys)
instead.

### Configure a key

Install the encrypted PEM so the service user can read it (for example
`root:microtun-signer`, mode `0640` on Debian), and configure its ID, algorithm,
and path:

```toml
[[Key]]
ID = "microtun-firmware-prod"
Algorithm = "p256"
PEMPath = "/etc/microtun-signer/firmware-signing-key.encrypted.pem"
State = "active"
```

Configure the identities and policies allowed to sign with the key in
`config.toml`, using [`config.example.toml`](config.example.toml) as a
starting point. The key starts locked and must be unlocked by an operator
after each service restart.

## Run the service

```bash
./target/release/microtun-signer --config config.toml serve
```

The GitHub OAuth client secret is read from a systemd credential via
`$CREDENTIALS_DIRECTORY/<credential-name>`; it is not stored in `config.toml`.

`[Server] PublicURL` must be the URL users reach the signer at, and the GitHub
OAuth App's **Authorization callback URL** must be set to
`<PublicURL>/v1/auth/github/callback`. Device Flow does not need to be enabled
on the OAuth App.

For local development, you can point `CREDENTIALS_DIRECTORY` at a private directory containing the secret.

The public listener is plain HTTP. Use a trusted TLS reverse proxy for non-loopback deployments.

## Unlock a key

Keys start locked after every service restart.

```bash
./target/release/microtun-signer unlock -k microtun-firmware-prod
```

The passphrase is entered interactively and is not accepted through command-line arguments or environment variables.

### Unlock several keys at once

Keys encrypted with the same passphrase can be grouped in a top-level
`[[Keyring]]`. The keyring explicitly owns its member list:

```toml
[[Keyring]]
ID = "firmware-prod"
Keys = ["microtun-p256-prod", "microtun-esp32-prod"]

[[Key]]
ID = "microtun-p256-prod"
Algorithm = "p256"
PEMPath = "/etc/microtun-signer/p256-prod.encrypted.pem"

[[Key]]
ID = "microtun-esp32-prod"
Algorithm = "rsa-pss-3072"
PEMPath = "/etc/microtun-signer/esp32-prod.encrypted.pem"
```

Keyring IDs must be unique, `Keys` must contain at least one existing key ID,
and each key can belong to at most one keyring. Keys not listed in a keyring
can still be unlocked individually. The `Keyring` field on `[[Key]]` is no
longer supported.

```bash
./target/release/microtun-signer unlock --keyring firmware-prod
```

One passphrase prompt unlocks every active key in the keyring. The unlock is
all-or-nothing: if the passphrase doesn't open every locked, active member,
none of them are unlocked and the command names the keys that didn't match.
Keys that are already unlocked are left alone, and retired or disabled keys are
skipped. Results follow the order of the keyring's `Keys` list. Individual keys
in a keyring can still be unlocked with `--key-id`.

## Sign firmware

### GitHub user

```bash
./target/release/microtun-signer sign \
  --url https://signer.example.com/ \
  --github-login \
  --key-id microtun-firmware-prod \
  --digest "$DIGEST_BASE64"
```

The first run prints a sign-in URL and a verification code, and opens the URL
in your browser (pass `--no-browser` to only print it). The signer shows a
confirmation page with the same code; check that it matches your terminal and
press the button. After you sign in with GitHub, the browser is redirected to a
temporary listener the CLI opened on `127.0.0.1`, and the command continues.
The browser therefore has to run on the same machine as the CLI, and it must
accept cookies from the signer.

Never press the button on a sign-in page you reached through a link someone
sent you, or whose code no terminal of yours is showing: that sign-in belongs
to whoever built the link.

How it works:

- The signer is a small OAuth 2.0 authorization server for the CLI. The CLI
  runs the authorization code flow with PKCE against it, using a loopback
  redirect URI ([RFC 8252](https://www.rfc-editor.org/rfc/rfc8252)).
- A sign-in URL proves nothing about who built it, and GitHub does not ask
  again once the OAuth App is authorized. The signer therefore starts nothing
  until you confirm on its own page, accepts that confirmation only from the
  page it served to your browser, and completes GitHub's redirect only in the
  browser that confirmed. A link prepared by someone else, whether to the
  signer or straight to GitHub, does not sign anyone in by being opened.
- The signer then sends the browser on to GitHub, exchanges GitHub's code itself
  with the client secret, checks that the account is a configured identity
  with two-factor authentication enabled, and revokes the GitHub token again.
  GitHub credentials never reach the CLI.
- The CLI receives a short-lived access token (`OAuthSessionTTLSeconds`,
  default 15 minutes) and a refresh token, and caches both (see below). Later
  runs reuse the access token, or silently trade the
  refresh token for a new pair, until `OAuthRefreshTTLSeconds` (default 8
  hours, `0` to disable refresh tokens) has passed since the GitHub sign-in.
  Then the browser is needed again.
- Refresh tokens are single-use and rotate on every refresh. Presenting an
  already-used refresh token revokes that whole login. Refreshing does not go
  back to GitHub, so a change to the account (for example 2FA being turned
  off) takes effect at the next browser sign-in.

The cached session is kept in the operating system's credential store:
Keychain on macOS, and the Secret Service (GNOME Keyring, KWallet, ...) on
Linux. Where there is none, typically on a headless machine, it falls back to
a file readable only by you under `$XDG_RUNTIME_DIR` (or the user cache
directory). Set `MICROTUN_SIGNER_SESSION_CACHE_DIR` to an absolute path to use
a file in that directory instead of the credential store.

End the session early, on the signer and locally, with:

```bash
./target/release/microtun-signer logout --url https://signer.example.com/
```

### GitHub Actions

Grant the signing job `id-token: write` permission, then call the CLI directly:

```yaml
jobs:
  sign:
    runs-on: ubuntu-latest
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

Each `sign` invocation requests its own fresh OIDC JWT using GitHub's
`ACTIONS_ID_TOKEN_REQUEST_URL` and `ACTIONS_ID_TOKEN_REQUEST_TOKEN` environment
variables, and sends it directly as the signing API bearer token. No token is
cached or printed. `--audience` defaults to `microtun-signer`, matching the
server's default `[GitHubActions] Audience`; if the server is configured with a
different audience, pass `--audience "your-configured-audience"` alongside
`--github-actions`.

When no other credential is selected, the CLI also automatically uses GitHub
Actions OIDC if `ACTIONS_ID_TOKEN_REQUEST_URL` is present, so the
`--github-actions` flag may be omitted in such a job. `--github-actions` takes
precedence over `MICROTUN_SIGNER_TOKEN`/`--token` when explicitly supplied;
`--github-login` is mutually exclusive with `--github-actions`. An explicitly
provided bearer token takes precedence over automatic OIDC detection.

### Existing bearer token

```bash
MICROTUN_SIGNER_TOKEN="$TOKEN" \
  ./target/release/microtun-signer sign \
  --url https://signer.example.com/ \
  --key-id microtun-firmware-prod \
  --digest "$DIGEST_BASE64"
```

## Signature formats

`sign` accepts a base64-encoded 32-byte SHA-256 firmware digest and writes
only the base64 signature to stdout on success, regardless of authentication
method.

- **ECDSA:** signs the supplied digest as a prehash (not hashed again).
  Signatures use fixed-width `r || s` (two 32-byte big-endian integers),
  not ASN.1 DER. See [ECDSA verification](docs/ecdsa.md#verification).
- **RSA-PSS:** signs the supplied SHA-256 prehash using MGF1-SHA-256 and a
  32-byte salt. The signature size matches the RSA modulus size. See
  [RSA-PSS verification](docs/rsa-pss.md#verification).
- **SLH-DSA:** signs the 32 digest bytes as the message in pure SLH-DSA
  (not HashSLH-DSA), with the fixed domain separation context
  `microtun-firmware-v1`. Signatures are 7856 bytes, and each takes about
  150 ms to produce. See [SLH-DSA verification](docs/slh-dsa.md#verification).
- **FN-DSA:** signs the supplied digest as a SHA-256 prehash (HashFN-DSA with
  the SHA-256 identifier) and the fixed domain separation context
  `microtun-firmware-v1`. Signatures use the fixed-size encoding (666 or
  1280 bytes). See
  [FN-DSA verification](docs/fn-dsa.md#verification).

## Get a public key

```bash
./target/release/microtun-signer public-key \
  --url https://signer.example.com/ \
  --key-id microtun-firmware-prod
```

On success, the command writes the PEM-encoded SubjectPublicKeyInfo public key to stdout. The signing key must be unlocked before its public key is available.

## Fingerprint a signing public key or certificate

Use `fingerprint` to print the SHA-256 digest of the DER-encoded
SubjectPublicKeyInfo (SPKI) as 64 lowercase hexadecimal characters followed
by a newline. This identifies the signing public key, not the signer's TLS
certificate or the complete X.509 certificate. PEM line endings do not affect
its value.

```bash
# Fetch a signing public key from a remote signer (no login needed).
microtun-signer fingerprint --url https://signer.example.com/ \
  --key-id microtun-firmware-prod

# Fingerprint a local public-key PEM or X.509 certificate containing that key.
microtun-signer fingerprint --pem firmware.pub.pem
microtun-signer fingerprint --pem firmware-cert.pem

# Derive the public key from a local development store.
microtun-signer fingerprint --url local: --key-id my-project-p256
```

Remote mode uses the existing public-key endpoint; the signing key must be
unlocked. `MICROTUN_SIGNER_URL` and `MICROTUN_SIGNER_KEY_ID` work as defaults.
`--pem` (`-p`) works entirely offline and ignores those environment defaults;
it cannot be combined with an explicit `--key-id`. It accepts a single
`PUBLIC KEY` or X.509 `CERTIFICATE` PEM, not a private key or certificate
bundle. Certificates are parsed to extract the SPKI, not verified for trust
or validity. A certificate and standalone key have the same fingerprint if
their DER SPKI encodings are identical. All signer algorithms, including
SLH-DSA and experimental FN-DSA, are supported in public-key mode.

For an OpenSSL-supported public key, verify the result independently with:

```bash
openssl pkey -pubin -in firmware.pub.pem -outform DER | openssl dgst -sha256
```

For a certificate, first extract its public key with
`openssl x509 -in firmware-cert.pem -pubkey -noout`.
Compare the fingerprint against a trusted reference before relying on it;
fetching a fingerprint alone does not establish trust in the signer.

## Local development keys

For development builds and tests that have no reason to reach a signer
service, `--url local:` makes `sign`, `public-key`, and `fingerprint` work on
this machine with an unencrypted key file. Nothing listens, nobody signs in,
and nothing is unlocked; the command lines, the digest input, and the
signature, public-key, and fingerprint output are exactly those of a remote
signer, so a build system only has to change the URL.

```bash
# Once per machine and key:
./target/release/microtun-signer local init \
  --key-id my-project-p256 --algorithm p256

./target/release/microtun-signer public-key \
  --url local: --key-id my-project-p256

./target/release/microtun-signer sign \
  --url local: --key-id my-project-p256 --digest "$DIGEST_BASE64"
```

`local init` supports every algorithm in the table above. It does nothing if the key already exists with the requested
algorithm, and fails if the algorithm (including RSA size) differs, so it is
safe to run from setup scripts and CI.

```bash
microtun-signer local init --key-id my-project-rsa --algorithm rsa-pss-3072
```

Do not ship anything signed with a local development key, and remember that a device
provisioned to trust one (for example through eFuses or OTP) depends on that
key file from then on: back it up like any other key you cannot regenerate.

### Where the keys are

Each key is `<key-id>.pem` (unencrypted PKCS#8, mode `0600`) with a derived
`<key-id>.pub.pem` beside it, in the first of:

1. `--dir` (the `local` subcommands only),
2. the directory in the URL: `--url local:/absolute/dir`,
3. `MICROTUN_SIGNER_LOCAL_DIR` (an absolute path),
4. `microtun-signer/local` in the user data directory
   (`$XDG_DATA_HOME` or `~/.local/share` on Linux,
   `~/Library/Application Support` on macOS).

The default is deliberately outside any source tree, so keys survive
`git clean` and are shared by all checkouts. Use a `local:/absolute/dir` URL
for a throwaway store, for example one per CI job or test run. The directory
is created with mode `0700` and is refused if group or other users can write
to it; key files are refused if they are readable by anyone but their owner.

```bash
microtun-signer local list                           # <key-id><TAB><algorithm>
microtun-signer local path                           # the store directory
microtun-signer local path --key-id my-project-p256     # that key's .pub.pem file
```

The `.pub.pem` file is a convenience for build systems that want a file to
depend on; `public-key` always derives its output from the private key.

### Import an existing development key

```bash
microtun-signer local import \
  --key-id my-project-k1 --algorithm secp256k1 --pem old-dev-key.pem
```

The file must be an unencrypted private key in PEM format: PKCS#8 for all
supported algorithms, or OpenSSL's traditional `EC PRIVATE KEY` (ECDSA) /
`RSA PRIVATE KEY` (RSA). SLH-DSA imports use the
[RFC 9909 encoding](docs/slh-dsa.md#key-encodings). Experimental FN-DSA
imports require the [signer-specific PKCS#8 encoding](docs/fn-dsa.md#key-encodings). The key is
copied into the store as PKCS#8 and the original is left in place. Imports
must match the requested algorithm, including the RSA modulus size or
FN-DSA degree. Importing the same key again is a no-op; importing a different
key under an existing ID is refused.

## API

```text
GET  /healthz
GET  /version
GET  /v1/auth/authorize          OAuth 2.0 authorization endpoint (confirmation page)
POST /v1/auth/authorize          The confirmation page's form (redirects to GitHub)
GET  /v1/auth/github/callback    GitHub redirects the browser back here
POST /v1/auth/token              OAuth 2.0 token endpoint (authorization_code, refresh_token)
POST /v1/auth/revoke             OAuth 2.0 token revocation
GET  /v1/public-key/{key_id}
POST /v1/sign/{key_id}
```

The version endpoint returns the running package version:

```json
{
  "version": "0.14.0"
}
```

Signing requests use:

```json
{
  "digest": "<32-byte-SHA-256-digest-as-base64>"
}
```

Successful responses use:

```json
{
  "signature": "<base64-signature>"
}
```

## Development

```bash
cargo fmt --all -- --check
cargo check --all-targets --locked
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
```

## Deployment notes

- Debian/systemd files are in `debian/` and `deploy/`.
- Restarting the service locks all keys again and invalidates all human sessions, including their refresh tokens.
- GitHub Actions signing policies are configured in `config.toml`; start from `config.example.toml`.
- Release tags must be `vX.Y.Z` and match both `Cargo.toml` and `debian/changelog`.

### Upgrading older configurations

Replace the former `rsa-pss` algorithm identifier with the size-specific
identifier matching the existing key. Supported RSA keys do not need to be
regenerated or re-encrypted. Existing local RSA keys are recognized
under their size-specific algorithm automatically; the former `--rsa-bits`
flag is no longer used.

## Contributing

Contributions are welcome. Before a contribution can be merged, the contributor
must complete the applicable Contributor License Agreement (CLA). Contributions
made on behalf of an employer or other organization may also require an entity
CLA or equivalent authorization. See [`CONTRIBUTING.md`](CONTRIBUTING.md), the
[`Individual CLA`](https://github.com/microtun/legal/blob/main/CLA-INDIVIDUAL.md), and the [`Entity CLA`](https://github.com/microtun/legal/blob/main/CLA-ENTITY.md)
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