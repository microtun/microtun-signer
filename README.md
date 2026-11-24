# microtun-signer

A small Rust service that signs firmware digests.

<p align="center">
  <img src="assets/microtun-signer-mascot.png" alt="microtun-signer mascot: a superhero microchip signing firmware" width="420">
</p>

It supports:

- GitHub users via the OAuth authorization code flow (browser sign-in, PKCE, refresh tokens)
- GitHub Actions via OIDC
- Signing keys are encrypted at rest and must be unlocked after every restart
- Local development keys for offline builds and tests (`--url local:`), without a service

## Supported algorithms

- P-256 (secp256r1 / prime256v1)
- secp256k1 (RPI Pico 2)
- RSA-PSS (Espressif ESP32 SBV2)

## Build

Requires Rust 1.98+.

```bash
cargo build --release --locked
cp config.example.toml config.toml
```

Edit `config.toml` with your server, GitHub, access-policy, and signing-key settings.

## Signing key

The private key must be encrypted PKCS#8. Every `[[Key]]` must explicitly set
`Algorithm = "p256"` (also accepts `"secp256r1"`),
`Algorithm = "secp256k1"`, or `Algorithm = "rsa-pss"`.

P-256 / secp256r1 example:

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 | \
  openssl pkcs8 -topk8 \
  -v2 aes-256-cbc \
  -scrypt -scrypt_N 16384 -scrypt_r 8 -scrypt_p 8 \
  -out firmware-signing-key.encrypted.pem
```

secp256k1 example:

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp256k1 | \
  openssl pkcs8 -topk8 \
    -v2 aes-256-cbc \
    -scrypt -scrypt_N 16384 -scrypt_r 8 -scrypt_p 8 \
    -out firmware-signing-key.encrypted.pem
```

RSA-PSS example:

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 | \
  openssl pkcs8 -topk8 \
    -v2 aes-256-cbc \
    -scrypt -scrypt_N 16384 -scrypt_r 8 -scrypt_p 8 \
    -out firmware-signing-key.encrypted.pem
```

## Run the service

```bash
./target/release/microtun-signer serve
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
Algorithm = "rsa-pss"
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

On success, the command writes only the base64 signature to stdout. P-256
(secp256r1) and secp256k1 signatures are ECDSA over the supplied 32-byte SHA-256
digest (treated as a prehash, **not hashed again**) and use the fixed-width
64-byte `r || s` encoding (32-byte big-endian `r`, then 32-byte big-endian `s`;
**not** ASN.1 DER). RSA-PSS signatures are 256 bytes for RSA-2048 and 384
bytes for RSA-3072.

## Get a public key

```bash
./target/release/microtun-signer public-key \
  --url https://signer.example.com/ \
  --key-id microtun-firmware-prod
```

On success, the command writes the PEM-encoded SubjectPublicKeyInfo public key to stdout. The signing key must be unlocked before its public key is available.

## Local development keys

For development builds and tests that have no reason to reach a signer
service, `--url local:` makes `sign` and `public-key` work on this machine
with an unencrypted key file. Nothing listens, nobody signs in, and nothing is
unlocked; the command lines, the digest input, and the signature and
public-key output are exactly those of a remote signer, so a build system
only has to change the URL.

```bash
# Once per machine and key:
./target/release/microtun-signer local init \
  --key-id my-project-p256 --algorithm p256

./target/release/microtun-signer public-key \
  --url local: --key-id my-project-p256

./target/release/microtun-signer sign \
  --url local: --key-id my-project-p256 --digest "$DIGEST_BASE64"
```

`local init` accepts the same algorithms as `[[Key]]` (`p256`/`secp256r1`,
`secp256k1`, `rsa-pss`; RSA keys are 3072 bits unless `--rsa-bits 2048` or
`4096` is given). It does nothing if the key already exists, and fails if the
existing key has a different algorithm or RSA size, so it is safe to run from
setup scripts and CI.

Do not ship anything signed with a local key, and remember that a device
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

The file must be an unencrypted PEM private key: PKCS#8, or OpenSSL's
traditional `EC PRIVATE KEY` / `RSA PRIVATE KEY`. It is copied into the store
as PKCS#8 and the original is left in place. Importing the same key again is a
no-op; importing a different key under an existing ID is refused.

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
  "version": "0.8.0"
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