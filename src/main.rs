mod api;
mod auth;
mod authorization;
mod client;
mod config;
mod crypto_pool;
mod ecdsa_key;
mod fingerprint;
mod fn_dsa_key;
mod generate;
mod key;
mod local;
mod oauth;
mod pq_key;
mod rsa_pss_key;
mod session_cache;
mod slh_dsa_key;
#[cfg(test)]
mod test_github;

use std::{
    fs,
    net::SocketAddr,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use axum::{
    Router,
    extract::DefaultBodyLimit,
    http::HeaderName,
    routing::{get, post},
};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tower_http::{catch_panic::CatchPanicLayer, trace::TraceLayer};
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

use crate::{
    api::{
        AdminState, AppState, KeyringUnlockResponse, create_signature, get_public_key,
        github_oauth_callback, health, oauth_authorize, oauth_authorize_confirm, oauth_revoke,
        oauth_token, rate_limit_logins, unlock_key, unlock_keyring, version,
    },
    auth::{AUTHORIZE_PATH, Authenticator, GITHUB_CALLBACK_PATH},
    authorization::Authorizer,
    config::{Config, DEFAULT_ADMIN_SOCKET_PATH, valid_keyring_name},
    key::KeyStore,
};

#[derive(Debug, Parser)]
#[command(name = "microtun-signer", version)]
struct Cli {
    /// Path to the service TOML configuration
    /// [default: /etc/microtun-signer/config.toml].
    ///
    /// The unlock subcommand only reads it when given explicitly, so operators
    /// do not need read access to the service configuration.
    #[arg(short = 'c', long, env = "MICROTUN_SIGNER_CONFIG", global = true)]
    config: Option<PathBuf>,

    /// Base URL of the public Microtun signer API, or `local:` (optionally
    /// `local:/absolute/dir`) to sign on this machine with a development key
    /// created by `microtun-signer local init`.
    #[arg(short = 'u', long, env = "MICROTUN_SIGNER_URL", global = true)]
    url: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the signer service.
    Serve,

    /// Generate a passphrase-encrypted PKCS#8 private key PEM.
    Generate(generate::GenerateArgs),

    /// Interactively unlock an active signing key, or every key in a keyring.
    Unlock(UnlockArgs),

    /// Sign a 32-byte SHA-256 firmware digest.
    Sign(client::SignArgs),

    /// Get the PEM-encoded public key for a signing key.
    PublicKey(client::PublicKeyArgs),

    /// Print the SHA-256 fingerprint of a signing public key or certificate.
    Fingerprint(fingerprint::FingerprintArgs),

    /// End the cached GitHub user session for a signer and forget it locally.
    Logout,

    /// Manage unencrypted development keys for `--url local:` signing.
    Local(local::LocalArgs),
}

#[derive(Debug, clap::Args)]
struct AdminSocketArgs {
    /// Unix-domain socket exposed by the signer's local admin API.
    #[arg(short = 's', long, env = "MICROTUN_SIGNER_ADMIN_SOCKET")]
    socket: Option<PathBuf>,
}

#[derive(Debug, clap::Args)]
#[command(group(clap::ArgGroup::new("target").required(true).args(["key_id", "keyring"])))]
struct UnlockArgs {
    /// Immutable signing key ID to unlock.
    #[arg(short = 'k', long = "key-id", env = "MICROTUN_SIGNER_KEY_ID")]
    key_id: Option<String>,

    /// Keyring to unlock: every active key listed in its [[Keyring]].Keys is
    /// unlocked with one passphrase, or none are.
    #[arg(short = 'r', long = "keyring", env = "MICROTUN_SIGNER_KEYRING")]
    keyring: Option<String>,

    #[command(flatten)]
    admin: AdminSocketArgs,
}

const DEFAULT_CONFIG_PATH: &str = "/etc/microtun-signer/config.toml";

#[derive(Serialize)]
struct UnlockRequest<'a> {
    passphrase: &'a str,
}

#[derive(Deserialize)]
struct ErrorBody {
    error: String,
    request_id: String,
    #[serde(default)]
    keys: Vec<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let Cli {
        config,
        url,
        command,
    } = Cli::parse();
    match command {
        Commands::Serve => {
            run_server(config.unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH))).await
        }
        Commands::Generate(args) => generate::run(args),
        Commands::Unlock(args) => unlock(args, config.as_deref()).await,
        Commands::Sign(args) => {
            let url = url.context("--url is required unless MICROTUN_SIGNER_URL is set")?;
            if local::is_local_url(&url) {
                // Credentials (--token, --github-login, ...) do not apply.
                local::sign(&url, &args)
            } else {
                client::sign(&url, args).await
            }
        }
        Commands::PublicKey(args) => {
            let url = url.context("--url is required unless MICROTUN_SIGNER_URL is set")?;
            if local::is_local_url(&url) {
                local::public_key(&url, &args)
            } else {
                client::public_key(&url, args).await
            }
        }
        Commands::Fingerprint(args) => fingerprint::run(url.as_deref(), args).await,
        Commands::Logout => {
            let url = url.context("--url is required unless MICROTUN_SIGNER_URL is set")?;
            if local::is_local_url(&url) {
                bail!("local signing has no session to end");
            }
            client::logout(&url).await
        }
        Commands::Local(args) => local::run(args, url.as_deref()),
    }
}

async fn run_server(config_path: PathBuf) -> Result<()> {
    init_tracing();
    let config = Config::load(&config_path)?;

    let keys = Arc::new(KeyStore::load(&config.keys, &config.keyrings)?);
    for key in keys.iter() {
        tracing::info!(
            key_id = key.id(),
            key_algorithm = key.algorithm().as_str(),
            key_state = key.state().as_str(),
            keyring = keys.keyring_for_key(key.id()).unwrap_or(""),
            lock_state = "locked",
            "registered encrypted firmware signing key"
        );
    }
    tracing::info!(
        key_count = keys.len(),
        "firmware signing keys loaded with all keys locked"
    );

    let authenticator = Authenticator::new(
        &config.server.public_url,
        config.github.clone(),
        config.github_actions.clone(),
        config.identities.clone(),
    )
    .context("failed to initialize GitHub identity authentication client")?;
    let authorizer = Authorizer::new(config.policies.clone());

    let crypto_workers = std::thread::available_parallelism().map_or(1, |count| count.get());
    let crypto = Arc::new(
        crypto_pool::CryptoPool::new(crypto_workers)
            .context("failed to initialize crypto worker pool")?,
    );
    tracing::info!(crypto_workers, "crypto worker pool initialized");

    let state = AppState::new(keys.clone(), authenticator, authorizer, crypto.clone());

    let app = public_router(state, config.server.client_ip_header_name());

    // The admin API deliberately lives on a separate Unix-domain socket. It
    // must never be added to the public TCP router or reverse-proxied.
    let admin_app = Router::new()
        .route("/v1/unlock/{key_id}", post(unlock_key))
        .route("/v1/unlock-keyring/{keyring}", post(unlock_keyring))
        .layer(DefaultBodyLimit::max(8 * 1024))
        .layer(CatchPanicLayer::new())
        .layer(TraceLayer::new_for_http())
        .with_state(AdminState::new(keys, crypto));

    let listener = tokio::net::TcpListener::bind(config.server.listen)
        .await
        .with_context(|| format!("failed to bind {}", config.server.listen))?;
    let admin_socket_gid = config
        .server
        .admin_socket_group
        .as_deref()
        .map(lookup_group_id)
        .transpose()?;
    let admin_listener = bind_admin_socket(
        &config.server.admin_socket_path,
        config.server.admin_socket_mode,
        admin_socket_gid,
    )?;
    let _admin_socket_guard = AdminSocketGuard(config.server.admin_socket_path.clone());

    tracing::info!(
        listen = %config.server.listen,
        public_url = %config.server.public_url,
        "microtun signer service started"
    );
    tracing::info!(
        socket = %config.server.admin_socket_path.display(),
        mode = %format_args!("{:03o}", config.server.admin_socket_mode),
        group = config.server.admin_socket_group.as_deref().unwrap_or(""),
        "local admin API started"
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });

    let public_server = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(wait_for_shutdown(shutdown_rx.clone()));
    let admin_server = axum::serve(admin_listener, admin_app)
        .with_graceful_shutdown(wait_for_shutdown(shutdown_rx));

    tokio::try_join!(public_server, admin_server).context("HTTP server failed")?;
    Ok(())
}

/// The public API. `/v1/auth/*` is a small OAuth 2.0 authorization server for
/// the CLI that delegates the actual user authentication to GitHub.
fn public_router(state: AppState, client_ip_header: Option<HeaderName>) -> Router {
    // The routes a browser passes through during a login are the only
    // unauthenticated ones that make the signer hold state or call GitHub.
    let login_routes = rate_limit_logins(
        Router::new()
            .route(
                AUTHORIZE_PATH,
                get(oauth_authorize).post(oauth_authorize_confirm),
            )
            .route(GITHUB_CALLBACK_PATH, get(github_oauth_callback)),
        client_ip_header,
    );
    Router::new()
        .route("/healthz", get(health))
        .route("/version", get(version))
        .merge(login_routes)
        .route("/v1/auth/token", post(oauth_token))
        .route("/v1/auth/revoke", post(oauth_revoke))
        .route("/v1/public-key/{key_id}", get(get_public_key))
        .route("/v1/sign/{key_id}", post(create_signature))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(CatchPanicLayer::new())
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// Resolve the admin socket for a client subcommand: an explicit --socket,
/// else the socket named in an explicitly given config, else the default.
fn resolve_admin_socket(args: &AdminSocketArgs, config_path: Option<&Path>) -> Result<PathBuf> {
    let socket = match (&args.socket, config_path) {
        (Some(socket), _) => socket.clone(),
        (None, Some(config_path)) => Config::load(config_path)?.server.admin_socket_path,
        (None, None) => PathBuf::from(DEFAULT_ADMIN_SOCKET_PATH),
    };
    let socket_metadata = fs::metadata(&socket)
        .with_context(|| format!("admin socket {} is not available", socket.display()))?;
    if !socket_metadata.file_type().is_socket() {
        bail!(
            "admin socket path {} is not a Unix socket",
            socket.display()
        );
    }
    Ok(socket)
}

/// One unlock runs one deliberately expensive KDF; a keyring unlock runs one
/// per locked member, back to back, so it gets a proportionally longer budget.
const KEY_UNLOCK_TIMEOUT: Duration = Duration::from_secs(30);
const KEYRING_UNLOCK_TIMEOUT: Duration = Duration::from_secs(300);

fn admin_client(socket: &Path, timeout: Duration) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .unix_socket(socket)
        .timeout(timeout)
        .build()
        .context("failed to create admin API client")
}

async fn response_error(response: reqwest::Response, action: &str) -> anyhow::Error {
    let status = response.status();
    match response.bytes().await {
        Ok(body) => match serde_json::from_slice::<ErrorBody>(&body) {
            Ok(problem) if !problem.keys.is_empty() => anyhow::anyhow!(
                "{action} failed: {} for key(s) {} (request {})",
                problem.error,
                problem.keys.join(", "),
                problem.request_id
            ),
            Ok(problem) => anyhow::anyhow!(
                "{action} failed: {} (request {})",
                problem.error,
                problem.request_id
            ),
            Err(_) => anyhow::anyhow!("{action} failed with HTTP status {status}"),
        },
        Err(error) => anyhow::anyhow!("{action} failed with HTTP status {status}: {error}"),
    }
}

enum UnlockTarget {
    Key(String),
    Keyring(String),
}

async fn unlock(args: UnlockArgs, config_path: Option<&Path>) -> Result<()> {
    // clap's "target" group guarantees exactly one of the two.
    let target = match (args.key_id, args.keyring) {
        (Some(key_id), None) => {
            if !valid_key_id(&key_id) {
                bail!("--key-id must match [A-Za-z0-9._-]{{1,128}}");
            }
            UnlockTarget::Key(key_id)
        }
        (None, Some(keyring)) => {
            if !valid_keyring_name(&keyring) {
                bail!("--keyring must match [A-Za-z0-9._-]{{1,128}}");
            }
            UnlockTarget::Keyring(keyring)
        }
        _ => bail!("exactly one of --key-id or --keyring is required"),
    };
    let socket = resolve_admin_socket(&args.admin, config_path)?;

    let (prompt, url, timeout) = match &target {
        UnlockTarget::Key(key_id) => (
            format!("Passphrase for firmware signing key {key_id}:"),
            format!("http://localhost/v1/unlock/{key_id}"),
            KEY_UNLOCK_TIMEOUT,
        ),
        UnlockTarget::Keyring(keyring) => (
            format!("Passphrase for keyring {keyring}:"),
            format!("http://localhost/v1/unlock-keyring/{keyring}"),
            KEYRING_UNLOCK_TIMEOUT,
        ),
    };
    let passphrase = ask_password(&prompt)?;
    if passphrase.is_empty() {
        bail!("empty passphrase refused");
    }

    let response = admin_client(&socket, timeout)?
        .post(url)
        .json(&UnlockRequest {
            passphrase: passphrase.as_str(),
        })
        .send()
        .await
        .with_context(|| {
            format!(
                "failed to call admin API over Unix socket {}",
                socket.display()
            )
        })?;
    if !response.status().is_success() {
        return Err(response_error(response, "unlock").await);
    }

    match target {
        UnlockTarget::Key(key_id) => println!("key {key_id} is unlocked"),
        UnlockTarget::Keyring(_) => {
            let body: KeyringUnlockResponse = response
                .json()
                .await
                .context("failed to read keyring unlock response")?;
            for key in &body.keys {
                let status = match key.result.as_str() {
                    "unlocked" => "is unlocked",
                    "already-unlocked" => "was already unlocked",
                    "skipped-inactive" => "was skipped (not active)",
                    other => other,
                };
                println!("key {} {status}", key.key_id);
            }
        }
    }
    Ok(())
}

fn ask_password(prompt: &str) -> Result<Zeroizing<String>> {
    let value = rpassword::prompt_password(format!("{prompt} "))
        .context("failed to read signing-key passphrase from the terminal")?;
    Ok(Zeroizing::new(value))
}

fn valid_key_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Look up a group ID by name with the reentrant getgrnam_r.
fn lookup_group_id(name: &str) -> Result<u32> {
    use std::ffi::{CStr, CString};

    let c_name = CString::new(name).context("group name contains a NUL byte")?;
    let mut buffer = vec![0 as libc::c_char; 16 * 1024];
    loop {
        // SAFETY: all pointers reference live, correctly sized buffers owned
        // by this frame; getgrnam_r writes only within them.
        let mut group: libc::group = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::group = std::ptr::null_mut();
        let rc = unsafe {
            libc::getgrnam_r(
                c_name.as_ptr(),
                &mut group,
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buffer.len() < 1024 * 1024 {
            buffer.resize(buffer.len() * 2, 0);
            continue;
        }
        if rc != 0 {
            bail!(
                "failed to look up group {name}: {}",
                std::io::Error::from_raw_os_error(rc)
            );
        }
        if result.is_null() {
            bail!("admin socket group {name} does not exist");
        }
        // SAFETY: getgrnam_r succeeded, so gr_name points into `buffer`.
        let found = unsafe { CStr::from_ptr(group.gr_name) };
        if found.to_bytes() != name.as_bytes() {
            bail!("group lookup for {name} returned a different group");
        }
        return Ok(group.gr_gid);
    }
}

fn bind_admin_socket(path: &Path, mode: u32, gid: Option<u32>) -> Result<tokio::net::UnixListener> {
    let parent = path.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "admin socket path {} has no parent directory",
            path.display()
        )
    })?;
    let parent_metadata = fs::metadata(parent).with_context(|| {
        format!(
            "failed to stat admin socket parent directory {}",
            parent.display()
        )
    })?;
    if !parent_metadata.is_dir() {
        bail!(
            "admin socket parent {} is not a directory",
            parent.display()
        );
    }
    let parent_mode = parent_metadata.permissions().mode() & 0o777;
    if parent_mode & 0o022 != 0 {
        bail!(
            "admin socket parent {} must not be writable by group/other users (mode {:03o})",
            parent.display(),
            parent_mode
        );
    }

    if let Ok(metadata) = fs::symlink_metadata(path) {
        if !metadata.file_type().is_socket() {
            bail!(
                "refusing to replace non-socket admin path {}",
                path.display()
            );
        }
        fs::remove_file(path)
            .with_context(|| format!("failed to remove stale admin socket {}", path.display()))?;
    }

    let listener = tokio::net::UnixListener::bind(path)
        .with_context(|| format!("failed to bind admin socket {}", path.display()))?;
    // Change the group before widening the mode, so the socket is never
    // group-accessible to the wrong group. The unit's UMask=0077 keeps it
    // owner-only until then.
    if let Some(gid) = gid {
        std::os::unix::fs::chown(path, None, Some(gid)).with_context(|| {
            format!(
                "failed to set admin socket group on {} (is the service a member of the group?)",
                path.display()
            )
        })?;
    }
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).with_context(|| {
        format!(
            "failed to set admin socket permissions on {}",
            path.display()
        )
    })?;
    Ok(listener)
}

struct AdminSocketGuard(PathBuf);

impl Drop for AdminSocketGuard {
    fn drop(&mut self) {
        let metadata = match fs::symlink_metadata(&self.0) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(error) => {
                tracing::warn!(
                    socket = %self.0.display(),
                    error = %error,
                    "failed to stat admin socket during shutdown"
                );
                return;
            }
        };
        if !metadata.file_type().is_socket() {
            tracing::warn!(
                socket = %self.0.display(),
                "refusing to remove admin path because it is no longer a Unix socket"
            );
            return;
        }
        if let Err(error) = fs::remove_file(&self.0) {
            tracing::warn!(
                socket = %self.0.display(),
                error = %error,
                "failed to remove admin socket during shutdown"
            );
        }
    }
}

async fn wait_for_shutdown(mut shutdown: watch::Receiver<bool>) {
    if *shutdown.borrow() {
        return;
    }
    while shutdown.changed().await.is_ok() {
        if *shutdown.borrow() {
            return;
        }
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("microtun_signer=info,tower_http=info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .json()
        .with_target(false)
        .init();
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = terminate.recv() => {},
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }

    tracing::info!("shutdown signal received");
}
