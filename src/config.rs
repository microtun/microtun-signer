//! Loading and validating the Microtun signer TOML configuration.
//!
//! Authentication proves a configured identity. Authorization policies then
//! grant those identities operations on immutable signing keys. GitHub account
//! and GitHub Actions credentials are merely two ways of proving identities.

use std::{
    collections::{HashMap, HashSet},
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use clap::ValueEnum;
use serde::Deserialize;

const CONFIG_API_VERSION_ID: &str = "microtun.dev/v1alpha1";
const CONFIG_KIND: &str = "SignerConfig";
/// Human sessions can sign without any build provenance, so keep them short.
pub const MAX_OAUTH_SESSION_TTL_SECONDS: u64 = 60 * 60;
/// Upper bound on how long refresh tokens may keep one GitHub login alive.
pub const MAX_OAUTH_REFRESH_TTL_SECONDS: u64 = 30 * 24 * 60 * 60;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(rename = "Microtun")]
    pub microtun: MicrotunConfig,
    #[serde(rename = "Server")]
    pub server: ServerConfig,
    #[serde(rename = "Key")]
    pub keys: Vec<KeyConfig>,
    #[serde(rename = "Keyring", default)]
    pub keyrings: Vec<KeyringConfig>,
    #[serde(rename = "GitHub")]
    pub github: GithubConfig,
    #[serde(rename = "GitHubActions")]
    pub github_actions: GithubActionsConfig,
    #[serde(rename = "Identity", default)]
    pub identities: Vec<IdentityConfig>,
    #[serde(rename = "Policy", default)]
    pub policies: Vec<PolicyConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MicrotunConfig {
    #[serde(rename = "ApiVersion")]
    pub api_version: String,
    #[serde(rename = "Kind")]
    pub kind: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(rename = "Listen")]
    pub listen: SocketAddr,
    /// Externally visible base URL of the public API, as browsers and the CLI
    /// reach it through the TLS reverse proxy. GitHub redirects users back to
    /// `<PublicURL>/v1/auth/github/callback` after they sign in.
    #[serde(rename = "PublicURL")]
    pub public_url: String,
    /// Header in which the reverse proxy reports the client address, used to
    /// rate-limit logins per client instead of per proxy. Only safe when
    /// every request arrives through that proxy; otherwise clients can set
    /// the header themselves.
    #[serde(rename = "ClientIPHeader", default)]
    pub client_ip_header: Option<String>,
    #[serde(rename = "AdminSocketPath", default = "default_admin_socket_path")]
    pub admin_socket_path: PathBuf,
    #[serde(rename = "AdminSocketMode", default = "default_admin_socket_mode")]
    pub admin_socket_mode: u32,
    /// Group given access to the admin socket. Keep this separate from the
    /// service group so unlock operators cannot read the key file or config.
    #[serde(rename = "AdminSocketGroup", default)]
    pub admin_socket_group: Option<String>,
    /// The API carries bearer credentials over plain HTTP and expects TLS to
    /// be terminated by a local reverse proxy. Binding anything other than a
    /// loopback address requires this explicit opt-in.
    #[serde(rename = "AllowNonLoopbackListen", default)]
    pub allow_non_loopback_listen: bool,
}

impl ServerConfig {
    /// `None` when unset. Validation guarantees a set value parses.
    pub fn client_ip_header_name(&self) -> Option<axum::http::HeaderName> {
        self.client_ip_header
            .as_deref()
            .and_then(|name| name.parse().ok())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyConfig {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "Algorithm")]
    pub algorithm: KeyAlgorithm,
    #[serde(rename = "PEMPath")]
    pub pem_path: PathBuf,
    #[serde(rename = "State", default)]
    pub state: KeyState,
    // Accepted only to produce an explicit migration error. Key passphrases
    // are no longer loaded from environment/files/systemd credentials.
    #[serde(rename = "PassphraseCredential", default)]
    pub passphrase_credential: Option<String>,
}

/// Named group of encrypted keys that can be unlocked with one passphrase.
/// Passphrases never appear in the configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyringConfig {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "Keys")]
    pub keys: Vec<String>,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum KeyAlgorithm {
    #[serde(alias = "secp256r1")]
    #[value(alias = "secp256r1")]
    P256,
    Secp256k1,
    #[serde(rename = "rsa-pss-2048")]
    #[value(name = "rsa-pss-2048")]
    RsaPss2048,
    #[serde(rename = "rsa-pss-3072")]
    #[value(name = "rsa-pss-3072")]
    RsaPss3072,
    #[serde(rename = "rsa-pss-4096")]
    #[value(name = "rsa-pss-4096")]
    RsaPss4096,
    /// Provisional: tracks a pre-standard FN-DSA draft. Keys and
    /// signatures may not interoperate with the final FIPS 206.
    ///
    /// `fn-dsa-512-exp` is accepted as a deprecated alias for older configs.
    #[serde(rename = "fn-dsa-512-prov", alias = "fn-dsa-512-exp")]
    #[value(name = "fn-dsa-512-prov", alias = "fn-dsa-512-exp")]
    FnDsa512Prov,
    /// Provisional: see [`KeyAlgorithm::FnDsa512Prov`].
    ///
    /// `fn-dsa-1024-exp` is accepted as a deprecated alias for older configs.
    #[serde(rename = "fn-dsa-1024-prov", alias = "fn-dsa-1024-exp")]
    #[value(name = "fn-dsa-1024-prov", alias = "fn-dsa-1024-exp")]
    FnDsa1024Prov,
    /// SLH-DSA-SHA2-128s (FIPS 205), pure mode over the digest bytes.
    #[serde(rename = "slh-dsa-sha2-128s")]
    #[value(name = "slh-dsa-sha2-128s")]
    SlhDsaSha2_128s,
}

impl KeyAlgorithm {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::P256 => "p256",
            Self::Secp256k1 => "secp256k1",
            Self::RsaPss2048 => "rsa-pss-2048",
            Self::RsaPss3072 => "rsa-pss-3072",
            Self::RsaPss4096 => "rsa-pss-4096",
            Self::FnDsa512Prov => "fn-dsa-512-prov",
            Self::FnDsa1024Prov => "fn-dsa-1024-prov",
            Self::SlhDsaSha2_128s => "slh-dsa-sha2-128s",
        }
    }

    pub const fn rsa_bits(self) -> Option<usize> {
        match self {
            Self::P256
            | Self::Secp256k1
            | Self::FnDsa512Prov
            | Self::FnDsa1024Prov
            | Self::SlhDsaSha2_128s => None,
            Self::RsaPss2048 => Some(2048),
            Self::RsaPss3072 => Some(3072),
            Self::RsaPss4096 => Some(4096),
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum KeyState {
    #[default]
    Active,
    Disabled,
    Retired,
}

impl KeyState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Disabled => "disabled",
            Self::Retired => "retired",
        }
    }
}

/// GitHub OAuth application and REST API settings for human identities.
///
/// The signer is a confidential client of this OAuth App: it sends the user's
/// browser to GitHub (authorization code flow), exchanges the returned code
/// with the client secret, resolves the account, revokes the GitHub token, and
/// issues its own short-lived access token plus a rotating refresh token to
/// the CLI. GitHub tokens never leave the signer and are never accepted by
/// the signing API.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubConfig {
    #[serde(rename = "APIURL", default = "default_github_api_url")]
    pub api_url: String,
    #[serde(rename = "APIVersion", default = "default_github_api_version")]
    pub api_version: String,
    #[serde(
        rename = "OAuthAccessTokenURL",
        default = "default_github_oauth_access_token_url"
    )]
    pub oauth_access_token_url: String,
    #[serde(
        rename = "OAuthAuthorizeURL",
        default = "default_github_oauth_authorize_url"
    )]
    pub oauth_authorize_url: String,
    #[serde(rename = "OAuthClientID")]
    pub oauth_client_id: String,
    #[serde(
        rename = "OAuthClientSecretCredential",
        default = "default_github_oauth_client_secret_credential"
    )]
    pub oauth_client_secret_credential: String,
    #[serde(
        rename = "OAuthSessionTTLSeconds",
        default = "default_oauth_session_ttl_seconds"
    )]
    pub oauth_session_ttl_seconds: u64,
    /// Absolute lifetime of one GitHub login. Within it the CLI silently
    /// trades its refresh token for new access tokens; afterwards the user
    /// must sign in with GitHub again. Zero disables refresh tokens.
    #[serde(
        rename = "OAuthRefreshTTLSeconds",
        default = "default_oauth_refresh_ttl_seconds"
    )]
    pub oauth_refresh_ttl_seconds: u64,
}

/// GitHub Actions OIDC verifier infrastructure. Repository/workflow trust is
/// deliberately not configured here; that belongs to identity definitions.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubActionsConfig {
    #[serde(rename = "Audience", default = "default_audience")]
    pub audience: String,
    #[serde(rename = "JWKSURL", default = "default_jwks_url")]
    pub jwks_url: String,
    #[serde(rename = "JWKSTTLSeconds", default = "default_jwks_ttl_seconds")]
    pub jwks_ttl_seconds: u64,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum IdentityKind {
    GithubAccount,
    GithubActions,
}

/// A named identity is a stable external GitHub subject. Policies reference the
/// local ID, while authentication matches immutable GitHub numeric IDs.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityConfig {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "Type")]
    pub kind: IdentityKind,

    // github-account
    #[serde(rename = "GitHubUserID")]
    pub github_user_id: Option<String>,
    #[serde(rename = "GitHubLogin")]
    pub github_login: Option<String>,

    // github-actions. These repository/workflow claim constraints are kept
    // directly on the identity because together they define the Actions
    // security principal that policies authorize.
    #[serde(rename = "RepositoryID")]
    pub repository_id: Option<String>,
    #[serde(rename = "Repository")]
    pub repository: Option<String>,
    #[serde(rename = "WorkflowPath")]
    pub workflow_path: Option<String>,
    #[serde(rename = "AllowedEventNames")]
    pub allowed_event_names: Option<Vec<String>>,
    #[serde(rename = "AllowedRefTypes")]
    pub allowed_ref_types: Option<Vec<String>>,
    #[serde(rename = "RequiredEnvironment")]
    pub required_environment: Option<String>,
    #[serde(rename = "RequiredRunnerEnvironment")]
    pub required_runner_environment: Option<String>,
    #[serde(rename = "AllowedWorkflowSHAs")]
    pub allowed_workflow_shas: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyAction {
    Sign,
}

impl PolicyAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sign => "sign",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    #[serde(rename = "Identity")]
    pub identity: String,
    #[serde(rename = "Actions")]
    pub actions: Vec<PolicyAction>,
    #[serde(rename = "Keys")]
    pub keys: Vec<String>,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("failed to read config {}", path.display()))?;
        let mut config: Self = toml::from_str(&text)
            .with_context(|| format!("failed to parse config {}", path.display()))?;
        config.normalize_and_validate()?;
        Ok(config)
    }

    fn normalize_and_validate(&mut self) -> Result<()> {
        if self.microtun.api_version != CONFIG_API_VERSION_ID {
            bail!(
                "unsupported config ApiVersion {} (expected {CONFIG_API_VERSION_ID})",
                self.microtun.api_version
            );
        }
        if self.microtun.kind != CONFIG_KIND {
            bail!(
                "unsupported config Kind {} (expected {CONFIG_KIND})",
                self.microtun.kind
            );
        }

        if !self.server.listen.ip().is_loopback() && !self.server.allow_non_loopback_listen {
            bail!(
                "Server.Listen {} is not a loopback address; the signer speaks plain HTTP. Bind to loopback behind a TLS-terminating proxy, or set Server.AllowNonLoopbackListen = true if the network path is otherwise protected",
                self.server.listen
            );
        }
        if self
            .server
            .admin_socket_group
            .as_deref()
            .is_some_and(|group| !valid_group_name(group))
        {
            bail!("Server.AdminSocketGroup must be a valid POSIX group name");
        }
        validate_public_url(&self.server.public_url)?;
        if self.server.client_ip_header.is_some() && self.server.client_ip_header_name().is_none() {
            bail!("Server.ClientIPHeader must be a valid HTTP header name such as X-Forwarded-For");
        }

        if !self.server.admin_socket_path.is_absolute() {
            bail!("Server.AdminSocketPath must be an absolute path");
        }
        if self.server.admin_socket_mode > 0o777
            || self.server.admin_socket_mode & 0o600 != 0o600
            || self.server.admin_socket_mode & 0o007 != 0
        {
            bail!(
                "Server.AdminSocketMode must grant owner read/write, must not grant access to other users, and must fit within 0777"
            );
        }

        if self.keys.is_empty() {
            bail!("at least one [[Key]] must be configured");
        }
        let mut key_ids = HashSet::with_capacity(self.keys.len());
        for key in &self.keys {
            if !valid_key_id(&key.id) {
                bail!("Key.ID must match [A-Za-z0-9._-]{{1,128}}");
            }
            if !key_ids.insert(key.id.as_str()) {
                bail!("duplicate Key.ID {}", key.id);
            }
            if key.passphrase_credential.is_some() {
                bail!(
                    "Key.PassphraseCredential is no longer supported; signing keys start locked and must be unlocked through the local admin API"
                );
            }
        }

        let mut keyring_ids = HashSet::with_capacity(self.keyrings.len());
        let mut member_owner = HashMap::new();
        for keyring in &self.keyrings {
            if !valid_keyring_name(&keyring.id) {
                bail!("Keyring.ID must match [A-Za-z0-9._-]{{1,128}}");
            }
            if !keyring_ids.insert(keyring.id.as_str()) {
                bail!("duplicate Keyring.ID {}", keyring.id);
            }
            if keyring.keys.is_empty() {
                bail!("Keyring {} must contain at least one key", keyring.id);
            }
            for key_id in &keyring.keys {
                if !key_ids.contains(key_id.as_str()) {
                    bail!(
                        "Keyring {} references unknown Key.ID {}",
                        keyring.id,
                        key_id
                    );
                }
                if let Some(other) = member_owner.insert(key_id.as_str(), keyring.id.as_str()) {
                    bail!(
                        "Key {} is listed more than once in keyrings ({} and {})",
                        key_id,
                        other,
                        keyring.id
                    );
                }
            }
        }

        if !self.github.api_url.starts_with("https://") || self.github.api_url.ends_with('/') {
            bail!("GitHub.APIURL must be an https:// URL without a trailing slash");
        }
        if self.github.api_version.trim().is_empty() {
            bail!("GitHub.APIVersion must not be empty");
        }
        validate_https_url(
            "GitHub.OAuthAccessTokenURL",
            &self.github.oauth_access_token_url,
        )?;
        let authorize_url =
            validate_https_url("GitHub.OAuthAuthorizeURL", &self.github.oauth_authorize_url)?;
        if authorize_url.query().is_some() || authorize_url.fragment().is_some() {
            bail!("GitHub.OAuthAuthorizeURL must not contain a query string or fragment");
        }
        // The client ID is also interpolated into the token revocation URL.
        if !valid_key_id(&self.github.oauth_client_id) {
            bail!("GitHub.OAuthClientID must match [A-Za-z0-9._-]{{1,128}}");
        }
        if !valid_credential_name(&self.github.oauth_client_secret_credential) {
            bail!("GitHub.OAuthClientSecretCredential must match [A-Za-z0-9._-]{{1,128}}");
        }
        if self.github.oauth_session_ttl_seconds == 0
            || self.github.oauth_session_ttl_seconds > MAX_OAUTH_SESSION_TTL_SECONDS
        {
            bail!(
                "GitHub.OAuthSessionTTLSeconds must be between 1 and {MAX_OAUTH_SESSION_TTL_SECONDS} seconds"
            );
        }
        let refresh_ttl = self.github.oauth_refresh_ttl_seconds;
        if refresh_ttl != 0
            && (refresh_ttl < self.github.oauth_session_ttl_seconds
                || refresh_ttl > MAX_OAUTH_REFRESH_TTL_SECONDS)
        {
            bail!(
                "GitHub.OAuthRefreshTTLSeconds must be 0 (refresh tokens disabled) or between GitHub.OAuthSessionTTLSeconds and {MAX_OAUTH_REFRESH_TTL_SECONDS} seconds"
            );
        }

        if self.github_actions.audience.trim().is_empty() {
            bail!("GitHubActions.Audience must not be empty");
        }
        if !self.github_actions.jwks_url.starts_with("https://") {
            bail!("GitHubActions.JWKSURL must use https://");
        }
        if self.github_actions.jwks_ttl_seconds == 0 {
            bail!("GitHubActions.JWKSTTLSeconds must be greater than zero");
        }

        if self.identities.is_empty() {
            bail!("at least one [[Identity]] must be configured");
        }
        let mut identity_ids = HashSet::with_capacity(self.identities.len());
        let mut github_accounts = HashSet::new();
        let mut identity_kinds = HashMap::with_capacity(self.identities.len());

        for identity in &self.identities {
            if !valid_identity_id(&identity.id) {
                bail!("Identity.ID must match [A-Za-z0-9._-]{{1,128}}");
            }
            if !identity_ids.insert(identity.id.as_str()) {
                bail!("duplicate Identity.ID {}", identity.id);
            }

            match identity.kind {
                IdentityKind::GithubAccount => {
                    let user_id = identity.github_user_id.as_deref().ok_or_else(|| {
                        anyhow::anyhow!(
                            "Identity {} of type github-account requires GitHubUserID",
                            identity.id
                        )
                    })?;
                    validate_numeric_id("Identity.GitHubUserID", user_id)?;
                    if !github_accounts.insert(user_id) {
                        bail!("duplicate github-account GitHubUserID {user_id}");
                    }
                    if identity.repository_id.is_some()
                        || identity.repository.is_some()
                        || identity.workflow_path.is_some()
                        || identity.allowed_event_names.is_some()
                        || identity.allowed_ref_types.is_some()
                        || identity.required_environment.is_some()
                        || identity.required_runner_environment.is_some()
                        || identity.allowed_workflow_shas.is_some()
                    {
                        bail!(
                            "Identity {} of type github-account must not set GitHub Actions repository/workflow fields",
                            identity.id
                        );
                    }
                    if identity
                        .github_login
                        .as_ref()
                        .is_some_and(|login| login.trim().is_empty())
                    {
                        bail!("Identity.GitHubLogin must not be empty when set");
                    }
                }
                IdentityKind::GithubActions => {
                    let repository_id = identity.repository_id.as_deref().ok_or_else(|| {
                        anyhow::anyhow!(
                            "Identity {} of type github-actions requires RepositoryID",
                            identity.id
                        )
                    })?;
                    validate_numeric_id("Identity.RepositoryID", repository_id)?;
                    if identity.github_user_id.is_some() || identity.github_login.is_some() {
                        bail!(
                            "Identity {} of type github-actions must not set GitHubUserID/GitHubLogin",
                            identity.id
                        );
                    }
                    if identity
                        .repository
                        .as_ref()
                        .is_some_and(|repo| !valid_repository(repo))
                    {
                        bail!("Identity.Repository must be in owner/name form when set");
                    }
                    validate_actions_identity(identity)?;
                }
            }
            identity_kinds.insert(identity.id.as_str(), identity.kind);
        }

        if self.policies.is_empty() {
            bail!("at least one [[Policy]] must be configured");
        }
        for policy in &self.policies {
            let Some(identity_kind) = identity_kinds.get(policy.identity.as_str()).copied() else {
                bail!(
                    "Policy.Identity {} does not name a configured identity",
                    policy.identity
                );
            };
            if policy.actions.is_empty() {
                bail!("Policy.Actions must not be empty");
            }
            if policy.keys.is_empty() {
                bail!("Policy.Keys must not be empty");
            }
            let mut seen_actions = HashSet::new();
            for action in &policy.actions {
                if !seen_actions.insert(*action) {
                    bail!("Policy.Actions contains duplicate {}", action.as_str());
                }
            }
            let mut seen_keys = HashSet::new();
            for key in &policy.keys {
                if key != "*" && !key_ids.contains(key.as_str()) {
                    bail!("Policy.Keys references unknown key {key}");
                }
                if !seen_keys.insert(key.as_str()) {
                    bail!("Policy.Keys contains duplicate key {key}");
                }
            }

            if identity_kind == IdentityKind::GithubActions
                && policy.actions.contains(&PolicyAction::Sign)
            {
                let identity = self
                    .identities
                    .iter()
                    .find(|identity| identity.id == policy.identity)
                    .expect("validated identity reference");
                if identity.workflow_path.is_none() {
                    bail!(
                        "sign policy for github-actions identity {} requires Identity.WorkflowPath and claim constraints",
                        policy.identity
                    );
                }
                // Tag pushes run the workflow file from the tagged commit, so
                // tag-creation rights alone must not confer signing rights. A
                // protected GitHub Environment (deployment rules restricted to
                // protected tags, optionally with required reviewers) is the
                // gate; the protected-ref claim is additionally checked at
                // signing time.
                if identity.required_environment.is_none() {
                    bail!(
                        "sign policy for github-actions identity {} requires Identity.RequiredEnvironment (a protected GitHub Environment)",
                        policy.identity
                    );
                }
                if identity
                    .allowed_ref_types
                    .as_ref()
                    .is_some_and(|types| types.iter().any(|value| value != "tag"))
                {
                    bail!(
                        "sign policy for github-actions identity {} only permits AllowedRefTypes = [\"tag\"]",
                        policy.identity
                    );
                }
            }
        }

        Ok(())
    }
}

fn validate_actions_identity(identity: &IdentityConfig) -> Result<()> {
    let has_claim_constraints = identity.workflow_path.is_some()
        || identity.allowed_event_names.is_some()
        || identity.allowed_ref_types.is_some()
        || identity.required_environment.is_some()
        || identity.required_runner_environment.is_some()
        || identity.allowed_workflow_shas.is_some();

    if !has_claim_constraints {
        return Ok(());
    }

    let workflow_path = identity.workflow_path.as_deref().ok_or_else(|| {
        anyhow::anyhow!(
            "Identity.WorkflowPath is required when GitHub Actions claim constraints are configured"
        )
    })?;
    if workflow_path.starts_with('/')
        || !workflow_path.starts_with(".github/workflows/")
        || workflow_path.contains("..")
    {
        bail!("Identity.WorkflowPath must name a file below .github/workflows/");
    }

    let events = identity.allowed_event_names.as_ref().ok_or_else(|| {
        anyhow::anyhow!(
            "Identity.AllowedEventNames is required when GitHub Actions claim constraints are configured"
        )
    })?;
    if events.is_empty() || events.iter().any(|value| value.trim().is_empty()) {
        bail!("Identity.AllowedEventNames must not be empty or contain empty values");
    }

    if let Some(ref_types) = &identity.allowed_ref_types
        && (ref_types.is_empty() || ref_types.iter().any(|value| value.trim().is_empty()))
    {
        bail!("Identity.AllowedRefTypes must not be empty or contain empty values");
    }
    if identity
        .required_environment
        .as_ref()
        .is_some_and(|value| value.trim().is_empty())
    {
        bail!("Identity.RequiredEnvironment must not be empty when set");
    }
    if identity
        .required_runner_environment
        .as_ref()
        .is_some_and(|value| value.trim().is_empty())
    {
        bail!("Identity.RequiredRunnerEnvironment must not be empty when set");
    }
    if let Some(shas) = &identity.allowed_workflow_shas {
        // An empty list would look like a pin while restricting nothing.
        // Omit the field to disable pinning.
        if shas.is_empty() {
            bail!(
                "Identity.AllowedWorkflowSHAs must not be empty; omit it to disable workflow pinning"
            );
        }
        if shas.iter().any(|value| !valid_commit_sha(value)) {
            bail!(
                "Identity.AllowedWorkflowSHAs must contain full 40- or 64-character hex commit SHAs"
            );
        }
    }
    Ok(())
}

fn validate_https_url(field: &str, value: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(value).with_context(|| format!("{field} must be a valid URL"))?;
    if url.scheme() != "https" || url.host_str().is_none() {
        bail!("{field} must use https:// and include a host");
    }
    Ok(url)
}

/// The public URL is where browsers are sent back to after GitHub sign-in, so
/// it must be HTTPS. Plain HTTP is accepted only for a loopback host, which is
/// what local development without a reverse proxy looks like.
fn validate_public_url(value: &str) -> Result<()> {
    let url = reqwest::Url::parse(value).context("Server.PublicURL must be a valid http(s) URL")?;
    let loopback = matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"));
    if !(url.scheme() == "https" || (url.scheme() == "http" && loopback))
        || url.host_str().is_none()
    {
        bail!("Server.PublicURL must use https:// (http:// is allowed for loopback hosts only)");
    }
    if value.ends_with('/')
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        bail!(
            "Server.PublicURL must not have a trailing slash, credentials, query string, or fragment"
        );
    }
    Ok(())
}

fn validate_numeric_id(field: &str, value: &str) -> Result<()> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        bail!("{field} must be a numeric GitHub id");
    }
    Ok(())
}

fn valid_repository(value: &str) -> bool {
    let Some((owner, name)) = value.split_once('/') else {
        return false;
    };
    !owner.is_empty() && !name.is_empty() && !name.contains('/')
}

pub fn valid_key_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_commit_sha(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn valid_group_name(value: &str) -> bool {
    let mut bytes = value.bytes();
    matches!(bytes.next(), Some(b'a'..=b'z' | b'_'))
        && value.len() <= 32
        && bytes.all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

pub fn valid_keyring_name(value: &str) -> bool {
    valid_key_id(value)
}

fn valid_identity_id(value: &str) -> bool {
    valid_key_id(value)
}

fn valid_credential_name(value: &str) -> bool {
    valid_key_id(value)
}

pub const DEFAULT_ADMIN_SOCKET_PATH: &str = "/run/microtun-signer/admin.sock";

fn default_admin_socket_path() -> PathBuf {
    PathBuf::from(DEFAULT_ADMIN_SOCKET_PATH)
}

const fn default_admin_socket_mode() -> u32 {
    0o660
}

fn default_github_api_url() -> String {
    "https://api.github.com".to_owned()
}

fn default_github_api_version() -> String {
    "2026-03-10".to_owned()
}

fn default_github_oauth_access_token_url() -> String {
    "https://github.com/login/oauth/access_token".to_owned()
}

fn default_github_oauth_authorize_url() -> String {
    "https://github.com/login/oauth/authorize".to_owned()
}

fn default_github_oauth_client_secret_credential() -> String {
    "github-oauth-client-secret".to_owned()
}

const fn default_oauth_session_ttl_seconds() -> u64 {
    15 * 60
}

const fn default_oauth_refresh_ttl_seconds() -> u64 {
    8 * 60 * 60
}

fn default_audience() -> String {
    "microtun-signer".to_owned()
}

fn default_jwks_url() -> String {
    "https://token.actions.githubusercontent.com/.well-known/jwks".to_owned()
}

const fn default_jwks_ttl_seconds() -> u64 {
    3600
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_config(extra: &str) -> String {
        format!(
            r#"[Microtun]
ApiVersion = "microtun.dev/v1alpha1"
Kind = "SignerConfig"

[Server]
Listen = "127.0.0.1:8080"
PublicURL = "https://signer.example.com"

[[Key]]
ID = "test-key"
Algorithm = "p256"
PEMPath = "/tmp/test-key.pem"

[GitHub]
OAuthClientID = "Iv1.test-client-id"

[GitHubActions]

{extra}
"#
        )
    }

    #[test]
    fn key_ids_match_protocol() {
        assert!(valid_key_id("microtun-firmware-prod-2026-01"));
        assert!(!valid_key_id(""));
        assert!(!valid_key_id("bad/key"));
        assert!(!valid_key_id(&"a".repeat(129)));
    }

    #[test]
    fn signing_key_algorithm_is_required_and_accepts_supported_values() {
        let text = base_config(
            r#"[[Identity]]
ID = "maintainer"
Type = "github-account"
GitHubUserID = "42"

[[Policy]]
Identity = "maintainer"
Actions = ["sign"]
Keys = ["test-key"]
"#,
        );
        let config: Config = toml::from_str(&text).unwrap();
        assert_eq!(config.keys[0].algorithm, KeyAlgorithm::P256);

        let secp = text.replace("Algorithm = \"p256\"", "Algorithm = \"secp256k1\"");
        let config: Config = toml::from_str(&secp).unwrap();
        assert_eq!(config.keys[0].algorithm, KeyAlgorithm::Secp256k1);

        for (name, algorithm, bits) in [
            ("rsa-pss-2048", KeyAlgorithm::RsaPss2048, 2048),
            ("rsa-pss-3072", KeyAlgorithm::RsaPss3072, 3072),
            ("rsa-pss-4096", KeyAlgorithm::RsaPss4096, 4096),
        ] {
            let rsa_pss = text.replace("Algorithm = \"p256\"", &format!("Algorithm = \"{name}\""));
            let config: Config = toml::from_str(&rsa_pss).unwrap();
            assert_eq!(config.keys[0].algorithm, algorithm);
            assert_eq!(algorithm.as_str(), name);
            assert_eq!(algorithm.rsa_bits(), Some(bits));
            assert_eq!(KeyAlgorithm::from_str(name, false).unwrap(), algorithm);
        }

        for (name, algorithm) in [
            ("fn-dsa-512-prov", KeyAlgorithm::FnDsa512Prov),
            ("fn-dsa-1024-prov", KeyAlgorithm::FnDsa1024Prov),
            ("slh-dsa-sha2-128s", KeyAlgorithm::SlhDsaSha2_128s),
        ] {
            let fn_dsa = text.replace("Algorithm = \"p256\"", &format!("Algorithm = \"{name}\""));
            let config: Config = toml::from_str(&fn_dsa).unwrap();
            assert_eq!(config.keys[0].algorithm, algorithm);
            assert_eq!(algorithm.as_str(), name);
            assert_eq!(algorithm.rsa_bits(), None);
            assert_eq!(KeyAlgorithm::from_str(name, false).unwrap(), algorithm);
        }

        // Deprecated pre-rename names still parse, but report the new name.
        for (name, algorithm) in [
            ("fn-dsa-512-exp", KeyAlgorithm::FnDsa512Prov),
            ("fn-dsa-1024-exp", KeyAlgorithm::FnDsa1024Prov),
        ] {
            let legacy = text.replace("Algorithm = \"p256\"", &format!("Algorithm = \"{name}\""));
            let config: Config = toml::from_str(&legacy).unwrap();
            assert_eq!(config.keys[0].algorithm, algorithm);
            assert_ne!(algorithm.as_str(), name);
            assert_eq!(KeyAlgorithm::from_str(name, false).unwrap(), algorithm);
        }

        for name in [
            "rsa-pss",
            "rsa-pss-1024",
            "rsa-pss-8192",
            "fn-dsa",
            "fn-dsa-512",
            "fn-dsa-1024",
            "slh-dsa",
            "slh-dsa-128s",
            "slh-dsa-sha2-128f",
            "slh-dsa-shake-128s",
            "hash-slh-dsa-sha2-128s",
        ] {
            let unsupported =
                text.replace("Algorithm = \"p256\"", &format!("Algorithm = \"{name}\""));
            assert!(toml::from_str::<Config>(&unsupported).is_err());
            assert!(KeyAlgorithm::from_str(name, false).is_err());
        }

        let secp256r1 = text.replace("Algorithm = \"p256\"", "Algorithm = \"secp256r1\"");
        let config: Config = toml::from_str(&secp256r1).unwrap();
        assert_eq!(config.keys[0].algorithm, KeyAlgorithm::P256);

        let ed25519 = text.replace("Algorithm = \"p256\"", "Algorithm = \"ed25519\"");
        assert!(toml::from_str::<Config>(&ed25519).is_err());

        let missing = text.replace("Algorithm = \"p256\"\n", "");
        assert!(toml::from_str::<Config>(&missing).is_err());
    }

    #[test]
    fn server_admin_socket_defaults_to_local_runtime_path() {
        let text = base_config(
            r#"[[Identity]]
ID = "maintainer"
Type = "github-account"
GitHubUserID = "42"

[[Policy]]
Identity = "maintainer"
Actions = ["sign"]
Keys = ["test-key"]
"#,
        );
        let mut config: Config = toml::from_str(&text).unwrap();
        config.normalize_and_validate().unwrap();
        assert_eq!(
            config.server.admin_socket_path,
            PathBuf::from("/run/microtun-signer/admin.sock")
        );
        assert_eq!(config.server.admin_socket_mode, 0o660);
    }

    #[test]
    fn unknown_server_socket_fields_are_rejected() {
        let text = base_config(
            r#"[[Identity]]
ID = "maintainer"
Type = "github-account"
GitHubUserID = "42"

[[Policy]]
Identity = "maintainer"
Actions = ["sign"]
Keys = ["test-key"]
"#,
        )
        .replace(
            "Listen = \"127.0.0.1:8080\"",
            "Listen = \"127.0.0.1:8080\"\nSocketPath = \"/run/microtun-signer/unlock.sock\"\nSocketMode = 0o660",
        );
        let error = toml::from_str::<Config>(&text).unwrap_err().to_string();
        assert!(error.contains("SocketPath") || error.contains("SocketMode"));
    }

    #[test]
    fn unknown_unlock_block_is_rejected() {
        let text = base_config(
            r#"[[Identity]]
ID = "maintainer"
Type = "github-account"
GitHubUserID = "42"

[[Policy]]
Identity = "maintainer"
Actions = ["sign"]
Keys = ["test-key"]

[Unlock]
SocketPath = "/run/microtun-signer/unlock.sock"
"#,
        );
        let error = toml::from_str::<Config>(&text).unwrap_err().to_string();
        assert!(error.contains("Unlock"));
    }

    #[test]
    fn keyrings_are_optional_and_declared_at_the_top_level() {
        let config = validate(&account_config()).unwrap();
        assert!(config.keyrings.is_empty());

        let text = format!(
            "{}\n[[Keyring]]\nID = \"firmware-prod\"\nKeys = [\"test-key\"]\n",
            account_config()
        );
        let config = validate(&text).unwrap();
        assert_eq!(config.keyrings.len(), 1);
        assert_eq!(config.keyrings[0].id, "firmware-prod");
        assert_eq!(config.keyrings[0].keys, vec!["test-key".to_owned()]);
    }

    #[test]
    fn top_level_keyrings_validate_names_and_membership() {
        let with_rings = |rings: &str| format!("{}\n{rings}", account_config());
        let invalid_cases = [
            (
                "[[Keyring]]\nID = \"\"\nKeys = [\"test-key\"]",
                "Keyring.ID",
            ),
            (
                "[[Keyring]]\nID = \"bad/name\"\nKeys = [\"test-key\"]",
                "Keyring.ID",
            ),
            ("[[Keyring]]\nID = \"fw\"\nKeys = []", "at least one key"),
            (
                "[[Keyring]]\nID = \"fw\"\nKeys = [\"missing\"]",
                "unknown Key.ID",
            ),
            (
                "[[Keyring]]\nID = \"fw\"\nKeys = [\"test-key\", \"test-key\"]",
                "more than once",
            ),
            (
                "[[Keyring]]\nID = \"fw\"\nKeys = [\"test-key\"]\n[[Keyring]]\nID = \"fw\"\nKeys = [\"test-key\"]",
                "duplicate Keyring.ID",
            ),
            (
                "[[Keyring]]\nID = \"fw\"\nKeys = [\"test-key\"]\n[[Keyring]]\nID = \"fw2\"\nKeys = [\"test-key\"]",
                "more than once",
            ),
        ];
        for (rings, expected) in invalid_cases {
            let error = validate(&with_rings(rings)).unwrap_err().to_string();
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn per_key_keyring_membership_is_rejected() {
        let text = account_config().replace(
            "PEMPath = \"/tmp/test-key.pem\"",
            "PEMPath = \"/tmp/test-key.pem\"\nKeyring = \"firmware-prod\"",
        );
        let error = toml::from_str::<Config>(&text).unwrap_err().to_string();
        assert!(error.contains("Keyring"), "{error}");
    }

    #[test]
    fn key_passphrase_credential_is_rejected() {
        let text = base_config(
            r#"[[Identity]]
ID = "maintainer"
Type = "github-account"
GitHubUserID = "42"

[[Policy]]
Identity = "maintainer"
Actions = ["sign"]
Keys = ["test-key"]
"#,
        )
        .replace(
            "PEMPath = \"/tmp/test-key.pem\"",
            "PEMPath = \"/tmp/test-key.pem\"\nPassphraseCredential = \"signing-key-passphrase\"",
        );
        let mut config: Config = toml::from_str(&text).unwrap();
        let error = config.normalize_and_validate().unwrap_err().to_string();
        assert!(error.contains("no longer supported"));
    }

    #[test]
    fn account_identity_and_key_policy_validate() {
        let text = base_config(
            r#"[[Identity]]
ID = "maintainer"
Type = "github-account"
GitHubUserID = "42"
GitHubLogin = "octocat"

[[Policy]]
Identity = "maintainer"
Actions = ["sign"]
Keys = ["test-key"]
"#,
        );
        let mut config: Config = toml::from_str(&text).unwrap();
        config.normalize_and_validate().unwrap();
    }

    #[test]
    fn get_key_is_not_a_policy_action() {
        let text = base_config(
            r#"[[Identity]]
ID = "maintainer"
Type = "github-account"
GitHubUserID = "42"

[[Policy]]
Identity = "maintainer"
Actions = ["get-key"]
Keys = ["test-key"]
"#,
        );
        assert!(toml::from_str::<Config>(&text).is_err());
    }

    #[test]
    fn actions_sign_policy_requires_identity_conditions() {
        let text = base_config(
            r#"[[Identity]]
ID = "release-actions"
Type = "github-actions"
RepositoryID = "123"

[[Policy]]
Identity = "release-actions"
Actions = ["sign"]
Keys = ["test-key"]
"#,
        );
        let mut config: Config = toml::from_str(&text).unwrap();
        let error = config.normalize_and_validate().unwrap_err().to_string();
        assert!(error.contains("requires Identity.WorkflowPath"));
    }

    #[test]
    fn actions_identity_with_conditions_validates() {
        let text = base_config(
            r#"[[Identity]]
ID = "release-actions"
Type = "github-actions"
RepositoryID = "123"
Repository = "owner/repo"

WorkflowPath = ".github/workflows/release.yml"
AllowedEventNames = ["push"]
AllowedRefTypes = ["tag"]
RequiredEnvironment = "firmware-signing"

[[Policy]]
Identity = "release-actions"
Actions = ["sign"]
Keys = ["test-key"]
"#,
        );
        let mut config: Config = toml::from_str(&text).unwrap();
        config.normalize_and_validate().unwrap();
    }

    #[test]
    fn policy_cannot_reference_unknown_key() {
        let text = base_config(
            r#"[[Identity]]
ID = "maintainer"
Type = "github-account"
GitHubUserID = "42"

[[Policy]]
Identity = "maintainer"
Actions = ["sign"]
Keys = ["missing"]
"#,
        );
        let mut config: Config = toml::from_str(&text).unwrap();
        assert!(config.normalize_and_validate().is_err());
    }

    #[test]
    fn actions_identities_may_share_repository_id() {
        let text = base_config(
            r#"[[Identity]]
ID = "release-actions"
Type = "github-actions"
RepositoryID = "123"
WorkflowPath = ".github/workflows/release.yml"
AllowedEventNames = ["push"]
AllowedRefTypes = ["tag"]
RequiredEnvironment = "firmware-signing"

[[Identity]]
ID = "hotfix-actions"
Type = "github-actions"
RepositoryID = "123"
WorkflowPath = ".github/workflows/hotfix.yml"
AllowedEventNames = ["workflow_dispatch"]
RequiredEnvironment = "firmware-signing"

[[Policy]]
Identity = "release-actions"
Actions = ["sign"]
Keys = ["test-key"]

[[Policy]]
Identity = "hotfix-actions"
Actions = ["sign"]
Keys = ["test-key"]
"#,
        );
        let mut config: Config = toml::from_str(&text).unwrap();
        config.normalize_and_validate().unwrap();
    }

    #[test]
    fn duplicate_external_identities_are_rejected() {
        let text = base_config(
            r#"[[Identity]]
ID = "one"
Type = "github-account"
GitHubUserID = "42"

[[Identity]]
ID = "two"
Type = "github-account"
GitHubUserID = "42"

[[Policy]]
Identity = "one"
Actions = ["sign"]
Keys = ["test-key"]
"#,
        );
        let mut config: Config = toml::from_str(&text).unwrap();
        assert!(config.normalize_and_validate().is_err());
    }

    fn actions_config(identity_extra: &str) -> String {
        base_config(&format!(
            r#"[[Identity]]
ID = "release-actions"
Type = "github-actions"
RepositoryID = "123"
WorkflowPath = ".github/workflows/release.yml"
AllowedEventNames = ["push"]
{identity_extra}

[[Policy]]
Identity = "release-actions"
Actions = ["sign"]
Keys = ["test-key"]
"#
        ))
    }

    fn validate(text: &str) -> Result<Config> {
        let mut config: Config = toml::from_str(text)?;
        config.normalize_and_validate()?;
        Ok(config)
    }

    #[test]
    fn actions_sign_policy_requires_protected_environment() {
        let error = validate(&actions_config("")).unwrap_err().to_string();
        assert!(error.contains("RequiredEnvironment"), "{error}");
        validate(&actions_config(
            r#"RequiredEnvironment = "firmware-signing""#,
        ))
        .unwrap();
    }

    #[test]
    fn actions_sign_policy_rejects_branch_ref_types() {
        let error = validate(&actions_config(
            "RequiredEnvironment = \"firmware-signing\"\nAllowedRefTypes = [\"tag\", \"branch\"]",
        ))
        .unwrap_err()
        .to_string();
        assert!(error.contains("AllowedRefTypes"), "{error}");
    }

    #[test]
    fn empty_workflow_sha_pin_list_is_rejected() {
        let env = "RequiredEnvironment = \"firmware-signing\"\n";
        let error = validate(&actions_config(&format!("{env}AllowedWorkflowSHAs = []")))
            .unwrap_err()
            .to_string();
        assert!(error.contains("AllowedWorkflowSHAs"), "{error}");
        assert!(
            validate(&actions_config(&format!(
                "{env}AllowedWorkflowSHAs = [\"abc\"]"
            )))
            .is_err()
        );
        validate(&actions_config(&format!(
            "{env}AllowedWorkflowSHAs = [\"{}\"]",
            "a".repeat(40)
        )))
        .unwrap();
    }

    fn account_config() -> String {
        base_config(
            r#"[[Identity]]
ID = "maintainer"
Type = "github-account"
GitHubUserID = "42"

[[Policy]]
Identity = "maintainer"
Actions = ["sign"]
Keys = ["test-key"]
"#,
        )
    }

    #[test]
    fn oauth_session_ttl_defaults_short_and_is_capped() {
        let config = validate(&account_config()).unwrap();
        assert_eq!(config.github.oauth_session_ttl_seconds, 900);

        let text = account_config().replace(
            "[GitHubActions]",
            "OAuthSessionTTLSeconds = 28800\n\n[GitHubActions]",
        );
        let error = validate(&text).unwrap_err().to_string();
        assert!(error.contains("OAuthSessionTTLSeconds"), "{error}");
    }

    #[test]
    fn oauth_refresh_ttl_defaults_to_a_working_day_and_is_bounded() {
        let config = validate(&account_config()).unwrap();
        assert_eq!(config.github.oauth_refresh_ttl_seconds, 8 * 60 * 60);

        let with_ttl = |ttl: u64| {
            account_config().replace(
                "[GitHubActions]",
                &format!("OAuthRefreshTTLSeconds = {ttl}\n\n[GitHubActions]"),
            )
        };
        // Zero turns refresh tokens off.
        assert_eq!(
            validate(&with_ttl(0))
                .unwrap()
                .github
                .oauth_refresh_ttl_seconds,
            0
        );
        validate(&with_ttl(900)).unwrap();
        validate(&with_ttl(MAX_OAUTH_REFRESH_TTL_SECONDS)).unwrap();
        for rejected in [899, MAX_OAUTH_REFRESH_TTL_SECONDS + 1] {
            let error = validate(&with_ttl(rejected)).unwrap_err().to_string();
            assert!(error.contains("OAuthRefreshTTLSeconds"), "{error}");
        }
    }

    #[test]
    fn public_url_must_be_https_unless_loopback() {
        let with_url = |url: &str| account_config().replace("https://signer.example.com", url);
        validate(&with_url("https://signer.example.com/prefix")).unwrap();
        validate(&with_url("http://127.0.0.1:8080")).unwrap();
        validate(&with_url("http://localhost:8080")).unwrap();
        for rejected in [
            "http://signer.example.com",
            "https://signer.example.com/",
            "https://user@signer.example.com",
            "https://signer.example.com?x=1",
            "ftp://signer.example.com",
            "not a url",
        ] {
            let error = validate(&with_url(rejected)).unwrap_err().to_string();
            assert!(error.contains("PublicURL"), "{rejected}: {error}");
        }

        let error =
            validate(&account_config().replace("PublicURL = \"https://signer.example.com\"\n", ""))
                .unwrap_err()
                .to_string();
        assert!(error.contains("PublicURL"), "{error}");
    }

    #[test]
    fn client_ip_header_is_optional_and_validated() {
        let with_header = |header: &str| {
            account_config().replace(
                "Listen = \"127.0.0.1:8080\"",
                &format!("Listen = \"127.0.0.1:8080\"\nClientIPHeader = \"{header}\""),
            )
        };
        let config = validate(&account_config()).unwrap();
        assert!(config.server.client_ip_header_name().is_none());
        let config = validate(&with_header("X-Forwarded-For")).unwrap();
        assert_eq!(
            config.server.client_ip_header_name().unwrap().as_str(),
            "x-forwarded-for"
        );
        for rejected in ["", "bad header", "x:y"] {
            let error = validate(&with_header(rejected)).unwrap_err().to_string();
            assert!(error.contains("ClientIPHeader"), "{rejected}: {error}");
        }
    }

    #[test]
    fn non_loopback_listen_requires_opt_in() {
        let text = account_config().replace("127.0.0.1:8080", "0.0.0.0:8080");
        let error = validate(&text).unwrap_err().to_string();
        assert!(error.contains("AllowNonLoopbackListen"), "{error}");

        let text = text.replace(
            "Listen = \"0.0.0.0:8080\"",
            "Listen = \"0.0.0.0:8080\"\nAllowNonLoopbackListen = true",
        );
        validate(&text).unwrap();
        validate(&account_config().replace("127.0.0.1:8080", "[::1]:8080")).unwrap();
    }

    #[test]
    fn admin_socket_group_is_validated() {
        let with_group = |group: &str| {
            account_config().replace(
                "Listen = \"127.0.0.1:8080\"",
                &format!("Listen = \"127.0.0.1:8080\"\nAdminSocketGroup = \"{group}\""),
            )
        };
        let config = validate(&with_group("microtun-signer-operators")).unwrap();
        assert_eq!(
            config.server.admin_socket_group.as_deref(),
            Some("microtun-signer-operators")
        );
        assert!(validate(&with_group("../etc")).is_err());
        assert!(validate(&with_group("")).is_err());
    }
}
