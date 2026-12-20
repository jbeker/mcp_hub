//! The hub as an OAuth 2.1 *client* of a remote (http) MCP server.
//!
//! The rest of `oauth/` is the hub's own authorization server, which MCP
//! clients log in to. This module is the other direction: a backend that
//! protects itself with OAuth, where the hub must obtain and refresh a token on
//! the user's behalf before it can proxy anything.
//!
//! rmcp's `transport::auth` does the protocol work — RFC 9728 / RFC 8414
//! discovery, PKCE, RFC 9207 `iss` validation, RFC 8707 `resource`, refresh.
//! What lives here is what a server-side, multi-user client has to add:
//!
//! * **storage** — one sealed record per instance ([`Record`]), behind rmcp's
//!   `CredentialStore` so a refreshed token is persisted as it is issued,
//! * **client identity** — in the order the 2026-07-28 MCP revision recommends:
//!   a pre-registered client the user typed in, else the hub's Client ID
//!   Metadata Document ([`client_metadata`]), else Dynamic Client Registration,
//! * **the browser round trip** — [`begin`] parks the half-finished flow in
//!   memory under its `state`, and [`complete`] picks it up at the callback.
//!
//! One fixed redirect URI serves every instance, so the metadata document is
//! static and the `state` parameter alone says which flow a callback belongs to.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use axum::extract::State;
use axum::Json;
use rmcp::transport::auth::{
    AuthError, AuthorizationManager, AuthorizationMetadata, CredentialRefreshGuard,
    CredentialStore, OAuthClientConfig, StoredCredentials,
};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;

use crate::crypto::{Sealed, SecretBox};
use crate::instances::{self, Instance, ServerDef};
use crate::util::now_unix;
use crate::AppState;

/// `ServerDef::auth` value selecting OAuth.
pub const AUTH_OAUTH: &str = "oauth";

/// Path of the hub's Client ID Metadata Document.
pub const CLIENT_METADATA_PATH: &str = "/oauth/client-metadata.json";
/// Path the authorization server redirects the browser back to.
pub const CALLBACK_PATH: &str = "/oauth/client/callback";

/// Name the hub registers under and shows on a consent screen.
const CLIENT_NAME: &str = "MCP Hub";
/// How long a started flow waits for its callback.
const FLOW_TTL_SECS: i64 = 600;
/// Bound on flows awaiting a callback, so abandoned ones cannot grow memory.
const FLOW_CAP: usize = 256;
/// Cap on metadata discovery, which makes several requests to hosts the remote
/// server names.
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(10);

/// Shown wherever a backend cannot connect for want of a grant.
pub const NEEDS_AUTHORIZATION: &str =
    "authorization required — open the server's page and click Authorize";

pub const METHOD_PREREGISTERED: &str = "preregistered";
pub const METHOD_CIMD: &str = "cimd";
pub const METHOD_DCR: &str = "dcr";

/// The OAuth client the hub authorizes as, for one instance.
#[derive(Clone, Serialize, Deserialize)]
pub struct ClientRecord {
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    /// How the client ID was obtained: one of the `METHOD_*` constants.
    pub method: String,
    /// The redirect URI the client was registered with. A hub whose base URL
    /// has since changed must register again.
    #[serde(default)]
    pub redirect_uri: String,
}

/// Everything stored for one instance, sealed as a single JSON value.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Record {
    #[serde(default)]
    pub client: Option<ClientRecord>,
    /// rmcp's own token record; absent until the user has authorized.
    #[serde(default)]
    pub credentials: Option<StoredCredentials>,
    /// The backend URL the grant was issued for. A grant never follows an
    /// instance to a different URL.
    #[serde(default)]
    pub resource_url: String,
}

/// What the UI and the management tools may say about a stored grant. No
/// secret material.
#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub authorized: bool,
    pub method: Option<String>,
    pub client_id: Option<String>,
    pub issuer: Option<String>,
    pub scopes: Vec<String>,
    /// When the current access token expires (unix seconds), if the server said.
    pub expires_at: Option<i64>,
    pub refreshable: bool,
}

/// In-memory state shared through [`AppState`].
#[derive(Default)]
pub struct UpstreamOAuth {
    /// Flows waiting for their callback, keyed by `state`. In memory for the
    /// same reason as the hub's own authorization codes: they are ten-minute
    /// handshake state, and a restart just voids a login in progress.
    flows: Mutex<HashMap<String, PendingFlow>>,
    /// One lock per instance, serializing refreshes: a pooled backend and a
    /// Test-connection probe would otherwise both spend a rotating refresh
    /// token, and the loser's grant would be revoked.
    locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

struct PendingFlow {
    user_id: String,
    instance_id: String,
    /// Holds the PKCE verifier and expected issuer for this flow.
    manager: AuthorizationManager,
    client: ClientRecord,
    resource_url: String,
    expires_at: i64,
}

impl UpstreamOAuth {
    fn lock_for(&self, instance_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.locks
            .lock()
            .unwrap()
            .entry(instance_id.to_string())
            .or_default()
            .clone()
    }

    /// Flows currently awaiting a callback (for tests and stats).
    pub fn pending(&self) -> usize {
        self.flows.lock().unwrap().len()
    }
}

// ---------------------------------------------------------------------------
// Storage
// ---------------------------------------------------------------------------

/// Load an instance's record. A row this binary cannot decrypt or parse reads
/// as absent, which the caller reports as "authorization required".
pub async fn load_record(
    db: &SqlitePool,
    secrets: &SecretBox,
    instance_id: &str,
) -> Result<Option<Record>> {
    let row: Option<(Vec<u8>, Vec<u8>)> =
        sqlx::query_as("SELECT nonce, ciphertext FROM instance_oauth WHERE instance_id = ?")
            .bind(instance_id)
            .fetch_optional(db)
            .await?;
    let Some((nonce, ciphertext)) = row else {
        return Ok(None);
    };
    let Ok(plain) = secrets.open(&Sealed { nonce, ciphertext }) else {
        tracing::warn!(instance = %instance_id, "stored OAuth grant could not be decrypted");
        return Ok(None);
    };
    Ok(serde_json::from_slice(&plain).ok())
}

pub async fn save_record(
    db: &SqlitePool,
    secrets: &SecretBox,
    instance_id: &str,
    record: &Record,
) -> Result<()> {
    let sealed = secrets.seal(&serde_json::to_vec(record)?)?;
    sqlx::query(
        "INSERT INTO instance_oauth (instance_id, nonce, ciphertext, updated_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(instance_id) DO UPDATE SET nonce = excluded.nonce,
             ciphertext = excluded.ciphertext, updated_at = excluded.updated_at",
    )
    .bind(instance_id)
    .bind(&sealed.nonce)
    .bind(&sealed.ciphertext)
    .bind(now_unix())
    .execute(db)
    .await
    .context("storing OAuth grant")?;
    Ok(())
}

/// Forget an instance's client and tokens.
pub async fn delete_record(db: &SqlitePool, instance_id: &str) -> Result<()> {
    sqlx::query("DELETE FROM instance_oauth WHERE instance_id = ?")
        .bind(instance_id)
        .execute(db)
        .await
        .context("clearing OAuth grant")?;
    Ok(())
}

/// Record a client ID (and optional secret) the user obtained from the
/// authorization server out of band. Replaces any stored client and drops its
/// tokens, which belonged to the previous client. A blank ID removes a
/// pre-registered client, returning the instance to CIMD / DCR.
pub async fn set_preregistered(
    state: &AppState,
    instance_id: &str,
    client_id: &str,
    client_secret: Option<&str>,
) -> Result<()> {
    let client_id = client_id.trim();
    let client_secret = client_secret.map(str::trim).filter(|s| !s.is_empty());
    let existing = load_record(&state.db, &state.secrets, instance_id).await?;
    if client_id.is_empty() {
        if client_secret.is_some() {
            bail!("a client secret needs a client ID");
        }
        if existing
            .as_ref()
            .and_then(|r| r.client.as_ref())
            .is_some_and(|c| c.method == METHOD_PREREGISTERED)
        {
            delete_record(&state.db, instance_id).await?;
        }
        return Ok(());
    }
    // Re-saving the form with the same ID and no secret keeps what is stored:
    // the secret is never rendered back, so a blank field means "unchanged".
    if let Some(c) = existing.as_ref().and_then(|r| r.client.as_ref()) {
        if c.method == METHOD_PREREGISTERED && c.client_id == client_id && client_secret.is_none() {
            return Ok(());
        }
    }
    let record = Record {
        client: Some(ClientRecord {
            client_id: client_id.to_string(),
            client_secret: client_secret.map(str::to_string),
            method: METHOD_PREREGISTERED.to_string(),
            redirect_uri: callback_url(state),
        }),
        credentials: None,
        resource_url: String::new(),
    };
    save_record(&state.db, &state.secrets, instance_id, &record).await
}

/// Describe an instance's stored grant without exposing any of it.
pub async fn summary(state: &AppState, instance_id: &str) -> Summary {
    let record = load_record(&state.db, &state.secrets, instance_id)
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    // The token response is an `oauth2` type the hub does not otherwise name;
    // its serialized form is the stable way to read two fields out of it.
    let token = record
        .credentials
        .as_ref()
        .and_then(|c| c.token_response.as_ref())
        .and_then(|t| serde_json::to_value(t).ok());
    let expires_at = match (
        token
            .as_ref()
            .and_then(|t| t.get("expires_in"))
            .and_then(|v| v.as_i64()),
        record
            .credentials
            .as_ref()
            .and_then(|c| c.token_received_at),
    ) {
        (Some(expires_in), Some(received)) => Some(received as i64 + expires_in),
        _ => None,
    };
    Summary {
        authorized: token.is_some(),
        method: record.client.as_ref().map(|c| c.method.clone()),
        client_id: record.client.as_ref().map(|c| c.client_id.clone()),
        issuer: record.credentials.as_ref().and_then(|c| c.issuer.clone()),
        scopes: record
            .credentials
            .as_ref()
            .map(|c| c.granted_scopes.clone())
            .unwrap_or_default(),
        expires_at,
        refreshable: token
            .as_ref()
            .and_then(|t| t.get("refresh_token"))
            .is_some_and(|v| v.as_str().is_some_and(|s| !s.is_empty())),
    }
}

/// rmcp's view of one instance's tokens: reads and writes the `credentials`
/// half of the sealed [`Record`], leaving the client half alone.
struct DbCredentialStore {
    db: SqlitePool,
    secrets: SecretBox,
    instance_id: String,
    refresh_lock: Arc<tokio::sync::Mutex<()>>,
}

impl DbCredentialStore {
    fn for_instance(state: &AppState, instance_id: &str) -> Self {
        Self {
            db: state.db.clone(),
            secrets: state.secrets.clone(),
            instance_id: instance_id.to_string(),
            refresh_lock: state.upstream_oauth.lock_for(instance_id),
        }
    }

    async fn update(&self, credentials: Option<StoredCredentials>) -> Result<()> {
        let mut record = load_record(&self.db, &self.secrets, &self.instance_id)
            .await?
            .unwrap_or_default();
        record.credentials = credentials;
        save_record(&self.db, &self.secrets, &self.instance_id, &record).await
    }
}

fn store_error(e: anyhow::Error) -> AuthError {
    AuthError::CredentialStoreError(format!("{e:#}"))
}

#[async_trait::async_trait]
impl CredentialStore for DbCredentialStore {
    async fn load(&self) -> Result<Option<StoredCredentials>, AuthError> {
        Ok(load_record(&self.db, &self.secrets, &self.instance_id)
            .await
            .map_err(store_error)?
            .and_then(|r| r.credentials))
    }

    async fn save(&self, credentials: StoredCredentials) -> Result<(), AuthError> {
        self.update(Some(credentials)).await.map_err(store_error)
    }

    async fn clear(&self) -> Result<(), AuthError> {
        self.update(None).await.map_err(store_error)
    }

    async fn acquire_refresh_guard(&self) -> Result<Option<CredentialRefreshGuard>, AuthError> {
        let guard = self.refresh_lock.clone().lock_owned().await;
        Ok(Some(CredentialRefreshGuard::new(guard)))
    }
}

// ---------------------------------------------------------------------------
// Managers and discovery
// ---------------------------------------------------------------------------

/// Where the authorization server sends the browser back to.
pub fn callback_url(state: &AppState) -> String {
    format!("{}{CALLBACK_PATH}", state.config.base_url)
}

/// The hub's client ID under CIMD: the URL of its metadata document.
pub fn client_metadata_url(state: &AppState) -> String {
    format!("{}{CLIENT_METADATA_PATH}", state.config.base_url)
}

/// OIDC registration `application_type` (SEP-837). A hub served over https is a
/// web client; one on plain-http loopback (development) has the redirect URI
/// shape of a native one, and a server enforcing the distinction would refuse
/// it as `web`.
fn application_type(state: &AppState) -> &'static str {
    if state.config.base_url.starts_with("https://") {
        "web"
    } else {
        "native"
    }
}

/// A manager for `url` with nothing configured yet. The hub's SSRF switch
/// carries over to the hosts discovery is allowed to reach: with it on, rmcp's
/// default filter applies (a private address only when the backend URL itself
/// names one); with it off, an authorization server on a private address is as
/// acceptable as a backend on one.
async fn bare_manager(state: &AppState, url: &str) -> Result<AuthorizationManager> {
    let manager = if state.config.block_private_backend_ips {
        AuthorizationManager::new(url).await
    } else {
        AuthorizationManager::new_allowing_private_addresses(url).await
    };
    manager.map_err(|e| anyhow!("{e}"))
}

async fn discover(
    manager: &AuthorizationManager,
) -> Result<rmcp::transport::auth::AuthorizationMetadataResolution> {
    match tokio::time::timeout(DISCOVERY_TIMEOUT, manager.resolve_metadata()).await {
        Ok(r) => r.map_err(|e| anyhow!("OAuth discovery failed: {e}")),
        Err(_) => bail!("OAuth discovery timed out"),
    }
}

fn supports_cimd(metadata: &AuthorizationMetadata) -> bool {
    metadata
        .additional_fields
        .get("client_id_metadata_document_supported")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

fn client_config(client: &ClientRecord, scopes: &[String]) -> OAuthClientConfig {
    let mut config = OAuthClientConfig::new(client.client_id.clone(), client.redirect_uri.clone())
        .with_scopes(scopes.to_vec());
    config.client_secret = client.client_secret.clone();
    // Leave the manager's application type alone: it only matters to a
    // registration request, which an existing client never makes.
    config.application_type = None;
    config
}

/// Build the manager a backend connection authenticates with: the instance's
/// stored client and tokens, ready to hand out (and refresh) an access token.
/// Fails with [`NEEDS_AUTHORIZATION`] when there is no usable grant.
pub async fn manager_for(
    state: &AppState,
    inst: &Instance,
    def: &ServerDef,
) -> Result<AuthorizationManager> {
    let url = def.url.as_deref().unwrap_or("").trim();
    let record = load_record(&state.db, &state.secrets, &inst.id)
        .await?
        .unwrap_or_default();
    let (Some(client), Some(credentials)) = (&record.client, &record.credentials) else {
        bail!(NEEDS_AUTHORIZATION);
    };
    if credentials.token_response.is_none() || record.resource_url != url {
        bail!(NEEDS_AUTHORIZATION);
    }
    let mut manager = bare_manager(state, url).await?;
    manager.set_credential_store(DbCredentialStore::for_instance(state, &inst.id));
    let resolution = discover(&manager).await?;
    // Tokens are only good at the server that issued them. If the resource now
    // names a different authorization server, the grant is void.
    if let (Some(stored), Some(current)) = (&credentials.issuer, &resolution.metadata.issuer) {
        if stored != current {
            bail!("the server's authorization server changed — {NEEDS_AUTHORIZATION}");
        }
    }
    manager.set_metadata(resolution.metadata);
    manager
        .configure_client(client_config(client, &credentials.granted_scopes))
        .map_err(|e| anyhow!("{e}"))?;
    Ok(manager)
}

/// What probing a URL revealed about how it wants to be authenticated to.
#[derive(Debug, Clone, Serialize)]
pub struct Detection {
    /// The server publishes OAuth metadata.
    pub oauth: bool,
    pub issuer: Option<String>,
    /// The authorization server accepts a Client ID Metadata Document.
    pub cimd: bool,
    /// The authorization server offers Dynamic Client Registration.
    pub dcr: bool,
    pub scopes: Vec<String>,
    /// An unauthenticated request was accepted.
    pub open: bool,
    /// `"oauth"`, `"manual"` or `"none"`.
    pub recommended: &'static str,
    /// One sentence for the form.
    pub summary: String,
}

/// Work out how `url` expects clients to authenticate: OAuth (and by which
/// registration mechanisms), nothing at all, or a credential the hub cannot
/// discover and the user must supply.
pub async fn detect(state: &AppState, url: &str) -> Result<Detection> {
    let url = url.trim();
    instances::check_backend_host(url, state.config.block_private_backend_ips)?;
    let manager = bare_manager(state, url).await?;
    if let Ok(resolution) = discover(&manager).await {
        if resolution.source.is_discovered() {
            let m = resolution.metadata;
            let (cimd, dcr) = (supports_cimd(&m), m.registration_endpoint.is_some());
            let how = match (cimd, dcr) {
                (true, true) => "client metadata document and dynamic registration supported",
                (true, false) => "client metadata document supported",
                (false, true) => "dynamic registration supported",
                (false, false) => {
                    "no automatic registration, so a pre-registered client ID is needed"
                }
            };
            let who = m
                .issuer
                .as_deref()
                .and_then(|i| url::Url::parse(i).ok())
                .and_then(|u| u.host_str().map(str::to_string))
                .map(|h| format!(" via {h}"))
                .unwrap_or_default();
            return Ok(Detection {
                oauth: true,
                summary: format!("OAuth{who}: {how}."),
                issuer: m.issuer,
                cimd,
                dcr,
                scopes: m.scopes_supported.unwrap_or_default(),
                open: false,
                recommended: "oauth",
            });
        }
    }
    let open = accepts_anonymous(url).await;
    Ok(Detection {
        oauth: false,
        issuer: None,
        cimd: false,
        dcr: false,
        scopes: Vec::new(),
        open,
        recommended: if open { "none" } else { "manual" },
        summary: if open {
            "No authentication required.".into()
        } else {
            "No OAuth metadata found. Supply an API key or header manually.".into()
        },
    })
}

/// Whether the endpoint answers an `initialize` sent with no credentials. Only
/// a success counts: an error says nothing reliable about why.
async fn accepts_anonymous(url: &str) -> bool {
    let Ok(client) = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(8))
        .build()
    else {
        return false;
    };
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "mcp-hub", "version": env!("CARGO_PKG_VERSION")},
        },
    });
    match client
        .post(url)
        .header("accept", "application/json, text/event-stream")
        .json(&body)
        .send()
        .await
    {
        Ok(resp) => resp.status().is_success(),
        Err(_) => false,
    }
}

// ---------------------------------------------------------------------------
// The authorization flow
// ---------------------------------------------------------------------------

/// Choices the user can make when starting a flow.
#[derive(Debug, Clone, Copy, Default)]
pub struct BeginOptions {
    /// Skip the Client ID Metadata Document even when the server supports it.
    /// For a hub the remote authorization server cannot fetch from.
    pub dcr_only: bool,
}

/// Start an authorization for `inst` and return the URL to send the browser
/// to. Chooses the client identity, registering one if it has to, and parks the
/// flow until [`complete`] is called with the matching `state`.
pub async fn begin(
    state: &AppState,
    user_id: &str,
    inst: &Instance,
    def: &ServerDef,
    options: BeginOptions,
) -> Result<String> {
    let url = def
        .url
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .ok_or_else(|| anyhow!("no remote URL set"))?;
    instances::check_backend_host(url, state.config.block_private_backend_ips)?;
    let stored = load_record(&state.db, &state.secrets, &inst.id)
        .await?
        .and_then(|r| r.client);

    let mut manager = bare_manager(state, url).await?;
    manager.set_credential_store(DbCredentialStore::for_instance(state, &inst.id));
    let resolution = discover(&manager).await?;
    if !resolution.source.is_discovered() {
        bail!("this server does not advertise OAuth; use manual authentication instead");
    }
    let metadata = resolution.metadata;
    manager.set_metadata(metadata.clone());

    let redirect_uri = callback_url(state);
    let scopes = manager.select_initial_scopes(&[]).await;
    let scope_refs: Vec<&str> = scopes.iter().map(String::as_str).collect();
    let cimd_url = client_metadata_url(state);

    // 1. A client the user registered themselves always wins. 2. A client the
    // hub registered earlier for this same redirect URI is reused rather than
    // registering afresh on every re-authorization.
    let reusable = stored.filter(|c| {
        c.method == METHOD_PREREGISTERED
            || (c.method == METHOD_DCR && c.redirect_uri == redirect_uri)
    });
    let client = if let Some(mut client) = reusable {
        client.redirect_uri = redirect_uri.clone();
        manager
            .configure_client(client_config(&client, &scopes))
            .map_err(|e| anyhow!("{e}"))?;
        client
    // 3. The hub's metadata document, when the server takes one and the hub has
    // an https URL to serve it from.
    } else if !options.dcr_only
        && supports_cimd(&metadata)
        && crate::oauth::cimd::is_metadata_url(&cimd_url)
    {
        let client = ClientRecord {
            client_id: cimd_url,
            client_secret: None,
            method: METHOD_CIMD.to_string(),
            redirect_uri: redirect_uri.clone(),
        };
        manager
            .configure_client(client_config(&client, &scopes))
            .map_err(|e| anyhow!("{e}"))?;
        client
    // 4. Dynamic Client Registration.
    } else if metadata.registration_endpoint.is_some() {
        // rmcp registers with the manager's application type, which is only
        // settable through a client config; a placeholder client sets it and
        // is replaced by the registered one a line later.
        let mut placeholder = OAuthClientConfig::new("pending", redirect_uri.clone());
        placeholder.application_type = Some(application_type(state).to_string());
        manager
            .configure_client(placeholder)
            .map_err(|e| anyhow!("{e}"))?;
        let registered = manager
            .register_client(CLIENT_NAME, &redirect_uri, &scope_refs)
            .await
            .map_err(|e| anyhow!("{e}"))?;
        ClientRecord {
            client_id: registered.client_id,
            client_secret: registered.client_secret,
            method: METHOD_DCR.to_string(),
            redirect_uri: redirect_uri.clone(),
        }
    } else {
        bail!(
            "the authorization server offers neither a client metadata document nor dynamic \
             registration; register the hub with it yourself (redirect URI {redirect_uri}) and \
             enter the client ID"
        );
    };

    let authorize_url = manager
        .get_authorization_url(&scope_refs)
        .await
        .map_err(|e| anyhow!("{e}"))?;
    let flow_state = url::Url::parse(&authorize_url)
        .ok()
        .and_then(|u| {
            u.query_pairs()
                .find(|(k, _)| k == "state")
                .map(|(_, v)| v.into_owned())
        })
        .ok_or_else(|| anyhow!("authorization URL carries no state"))?;

    let now = now_unix();
    let mut flows = state.upstream_oauth.flows.lock().unwrap();
    flows.retain(|_, f| f.expires_at > now);
    // A second attempt for the same instance supersedes the first.
    flows.retain(|_, f| f.instance_id != inst.id);
    if flows.len() >= FLOW_CAP {
        bail!("too many authorizations in progress");
    }
    flows.insert(
        flow_state,
        PendingFlow {
            user_id: user_id.to_string(),
            instance_id: inst.id.clone(),
            manager,
            client,
            resource_url: url.to_string(),
            expires_at: now + FLOW_TTL_SECS,
        },
    );
    Ok(authorize_url)
}

/// Query parameters of the authorization response.
#[derive(Debug, Default, Deserialize)]
pub struct CallbackQuery {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub iss: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub error_description: Option<String>,
}

/// Why a callback did not produce a grant, and which instance it was for when
/// the flow could be identified (so the user lands back on its page).
pub struct CallbackError {
    pub instance_id: Option<String>,
    pub message: String,
}

/// Finish the flow a callback belongs to: exchange the code and store the
/// grant. Returns the instance it was for.
///
/// The flow is consumed whatever happens next, so a `state` works once. It
/// must have been started by `user_id`: a callback is a plain GET an attacker
/// can make a victim's browser follow, and without this check their own
/// authorization code could be planted on the victim's server.
pub async fn complete(
    state: &AppState,
    user_id: &str,
    query: CallbackQuery,
) -> Result<String, CallbackError> {
    let fail = |instance_id: Option<&str>, message: String| CallbackError {
        instance_id: instance_id.map(str::to_string),
        message,
    };
    let flow = query
        .state
        .as_deref()
        .and_then(|s| state.upstream_oauth.flows.lock().unwrap().remove(s))
        .filter(|f| f.expires_at > now_unix())
        .ok_or_else(|| {
            fail(
                None,
                "this authorization is unknown or has expired; start it again".into(),
            )
        })?;
    if flow.user_id != user_id {
        return Err(fail(
            None,
            "this authorization was started by a different account".into(),
        ));
    }
    let id = flow.instance_id.as_str();
    if let Some(error) = &query.error {
        let detail = query.error_description.as_deref().unwrap_or("");
        return Err(fail(
            Some(id),
            format!("the authorization server refused: {error} {detail}")
                .trim()
                .to_string(),
        ));
    }
    let (Some(code), Some(flow_state)) = (&query.code, &query.state) else {
        return Err(fail(
            Some(id),
            "the authorization response carried no code".into(),
        ));
    };
    // The instance may have been removed, or pointed elsewhere, while the user
    // was at the consent screen.
    let still_current = instances::get_owned(&state.db, id, user_id)
        .await
        .ok()
        .flatten()
        .and_then(|i| i.custom_def)
        .is_some_and(|d| d.url.as_deref().map(str::trim) == Some(flow.resource_url.as_str()));
    if !still_current {
        return Err(fail(
            Some(id),
            "the server changed while authorizing; start again".into(),
        ));
    }

    // Held across the exchange and the record update, so a refresh on a live
    // connection cannot interleave with replacing the client it refreshes as.
    let lock = state.upstream_oauth.lock_for(id);
    let _guard = lock.lock().await;
    flow.manager
        .exchange_code_for_token_with_issuer(code, flow_state, query.iss.as_deref())
        .await
        .map_err(|e| fail(Some(id), format!("{e}")))?;
    // The exchange stored the tokens through the credential store; add the
    // client they belong to and the URL they are for.
    let saved = async {
        let mut record = load_record(&state.db, &state.secrets, id)
            .await?
            .unwrap_or_default();
        record.client = Some(flow.client.clone());
        record.resource_url = flow.resource_url.clone();
        save_record(&state.db, &state.secrets, id, &record).await
    }
    .await;
    saved.map_err(|e| fail(Some(id), format!("{e:#}")))?;
    drop(_guard);

    state.restart_backend(id, user_id);
    Ok(flow.instance_id.clone())
}

/// Drop an instance's tokens and any client the hub obtained for it. A
/// pre-registered client stays: the user typed it in, and disconnecting should
/// not make them find it again.
pub async fn disconnect(state: &AppState, instance_id: &str) -> Result<()> {
    let lock = state.upstream_oauth.lock_for(instance_id);
    let _guard = lock.lock().await;
    state
        .upstream_oauth
        .flows
        .lock()
        .unwrap()
        .retain(|_, f| f.instance_id != instance_id);
    let kept = load_record(&state.db, &state.secrets, instance_id)
        .await?
        .and_then(|r| r.client)
        .filter(|c| c.method == METHOD_PREREGISTERED);
    match kept {
        Some(client) => {
            let record = Record {
                client: Some(client),
                credentials: None,
                resource_url: String::new(),
            };
            save_record(&state.db, &state.secrets, instance_id, &record).await
        }
        None => delete_record(&state.db, instance_id).await,
    }
}

/// `GET /oauth/client-metadata.json` — the hub's Client ID Metadata Document.
///
/// An authorization server that supports CIMD fetches this when the hub
/// presents the document's URL as its `client_id`. Public by design: it
/// describes the hub, not any user.
pub async fn client_metadata(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "client_id": client_metadata_url(&state),
        "client_name": CLIENT_NAME,
        "client_uri": state.config.base_url,
        "redirect_uris": [callback_url(&state)],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "application_type": application_type(&state),
    }))
}
