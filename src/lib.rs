//! MCP Hub library: shared modules and the HTTP router.
//
// Copyright (C) 2026 Jeremy Beker
//
// This program is free software: you can redistribute it and/or modify it under
// the terms of the GNU Affero General Public License as published by the Free
// Software Foundation, either version 3 of the License, or (at your option) any
// later version.
//
// This program is distributed in the hope that it will be useful, but WITHOUT
// ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
// FOR A PARTICULAR PURPOSE. See the GNU Affero General Public License for more
// details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

pub mod access;
pub mod audit;
pub mod auth;
pub mod config;
pub mod crypto;
pub mod db;
pub mod gitcreds;
pub mod gitsrc;
pub mod groups;
pub mod instances;
pub mod invites;
pub mod metrics;
pub mod oauth;
pub mod proxy;
pub mod sandbox;
pub mod stats;
pub mod status;
pub mod tokens;
pub mod upstream_oauth;
pub mod users;
pub mod util;
pub mod web;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::FromRef;
use axum::routing::{get, post};
use axum::Router;
use axum_extra::extract::cookie::Key;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::{Peer, RoleServer};
use tokio::sync::Semaphore;
use tower_http::services::ServeDir;
use webauthn_rs::Webauthn;

use crate::auth::webauthn::{self as wa, AuthStore, RegStore};
use crate::config::Config;
use crate::crypto::SecretBox;
use crate::oauth::keys::Signer;
use crate::oauth::{authorize, metadata, register, token};

/// Shared application state handed to every request handler.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub db: sqlx::SqlitePool,
    pub secrets: SecretBox,
    pub webauthn: Arc<Webauthn>,
    pub signer: Arc<Signer>,
    pub reg_states: RegStore,
    pub auth_states: AuthStore,
    /// OAuth authorization codes awaiting exchange. In-memory: codes are
    /// 10-minute single-use handshake state; a restart just voids in-flight
    /// logins.
    pub auth_codes: crate::oauth::store::AuthCodeStore,
    pub cookie_key: Key,
    /// Caps the total number of concurrently running backend connections.
    pub backend_slots: Arc<Semaphore>,
    /// The per-user pool of live backend connections, shared across each
    /// user's MCP sessions and retired by the idle reaper
    /// (`HUB_BACKEND_IDLE_SECS`).
    pub backend_pool: Arc<crate::proxy::pool::BackendPool>,
    /// Routes backend `notifications/progress` back to the client whose call
    /// started them (see [`crate::proxy::progress`]).
    pub progress: crate::proxy::progress::Progress,
    /// Tool calls the hub turned into tasks (SEP-2663) because they outran the
    /// promotion deadline, keyed by task id. In-memory, like sessions: a hub
    /// restart loses in-flight tasks, whose work is gone with it anyway.
    pub tasks: Arc<rmcp::task_manager::TaskManager>,
    /// Who each live task belongs to, and which backend it is running against.
    /// The task manager has no notion of users or access control, so the hub
    /// keeps the mapping: a task id is a bearer handle otherwise.
    pub task_owners: Arc<Mutex<HashMap<String, TaskOwner>>>,
    /// Seals the `requestState` the hub hands a client when a backend asks for
    /// input mid-call (MRTR, SEP-2322), so the retry can be matched back to the
    /// backend round it belongs to without the hub keeping that state itself.
    /// Keyed from the master key, so a restart invalidates in-flight rounds —
    /// which a restart does anyway, since the backend's own state is gone too.
    pub request_state: Arc<rmcp::model::RequestStateCodec>,
    /// Serializes git-source builds (they are slow and disk-bound).
    pub build_lock: Arc<tokio::sync::Mutex<()>>,
    /// The `/mcp` endpoint's session store. Shared with the proxy router so the
    /// admin stats page can read the live active-session count.
    pub session_manager: Arc<LocalSessionManager>,
    /// Per-instance "reload epoch". The web Restart button bumps an instance's
    /// counter; each live proxy session compares it against the epoch it last
    /// acted on and respawns that backend when it advances. In-memory only —
    /// a hub restart re-binds every session from scratch anyway.
    pub reload_epochs: Arc<Mutex<HashMap<String, u64>>>,
    /// Live MCP client peers, keyed by an opaque per-session id. Lets the hub
    /// push `notifications/tools/list_changed` to a connected (even idle) client
    /// when its backend set changes (e.g. the web Restart button), so it
    /// re-fetches without a manual refresh. In-memory; entries are removed when
    /// the session's `HubProxy` is dropped.
    ///
    /// Sessions exist only up to protocol revision 2025-11-25; a client on
    /// 2026-07-28 opts into the same notifications through
    /// [`subscribers`](Self::subscribers) instead.
    pub client_peers: Arc<Mutex<HashMap<uuid::Uuid, ClientPeer>>>,
    /// Open `subscriptions/listen` streams, keyed by an opaque per-subscription
    /// id. The 2026-07-28 replacement for the session-scoped push above: a
    /// client holds one long-lived request open and the hub writes change
    /// notifications into its sink.
    pub subscribers: Arc<Mutex<HashMap<uuid::Uuid, Subscriber>>>,
    /// Each instance's last connection outcome. In-memory: keep-warm rebuilds
    /// it within a minute of a restart, and reads join it against the DB
    /// instance list (missing entry = "unknown").
    pub runtime_status: Arc<crate::status::StatusRegistry>,
    /// In-memory usage counters served by `/metrics`; reset on restart.
    pub metrics: Arc<crate::metrics::Metrics>,
    /// The API key gating `/metrics`, sealed at rest in the `settings` table
    /// and swapped in place when an admin regenerates it.
    pub metrics_key: Arc<std::sync::RwLock<String>>,
    /// OAuth flows the hub has started as a *client* of a remote MCP server and
    /// that await their callback, plus the per-instance locks that serialize
    /// token refreshes (see [`upstream_oauth`]).
    pub upstream_oauth: Arc<upstream_oauth::UpstreamOAuth>,
}

/// A registered client session's notification channel.
pub struct ClientPeer {
    pub user_id: String,
    pub peer: Peer<RoleServer>,
}

/// What a task is attached to, for deciding who may read it.
pub struct TaskOwner {
    pub user_id: String,
    /// The backend the promoted call runs against, if any (a promoted
    /// management call has none). Reading a task's result is reading that
    /// backend's output, so a credential denied the backend must not be able to
    /// read the task either.
    pub instance_id: Option<String>,
}

/// One client's open `subscriptions/listen` stream. The sink enforces the
/// filter the client asked for, so the hub can offer every notification it has
/// and let the SDK drop the ones this subscriber did not opt into.
pub struct Subscriber {
    pub user_id: String,
    pub sink: rmcp::service::SubscriptionSink,
}

impl AppState {
    /// Build application state from a loaded config and an open database pool.
    pub async fn new(config: Config, db: sqlx::SqlitePool) -> anyhow::Result<Self> {
        let secrets = SecretBox::new(&config.master_key);
        let webauthn = Arc::new(wa::build(&config.base_url, &config.rp_id)?);
        let signer = Arc::new(Signer::load_or_create(&db, &secrets, &config.base_url).await?);
        // Convert any legacy catalog-backed instances into self-contained defs.
        crate::instances::migrate_catalog_instances(&db, &secrets).await?;
        // Give every existing user a sandbox slot, and lock the DB to root when
        // sandboxing stdio (so dropped subprocesses can't read the secrets DB).
        crate::users::assign_sandbox_slots(&db).await?;
        if config.sandbox_uid_base.is_some() && crate::sandbox::is_root() {
            crate::sandbox::lock_database(&config.db_path);
        }
        let cookie_key = derive_cookie_key(&config.master_key);
        let backend_slots = Arc::new(Semaphore::new(config.limits.max_backends_global));
        let metrics_key = crate::metrics::load_or_create_key(&db, &secrets).await?;
        Ok(Self {
            runtime_status: Arc::new(crate::status::StatusRegistry::default()),
            metrics: Arc::new(crate::metrics::Metrics::default()),
            metrics_key: Arc::new(std::sync::RwLock::new(metrics_key)),
            upstream_oauth: Arc::new(upstream_oauth::UpstreamOAuth::default()),
            secrets,
            webauthn,
            signer,
            reg_states: Arc::new(Mutex::new(HashMap::new())),
            auth_states: Arc::new(Mutex::new(HashMap::new())),
            auth_codes: Arc::new(std::sync::Mutex::new(HashMap::new())),
            cookie_key,
            backend_slots,
            backend_pool: Arc::new(crate::proxy::pool::BackendPool::default()),
            progress: crate::proxy::progress::Progress::default(),
            tasks: Arc::new(rmcp::task_manager::TaskManager::new()),
            task_owners: Arc::new(Mutex::new(HashMap::new())),
            request_state: Arc::new(rmcp::model::RequestStateCodec::try_new(
                derive_request_state_key(&config.master_key).to_vec(),
            )?),
            build_lock: Arc::new(tokio::sync::Mutex::new(())),
            session_manager: Arc::new(LocalSessionManager::default()),
            reload_epochs: Arc::new(Mutex::new(HashMap::new())),
            client_peers: Arc::new(Mutex::new(HashMap::new())),
            subscribers: Arc::new(Mutex::new(HashMap::new())),
            config: Arc::new(config),
            db,
        })
    }

    /// Register a live client session's notification peer under an opaque key,
    /// so [`notify_tools_changed`](Self::notify_tools_changed) can later push to
    /// it. Idempotent: re-registering the same key replaces the entry.
    pub fn register_client_peer(&self, key: uuid::Uuid, user_id: &str, peer: Peer<RoleServer>) {
        self.client_peers.lock().unwrap().insert(
            key,
            ClientPeer {
                user_id: user_id.to_string(),
                peer,
            },
        );
    }

    /// Drop a client session's notification peer (its `HubProxy` went away).
    pub fn unregister_client_peer(&self, key: uuid::Uuid) {
        self.client_peers.lock().unwrap().remove(&key);
    }

    /// Register an open `subscriptions/listen` stream under an opaque key.
    pub fn register_subscriber(
        &self,
        key: uuid::Uuid,
        user_id: &str,
        sink: rmcp::service::SubscriptionSink,
    ) {
        self.subscribers.lock().unwrap().insert(
            key,
            Subscriber {
                user_id: user_id.to_string(),
                sink,
            },
        );
    }

    /// Drop a subscription (its `listen` request ended).
    pub fn unregister_subscriber(&self, key: uuid::Uuid) {
        self.subscribers.lock().unwrap().remove(&key);
    }

    /// Record what a newly created task is attached to, pruning any mappings
    /// whose task the manager has already expired.
    pub fn register_task_owner(&self, task_id: &str, owner: TaskOwner) {
        let mut owners = self.task_owners.lock().unwrap();
        owners.retain(|id, _| self.tasks.get_task(id).is_ok());
        owners.insert(task_id.to_string(), owner);
    }

    /// What `task_id` is attached to, if the hub still knows it. A task it has
    /// forgotten is owned by nobody, which reads the same as "unknown task".
    pub fn task_owner(&self, task_id: &str) -> Option<(String, Option<String>)> {
        self.task_owners
            .lock()
            .unwrap()
            .get(task_id)
            .map(|owner| (owner.user_id.clone(), owner.instance_id.clone()))
    }

    /// How many live tasks an account holds, against the per-user ceiling.
    pub fn live_tasks_for(&self, user_id: &str) -> usize {
        let owners = self.task_owners.lock().unwrap();
        owners
            .iter()
            .filter(|(id, owner)| owner.user_id == user_id && self.tasks.get_task(id).is_ok())
            .count()
    }

    /// Push `notifications/tools/list_changed` to every live session belonging to
    /// `user_id`, so a connected (even idle) client re-fetches its tool list. The
    /// hub advertises `tools.listChanged`, so this is the honest fulfilment of
    /// that capability. Best-effort and non-blocking: peers are cloned out under
    /// the lock and notified from a spawned task; a peer whose transport has
    /// closed is pruned.
    pub fn notify_tools_changed(&self, user_id: &str) {
        self.notify_subscribers_tools_changed(user_id);
        let targets: Vec<(uuid::Uuid, Peer<RoleServer>)> = self
            .client_peers
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, cp)| cp.user_id == user_id)
            .map(|(k, cp)| (*k, cp.peer.clone()))
            .collect();
        if targets.is_empty() {
            return;
        }
        let registry = self.client_peers.clone();
        tokio::spawn(async move {
            for (key, peer) in targets {
                if let Err(e) = peer.notify_tool_list_changed().await {
                    tracing::debug!(error = %e, "tools/list_changed send failed; pruning peer");
                    registry.lock().unwrap().remove(&key);
                }
            }
        });
    }

    /// The `subscriptions/listen` counterpart of
    /// [`notify_tools_changed`](Self::notify_tools_changed), for clients on
    /// 2026-07-28, where there is no session to push to. Each sink enforces the
    /// filter its client asked for, so offering the notification to every one of
    /// the user's subscriptions is safe. Same best-effort contract: a closed
    /// subscription is pruned.
    fn notify_subscribers_tools_changed(&self, user_id: &str) {
        let targets: Vec<(uuid::Uuid, rmcp::service::SubscriptionSink)> = self
            .subscribers
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, s)| s.user_id == user_id)
            .map(|(k, s)| (*k, s.sink.clone()))
            .collect();
        if targets.is_empty() {
            return;
        }
        let registry = self.subscribers.clone();
        tokio::spawn(async move {
            for (key, sink) in targets {
                let note = rmcp::model::ToolListChangedNotification::default();
                if let Err(e) = sink
                    .send(rmcp::model::ServerNotification::ToolListChangedNotification(note))
                    .await
                {
                    tracing::debug!(error = %e, "tools/list_changed send failed; pruning subscription");
                    registry.lock().unwrap().remove(&key);
                }
            }
        });
    }

    /// A server's definition, env, config file, or build changed: relaunch its
    /// pooled backend on the next request and tell the owner's live clients to
    /// re-list. Pooled backends outlive sessions, so without this a healthy
    /// child keeps serving the old code/config until the hub restarts. Shared
    /// by the web Restart button, config edits, and git-source rebuilds.
    pub fn restart_backend(&self, instance_id: &str, user_id: &str) {
        self.bump_reload(instance_id);
        self.notify_tools_changed(user_id);
    }

    /// Bump an instance's reload epoch so every live proxy session relaunches
    /// that backend on its next request (see [`restart_backend`](Self::restart_backend)).
    pub fn bump_reload(&self, instance_id: &str) {
        *self
            .reload_epochs
            .lock()
            .unwrap()
            .entry(instance_id.to_string())
            .or_insert(0) += 1;
    }

    /// The current reload epoch for an instance (0 if it has never been bumped).
    pub fn reload_epoch(&self, instance_id: &str) -> u64 {
        self.reload_epochs
            .lock()
            .unwrap()
            .get(instance_id)
            .copied()
            .unwrap_or(0)
    }

    /// The absolute sandbox UID a given user's stdio subprocesses run as, or
    /// `None` if sandboxing is off (no base, not root, or no slot).
    pub async fn sandbox_uid(&self, user_id: &str) -> Option<u32> {
        let slot = crate::users::sandbox_slot(&self.db, user_id)
            .await
            .ok()
            .flatten();
        crate::sandbox::uid_for(self.config.sandbox_uid_base, slot)
    }

    /// Resolve the sandbox identity for a user's subprocesses and git builds,
    /// **failing closed**. Returns `Ok(None)` only when sandboxing is genuinely
    /// disabled — no `HUB_SANDBOX_UID_BASE` configured, or not running as root
    /// (dev/test). When sandboxing *is* configured, a missing UID slot or a
    /// failure to prepare the per-UID cache dir is an error, never a silent drop
    /// to running user-controlled code as root.
    pub async fn sandbox_or_fail(
        &self,
        user_id: &str,
    ) -> anyhow::Result<Option<crate::sandbox::Sandbox>> {
        if self.config.sandbox_uid_base.is_none() || !crate::sandbox::is_root() {
            return Ok(None);
        }
        let slot = crate::users::sandbox_slot(&self.db, user_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("sandbox is required but the user has no UID slot"))?;
        let uid =
            crate::sandbox::uid_for(self.config.sandbox_uid_base, Some(slot)).ok_or_else(|| {
                anyhow::anyhow!("sandbox is required but its UID could not be derived")
            })?;
        crate::sandbox::prepare(uid, &self.config.env_dir)
            .map(Some)
            .map_err(|e| anyhow::anyhow!("sandbox is required but could not be prepared: {e}"))
    }
}

// Allows `SignedCookieJar` to extract the signing key from app state.
impl FromRef<AppState> for Key {
    fn from_ref(state: &AppState) -> Self {
        state.cookie_key.clone()
    }
}

/// Build the application router. `static_dir` is the path to served assets.
pub fn build_router(state: AppState, static_dir: &str) -> Router {
    let router = Router::new()
        .route("/healthz", get(healthz))
        // Prometheus exposition for Zabbix scraping (metrics-API-key gated).
        .route("/metrics", get(metrics::endpoint))
        // Web UI
        .route("/", get(web::dashboard))
        .route("/login", get(web::login_page))
        .route("/register", get(web::register_page))
        .route("/recover", get(web::recover_page))
        .route("/logout", get(web::logout_get).post(wa::logout))
        // Account / passkey management
        .route("/account", get(web::account_page))
        .route("/account/passkeys/add/start", post(wa::add_passkey_start))
        .route("/account/passkeys/remove", post(web::remove_passkey))
        .route(
            "/account/sessions/revoke-others",
            post(web::revoke_other_sessions),
        )
        .route("/account/connections/revoke", post(web::revoke_connection))
        .route(
            "/account/connections/label",
            post(web::update_connection_label),
        )
        .route(
            "/account/connections/access",
            post(web::update_connection_access),
        )
        .route("/account/tokens/create", post(web::create_token))
        .route("/account/tokens/revoke", post(web::revoke_token))
        .route("/account/tokens/access", post(web::update_token_access))
        .route(
            "/account/git-credentials/save",
            post(web::save_git_credential),
        )
        .route(
            "/account/git-credentials/delete",
            post(web::delete_git_credential),
        )
        // User administration (admin)
        .route("/users", get(web::users_page))
        .route("/stats", get(web::stats_page))
        .route(
            "/stats/metrics-key/regenerate",
            post(web::regenerate_metrics_key),
        )
        .route("/users/disable", post(web::disable_user))
        .route("/users/enable", post(web::enable_user))
        .route("/users/delete", post(web::delete_user))
        // Server management UI (every user manages their own)
        .route("/servers/new", get(web::new_server))
        .route("/servers/create", post(web::create_server))
        .route("/servers/detect-auth", post(web::detect_auth))
        .route("/servers/{id}", get(web::server_detail))
        .route("/servers/{id}/oauth/start", post(web::oauth_start))
        .route(
            "/servers/{id}/oauth/disconnect",
            post(web::oauth_disconnect),
        )
        .route("/servers/{id}/capabilities", get(web::server_capabilities))
        .route(
            "/servers/{id}/capabilities/refresh",
            post(web::refresh_capabilities),
        )
        .route("/servers/{id}/config", post(web::save_config))
        .route("/servers/{id}/test", post(web::test_server))
        .route("/servers/{id}/enable", post(web::enable_server))
        .route("/servers/{id}/disable", post(web::disable_server))
        .route("/servers/{id}/restart", post(web::restart_server))
        .route("/servers/{id}/update", post(web::update_server))
        .route("/servers/{id}/delete", post(web::delete_server))
        // Connector group management (every user manages their own)
        .route("/groups/create", post(web::create_group))
        .route("/groups/{id}/update", post(web::update_group))
        .route("/groups/{id}/delete", post(web::delete_group))
        // Invite management (admin)
        .route("/invites", get(web::invites_page))
        .route("/invites/create", post(web::create_invite))
        .route("/invites/recovery", post(web::create_recovery))
        .route("/invites/revoke", post(web::revoke_invite))
        // WebAuthn ceremonies
        .route("/auth/register/start", post(wa::register_start))
        .route("/auth/register/finish", post(wa::register_finish))
        .route("/auth/login/start", post(wa::login_start))
        .route(
            "/auth/login/discoverable/start",
            post(wa::login_discoverable_start),
        )
        .route("/auth/login/finish", post(wa::login_finish))
        .route("/auth/recover/start", post(wa::recover_start))
        // OAuth 2.1 discovery metadata
        .route(
            "/.well-known/oauth-authorization-server",
            get(metadata::authorization_server),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(metadata::protected_resource),
        )
        // Some clients append the resource path to the well-known URL.
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(metadata::protected_resource),
        )
        // Connector-group endpoints each have their own resource metadata.
        .route(
            "/.well-known/oauth-protected-resource/mcp/{slug}",
            get(metadata::protected_resource_group),
        )
        .route("/.well-known/jwks.json", get(metadata::jwks))
        // OAuth 2.1 endpoints
        .route("/register", post(register::register))
        .route("/authorize", get(authorize::authorize))
        .route("/authorize/decision", post(authorize::decision))
        .route("/token", post(token::token))
        // The hub as an OAuth *client* of remote MCP servers: its client
        // metadata document, and where their authorization servers send the
        // browser back to.
        .route(
            upstream_oauth::CLIENT_METADATA_PATH,
            get(upstream_oauth::client_metadata),
        )
        .route(upstream_oauth::CALLBACK_PATH, get(web::oauth_callback))
        // MCP proxy endpoint (bearer-authenticated, aggregates user backends)
        .nest_service("/mcp", crate::proxy::mcp_router(state.clone()))
        // Static assets
        .nest_service("/static", ServeDir::new(static_dir))
        .with_state(state);

    // Conservative security headers on every response. TLS/HSTS is the reverse
    // proxy's job; these cover framing, MIME sniffing, referrer leakage, and a
    // CSP that forbids inline scripts.
    const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
        img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; object-src 'none'";
    use axum::http::{header, HeaderValue};
    use tower_http::set_header::SetResponseHeaderLayer;
    router
        .layer(SetResponseHeaderLayer::overriding(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(CSP),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
}

async fn healthz() -> &'static str {
    "ok"
}

/// Expand the 32-byte master key into a 64-byte cookie-signing key.
/// Derive the MRTR `requestState` signing key from the master key, in its own
/// domain so it is not the cookie key under another name.
fn derive_request_state_key(master: &[u8; 32]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"hub-request-state-1");
    h.update(master);
    h.finalize().into()
}

pub fn derive_cookie_key(master: &[u8; 32]) -> Key {
    use sha2::{Digest, Sha256};
    let mut material = Vec::with_capacity(64);
    for label in [b"hub-cookie-1".as_slice(), b"hub-cookie-2".as_slice()] {
        let mut h = Sha256::new();
        h.update(label);
        h.update(master);
        material.extend_from_slice(&h.finalize());
    }
    Key::from(&material)
}
