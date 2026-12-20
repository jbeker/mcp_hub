//! The hub as an OAuth client of a remote MCP server.
//!
//! A mock server plays both roles a real deployment splits in two: an
//! authorization server (metadata, registration, token endpoint) and the
//! protected MCP resource that accepts only the tokens it issued. The tests
//! stand in for the browser: they read the authorization URL the hub builds,
//! ask the mock for a code as a consenting user would, and deliver it to the
//! hub's callback.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use axum::extract::{Form, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use http_body_util::BodyExt;
use mcp_hub::auth::{session, RequestInfo};
use mcp_hub::config::{Config, Limits};
use mcp_hub::instances::{self, Instance, ServerDef};
use mcp_hub::proxy::backend::Backend;
use mcp_hub::status::RuntimeState;
use mcp_hub::upstream_oauth::{self as up, BeginOptions, CallbackQuery};
use mcp_hub::{build_router, db, users, AppState};
use rmcp::handler::server::tool::ToolRouter;
use rmcp::model::{CallToolResult, ContentBlock, ServerCapabilities, ServerConfig};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::tower::{
    StreamableHttpServerConfig, StreamableHttpService,
};
use rmcp::{tool, tool_handler, tool_router, ErrorData as McpError, ServerHandler};
use serde_json::json;
use sha2::{Digest, Sha256};
use tower::ServiceExt;

// ---------------------------------------------------------------------------
// The mock remote server
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Publishes OAuth metadata; `cimd` / `dcr` say which registration
    /// mechanisms the authorization server offers.
    OAuth { cimd: bool, dcr: bool },
    /// Demands a bearer token but publishes nothing about how to get one.
    Bare401,
    /// Accepts anyone.
    Open,
}

#[derive(Default)]
struct IdpState {
    /// code -> (PKCE challenge, client_id) as presented at the authorize step.
    codes: HashMap<String, (String, String)>,
    access: HashSet<String>,
    refresh: Option<String>,
    serial: u32,
    registrations: u32,
    refreshes: u32,
    reject_refresh: bool,
    /// Every form posted to the token endpoint.
    token_requests: Vec<HashMap<String, String>>,
}

#[derive(Clone)]
struct Idp {
    base: String,
    mode: Mode,
    state: Arc<Mutex<IdpState>>,
}

impl Idp {
    fn mcp_url(&self) -> String {
        format!("{}/mcp", self.base)
    }

    /// What a consenting user's trip through the authorize endpoint produces:
    /// a code bound to the challenge and client the hub presented.
    fn consent(&self, authorize_url: &str) -> (String, String) {
        let q = query(authorize_url);
        let mut st = self.state.lock().unwrap();
        st.serial += 1;
        let code = format!("code-{}", st.serial);
        st.codes.insert(
            code.clone(),
            (q["code_challenge"].clone(), q["client_id"].clone()),
        );
        (code, q["state"].clone())
    }

    /// Invalidate every access token, as a server restart or expiry would.
    fn revoke_access(&self) {
        self.state.lock().unwrap().access.clear();
    }
}

#[derive(Clone)]
struct Tools {
    #[allow(dead_code)] // read by the `#[tool_handler]` expansion
    tool_router: ToolRouter<Self>,
}

#[tool_router]
impl Tools {
    fn new() -> Self {
        Self {
            tool_router: Self::tool_router(),
        }
    }

    #[tool(description = "Answer pong")]
    async fn ping(&self) -> Result<CallToolResult, McpError> {
        Ok(CallToolResult::success(vec![ContentBlock::text("pong")]))
    }
}

#[tool_handler]
impl ServerHandler for Tools {
    fn get_info(&self) -> ServerConfig {
        let mut info = ServerConfig::default();
        info.capabilities = ServerCapabilities::builder().enable_tools().build();
        info
    }
}

async fn resource_metadata(State(idp): State<Idp>) -> Response {
    match idp.mode {
        Mode::OAuth { .. } => Json(json!({
            "resource": idp.mcp_url(),
            "authorization_servers": [idp.base],
            "scopes_supported": ["mcp"],
        }))
        .into_response(),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn as_metadata(State(idp): State<Idp>) -> Response {
    let Mode::OAuth { cimd, dcr } = idp.mode else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut doc = json!({
        "issuer": idp.base,
        "authorization_endpoint": format!("{}/authorize", idp.base),
        "token_endpoint": format!("{}/token", idp.base),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": ["mcp"],
        "client_id_metadata_document_supported": cimd,
        "authorization_response_iss_parameter_supported": true,
    });
    if dcr {
        doc["registration_endpoint"] = json!(format!("{}/register", idp.base));
    }
    Json(doc).into_response()
}

async fn register(State(idp): State<Idp>, Json(body): Json<serde_json::Value>) -> Response {
    let mut st = idp.state.lock().unwrap();
    st.registrations += 1;
    (
        StatusCode::CREATED,
        Json(json!({
            "client_id": format!("dcr-{}", st.registrations),
            "client_name": body["client_name"],
            "redirect_uris": body["redirect_uris"],
        })),
    )
        .into_response()
}

async fn token(State(idp): State<Idp>, Form(form): Form<HashMap<String, String>>) -> Response {
    let mut st = idp.state.lock().unwrap();
    st.token_requests.push(form.clone());
    let bad =
        |error: &str| (StatusCode::BAD_REQUEST, Json(json!({ "error": error }))).into_response();
    match form.get("grant_type").map(String::as_str) {
        Some("authorization_code") => {
            let Some((challenge, client_id)) =
                form.get("code").and_then(|code| st.codes.remove(code))
            else {
                return bad("invalid_grant");
            };
            let verifier = form.get("code_verifier").cloned().unwrap_or_default();
            let digest = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(Sha256::digest(verifier.as_bytes()));
            if digest != challenge || form.get("client_id") != Some(&client_id) {
                return bad("invalid_grant");
            }
        }
        Some("refresh_token") => {
            st.refreshes += 1;
            if st.reject_refresh || form.get("refresh_token") != st.refresh.as_ref() {
                return bad("invalid_grant");
            }
        }
        _ => return bad("unsupported_grant_type"),
    }
    st.serial += 1;
    let (access, refresh) = (format!("at-{}", st.serial), format!("rt-{}", st.serial));
    st.access.insert(access.clone());
    st.refresh = Some(refresh.clone());
    Json(json!({
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": 3600,
        "refresh_token": refresh,
        "scope": "mcp",
    }))
    .into_response()
}

async fn require_token(State(idp): State<Idp>, req: Request, next: Next) -> Response {
    if idp.mode == Mode::Open {
        return next.run(req).await;
    }
    let presented = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::to_string);
    let ok = presented.is_some_and(|t| idp.state.lock().unwrap().access.contains(&t));
    if ok {
        return next.run(req).await;
    }
    let challenge = match idp.mode {
        Mode::OAuth { .. } => format!(
            r#"Bearer resource_metadata="{}/.well-known/oauth-protected-resource/mcp""#,
            idp.base
        ),
        _ => "Bearer".to_string(),
    };
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, challenge)],
    )
        .into_response()
}

async fn spawn_idp(mode: Mode) -> Idp {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let idp = Idp {
        base: format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port()),
        mode,
        state: Arc::default(),
    };
    let mcp = StreamableHttpService::new(
        || Ok(Tools::new()),
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default(),
    );
    let app = Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(resource_metadata),
        )
        .route("/.well-known/oauth-authorization-server", get(as_metadata))
        .route("/register", post(register))
        .route("/token", post(token))
        .nest(
            "/mcp",
            Router::new()
                .fallback_service(mcp)
                .layer(from_fn_with_state(idp.clone(), require_token)),
        )
        .with_state(idp.clone());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    idp
}

// ---------------------------------------------------------------------------
// Hub fixtures
// ---------------------------------------------------------------------------

async fn hub(base_url: &str) -> AppState {
    let path = std::env::temp_dir().join(format!("mcp_hub_up_{}.db", uuid::Uuid::new_v4()));
    let pool = db::connect(path.to_str().unwrap()).await.unwrap();
    let config = Config {
        base_url: base_url.into(),
        // WebAuthn insists the relying-party id match the base URL's host.
        rp_id: url::Url::parse(base_url)
            .unwrap()
            .host_str()
            .unwrap()
            .to_string(),
        listen: "127.0.0.1:0".parse().unwrap(),
        db_path: String::new(),
        env_dir: std::env::temp_dir()
            .join(format!("mcp_hub_envs_{}", uuid::Uuid::new_v4()))
            .to_string_lossy()
            .into_owned(),
        master_key: [3u8; 32],
        bootstrap_admin: None,
        allow_open_registration: false,
        sandbox_uid_base: None,
        keep_warm: false,
        keep_warm_interval_secs: 0,
        limits: Limits::default(),
        child_limits: Default::default(),
        block_private_backend_ips: false,
        allowed_hosts: Vec::new(),
        session_idle_ttl_secs: 1800,
        session_absolute_ttl_secs: 43200,
    };
    AppState::new(config, pool).await.unwrap()
}

const HUB: &str = "https://hub.example";

fn http_def(url: &str, oauth: bool) -> ServerDef {
    ServerDef {
        name: "Remote".into(),
        description: String::new(),
        transport: "http".into(),
        command: None,
        args: Vec::new(),
        url: Some(url.into()),
        runtime: String::new(),
        repo: None,
        git_ref: None,
        entry: None,
        module: None,
        connect_timeout_secs: None,
        auth: oauth.then(|| up::AUTH_OAUTH.to_string()),
    }
}

async fn user(state: &AppState, handle: &str) -> users::User {
    users::create(&state.db, handle, handle, handle, false)
        .await
        .unwrap()
}

async fn oauth_instance(state: &AppState, owner: &users::User, idp: &Idp) -> (Instance, ServerDef) {
    let def = http_def(&idp.mcp_url(), true);
    let inst = instances::create(&state.db, &owner.id, None, Some(&def), "remote", "Remote")
        .await
        .unwrap();
    (inst, def)
}

fn query(url: &str) -> HashMap<String, String> {
    url::Url::parse(url)
        .unwrap()
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

fn callback(idp: &Idp, code: &str, state: &str) -> CallbackQuery {
    CallbackQuery {
        code: Some(code.into()),
        state: Some(state.into()),
        iss: Some(idp.base.clone()),
        ..Default::default()
    }
}

/// Run the whole flow as its owner and return the authorization URL used.
async fn authorize(
    state: &AppState,
    owner: &users::User,
    idp: &Idp,
    inst: &Instance,
    def: &ServerDef,
    options: BeginOptions,
) -> String {
    let url = up::begin(state, &owner.id, inst, def, options)
        .await
        .unwrap();
    let (code, flow) = idp.consent(&url);
    let done = up::complete(state, &owner.id, callback(idp, &code, &flow)).await;
    assert_eq!(done.ok().as_deref(), Some(inst.id.as_str()));
    url
}

/// Connect once with the instance's stored grant, as Test connection does.
async fn probe(state: &AppState, inst: &Instance) -> anyhow::Result<Vec<String>> {
    let inst = instances::get(&state.db, &inst.id).await?.unwrap();
    let def = instances::resolve_def(&state.db, &inst).await?;
    let manager = up::manager_for(state, &inst, &def).await?;
    let snap = Backend::probe(
        &def,
        &BTreeMap::new(),
        None,
        &state.config.env_dir,
        &inst.id,
        None,
        state.config.child_limits,
        10,
        Some(manager),
    )
    .await?;
    Ok(snap.tools.iter().map(|t| t.name.to_string()).collect())
}

// ---------------------------------------------------------------------------
// Detection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn detection_reports_what_the_server_advertises() {
    let state = hub(HUB).await;

    let both = spawn_idp(Mode::OAuth {
        cimd: true,
        dcr: true,
    })
    .await;
    let d = up::detect(&state, &both.mcp_url()).await.unwrap();
    assert!(d.oauth && d.cimd && d.dcr, "{d:?}");
    assert_eq!(d.recommended, "oauth");
    assert_eq!(d.issuer.as_deref(), Some(both.base.as_str()));

    let dcr_only = spawn_idp(Mode::OAuth {
        cimd: false,
        dcr: true,
    })
    .await;
    let d = up::detect(&state, &dcr_only.mcp_url()).await.unwrap();
    assert!(d.oauth && !d.cimd && d.dcr, "{d:?}");

    let bare = spawn_idp(Mode::Bare401).await;
    let d = up::detect(&state, &bare.mcp_url()).await.unwrap();
    assert!(!d.oauth && !d.open, "{d:?}");
    assert_eq!(d.recommended, "manual");

    let open = spawn_idp(Mode::Open).await;
    let d = up::detect(&state, &open.mcp_url()).await.unwrap();
    assert!(!d.oauth && d.open, "{d:?}");
    assert_eq!(d.recommended, "none");

    assert!(up::detect(&state, "ftp://nope").await.is_err());
}

// ---------------------------------------------------------------------------
// The flow, by registration mechanism
// ---------------------------------------------------------------------------

#[tokio::test]
async fn dynamic_registration_flow_connects_the_backend() {
    let idp = spawn_idp(Mode::OAuth {
        cimd: false,
        dcr: true,
    })
    .await;
    let state = hub(HUB).await;
    let owner = user(&state, "alice").await;
    let (inst, def) = oauth_instance(&state, &owner, &idp).await;

    // Before authorization there is nothing to connect with.
    let err = probe(&state, &inst).await.unwrap_err();
    assert!(
        format!("{err:#}").contains("authorization required"),
        "{err:#}"
    );

    let url = authorize(&state, &owner, &idp, &inst, &def, BeginOptions::default()).await;
    let q = query(&url);
    assert_eq!(q["client_id"], "dcr-1");
    assert_eq!(q["redirect_uri"], format!("{HUB}/oauth/client/callback"));
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["resource"], idp.mcp_url());

    let s = up::summary(&state, &inst.id).await;
    assert!(s.authorized && s.refreshable, "{s:?}");
    assert_eq!(s.method.as_deref(), Some(up::METHOD_DCR));
    assert_eq!(s.issuer.as_deref(), Some(idp.base.as_str()));
    assert!(s.expires_at.is_some());
    assert_eq!(state.upstream_oauth.pending(), 0);

    assert_eq!(probe(&state, &inst).await.unwrap(), vec!["ping"]);

    // And through the pool, which is how MCP sessions reach it.
    let backends = state.backend_pool.backends_for(&state, &owner.id).await;
    assert_eq!(backends.len(), 1);
    let tools = backends[0].list_namespaced_tools().await.unwrap();
    assert_eq!(tools[0].name, "remote__ping");
    assert_eq!(
        state.runtime_status.get(&inst.id).unwrap().state,
        RuntimeState::Ok
    );

    // Authorizing again reuses the registered client rather than piling up
    // registrations at the server.
    authorize(&state, &owner, &idp, &inst, &def, BeginOptions::default()).await;
    assert_eq!(idp.state.lock().unwrap().registrations, 1);
}

#[tokio::test]
async fn client_metadata_document_is_preferred_when_supported() {
    let idp = spawn_idp(Mode::OAuth {
        cimd: true,
        dcr: true,
    })
    .await;
    let state = hub(HUB).await;
    let owner = user(&state, "alice").await;
    let (inst, def) = oauth_instance(&state, &owner, &idp).await;

    let url = authorize(&state, &owner, &idp, &inst, &def, BeginOptions::default()).await;
    assert_eq!(
        query(&url)["client_id"],
        format!("{HUB}/oauth/client-metadata.json")
    );
    assert_eq!(idp.state.lock().unwrap().registrations, 0);
    assert_eq!(
        up::summary(&state, &inst.id).await.method.as_deref(),
        Some(up::METHOD_CIMD)
    );
    assert_eq!(probe(&state, &inst).await.unwrap(), vec!["ping"]);

    // The document the authorization server would fetch describes this client.
    let resp = build_router(state.clone(), "static")
        .oneshot(
            axum::http::Request::get("/oauth/client-metadata.json")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let doc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(doc["client_id"], query(&url)["client_id"]);
    assert_eq!(doc["redirect_uris"][0], query(&url)["redirect_uri"]);
    assert_eq!(doc["token_endpoint_auth_method"], "none");
}

#[tokio::test]
async fn dynamic_registration_when_forced_or_when_the_hub_has_no_https_url() {
    let idp = spawn_idp(Mode::OAuth {
        cimd: true,
        dcr: true,
    })
    .await;

    // The user opted out of the metadata document.
    let state = hub(HUB).await;
    let owner = user(&state, "alice").await;
    let (inst, def) = oauth_instance(&state, &owner, &idp).await;
    let url = authorize(
        &state,
        &owner,
        &idp,
        &inst,
        &def,
        BeginOptions { dcr_only: true },
    )
    .await;
    assert_eq!(query(&url)["client_id"], "dcr-1");

    // A plain-http hub has no URL that can serve as a client ID.
    let state = hub("http://localhost:9").await;
    let owner = user(&state, "alice").await;
    let (inst, def) = oauth_instance(&state, &owner, &idp).await;
    let url = authorize(&state, &owner, &idp, &inst, &def, BeginOptions::default()).await;
    assert_eq!(query(&url)["client_id"], "dcr-2");
}

#[tokio::test]
async fn preregistered_client_skips_registration() {
    let idp = spawn_idp(Mode::OAuth {
        cimd: false,
        dcr: false,
    })
    .await;
    let state = hub(HUB).await;
    let owner = user(&state, "alice").await;
    let (inst, def) = oauth_instance(&state, &owner, &idp).await;

    // With no automatic mechanism and no client, the flow cannot start, and
    // the error says what to do.
    let err = up::begin(&state, &owner.id, &inst, &def, BeginOptions::default())
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("client ID"), "{err:#}");

    up::set_preregistered(&state, &inst.id, "my-client", None)
        .await
        .unwrap();
    let url = authorize(&state, &owner, &idp, &inst, &def, BeginOptions::default()).await;
    assert_eq!(query(&url)["client_id"], "my-client");
    assert_eq!(idp.state.lock().unwrap().registrations, 0);
    assert_eq!(probe(&state, &inst).await.unwrap(), vec!["ping"]);

    // Disconnecting drops the tokens but keeps the client the user typed in.
    up::disconnect(&state, &inst.id).await.unwrap();
    let s = up::summary(&state, &inst.id).await;
    assert!(!s.authorized);
    assert_eq!(s.client_id.as_deref(), Some("my-client"));
}

// ---------------------------------------------------------------------------
// Token lifetime
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rejected_access_token_is_refreshed_and_the_rotation_persisted() {
    let idp = spawn_idp(Mode::OAuth {
        cimd: false,
        dcr: true,
    })
    .await;
    let state = hub(HUB).await;
    let owner = user(&state, "alice").await;
    let (inst, def) = oauth_instance(&state, &owner, &idp).await;
    authorize(&state, &owner, &idp, &inst, &def, BeginOptions::default()).await;

    idp.revoke_access();
    assert_eq!(probe(&state, &inst).await.unwrap(), vec!["ping"]);
    assert_eq!(idp.state.lock().unwrap().refreshes, 1);

    // The refresh token rotated; a second round only works if the new one was
    // stored.
    idp.revoke_access();
    assert_eq!(probe(&state, &inst).await.unwrap(), vec!["ping"]);
    assert_eq!(idp.state.lock().unwrap().refreshes, 2);
}

#[tokio::test]
async fn dead_refresh_token_asks_for_authorization() {
    let idp = spawn_idp(Mode::OAuth {
        cimd: false,
        dcr: true,
    })
    .await;
    let state = hub(HUB).await;
    let owner = user(&state, "alice").await;
    let (inst, def) = oauth_instance(&state, &owner, &idp).await;
    authorize(&state, &owner, &idp, &inst, &def, BeginOptions::default()).await;

    idp.revoke_access();
    idp.state.lock().unwrap().reject_refresh = true;
    let err = probe(&state, &inst).await.unwrap_err();
    assert!(
        format!("{err:#}").contains("authorization required"),
        "{err:#}"
    );

    // The pool reports it the same way.
    assert!(state
        .backend_pool
        .backends_for(&state, &owner.id)
        .await
        .is_empty());
    let status = state.runtime_status.get(&inst.id).unwrap();
    assert_eq!(status.state, RuntimeState::Error);
    assert!(
        status.detail.unwrap().contains("authorization required"),
        "status should say how to recover"
    );
}

// ---------------------------------------------------------------------------
// Callback binding
// ---------------------------------------------------------------------------

#[tokio::test]
async fn callback_is_bound_to_its_flow_and_its_user() {
    let idp = spawn_idp(Mode::OAuth {
        cimd: false,
        dcr: true,
    })
    .await;
    let state = hub(HUB).await;
    let owner = user(&state, "alice").await;
    let other = user(&state, "mallory").await;
    let (inst, def) = oauth_instance(&state, &owner, &idp).await;
    let begin = || up::begin(&state, &owner.id, &inst, &def, BeginOptions::default());
    let unauthorized = || async { !up::summary(&state, &inst.id).await.authorized };

    // A state the hub never issued.
    let url = begin().await.unwrap();
    let (code, flow) = idp.consent(&url);
    let err = up::complete(&state, &owner.id, callback(&idp, &code, "forged"))
        .await
        .err()
        .unwrap();
    assert!(err.instance_id.is_none());

    // Someone else's session delivering the owner's callback. The flow is
    // spent by the attempt, so the owner cannot be raced to it afterwards.
    let err = up::complete(&state, &other.id, callback(&idp, &code, &flow))
        .await
        .err()
        .unwrap();
    assert!(err.message.contains("different account"), "{}", err.message);
    assert!(
        up::complete(&state, &owner.id, callback(&idp, &code, &flow))
            .await
            .is_err()
    );
    assert!(unauthorized().await);

    // The user declined at the authorization server.
    let url = begin().await.unwrap();
    let denied = CallbackQuery {
        state: Some(query(&url)["state"].clone()),
        error: Some("access_denied".into()),
        ..Default::default()
    };
    let err = up::complete(&state, &owner.id, denied).await.err().unwrap();
    assert_eq!(err.instance_id.as_deref(), Some(inst.id.as_str()));
    assert!(err.message.contains("access_denied"));
    assert!(unauthorized().await);

    // A response claiming to come from a different issuer (RFC 9207).
    let url = begin().await.unwrap();
    let (code, flow) = idp.consent(&url);
    let mut mixed = callback(&idp, &code, &flow);
    mixed.iss = Some("https://evil.example".into());
    assert!(up::complete(&state, &owner.id, mixed).await.is_err());
    assert!(unauthorized().await);

    // A code obtained for a different PKCE challenge is refused by the server.
    let url = begin().await.unwrap();
    let (_, flow) = idp.consent(&url);
    idp.state
        .lock()
        .unwrap()
        .codes
        .insert("stolen".into(), ("other-challenge".into(), "dcr-1".into()));
    assert!(
        up::complete(&state, &owner.id, callback(&idp, "stolen", &flow))
            .await
            .is_err()
    );
    assert!(unauthorized().await);
    assert_eq!(state.upstream_oauth.pending(), 0);
}

// ---------------------------------------------------------------------------
// Through the web UI
// ---------------------------------------------------------------------------

struct Browser {
    app: Router,
    cookie: String,
    csrf: String,
}

impl Browser {
    async fn new(state: &AppState, who: &users::User) -> Self {
        let info = RequestInfo {
            ip: None,
            user_agent: None,
        };
        let sid = session::create(&state.db, &who.id, &info, 1800)
            .await
            .unwrap();
        let mut jar = cookie::CookieJar::new();
        jar.signed_mut(&state.cookie_key).add(cookie::Cookie::new(
            session::SESSION_COOKIE.to_string(),
            sid,
        ));
        let cookie = format!(
            "{}={}",
            session::SESSION_COOKIE,
            jar.get(session::SESSION_COOKIE).unwrap().value()
        );
        let mut me = Self {
            app: build_router(state.clone(), "static"),
            cookie,
            csrf: String::new(),
        };
        let (_, _, html) = me.get("/servers/new").await;
        let at = html.find(r#"name="csrf" value=""#).expect("csrf field") + 19;
        me.csrf = html[at..at + html[at..].find('"').unwrap()].to_string();
        me
    }

    async fn send(
        &self,
        req: axum::http::request::Builder,
        body: String,
    ) -> (StatusCode, String, String) {
        let resp = self
            .app
            .clone()
            .oneshot(
                req.header("cookie", &self.cookie)
                    .body(axum::body::Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let location = resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            location,
            String::from_utf8_lossy(&bytes).into_owned(),
        )
    }

    async fn get(&self, path: &str) -> (StatusCode, String, String) {
        self.send(axum::http::Request::get(path), String::new())
            .await
    }

    async fn post(&self, path: &str, fields: &[(&str, &str)]) -> (StatusCode, String, String) {
        let mut body = url::form_urlencoded::Serializer::new(String::new());
        body.append_pair("csrf", &self.csrf);
        for (k, v) in fields {
            body.append_pair(k, v);
        }
        self.send(
            axum::http::Request::post(path)
                .header("content-type", "application/x-www-form-urlencoded"),
            body.finish(),
        )
        .await
    }
}

#[tokio::test]
async fn web_form_detects_authorizes_and_tracks_edits() {
    let idp = spawn_idp(Mode::OAuth {
        cimd: false,
        dcr: true,
    })
    .await;
    let state = hub(HUB).await;
    let owner = user(&state, "alice").await;
    let browser = Browser::new(&state, &owner).await;
    let mcp_url = idp.mcp_url();

    // The form offers the choice, and detection answers as JSON.
    let (_, _, html) = browser.get("/servers/new").await;
    for needle in [
        r#"name="auth_mode" value="oauth""#,
        "detect-auth",
        "oauth_client_id",
    ] {
        assert!(html.contains(needle), "form is missing {needle}");
    }
    let (status, _, body) = browser
        .post("/servers/detect-auth", &[("url", &mcp_url)])
        .await;
    assert_eq!(status, StatusCode::OK);
    let detected: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(detected["recommended"], "oauth");
    assert_eq!(detected["dcr"], true);

    // Without the CSRF token the hub will not fetch anything.
    let (status, _, _) = browser
        .send(
            axum::http::Request::post("/servers/detect-auth")
                .header("content-type", "application/x-www-form-urlencoded"),
            format!("url={mcp_url}"),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Adding the server with OAuth chosen leads straight to the authorization
    // server.
    let (status, location, _) = browser
        .post(
            "/servers/create",
            &[
                ("display_name", "Remote"),
                ("namespace", "remote"),
                ("transport", "http"),
                ("url", &mcp_url),
                ("auth_mode", "oauth"),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(
        location.starts_with(&format!("{}/authorize?", idp.base)),
        "{location}"
    );
    let inst = instances::list_for_user(&state.db, &owner.id)
        .await
        .unwrap()
        .remove(0);
    assert!(inst.custom_def.as_ref().unwrap().uses_oauth());

    // The authorization server sends the browser back; the hub stores the
    // grant, connects once, and shows the result on the server's page.
    let (code, flow) = idp.consent(&location);
    let (status, back, _) = browser
        .get(&format!(
            "/oauth/client/callback?code={code}&state={flow}&iss={}",
            idp.base
        ))
        .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(back, format!("/servers/{}", inst.id));
    let (_, _, page) = browser.get(&back).await;
    assert!(
        page.contains("Authorized (dynamically registered client)"),
        "{page}"
    );
    assert!(page.contains("Backend running"), "{page}");
    assert!(!page.contains("at-"), "no token may reach the page");

    // A callback without a session goes to the login page, not the exchange.
    let resp = build_router(state.clone(), "static")
        .oneshot(
            axum::http::Request::get("/oauth/client/callback?code=x&state=y")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.headers()["location"], "/login");

    // Saving the same URL keeps the grant; pointing the server elsewhere
    // voids it; leaving OAuth forgets it entirely.
    let save = |url: String, mode: &'static str| {
        let browser = &browser;
        let path = format!("/servers/{}/config", inst.id);
        async move {
            browser
                .post(&path, &[("url", &url), ("auth_mode", mode)])
                .await
        }
    };
    save(mcp_url.clone(), "oauth").await;
    assert!(up::summary(&state, &inst.id).await.authorized);
    save(format!("{}/elsewhere", idp.base), "oauth").await;
    assert!(!up::summary(&state, &inst.id).await.authorized);
    let (_, _, page) = browser.get(&back).await;
    assert!(page.contains("Not authorized"), "{page}");

    save(mcp_url.clone(), "manual").await;
    let def = instances::get(&state.db, &inst.id)
        .await
        .unwrap()
        .unwrap()
        .custom_def
        .unwrap();
    assert!(!def.uses_oauth());
    assert!(up::load_record(&state.db, &state.secrets, &inst.id)
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn removing_a_server_removes_its_grant() {
    let idp = spawn_idp(Mode::OAuth {
        cimd: false,
        dcr: true,
    })
    .await;
    let state = hub(HUB).await;
    let owner = user(&state, "alice").await;
    let (inst, def) = oauth_instance(&state, &owner, &idp).await;
    authorize(&state, &owner, &idp, &inst, &def, BeginOptions::default()).await;

    instances::delete(&state.db, &inst.id).await.unwrap();
    let left: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM instance_oauth")
        .fetch_one(&state.db)
        .await
        .unwrap();
    assert_eq!(left.0, 0);
}

/// A server left on manual authentication is untouched by any of this: no
/// manager, and the `AUTHORIZATION` env var still supplies the credential.
#[tokio::test]
async fn manual_servers_still_use_the_authorization_env_var() {
    let idp = spawn_idp(Mode::Bare401).await;
    idp.state.lock().unwrap().access.insert("static-key".into());
    let state = hub(HUB).await;
    let def = http_def(&idp.mcp_url(), false);
    let env = BTreeMap::from([("AUTHORIZATION".to_string(), "static-key".to_string())]);
    let snap = Backend::probe(
        &def,
        &env,
        None,
        &state.config.env_dir,
        "manual",
        None,
        state.config.child_limits,
        10,
        None,
    )
    .await
    .unwrap();
    assert_eq!(snap.tools[0].name, "ping");
}
