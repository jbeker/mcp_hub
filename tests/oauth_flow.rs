//! Integration tests for the OAuth 2.1 Authorization Server.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use mcp_hub::config::{Config, Limits};
use mcp_hub::oauth::{b64url, sha256, store};
use mcp_hub::{auth::session, build_router, db, users, AppState};
use tower::ServiceExt;

const BASE: &str = "http://localhost:8080";

fn test_config() -> Config {
    Config {
        base_url: BASE.into(),
        rp_id: "localhost".into(),
        listen: "127.0.0.1:0".parse().unwrap(),
        db_path: String::new(),
        env_dir: std::env::temp_dir()
            .join(format!("mcp_hub_envs_{}", uuid::Uuid::new_v4()))
            .to_string_lossy()
            .into_owned(),
        master_key: [9u8; 32],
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
    }
}

async fn test_state() -> AppState {
    let path = std::env::temp_dir().join(format!("mcp_hub_oauth_{}.db", uuid::Uuid::new_v4()));
    let pool = db::connect(path.to_str().unwrap()).await.unwrap();
    AppState::new(test_config(), pool).await.unwrap()
}

fn app(state: AppState) -> axum::Router {
    build_router(state, "static")
}

async fn json_body(resp: axum::response::Response) -> serde_json::Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

async fn text_body(resp: axum::response::Response) -> String {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// Forge a valid signed session cookie header value for an existing session id.
fn signed_session_cookie(state: &AppState, sid: &str) -> String {
    use cookie::{Cookie, CookieJar};
    let key: cookie::Key = state.cookie_key.clone();
    let mut jar = CookieJar::new();
    jar.signed_mut(&key).add(Cookie::new(
        session::SESSION_COOKIE.to_string(),
        sid.to_string(),
    ));
    let c = jar.get(session::SESSION_COOKIE).unwrap();
    format!("{}={}", session::SESSION_COOKIE, c.value())
}

/// Pull a single `name=value` cookie pair out of a response's Set-Cookie headers.
fn set_cookie(resp: &axum::response::Response, name: &str) -> Option<String> {
    resp.headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|s| {
            let first = s.split(';').next()?;
            first
                .starts_with(&format!("{name}="))
                .then(|| first.to_string())
        })
}

#[tokio::test]
async fn metadata_documents() {
    let app = app(test_state().await);

    let as_meta = json_body(
        app.clone()
            .oneshot(
                Request::get("/.well-known/oauth-authorization-server")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(as_meta["issuer"], BASE);
    assert_eq!(
        as_meta["authorization_endpoint"],
        format!("{BASE}/authorize")
    );
    assert_eq!(as_meta["code_challenge_methods_supported"][0], "S256");
    // Registration via a client metadata document, and RFC 9207 issuer
    // identification, are both advertised.
    assert_eq!(as_meta["client_id_metadata_document_supported"], true);
    assert_eq!(
        as_meta["authorization_response_iss_parameter_supported"],
        true
    );
    assert!(as_meta["scopes_supported"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s == "offline_access"));

    let pr_meta = json_body(
        app.clone()
            .oneshot(
                Request::get("/.well-known/oauth-protected-resource")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(pr_meta["resource"], format!("{BASE}/mcp"));
    assert_eq!(pr_meta["authorization_servers"][0], BASE);

    let jwks = json_body(
        app.oneshot(
            Request::get("/.well-known/jwks.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(jwks["keys"][0]["kty"], "EC");
    assert_eq!(jwks["keys"][0]["alg"], "ES256");
}

/// Group endpoints publish their own RFC 9728 metadata under the path-suffix
/// well-known. Purely syntactic — it never confirms whether a slug exists.
#[tokio::test]
async fn group_protected_resource_metadata() {
    let app = app(test_state().await);
    let meta = json_body(
        app.clone()
            .oneshot(
                Request::get("/.well-known/oauth-protected-resource/mcp/zabbix")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(meta["resource"], format!("{BASE}/mcp/zabbix"));
    assert_eq!(meta["authorization_servers"][0], BASE);

    // An invalid slug is not a resource.
    let bad = app
        .oneshot(
            Request::get("/.well-known/oauth-protected-resource/mcp/Bad!")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::NOT_FOUND);
}

/// `resource` at /authorize accepts the base endpoint and any group the
/// logged-in user owns; a slug they don't own is `invalid_target` at consent
/// time, not a token that 404s later.
#[tokio::test]
async fn authorize_validates_group_resource_ownership() {
    let state = test_state().await;
    let user = users::create(&state.db, "u1", "alice", "Alice", false)
        .await
        .unwrap();
    mcp_hub::groups::create(&state.db, &user.id, "work", "")
        .await
        .unwrap();
    let sid = session::create(
        &state.db,
        &user.id,
        &Default::default(),
        state.config.session_idle_ttl_secs,
    )
    .await
    .unwrap();
    let session_header = signed_session_cookie(&state, &sid);
    store::create_client(
        &state.db,
        "client-x",
        None,
        &["http://127.0.0.1:9999/cb".into()],
        &serde_json::json!({}),
    )
    .await
    .unwrap();

    let authorize_uri = |resource: &str| {
        format!(
            "/authorize?response_type=code&client_id=client-x&redirect_uri={}&code_challenge=abc&code_challenge_method=S256&state=st&resource={}",
            urlencoding("http://127.0.0.1:9999/cb"),
            urlencoding(resource),
        )
    };

    // Owned group → consent page.
    let ok = app(state.clone())
        .oneshot(
            Request::get(authorize_uri(&format!("{BASE}/mcp/work")))
                .header("cookie", &session_header)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);

    // Unowned slug → invalid_target back at the client.
    let bad = app(state.clone())
        .oneshot(
            Request::get(authorize_uri(&format!("{BASE}/mcp/ghost")))
                .header("cookie", &session_header)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::SEE_OTHER);
    assert!(bad.headers()["location"]
        .to_str()
        .unwrap()
        .contains("error=invalid_target"));

    // A resource outside /mcp entirely is rejected as before.
    let alien = app(state.clone())
        .oneshot(
            Request::get(authorize_uri("https://evil.example.com/mcp"))
                .header("cookie", &session_header)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(alien.status(), StatusCode::SEE_OTHER);
    assert!(alien.headers()["location"]
        .to_str()
        .unwrap()
        .contains("error=invalid_target"));
}

/// A code minted for a group resource yields a token with the group audience.
#[tokio::test]
async fn token_carries_group_resource_audience() {
    let state = test_state().await;
    let user = users::create(&state.db, "u1", "alice", "Alice", false)
        .await
        .unwrap();
    store::create_client(
        &state.db,
        "c",
        None,
        &["http://x/cb".into()],
        &serde_json::json!({}),
    )
    .await
    .unwrap();
    let verifier = "group-audience-verifier-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let challenge = b64url(&sha256(verifier.as_bytes()));
    store::insert_code(
        &state.auth_codes,
        "gcode",
        "c",
        &user.id,
        "http://x/cb",
        &challenge,
        "mcp",
        Some(&format!("{BASE}/mcp/work")),
        600,
    )
    .unwrap();

    let body = format!(
        "grant_type=authorization_code&code=gcode&client_id=c&redirect_uri={}&code_verifier={verifier}",
        urlencoding("http://x/cb"),
    );
    let resp = app(state.clone())
        .oneshot(
            Request::post("/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let access = json_body(resp).await["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    // Verifies against the group audience, not the base endpoint's.
    state
        .signer
        .verify_access_token(&access, &format!("{BASE}/mcp/work"))
        .unwrap();
    assert!(state
        .signer
        .verify_access_token(&access, &format!("{BASE}/mcp"))
        .is_err());
}

#[tokio::test]
async fn dynamic_client_registration() {
    let resp = app(test_state().await)
        .oneshot(
            Request::post("/register")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"redirect_uris":["http://127.0.0.1:9999/cb"],"client_name":"Test","token_endpoint_auth_method":"none"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body = json_body(resp).await;
    assert!(body["client_id"].as_str().unwrap().starts_with("hub_"));
    assert_eq!(body["token_endpoint_auth_method"], "none");
    // Public client: no secret issued.
    assert!(body["client_secret"].is_null());
}

#[tokio::test]
async fn authorize_redirects_anonymous_to_login() {
    let state = test_state().await;
    store::create_client(
        &state.db,
        "client-x",
        None,
        &["http://127.0.0.1:9999/cb".into()],
        &serde_json::json!({}),
    )
    .await
    .unwrap();

    let uri = "/authorize?response_type=code&client_id=client-x&redirect_uri=http://127.0.0.1:9999/cb&code_challenge=abc&code_challenge_method=S256&state=xyz";
    let resp = app(state)
        .oneshot(Request::get(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let loc = resp.headers()["location"].to_str().unwrap();
    assert!(loc.starts_with("/login?next="));
}

/// Error responses from the authorization endpoint carry `iss` too, so a client
/// can tell which authorization server rejected it (RFC 9207).
#[tokio::test]
async fn authorize_error_redirect_carries_iss() {
    let state = test_state().await;
    store::create_client(
        &state.db,
        "client-x",
        None,
        &["http://127.0.0.1:9999/cb".into()],
        &serde_json::json!({}),
    )
    .await
    .unwrap();

    // response_type=token is unsupported, which redirects the error back.
    let uri = "/authorize?response_type=token&client_id=client-x&redirect_uri=http://127.0.0.1:9999/cb&code_challenge=abc&code_challenge_method=S256&state=xyz";
    let resp = app(state)
        .oneshot(Request::get(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let loc = resp.headers()["location"].to_str().unwrap();
    assert!(loc.contains("error=unsupported_response_type"));
    assert!(loc.contains(&format!("iss={}", urlencoding(BASE))), "{loc}");
}

/// A URL `client_id` (CIMD) must not make the hub fetch anything for an
/// anonymous visitor: sign-in comes first, then resolution.
#[tokio::test]
async fn cimd_authorize_requires_login_before_resolving() {
    let uri = format!(
        "/authorize?response_type=code&client_id={}&redirect_uri={}&code_challenge=abc&code_challenge_method=S256",
        urlencoding("https://app.example.com/client.json"),
        urlencoding("http://127.0.0.1:3000/callback"),
    );
    let resp = app(test_state().await)
        .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(resp.headers()["location"]
        .to_str()
        .unwrap()
        .starts_with("/login?next="));
}

/// A cached metadata document is reused inside its TTL: the authorization
/// request validates its redirect_uri against the document and the consent page
/// names the origin that served it, with no fetch involved.
#[tokio::test]
async fn cimd_client_resolves_from_its_cached_document() {
    let state = test_state().await;
    let user = users::create(&state.db, "u1", "alice", "Alice", false)
        .await
        .unwrap();
    let sid = session::create(
        &state.db,
        &user.id,
        &Default::default(),
        state.config.session_idle_ttl_secs,
    )
    .await
    .unwrap();
    let session_header = signed_session_cookie(&state, &sid);

    let client_id = "https://app.example.com/client.json";
    store::upsert_client(
        &state.db,
        client_id,
        &["http://127.0.0.1:3000/callback".into()],
        &serde_json::json!({
            "client_id": client_id,
            "client_name": "Example Client",
            "cimd": true,
            "cimd_fetched_at": mcp_hub::util::now_unix(),
        }),
    )
    .await
    .unwrap();

    let authorize = |path: String| {
        app(state.clone()).oneshot(
            Request::get(&path)
                .header("cookie", &session_header)
                .body(Body::empty())
                .unwrap(),
        )
    };

    let ok = authorize(format!(
        "/authorize?response_type=code&client_id={}&redirect_uri={}&code_challenge=abc&code_challenge_method=S256",
        urlencoding(client_id),
        urlencoding("http://127.0.0.1:3000/callback"),
    ))
    .await
    .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    let html = text_body(ok).await;
    assert!(html.contains("Example Client"));
    assert!(
        html.contains("app.example.com"),
        "consent page should name the origin that claimed the identity"
    );

    // A redirect_uri the document does not list is refused.
    let bad = authorize(format!(
        "/authorize?response_type=code&client_id={}&redirect_uri={}&code_challenge=abc&code_challenge_method=S256",
        urlencoding(client_id),
        urlencoding("http://127.0.0.1:3000/evil"),
    ))
    .await
    .unwrap();
    assert!(text_body(bad).await.contains("not registered"));
}

#[tokio::test]
async fn authorize_rejects_unknown_client() {
    let resp = app(test_state().await)
        .oneshot(
            Request::get("/authorize?response_type=code&client_id=nope&redirect_uri=http://x/cb&code_challenge=abc")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(text_body(resp).await.contains("unknown client_id"));
}

#[tokio::test]
async fn token_authorization_code_pkce_happy_path() {
    let state = test_state().await;
    let user = users::create(&state.db, "u1", "alice", "Alice", true)
        .await
        .unwrap();
    store::create_client(
        &state.db,
        "client-x",
        None,
        &["http://127.0.0.1:9999/cb".into()],
        &serde_json::json!({}),
    )
    .await
    .unwrap();

    let verifier = "abc123_verifier-with-enough-entropy-padding-xxxxxxxxxxxxxxxx";
    let challenge = b64url(&sha256(verifier.as_bytes()));
    store::insert_code(
        &state.auth_codes,
        "thecode",
        "client-x",
        &user.id,
        "http://127.0.0.1:9999/cb",
        &challenge,
        "mcp",
        Some(&format!("{BASE}/mcp")),
        600,
    )
    .unwrap();

    let body = format!(
        "grant_type=authorization_code&code=thecode&client_id=client-x&redirect_uri={}&code_verifier={}",
        urlencoding("http://127.0.0.1:9999/cb"),
        verifier
    );
    let resp = app(state.clone())
        .oneshot(
            Request::post("/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let json = json_body(resp).await;
    let access = json["access_token"].as_str().unwrap();
    assert_eq!(json["token_type"], "Bearer");
    assert!(json["refresh_token"].is_string());

    // The issued token verifies against our signer with the right audience.
    let claims = state
        .signer
        .verify_access_token(access, &format!("{BASE}/mcp"))
        .unwrap();
    assert_eq!(claims.sub, "u1");
    assert!(claims.admin);
}

#[tokio::test]
async fn token_rejects_wrong_pkce_verifier() {
    let state = test_state().await;
    users::create(&state.db, "u1", "alice", "Alice", false)
        .await
        .unwrap();
    store::create_client(
        &state.db,
        "c",
        None,
        &["http://x/cb".into()],
        &serde_json::json!({}),
    )
    .await
    .unwrap();
    let challenge = b64url(&sha256(b"the-real-verifier"));
    store::insert_code(
        &state.auth_codes,
        "code2",
        "c",
        "u1",
        "http://x/cb",
        &challenge,
        "mcp",
        None,
        600,
    )
    .unwrap();

    let body = "grant_type=authorization_code&code=code2&client_id=c&redirect_uri=http://x/cb&code_verifier=WRONG";
    let resp = app(state)
        .oneshot(
            Request::post("/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(resp).await["error"], "invalid_grant");
}

#[tokio::test]
async fn authorization_code_is_single_use() {
    let state = test_state().await;
    users::create(&state.db, "u1", "alice", "Alice", false)
        .await
        .unwrap();
    store::create_client(
        &state.db,
        "c",
        None,
        &["http://x/cb".into()],
        &serde_json::json!({}),
    )
    .await
    .unwrap();
    let verifier = "verifier-value-with-sufficient-length-aaaaaaaaaaaaaaaaaaaa";
    let challenge = b64url(&sha256(verifier.as_bytes()));
    store::insert_code(
        &state.auth_codes,
        "once",
        "c",
        "u1",
        "http://x/cb",
        &challenge,
        "mcp",
        None,
        600,
    )
    .unwrap();

    let mk = || {
        Request::post("/token")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=authorization_code&code=once&client_id=c&redirect_uri=http://x/cb&code_verifier={verifier}"
            )))
            .unwrap()
    };

    let first = app(state.clone()).oneshot(mk()).await.unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    let second = app(state).oneshot(mk()).await.unwrap();
    assert_eq!(second.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn full_consent_flow_issues_and_exchanges_code() {
    let state = test_state().await;
    let user = users::create(&state.db, "u1", "alice", "Alice", false)
        .await
        .unwrap();
    let sid = session::create(
        &state.db,
        &user.id,
        &Default::default(),
        state.config.session_idle_ttl_secs,
    )
    .await
    .unwrap();
    let session_header = signed_session_cookie(&state, &sid);
    store::create_client(
        &state.db,
        "client-x",
        None,
        &["http://127.0.0.1:9999/cb".into()],
        &serde_json::json!({ "client_name": "My Client" }),
    )
    .await
    .unwrap();

    let verifier = "consent-flow-verifier-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let challenge = b64url(&sha256(verifier.as_bytes()));
    let authorize_uri = format!(
        "/authorize?response_type=code&client_id=client-x&redirect_uri={}&code_challenge={}&code_challenge_method=S256&state=st123&resource={}",
        urlencoding("http://127.0.0.1:9999/cb"),
        challenge,
        urlencoding(&format!("{BASE}/mcp")),
    );

    // GET /authorize while logged in -> consent page + an authreq cookie.
    let get = app(state.clone())
        .oneshot(
            Request::get(&authorize_uri)
                .header("cookie", &session_header)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get.status(), StatusCode::OK);
    let authreq = set_cookie(&get, "hub_authreq").expect("authreq cookie set");
    let consent_html = text_body(get).await;
    assert!(consent_html.contains("My Client"));
    let csrf = extract_csrf(&consent_html).expect("consent page carries a CSRF token");

    // POST the approval, carrying session + authreq cookies and the CSRF token.
    let decision = app(state.clone())
        .oneshot(
            Request::post("/authorize/decision")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("cookie", format!("{session_header}; {authreq}"))
                .body(Body::from(format!(
                    "decision=approve&csrf={}",
                    urlencoding(&csrf)
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(decision.status(), StatusCode::SEE_OTHER);
    let location = decision.headers()["location"].to_str().unwrap().to_string();
    assert!(location.contains("state=st123"));
    // RFC 9207: the authorization response names its issuer.
    assert!(
        location.contains(&format!("iss={}", urlencoding(BASE))),
        "success redirect must carry iss: {location}"
    );
    let code = url::Url::parse(&location)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.to_string())
        .expect("code in redirect");

    // Exchange the code at the token endpoint.
    let token = app(state.clone())
        .oneshot(
            Request::post("/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=authorization_code&code={code}&client_id=client-x&redirect_uri={}&code_verifier={verifier}",
                    urlencoding("http://127.0.0.1:9999/cb"),
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(token.status(), StatusCode::OK);
    let tj = json_body(token).await;
    let refresh = tj["refresh_token"].as_str().unwrap().to_string();
    state
        .signer
        .verify_access_token(tj["access_token"].as_str().unwrap(), &format!("{BASE}/mcp"))
        .unwrap();

    // The refresh token mints a new access token.
    let refreshed = app(state)
        .oneshot(
            Request::post("/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=refresh_token&refresh_token={}&client_id=client-x",
                    urlencoding(&refresh)
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(refreshed.status(), StatusCode::OK);
    assert!(json_body(refreshed).await["access_token"].is_string());
}

#[tokio::test]
async fn refresh_token_reuse_revokes_the_family() {
    let state = test_state().await;
    let user = users::create(&state.db, "u1", "alice", "Alice", false)
        .await
        .unwrap();
    store::create_client(
        &state.db,
        "c",
        None,
        &["http://x/cb".into()],
        &serde_json::json!({}),
    )
    .await
    .unwrap();

    // Mint an initial refresh token via the authorization_code grant.
    let verifier = "reuse-verifier-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let challenge = b64url(&sha256(verifier.as_bytes()));
    store::insert_code(
        &state.auth_codes,
        "rc",
        "c",
        "u1",
        "http://x/cb",
        &challenge,
        "mcp",
        None,
        600,
    )
    .unwrap();
    let _ = user;
    let tok = app(state.clone())
        .oneshot(
            Request::post("/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=authorization_code&code=rc&client_id=c&redirect_uri=http://x/cb&code_verifier={verifier}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let r1 = json_body(tok).await["refresh_token"]
        .as_str()
        .unwrap()
        .to_string();

    // First rotation succeeds and yields r2.
    let refresh = |rt: String| {
        app(state.clone()).oneshot(
            Request::post("/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=refresh_token&refresh_token={}&client_id=c",
                    urlencoding(&rt)
                )))
                .unwrap(),
        )
    };
    let resp1 = refresh(r1.clone()).await.unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    let r2 = json_body(resp1).await["refresh_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Replaying the now-consumed r1 must be rejected (reuse detected)...
    let replay = refresh(r1).await.unwrap();
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(replay).await["error"], "invalid_grant");

    // ...and it revokes the whole family, so the legitimate r2 also stops working.
    let after = refresh(r2).await.unwrap();
    assert_eq!(after.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn consent_without_csrf_is_rejected() {
    let state = test_state().await;
    let user = users::create(&state.db, "u1", "alice", "Alice", false)
        .await
        .unwrap();
    let sid = session::create(
        &state.db,
        &user.id,
        &Default::default(),
        state.config.session_idle_ttl_secs,
    )
    .await
    .unwrap();
    let session_header = signed_session_cookie(&state, &sid);
    store::create_client(
        &state.db,
        "client-x",
        None,
        &["http://127.0.0.1:9999/cb".into()],
        &serde_json::json!({}),
    )
    .await
    .unwrap();

    let challenge = b64url(&sha256(b"verifier-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    let uri = format!(
        "/authorize?response_type=code&client_id=client-x&redirect_uri={}&code_challenge={}&code_challenge_method=S256",
        urlencoding("http://127.0.0.1:9999/cb"),
        challenge,
    );
    let get = app(state.clone())
        .oneshot(
            Request::get(&uri)
                .header("cookie", &session_header)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let authreq = set_cookie(&get, "hub_authreq").unwrap();

    // Approve with a forged/missing CSRF token: must not issue a code.
    let decision = app(state)
        .oneshot(
            Request::post("/authorize/decision")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("cookie", format!("{session_header}; {authreq}"))
                .body(Body::from("decision=approve&csrf=forged"))
                .unwrap(),
        )
        .await
        .unwrap();
    // No redirect to the client (no code leaked); an error page is shown instead.
    assert_ne!(decision.status(), StatusCode::SEE_OTHER);
}

/// Pull the hidden CSRF token value out of a rendered HTML form.
fn extract_csrf(html: &str) -> Option<String> {
    let marker = "name=\"csrf\" value=\"";
    let start = html.find(marker)? + marker.len();
    let end = html[start..].find('"')? + start;
    Some(html[start..end].to_string())
}

/// Minimal percent-encoding for test request bodies.
fn urlencoding(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}
