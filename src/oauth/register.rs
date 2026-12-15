//! Dynamic Client Registration (RFC 7591).
//!
//! MCP clients (Claude Desktop/Code/iOS) register themselves automatically.
//! They are public clients using PKCE (`token_endpoint_auth_method: "none"`),
//! though we also support confidential clients with a generated secret.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;

use crate::oauth::{random_token, store, token_hash, OAuthError};
use crate::util::now_unix;
use crate::AppState;

#[derive(Deserialize)]
pub struct RegistrationRequest {
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub token_endpoint_auth_method: Option<String>,
    #[serde(default)]
    pub grant_types: Option<Vec<String>>,
    #[serde(default)]
    pub response_types: Option<Vec<String>>,
    #[serde(default)]
    pub client_name: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    /// OIDC application type (SEP-837 requires clients to send it). The hub is
    /// not an OIDC server and puts no redirect-URI constraints on it, but it is
    /// recorded and echoed so a client can see what it registered as.
    #[serde(default)]
    pub application_type: Option<String>,
}

/// `POST /register`
pub async fn register(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RegistrationRequest>,
) -> Result<impl IntoResponse, OAuthError> {
    // Open DCR is unauthenticated; cap total clients so it cannot fill the DB.
    let count = store::count_clients(&state.db).await?;
    if count >= store::MAX_CLIENTS {
        return Err(OAuthError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "client registration is temporarily unavailable",
        ));
    }

    if req.redirect_uris.is_empty() {
        return Err(OAuthError::new(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "at least one redirect_uri is required",
        ));
    }
    for uri in &req.redirect_uris {
        if url::Url::parse(uri).is_err() {
            return Err(OAuthError::new(
                StatusCode::BAD_REQUEST,
                "invalid_redirect_uri",
                format!("invalid redirect_uri: {uri}"),
            ));
        }
    }

    let auth_method = req
        .token_endpoint_auth_method
        .clone()
        .unwrap_or_else(|| "none".to_string());
    let grant_types = req
        .grant_types
        .clone()
        .unwrap_or_else(|| vec!["authorization_code".into(), "refresh_token".into()]);
    let response_types = req
        .response_types
        .clone()
        .unwrap_or_else(|| vec!["code".into()]);

    let client_id = format!("hub_{}", random_token());
    // Confidential clients get a secret; public clients (PKCE) do not.
    let client_secret = if auth_method == "none" {
        None
    } else {
        Some(random_token())
    };

    let application_type = req
        .application_type
        .clone()
        .unwrap_or_else(|| "web".to_string());

    let metadata = serde_json::json!({
        "client_name": req.client_name,
        "application_type": application_type,
        "scope": req.scope,
        "token_endpoint_auth_method": auth_method,
        "grant_types": grant_types,
        "response_types": response_types,
    });

    store::create_client(
        &state.db,
        &client_id,
        client_secret.as_deref().map(token_hash).as_deref(),
        &req.redirect_uris,
        &metadata,
    )
    .await?;

    crate::audit::event("oauth.register")
        .request(&crate::auth::RequestInfo::from_headers(&headers))
        .object(&client_id)
        .ok();

    let mut body = serde_json::json!({
        "client_id": client_id,
        "client_id_issued_at": now_unix(),
        "redirect_uris": req.redirect_uris,
        "token_endpoint_auth_method": auth_method,
        "grant_types": grant_types,
        "response_types": response_types,
        "client_name": req.client_name,
        "scope": req.scope,
        "application_type": application_type,
    });
    if let Some(secret) = client_secret {
        body["client_secret"] = serde_json::Value::String(secret);
        body["client_secret_expires_at"] = serde_json::Value::from(0); // never expires
    }

    Ok((StatusCode::CREATED, Json(body)))
}
