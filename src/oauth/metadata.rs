//! OAuth/MCP discovery metadata documents.

use axum::extract::State;
use axum::Json;

use crate::AppState;

/// `GET /.well-known/oauth-authorization-server` (RFC 8414).
pub async fn authorization_server(State(state): State<AppState>) -> Json<serde_json::Value> {
    let base = &state.config.base_url;
    Json(serde_json::json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"),
        "registration_endpoint": format!("{base}/register"),
        "jwks_uri": format!("{base}/.well-known/jwks.json"),
        // `offline_access` is advertised because Claude asks for it only when the
        // metadata lists it; the hub issues refresh tokens either way.
        "scopes_supported": ["mcp", "offline_access"],
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_basic", "client_secret_post"],
        // Clients may identify themselves with an HTTPS URL serving a client
        // metadata document instead of registering (MCP 2026-07-28 prefers this
        // over Dynamic Client Registration, which stays available above).
        "client_id_metadata_document_supported": true,
        "authorization_response_iss_parameter_supported": true,
    }))
}

/// `GET /.well-known/oauth-protected-resource` (RFC 9728).
///
/// MCP clients fetch this from the resource server to discover which
/// authorization server protects the `/mcp` endpoint.
pub async fn protected_resource(State(state): State<AppState>) -> Json<serde_json::Value> {
    let base = &state.config.base_url;
    Json(serde_json::json!({
        "resource": state.config.mcp_url(),
        "authorization_servers": [base],
        "scopes_supported": ["mcp"],
        "bearer_methods_supported": ["header"],
    }))
}

/// `GET /.well-known/oauth-protected-resource/mcp/{slug}` (RFC 9728,
/// path-suffix form) — the metadata for a connector-group endpoint.
///
/// Purely syntactic: it does NOT check that the slug exists (groups are
/// per-user and this document is unauthenticated, so an existence check would
/// leak which slugs users have). A token for a nonexistent group simply fails
/// at the endpoint with a 404 after auth.
pub async fn protected_resource_group(
    State(state): State<AppState>,
    axum::extract::Path(slug): axum::extract::Path<String>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if !crate::groups::valid_slug(&slug) {
        return axum::http::StatusCode::NOT_FOUND.into_response();
    }
    let base = &state.config.base_url;
    Json(serde_json::json!({
        "resource": state.config.group_mcp_url(&slug),
        "authorization_servers": [base],
        "scopes_supported": ["mcp"],
        "bearer_methods_supported": ["header"],
    }))
    .into_response()
}

/// `GET /.well-known/jwks.json` — the access-token verification keys.
pub async fn jwks(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(state.signer.jwks())
}
