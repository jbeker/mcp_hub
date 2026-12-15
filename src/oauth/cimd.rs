//! Client ID Metadata Documents (CIMD).
//!
//! A client may identify itself with an HTTPS URL instead of a registered
//! `client_id`: the URL serves a JSON document describing the client, and the
//! authorization server fetches it on demand. MCP's 2026-07-28 revision makes
//! this the preferred registration mechanism and deprecates Dynamic Client
//! Registration, which stays supported here for clients that only speak DCR.
//!
//! Resolution is deliberately narrow, because the `client_id` decides which URL
//! the hub fetches:
//!
//! * the SSRF guard that covers user-configured backends covers this fetch too,
//!   and unconditionally: unlike a backend, a metadata document is published on
//!   the public internet, so a private address is never legitimate here,
//! * redirects are refused, so the document comes from the identifier itself,
//! * the body is capped and the request is time-boxed,
//! * the document's own `client_id` must equal the URL exactly, and
//! * `redirect_uris` come from the document, never from the request.
//!
//! A resolved document is cached in `oauth_clients` like any other client, with
//! a fetch timestamp; the cache is refreshed once [`CACHE_TTL_SECS`] passes.
//! (The specification suggests honouring HTTP cache headers; a fixed window is
//! the simpler equivalent and bounds how long a withdrawn document stays live.)

use axum::http::StatusCode;

use crate::oauth::{store, OAuthError};
use crate::util::now_unix;
use crate::AppState;

/// How long a fetched document is reused before the hub refetches it.
pub const CACHE_TTL_SECS: i64 = 3600;
/// Hard cap on the document body.
const MAX_DOC_BYTES: usize = 64 * 1024;
/// Wall-clock cap on the fetch.
const FETCH_TIMEOUT_SECS: u64 = 5;

/// Whether a `client_id` is a CIMD identifier: an `https` URL with a path, no
/// embedded credentials, no query and no fragment.
pub fn is_metadata_url(client_id: &str) -> bool {
    match url::Url::parse(client_id) {
        Ok(u) => {
            u.scheme() == "https"
                && u.path().len() > 1
                && u.username().is_empty()
                && u.password().is_none()
                && u.query().is_none()
                && u.fragment().is_none()
        }
        Err(_) => false,
    }
}

fn invalid(msg: impl Into<String>) -> OAuthError {
    OAuthError::new(StatusCode::BAD_REQUEST, "invalid_client", msg)
}

/// Resolve a URL `client_id` to a client record, fetching and validating the
/// metadata document when no fresh cached copy exists.
pub async fn resolve(state: &AppState, client_id: &str) -> Result<store::Client, OAuthError> {
    if !is_metadata_url(client_id) {
        return Err(invalid(
            "a URL client_id must be an https URL with a path component",
        ));
    }

    let known = store::get_client(&state.db, client_id).await?;
    if let Some(cached) = &known {
        let fetched_at = cached.metadata["cimd_fetched_at"].as_i64().unwrap_or(0);
        if now_unix() - fetched_at < CACHE_TTL_SECS {
            return Ok(cached.clone());
        }
    }
    // Caching a new client costs a row, so it is subject to the same ceiling as
    // dynamic registration. Refreshing one already cached is always allowed.
    if known.is_none() && store::count_clients(&state.db).await? >= store::MAX_CLIENTS {
        return Err(OAuthError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "client registration is temporarily unavailable",
        ));
    }

    let doc = fetch(client_id).await?;
    let redirect_uris = validate(client_id, &doc)?;

    let mut metadata = doc;
    metadata["cimd"] = serde_json::Value::Bool(true);
    metadata["cimd_fetched_at"] = serde_json::Value::from(now_unix());
    store::upsert_client(&state.db, client_id, &redirect_uris, &metadata).await?;

    tracing::info!(client_id = %client_id, "resolved client ID metadata document");
    Ok(store::Client {
        client_id: client_id.to_string(),
        client_secret_hash: None,
        redirect_uris,
        metadata,
    })
}

/// GET the document, refusing redirects and anything oversized.
async fn fetch(url: &str) -> Result<serde_json::Value, OAuthError> {
    // The guard user-configured backend URLs go through, but always on rather
    // than following `HUB_BLOCK_PRIVATE_BACKEND_IPS`: a user's own backend may
    // legitimately sit on the LAN, which is why that setting exists and is
    // usually off, while a client metadata document is by definition published
    // on the public internet. A `client_id` resolving to a private address is
    // someone using the hub to reach inside the network it runs in.
    crate::instances::check_backend_host(url, true)
        .map_err(|e| invalid(format!("client_id is not fetchable: {e}")))?;

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(FETCH_TIMEOUT_SECS))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| OAuthError::from(anyhow::Error::from(e)))?;
    let mut resp = client
        .get(url)
        .header("accept", "application/json")
        .send()
        .await
        .map_err(|e| invalid(format!("could not fetch client_id document: {e}")))?;
    if !resp.status().is_success() {
        return Err(invalid(format!(
            "client_id document returned HTTP {}",
            resp.status().as_u16()
        )));
    }

    // Read with a cap rather than buffering whatever the server sends.
    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| invalid(format!("could not read client_id document: {e}")))?
    {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_DOC_BYTES {
            return Err(invalid("client_id document is too large"));
        }
    }
    serde_json::from_slice(&body).map_err(|_| invalid("client_id document is not valid JSON"))
}

/// Check the document against the identifier it was fetched from, returning the
/// redirect URIs it permits.
fn validate(client_id: &str, doc: &serde_json::Value) -> Result<Vec<String>, OAuthError> {
    if doc["client_id"].as_str() != Some(client_id) {
        return Err(invalid(
            "client_id document does not declare the same client_id as its URL",
        ));
    }
    if doc["client_name"].as_str().unwrap_or("").trim().is_empty() {
        return Err(invalid("client_id document is missing client_name"));
    }
    // The hub authenticates URL clients only as public PKCE clients. A document
    // asking for anything else (`private_key_jwt`, a shared secret) would be
    // silently downgraded, so refuse it instead.
    match doc["token_endpoint_auth_method"].as_str() {
        None | Some("none") => {}
        Some(other) => {
            return Err(invalid(format!(
                "unsupported token_endpoint_auth_method '{other}'; \
                 URL client_ids are accepted as public PKCE clients only"
            )))
        }
    }

    let uris = doc["redirect_uris"]
        .as_array()
        .ok_or_else(|| invalid("client_id document is missing redirect_uris"))?;
    let mut out = Vec::with_capacity(uris.len());
    for uri in uris {
        let uri = uri
            .as_str()
            .ok_or_else(|| invalid("redirect_uris must be strings"))?;
        if url::Url::parse(uri).is_err() {
            return Err(invalid(format!("invalid redirect_uri: {uri}")));
        }
        out.push(uri.to_string());
    }
    if out.is_empty() {
        return Err(invalid("client_id document lists no redirect_uris"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_url_shape() {
        assert!(is_metadata_url("https://app.example.com/client.json"));
        // No path, wrong scheme, credentials, query or fragment: not a CIMD id.
        assert!(!is_metadata_url("https://app.example.com"));
        assert!(!is_metadata_url("https://app.example.com/"));
        assert!(!is_metadata_url("http://app.example.com/client.json"));
        assert!(!is_metadata_url("https://u:p@app.example.com/client.json"));
        assert!(!is_metadata_url("https://app.example.com/c.json?x=1"));
        assert!(!is_metadata_url("https://app.example.com/c.json#f"));
        // A DCR-issued client_id stays on the registered-client path.
        assert!(!is_metadata_url("hub_abc123"));
    }

    fn doc() -> serde_json::Value {
        serde_json::json!({
            "client_id": "https://app.example.com/client.json",
            "client_name": "Example Client",
            "redirect_uris": ["http://127.0.0.1:3000/callback"],
        })
    }

    #[test]
    fn validate_accepts_a_conforming_document() {
        let uris = validate("https://app.example.com/client.json", &doc()).unwrap();
        assert_eq!(uris, vec!["http://127.0.0.1:3000/callback".to_string()]);
    }

    #[test]
    fn validate_rejects_a_mismatched_client_id() {
        let err = validate("https://other.example.com/client.json", &doc()).unwrap_err();
        assert_eq!(err.error, "invalid_client");
    }

    #[test]
    fn validate_rejects_client_authentication_the_hub_cannot_do() {
        let mut d = doc();
        d["token_endpoint_auth_method"] = "private_key_jwt".into();
        assert!(validate("https://app.example.com/client.json", &d).is_err());
    }

    #[test]
    fn validate_requires_a_name_and_redirect_uris() {
        let mut d = doc();
        d["client_name"] = "  ".into();
        assert!(validate("https://app.example.com/client.json", &d).is_err());

        let mut d = doc();
        d["redirect_uris"] = serde_json::json!([]);
        assert!(validate("https://app.example.com/client.json", &d).is_err());

        let mut d = doc();
        d["redirect_uris"] = serde_json::json!(["not a url"]);
        assert!(validate("https://app.example.com/client.json", &d).is_err());
    }
}
