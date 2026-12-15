//! Relaying a backend's progress notifications to the client that triggered them.
//!
//! A client attaches a `progressToken` to a long-running `tools/call`, and the
//! server answers with `notifications/progress` carrying that token. Two things
//! stop the hub from simply passing a token through:
//!
//! * the client SDK picks the token for the hub's own upstream request (rmcp
//!   overwrites whatever `_meta.progressToken` the hub sets), and
//! * backends are shared between a user's sessions, and each connection numbers
//!   its tokens from scratch, so the same token means different calls on
//!   different backends.
//!
//! So each in-flight call gets a route, keyed by the backend it runs on plus the
//! token that backend's connection assigned, pointing back at the calling
//! client's peer and its own token. [`ProgressRouter::forward`] rewrites each
//! notification onto that token. A route lives exactly as long as the call: the
//! guard from [`ProgressRouter::register`] removes it, so a cancelled or
//! timed-out call leaves nothing behind.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use rmcp::model::{NumberOrString, ProgressNotificationParam, ProgressToken};
use rmcp::service::Peer;
use rmcp::RoleServer;

/// Hard cap on simultaneously routed calls, bounding memory if a client opens
/// an unreasonable number of progress-tracked calls.
const MAX_ROUTES: usize = 4096;

struct Route {
    peer: Peer<RoleServer>,
    client_token: ProgressToken,
}

/// The hub's progress routing table, shared by every backend.
#[derive(Default)]
pub struct ProgressRouter {
    routes: Mutex<HashMap<String, Route>>,
}

/// Shared handle to the router.
pub type Progress = Arc<ProgressRouter>;

/// The routing key for one call: the backend's id plus the token its own
/// connection assigned, which is unique only within that connection.
pub fn route_key(backend: &str, token: &ProgressToken) -> String {
    match &token.0 {
        NumberOrString::Number(n) => format!("{backend}:n{n}"),
        NumberOrString::String(s) => format!("{backend}:s{s}"),
    }
}

impl ProgressRouter {
    /// Start routing progress for one call. Returns `None` when the table is
    /// full, in which case the call runs without progress reporting.
    pub fn register(
        self: &Arc<Self>,
        key: String,
        peer: Peer<RoleServer>,
        client_token: ProgressToken,
    ) -> Option<ProgressGuard> {
        {
            let mut routes = self.routes.lock().unwrap();
            if routes.len() >= MAX_ROUTES {
                return None;
            }
            routes.insert(key.clone(), Route { peer, client_token });
        }
        Some(ProgressGuard {
            router: self.clone(),
            key,
        })
    }

    /// Forward one backend notification to the client that asked for it.
    /// A token with no route — progress for a call the client is not tracking,
    /// or one that has already returned — is dropped.
    pub async fn forward(&self, key: &str, params: ProgressNotificationParam) {
        let route = {
            let routes = self.routes.lock().unwrap();
            routes
                .get(key)
                .map(|r| (r.peer.clone(), r.client_token.clone()))
        };
        let Some((peer, client_token)) = route else {
            return;
        };
        // `ProgressNotificationParam` is #[non_exhaustive], so retoken in place
        // rather than rebuilding it — everything else the backend reported
        // (progress, total, message, `_meta`) passes through untouched.
        let mut out = params;
        out.progress_token = client_token;
        if let Err(e) = peer.notify_progress(out).await {
            tracing::debug!(error = %e, "forwarding backend progress failed");
        }
    }
}

/// Keeps one call's progress route alive; dropping it removes the route.
pub struct ProgressGuard {
    router: Progress,
    key: String,
}

impl Drop for ProgressGuard {
    fn drop(&mut self) {
        self.router.routes.lock().unwrap().remove(&self.key);
    }
}
