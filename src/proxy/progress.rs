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

/// Where one call's progress goes. A call can change hands mid-flight — when it
/// outruns the promotion deadline the request that made it is already gone — so
/// this is re-pointed rather than fixed at registration.
enum Sink {
    /// The client that made the call, under the token it used.
    Client {
        peer: Peer<RoleServer>,
        token: ProgressToken,
    },
    /// The task that took the call over. There is no client peer to notify any
    /// more, so each report becomes the task's status message, which the client
    /// reads from `tasks/get`.
    Task(rmcp::task_manager::TaskContext),
    /// Nobody is listening: the client did not ask for progress and the call has
    /// not been promoted. The backend reports anyway, since the SDK gives every
    /// outbound request a progress token of its own.
    Discard,
}

impl Clone for Sink {
    fn clone(&self) -> Self {
        match self {
            Sink::Client { peer, token } => Sink::Client {
                peer: peer.clone(),
                token: token.clone(),
            },
            Sink::Task(task) => Sink::Task(task.clone()),
            Sink::Discard => Sink::Discard,
        }
    }
}

/// One call's progress destination, shared between the call and whoever may
/// take it over.
pub struct ProgressTarget {
    sink: Mutex<Sink>,
}

impl ProgressTarget {
    /// Report to the client that made the call, on its own token.
    pub fn for_client(peer: Peer<RoleServer>, token: ProgressToken) -> Arc<Self> {
        Arc::new(Self {
            sink: Mutex::new(Sink::Client { peer, token }),
        })
    }

    /// Discard reports until (and unless) the call is promoted.
    pub fn discarded() -> Arc<Self> {
        Arc::new(Self {
            sink: Mutex::new(Sink::Discard),
        })
    }

    /// Point this call's progress at the task that now owns it.
    pub fn redirect_to_task(&self, task: rmcp::task_manager::TaskContext) {
        *self.sink.lock().unwrap() = Sink::Task(task);
    }

    /// Deliver one report to whoever is currently listening.
    async fn deliver(&self, params: ProgressNotificationParam) {
        // Cloned out from under the lock: notifying a peer is async, and the
        // target may be re-pointed while that is in flight.
        let sink = self.sink.lock().unwrap().clone();
        match sink {
            Sink::Discard => {}
            Sink::Task(task) => task.set_status_message(describe(&params)),
            Sink::Client { peer, token } => {
                // `ProgressNotificationParam` is #[non_exhaustive], so retoken
                // in place rather than rebuilding it — everything else the
                // backend reported (progress, total, message, `_meta`) passes
                // through untouched.
                let mut out = params;
                out.progress_token = token;
                if let Err(e) = peer.notify_progress(out).await {
                    tracing::debug!(error = %e, "forwarding backend progress failed");
                }
            }
        }
    }
}

/// A progress report as one line of status text, for a task whose client reads
/// `statusMessage` rather than receiving notifications.
fn describe(params: &ProgressNotificationParam) -> String {
    let progress = match params.total {
        Some(total) => format!("{} of {}", params.progress, total),
        None => params.progress.to_string(),
    };
    match &params.message {
        Some(message) => format!("{message} ({progress})"),
        None => progress,
    }
}

struct Route {
    target: Arc<ProgressTarget>,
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
        target: Arc<ProgressTarget>,
    ) -> Option<ProgressGuard> {
        {
            let mut routes = self.routes.lock().unwrap();
            if routes.len() >= MAX_ROUTES {
                return None;
            }
            routes.insert(key.clone(), Route { target });
        }
        Some(ProgressGuard {
            router: self.clone(),
            key,
        })
    }

    /// Forward one backend notification to whoever owns that call. A token with
    /// no route — progress for a call that has already returned — is dropped.
    pub async fn forward(&self, key: &str, params: ProgressNotificationParam) {
        let target = {
            let routes = self.routes.lock().unwrap();
            routes.get(key).map(|r| r.target.clone())
        };
        let Some(target) = target else {
            return;
        };
        target.deliver(params).await;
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
