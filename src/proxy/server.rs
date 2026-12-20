//! The aggregating MCP server handler. One instance per client session; it
//! lazily binds to the authenticated user and fans requests out to that user's
//! enabled backends, namespacing everything as `<server>__<tool>`. The
//! backends themselves are owned by the shared per-user pool
//! ([`crate::proxy::pool::BackendPool`]) — sessions only borrow snapshots, so
//! a reconnecting client reuses warm backends instead of cold-starting them.

use rmcp::model::{
    CacheScope, CallToolRequestParams, CallToolResponse, CallToolResult, CancelTaskParams,
    ContentBlock, DiscoverResult, GetPromptRequestParams, GetPromptResponse, GetTaskParams,
    GetTaskResult, Icon, Implementation, InitializeRequestParams, InitializeResult,
    InputRequiredResult, ListPromptsResult, ListResourceTemplatesResult, ListResourcesResult,
    ListToolsResult, PaginatedRequestParams, ProtocolVersion, ReadResourceRequestParams,
    ReadResourceResponse, SealOptions, ServerCapabilities, ServerConfig, SubscriptionFilter,
    UpdateTaskParams,
};
use std::collections::HashSet;
use std::sync::{Arc, LazyLock};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;

/// The hub's icon advertised in `serverInfo.icons`: a robot face from the
/// OpenMoji set (CC BY-SA 4.0), embedded as a base64 `data:` URI so it needs
/// no external hosting. See ATTRIBUTION.md.
static HUB_ICON_DATA_URI: LazyLock<String> = LazyLock::new(|| {
    let png = include_bytes!("../../assets/hub-icon.png");
    format!("data:image/png;base64,{}", BASE64.encode(png))
});

use rmcp::service::{RequestContext, SubscriptionContext};
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler};
use tokio::sync::Mutex;

use crate::proxy::backend::{unwrap_uri, Backend, BackendCall, CallRound};
use crate::proxy::progress::ProgressTarget;
use crate::proxy::{management, AuthedUser, McpEndpoint};
use crate::AppState;

/// How long a client may treat one of the hub's aggregate lists as fresh
/// (SEP-2549, `ttlMs`). The hub pushes `notifications/*/list_changed` when a
/// user's backend set changes, so this is a backstop for clients that cache
/// instead of subscribing; it matches the keep-warm sweep that refreshes each
/// backend's tool list.
const LIST_TTL_MS: u64 = 5 * 60 * 1000;

/// Attach this hub's caching hints to a list result. `private` is not a
/// formality: a list depends on the calling user *and* on which backends their
/// credential is allowed, so no shared intermediary may serve it to anyone else.
macro_rules! cacheable {
    ($result:expr) => {
        $result
            .with_ttl_ms(LIST_TTL_MS)
            .with_cache_scope(CacheScope::Private)
    };
}

/// One aggregating proxy session.
pub struct HubProxy {
    state: AppState,
    bound: Mutex<Option<Bound>>,
    /// Opaque id for this session, used to register/unregister its client
    /// notification peer in `AppState::client_peers`.
    session_key: uuid::Uuid,
}

impl Drop for HubProxy {
    fn drop(&mut self) {
        self.state.unregister_client_peer(self.session_key);
    }
}

/// The user-specific state, established on the first authenticated request.
/// Backends are NOT here — they live in the shared per-user pool.
struct Bound {
    user_id: String,
    /// Resolved once at bind time so per-call audit events can name the actor.
    handle: String,
    admin: bool,
}

/// What every endpoint tells clients about the hub itself.
const HUB_INSTRUCTIONS: &str = "Aggregating MCP proxy. Tools and prompts are namespaced as \
     <server>__<name>, and resource URIs as hub://<server>/<uri>. \
     The base /mcp endpoint serves the hub__ management tools; each \
     connector group you define serves its servers' tools at \
     /mcp/<group> (see hub__list_groups).";

/// One member server's part of a connector group's instructions.
pub(crate) struct ServerInstructions<'a> {
    pub namespace: &'a str,
    pub display_name: &'a str,
    /// What the backend itself sent at `initialize`, as last captured.
    pub server: Option<&'a str>,
    /// What the user added for this server.
    pub custom: Option<&'a str>,
}

/// A connector group's instructions: the hub's own text, then a section per
/// member server that has instructions of its own or custom ones (its own
/// first). Servers with neither are left out.
pub(crate) fn compose_instructions(servers: &[ServerInstructions<'_>]) -> String {
    let mut out = String::from(HUB_INSTRUCTIONS);
    for s in servers {
        let parts: Vec<&str> = [s.server, s.custom]
            .into_iter()
            .flatten()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .collect();
        if parts.is_empty() {
            continue;
        }
        out.push_str(&format!(
            "\n\n## {} (tools prefixed {}__)",
            s.display_name, s.namespace
        ));
        for part in parts {
            out.push_str("\n\n");
            out.push_str(part);
        }
    }
    out
}

impl HubProxy {
    pub fn new(state: AppState) -> Self {
        Self {
            state,
            bound: Mutex::new(None),
            session_key: uuid::Uuid::new_v4(),
        }
    }

    /// Pull the authenticated user out of the forwarded HTTP request parts.
    fn authed(ctx: &RequestContext<RoleServer>) -> Result<AuthedUser, McpError> {
        ctx.extensions
            .get::<axum::http::request::Parts>()
            .and_then(|p| p.extensions.get::<AuthedUser>().cloned())
            .ok_or_else(|| McpError::invalid_request("missing authentication", None))
    }

    /// Pull the resolved endpoint (base `/mcp` vs a group `/mcp/<slug>`) out of
    /// the forwarded HTTP request parts. Per request, never cached: the session
    /// manager is shared across endpoint paths, so a session id minted on one
    /// path could be replayed on another.
    fn endpoint(ctx: &RequestContext<RoleServer>) -> Result<McpEndpoint, McpError> {
        ctx.extensions
            .get::<axum::http::request::Parts>()
            .and_then(|p| p.extensions.get::<McpEndpoint>().cloned())
            .ok_or_else(|| McpError::invalid_request("missing endpoint context", None))
    }

    /// The instance ids the request's credential (OAuth client or PAT) is denied,
    /// for per-credential backend access control. Empty = full access (the default
    /// and the case for any request without a recognizable credential). Looked up
    /// per request so a user's toggle on the Account page takes effect immediately.
    async fn denied_instances(&self, ctx: &RequestContext<RoleServer>) -> HashSet<String> {
        let cred = Self::authed(ctx).ok().and_then(|a| {
            a.credential()
                .map(|(t, id)| (t.to_string(), id.to_string()))
        });
        match cred {
            Some((t, id)) => crate::access::denied_instances(&self.state.db, &t, &id)
                .await
                .unwrap_or_default(),
            None => HashSet::new(),
        }
    }

    /// The instructions for the endpoint a request arrived on. The management
    /// endpoint gets the hub's own text. A group endpoint adds, for each member
    /// server the credential may use, that server's own instructions (from its
    /// capabilities snapshot) and the user's custom text. Reads only the
    /// database, never the backend pool, so a cold or slow backend cannot hold
    /// up the handshake; a lookup error yields the hub's text alone.
    async fn instructions_for(&self, ctx: &RequestContext<RoleServer>) -> String {
        let (Ok(McpEndpoint::Group { group_id, .. }), Ok(authed)) =
            (Self::endpoint(ctx), Self::authed(ctx))
        else {
            return HUB_INSTRUCTIONS.into();
        };
        let db = &self.state.db;
        let members = crate::groups::member_instance_ids(db, &group_id)
            .await
            .unwrap_or_default();
        let denied = self.denied_instances(ctx).await;
        let insts = crate::instances::list_for_user(db, &authed.user_id)
            .await
            .unwrap_or_default();
        let mut found = Vec::new();
        for inst in insts
            .into_iter()
            .filter(|i| i.enabled && members.contains(&i.id) && !denied.contains(&i.id))
        {
            let server = crate::instances::get_capabilities_snapshot(db, &inst.id)
                .await
                .ok()
                .flatten()
                .and_then(|snap| snap.server.instructions);
            found.push((inst, server));
        }
        let sections: Vec<ServerInstructions<'_>> = found
            .iter()
            .map(|(inst, server)| ServerInstructions {
                namespace: &inst.namespace,
                display_name: &inst.display_name,
                server: server.as_deref(),
                custom: inst.custom_instructions.as_deref(),
            })
            .collect();
        compose_instructions(&sections)
    }

    /// Bind this session to the request's user (lazy, once). Deliberately does
    /// NOT touch the backend pool: the base `/mcp` endpoint serves only
    /// management tools and must never spawn backends.
    async fn bind(&self, ctx: &RequestContext<RoleServer>) -> Result<AuthedUser, McpError> {
        let authed = Self::authed(ctx)?;
        let mut guard = self.bound.lock().await;
        if guard.as_ref().is_none_or(|b| b.user_id != authed.user_id) {
            // Resolve the handle once so per-call audit events can name the actor.
            let handle = crate::users::find_by_id(&self.state.db, &authed.user_id)
                .await
                .ok()
                .flatten()
                .map(|u| u.handle)
                .unwrap_or_default();
            *guard = Some(Bound {
                user_id: authed.user_id.clone(),
                handle: handle.clone(),
                admin: authed.admin,
            });
            // 2026-07-28 removed sessions, so a request on that revision gets
            // its own short-lived handler and binds again every time. Both the
            // notification peer and the audit row describe a *session*: pushing
            // to a peer that dies with the request is pointless, and recording a
            // bind per request would bury the audit log. A stateless client
            // receives change notifications through `subscriptions/listen`
            // instead (see `listen`).
            let session_based = ctx
                .meta
                .protocol_version()
                .is_none_or(|v| v.has_initialize());
            if session_based {
                // Register this session's notification peer before touching the
                // pool, so a backend that finishes connecting after the bind
                // budget can push tools/list_changed to this client too.
                self.state.register_client_peer(
                    self.session_key,
                    &authed.user_id,
                    ctx.peer.clone(),
                );
                crate::audit::event("mcp.bind")
                    .actor(&handle)
                    .actor_id(&authed.user_id)
                    .client_id(authed.client_id.as_deref())
                    .request(&authed.request)
                    .ok();
            }
        }
        Ok(authed)
    }

    /// Race a tool call against the promotion deadline. A caller that cannot
    /// poll for a task, or a hub with promotion switched off, just waits for the
    /// call under the usual timeout.
    fn supports_tasks(context: &RequestContext<RoleServer>) -> bool {
        context
            .meta
            .client_capabilities()
            .or_else(|| {
                context
                    .peer
                    .peer_info()
                    .as_deref()
                    .map(|info| info.capabilities.clone())
            })
            .is_some_and(|caps| caps.supports_tasks())
    }

    async fn race_promotion<T: Send + 'static>(
        &self,
        call: impl std::future::Future<Output = T> + Send + 'static,
        context: &RequestContext<RoleServer>,
        label: &str,
    ) -> Promotion<T> {
        let deadline = self.state.config.limits.task_promote_secs;
        if deadline == 0 || !Self::supports_tasks(context) || self.tasks_are_full(context).await {
            return Promotion::Finished(self.with_call_timeout(label, call).await);
        }
        let mut call: PendingCall<T> = Box::pin(call);
        tokio::select! {
            biased;
            outcome = &mut call => Promotion::Finished(Ok(outcome)),
            _ = tokio::time::sleep(std::time::Duration::from_secs(deadline)) => {
                Promotion::Promoted(call)
            }
        }
    }

    /// Hand a still-running call to the task manager and answer with its handle.
    /// From here the call no longer belongs to any request: it runs to its own
    /// end, or until the task TTL expires, and the caller polls `tasks/get`.
    async fn promote(
        &self,
        call: PendingCall<anyhow::Result<BackendCall>>,
        promoted: PromotedCall,
        context: &RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let state = self.state.clone();
        let status = format!("{} is still running", promoted.tool);
        let instance_id = promoted.backend.instance_id.clone();
        self.promote_future(
            move |task_context| {
                promoted.progress.redirect_to_task(task_context.clone());
                Box::pin(run_promoted(state, promoted, call, task_context))
            },
            status,
            Some(instance_id),
            context,
        )
        .await
    }

    /// Register a task for work already under way and answer with its handle.
    /// The task is observable through `tasks/get` before this returns, as the
    /// extension requires, and is recorded against the calling account.
    async fn promote_future<F>(
        &self,
        make_future: F,
        status_message: String,
        instance_id: Option<String>,
        context: &RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError>
    where
        F: FnOnce(rmcp::task_manager::TaskContext) -> rmcp::task_manager::TaskFuture,
    {
        let user_id = Self::authed(context)?.user_id;
        let options = rmcp::task_manager::TaskOptions::new()
            .with_ttl_ms(self.state.config.limits.task_ttl_secs * 1000)
            .with_poll_interval_ms(rmcp::task_manager::DEFAULT_POLL_INTERVAL_MS)
            .with_status_message(status_message);
        let task = self.state.tasks.spawn(options, make_future);
        self.state.register_task_owner(
            &task.task_id,
            crate::TaskOwner {
                user_id,
                instance_id,
            },
        );
        tracing::info!(
            task_id = %task.task_id,
            "call outran the promotion deadline; handed back as a task"
        );
        Ok(CallToolResponse::Task(rmcp::model::CreateTaskResult::new(
            task,
        )))
    }

    /// Whether the caller already holds as many live tasks as it may. At the
    /// ceiling a long call is not promoted: the caller waits for it under the
    /// usual timeout rather than being handed another background job, so the
    /// limit costs nothing but a slow answer.
    async fn tasks_are_full(&self, context: &RequestContext<RoleServer>) -> bool {
        let ceiling = self.state.config.limits.max_tasks_per_user;
        if ceiling == 0 {
            return false;
        }
        let Ok(user_id) = Self::authed(context).map(|a| a.user_id) else {
            return true;
        };
        let live = self.state.live_tasks_for(&user_id);
        if live >= ceiling {
            tracing::warn!(
                user_id = %user_id,
                live,
                ceiling,
                "not promoting: account is at its task ceiling"
            );
            return true;
        }
        false
    }

    /// Decide whether this request may touch a task, with the same error the
    /// task manager gives for one that never existed — an id must not reveal
    /// that someone else's task exists.
    ///
    /// Two conditions, because reading a task is reading the result of the call
    /// it is running: the task belongs to the calling account, *and* the calling
    /// credential is not denied the backend the call runs against. Otherwise a
    /// client restricted from a server could read that server's output out of a
    /// task another of the user's clients created.
    async fn require_task_access(
        &self,
        task_id: &str,
        context: &RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        let unknown = || McpError::invalid_params(format!("unknown task: {task_id}"), None);
        let user_id = self.bind(context).await?.user_id;
        let (owner, instance_id) = self.state.task_owner(task_id).ok_or_else(unknown)?;
        if owner != user_id {
            return Err(unknown());
        }
        if let Some(instance_id) = instance_id {
            if self.denied_instances(context).await.contains(&instance_id) {
                return Err(unknown());
            }
        }
        Ok(())
    }

    /// What a multi round-trip call's state is bound to: the account and the
    /// tool. The hub's sealed `requestState` only opens for the same pair, so
    /// one user's half-finished call cannot be continued by another, nor
    /// replayed against a different tool.
    fn round_binding(user_id: &str, tool: &str) -> Vec<u8> {
        format!("{user_id}|{tool}").into_bytes()
    }

    /// Read an MRTR continuation out of an incoming call, if it is one: the
    /// responses the client supplied, plus the backend's own request state,
    /// recovered from the hub's sealed handle.
    ///
    /// A handle that does not open — tampered with, bound to another user or
    /// tool, or minted by a hub with a different key — is a bad request, not a
    /// silent new call: finishing the backend's round with the wrong state
    /// would be worse than refusing.
    fn continuation(
        &self,
        request: &CallToolRequestParams,
        context: &RequestContext<RoleServer>,
    ) -> Result<Option<CallRound>, McpError> {
        if request.request_state.is_none() && request.input_responses.is_none() {
            return Ok(None);
        }
        let user_id = Self::authed(context)?.user_id;
        let backend_state = match request.request_state.as_deref() {
            None => None,
            Some(sealed) => {
                let opened = self
                    .state
                    .request_state
                    .open_with(sealed, &Self::round_binding(&user_id, &request.name))
                    .map_err(|_| {
                        McpError::invalid_params(
                            "requestState does not belong to this call; start the call again",
                            None,
                        )
                    })?;
                // An empty payload means the backend asked for input without
                // state of its own.
                (!opened.is_empty()).then(|| String::from_utf8_lossy(&opened).into_owned())
            }
        };
        Ok(Some(CallRound {
            input_responses: request.input_responses.clone().unwrap_or_default(),
            request_state: backend_state,
        }))
    }

    /// Hand a backend's input request to the caller as the hub's own, resealing
    /// the backend's state so the retry can be matched back to this round.
    ///
    /// Only a client on 2026-07-28 or newer can carry one. An older client gets
    /// a tool error that says what happened, rather than the SDK's bare protocol
    /// error, because from its side the call simply cannot be completed.
    fn relay_input_request(
        &self,
        mut input_required: InputRequiredResult,
        namespace: &str,
        tool: &str,
        context: &RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let carries_input_requests = context
            .meta
            .protocol_version()
            .or_else(|| {
                context
                    .peer
                    .peer_info()
                    .as_deref()
                    .map(|info| info.protocol_version.clone())
            })
            .is_some_and(|version| !version.has_initialize());
        if !carries_input_requests {
            let message = format!(
                "'{tool}' needs to ask you for input before it can run, which \
                 requires a client on MCP protocol revision 2026-07-28 or newer."
            );
            return Ok(CallToolResult::error(vec![ContentBlock::text(message)]).into());
        }

        if let Some(requests) = input_required.input_requests.as_mut() {
            attribute_to_backend(namespace, requests);
        }
        let user_id = Self::authed(context)?.user_id;
        let payload = input_required.request_state.unwrap_or_default();
        input_required.request_state = Some(self.state.request_state.seal_with(
            payload.as_bytes(),
            &SealOptions::new().associated_data(&Self::round_binding(&user_id, tool)),
        ));
        Ok(CallToolResponse::InputRequired(input_required))
    }

    /// Bind, then return the group's slice of the user's live backends from the
    /// shared pool — which spawns/reconciles them as needed. The snapshot's
    /// `Arc`s keep the backends alive for the duration of this request even if
    /// the pool retires them concurrently. Membership is fetched per request
    /// (like credential denials) so group edits take effect immediately; a
    /// lookup failure yields an empty set, failing closed.
    async fn group_backends(
        &self,
        ctx: &RequestContext<RoleServer>,
        group_id: &str,
    ) -> Result<Vec<Arc<Backend>>, McpError> {
        let authed = self.bind(ctx).await?;
        let members = crate::groups::member_instance_ids(&self.state.db, group_id)
            .await
            .unwrap_or_default();
        let backends = self
            .state
            .backend_pool
            .backends_for(&self.state, &authed.user_id)
            .await;
        Ok(backends
            .into_iter()
            .filter(|b| members.contains(&b.instance_id))
            .collect())
    }

    /// Run one backend's list call (tools/resources/prompts) under the
    /// configured wall-clock cap (`HUB_BACKEND_LIST_TIMEOUT_SECS`; 0 = none),
    /// so a backend that hangs mid-list is skipped from the aggregate instead
    /// of stalling the client into an empty view.
    async fn with_list_timeout<T, F>(&self, fut: F) -> anyhow::Result<T>
    where
        F: std::future::Future<Output = anyhow::Result<T>>,
    {
        let secs = self.state.config.limits.backend_list_timeout_secs;
        if secs == 0 {
            return fut.await;
        }
        match tokio::time::timeout(std::time::Duration::from_secs(secs), fut).await {
            Ok(r) => r,
            Err(_) => Err(anyhow::anyhow!("list timed out after {secs}s")),
        }
    }

    /// Run a proxied backend call under the configured wall-clock timeout
    /// (`HUB_BACKEND_CALL_TIMEOUT_SECS`; 0 = no timeout). A timeout maps to an
    /// MCP internal error rather than hanging the client, and is logged loudly
    /// (with `label` naming the offending call) since a wedged backend otherwise
    /// leaves no server-side trace.
    async fn with_call_timeout<F, T>(&self, label: &str, fut: F) -> Result<T, McpError>
    where
        F: std::future::Future<Output = T>,
    {
        let secs = self.state.config.limits.backend_call_timeout_secs;
        if secs == 0 {
            return Ok(fut.await);
        }
        match tokio::time::timeout(std::time::Duration::from_secs(secs), fut).await {
            Ok(v) => Ok(v),
            Err(_) => {
                tracing::warn!(call = %label, secs, "proxied backend call timed out");
                Err(McpError::internal_error(
                    format!("backend call timed out after {secs}s"),
                    None,
                ))
            }
        }
    }

    /// Reject a backend response whose serialized size exceeds
    /// `HUB_MAX_RESPONSE_MB` (0 = uncapped), bounding memory blow-up from a
    /// backend returning an enormous payload.
    fn check_response_size<T: serde::Serialize>(&self, value: &T) -> Result<(), McpError> {
        check_size(&self.state, value)
    }
}

/// Name the backend that asked, on every elicitation the hub relays.
///
/// A client renders an elicitation as a question to the human, and through an
/// aggregating proxy that question arrives with no indication of which of a
/// user's servers asked it — "enter your password" reads as though the hub or
/// the assistant asked. Prefixing the message with the asking server's namespace
/// puts the true source first, in the same name the tools carry.
///
/// It is a label, not a proof: a backend may write anything, including something
/// that looks like another server's label. What it cannot do is remove the label
/// the hub puts ahead of its own text.
fn attribute_to_backend(namespace: &str, requests: &mut rmcp::model::InputRequests) {
    for request in requests.values_mut() {
        let rmcp::model::InputRequest::Elicitation(elicit) = request else {
            continue;
        };
        let message = match &mut elicit.params {
            rmcp::model::ElicitRequestParams::FormElicitationParams { message, .. } => message,
            rmcp::model::ElicitRequestParams::UrlElicitationParams { message, .. } => message,
            _ => continue,
        };
        *message = format!("[{namespace}] {message}");
    }
}

/// A call still in flight, able to outlive the request that started it.
type PendingCall<T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'static>>;

/// Outcome of racing a tool call against the promotion deadline.
enum Promotion<T> {
    /// The call answered in time; this is what it answered.
    Finished(Result<T, McpError>),
    /// The call is still running and the caller can poll for it.
    Promoted(PendingCall<T>),
}

/// Everything a promoted call needs once its originating request is gone:
/// the backend to keep talking to (and to retry against, if it asks for input
/// mid-flight) and the labels its metrics are recorded under.
struct PromotedCall {
    backend: Arc<Backend>,
    tool: String,
    arguments: Option<serde_json::Map<String, serde_json::Value>>,
    user: String,
    namespace: String,
    started: std::time::Instant,
    /// The call's progress destination, re-pointed at the task on promotion so
    /// its reports keep reaching the caller — as `statusMessage`, since the
    /// client peer they were going to died with the request.
    progress: Arc<ProgressTarget>,
}

/// Run a promoted call to its end inside the task that now owns it.
///
/// A backend that asks for input mid-call is served here rather than through
/// the stateless `requestState` dance: the task holds the round's state, so each
/// request is surfaced through `tasks/get` and answered through `tasks/update`.
async fn run_promoted(
    state: AppState,
    call: PromotedCall,
    first: PendingCall<anyhow::Result<BackendCall>>,
    task: rmcp::task_manager::TaskContext,
) -> Result<CallToolResult, rmcp::task_manager::TaskExit> {
    let mut outcome = first.await;
    loop {
        let input_required = match outcome {
            Err(e) => {
                state.metrics.record_call(
                    &call.user,
                    &call.namespace,
                    &call.tool,
                    call.started.elapsed(),
                    Some(crate::metrics::ErrorKind::Error),
                );
                tracing::warn!(
                    namespace = %call.namespace,
                    tool = %call.tool,
                    task_id = %task.task_id(),
                    error = %format!("{e:#}"),
                    "promoted tool call failed"
                );
                return Err(McpError::internal_error(format!("{e:#}"), None).into());
            }
            Ok(BackendCall::Complete(result)) => {
                state.metrics.record_call(
                    &call.user,
                    &call.namespace,
                    &call.tool,
                    call.started.elapsed(),
                    (result.is_error == Some(true)).then_some(crate::metrics::ErrorKind::ToolError),
                );
                check_size(&state, &result)?;
                tracing::debug!(
                    namespace = %call.namespace,
                    tool = %call.tool,
                    task_id = %task.task_id(),
                    elapsed_ms = call.started.elapsed().as_millis() as u64,
                    "promoted tool call done"
                );
                return Ok(result);
            }
            Ok(BackendCall::InputRequired(input_required)) => input_required,
        };

        let mut requests = input_required.input_requests.unwrap_or_default();
        attribute_to_backend(&call.namespace, &mut requests);
        let mut responses = rmcp::model::InputResponses::new();
        for (key, request) in requests {
            let answer = task.request_input(key.clone(), request).await?;
            responses.insert(key, answer);
        }
        outcome = call
            .backend
            .call_tool(
                call.tool.clone(),
                call.arguments.clone(),
                None,
                Some(call.progress.clone()),
                Some(CallRound {
                    input_responses: responses,
                    request_state: input_required.request_state,
                }),
            )
            .await;
    }
}

/// Finish a promoted management call inside the task that now owns it.
async fn run_promoted_management(
    state: AppState,
    user: String,
    op: String,
    started: std::time::Instant,
    dispatch: PendingCall<Result<CallToolResult, McpError>>,
) -> Result<CallToolResult, rmcp::task_manager::TaskExit> {
    let result = dispatch.await;
    let kind = match &result {
        Err(_) => Some(crate::metrics::ErrorKind::Error),
        Ok(r) if r.is_error == Some(true) => Some(crate::metrics::ErrorKind::ToolError),
        Ok(_) => None,
    };
    state
        .metrics
        .record_call(&user, "hub", &op, started.elapsed(), kind);
    result.map_err(Into::into)
}

/// The size cap as a free function, so a promoted call can apply it from inside
/// its task, where there is no handler left to borrow.
fn check_size<T: serde::Serialize>(state: &AppState, value: &T) -> Result<(), McpError> {
    let mb = state.config.limits.max_response_mb;
    if mb == 0 {
        return Ok(());
    }
    let cap = mb as usize * 1024 * 1024;
    if let Ok(bytes) = serde_json::to_vec(value) {
        if bytes.len() > cap {
            return Err(McpError::internal_error(
                format!(
                    "backend response of {} bytes exceeds the {mb} MB limit",
                    bytes.len()
                ),
                None,
            ));
        }
    }
    Ok(())
}

impl ServerHandler for HubProxy {
    /// Which change notifications this subscription may carry. The hub offers
    /// the three list-changed streams it already advertises as capabilities;
    /// per-resource subscriptions it has never supported, so they are dropped
    /// from the accepted filter rather than silently never delivered.
    fn accepted_subscription_filter(
        &self,
        requested: &SubscriptionFilter,
    ) -> Option<SubscriptionFilter> {
        let mut accepted = SubscriptionFilter::new();
        accepted.tools_list_changed = requested.tools_list_changed.filter(|on| *on);
        accepted.prompts_list_changed = requested.prompts_list_changed.filter(|on| *on);
        accepted.resources_list_changed = requested.resources_list_changed.filter(|on| *on);
        let any = accepted.tools_list_changed.is_some()
            || accepted.prompts_list_changed.is_some()
            || accepted.resources_list_changed.is_some();
        any.then_some(accepted)
    }

    /// Hold a `subscriptions/listen` stream open for as long as the client keeps
    /// the request. This is the 2026-07-28 replacement for pushing to a session:
    /// the sink is registered against the calling user so a backend-set change
    /// reaches this client, and deregistered when the request ends.
    async fn listen(&self, context: SubscriptionContext) -> Result<(), McpError> {
        let authed = self.bind(context.request_context()).await?;
        let key = uuid::Uuid::new_v4();
        self.state
            .register_subscriber(key, &authed.user_id, context.sink().clone());
        tracing::debug!(user_id = %authed.user_id, "subscription opened");
        context.cancelled().await;
        self.state.unregister_subscriber(key);
        Ok(())
    }

    /// `tasks/get` — report a promoted call's progress. A task the caller did
    /// not create reads as unknown: the id alone must not be enough to watch
    /// someone else's call.
    async fn get_task(
        &self,
        request: GetTaskParams,
        context: RequestContext<RoleServer>,
    ) -> Result<GetTaskResult, McpError> {
        self.require_task_access(&request.task_id, &context).await?;
        Ok(GetTaskResult::new(
            self.state.tasks.get_task(&request.task_id)?,
        ))
    }

    /// `tasks/update` — deliver the answers to whatever the task asked for
    /// mid-flight (a backend's elicitation, relayed through the task).
    async fn update_task(
        &self,
        request: UpdateTaskParams,
        context: RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        self.require_task_access(&request.task_id, &context).await?;
        self.state
            .tasks
            .update_task(&request.task_id, request.input_responses)
    }

    /// `tasks/cancel` — ask a promoted call to stop. Cooperative: the call is
    /// told, and settles itself.
    async fn cancel_task(
        &self,
        request: CancelTaskParams,
        context: RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        self.require_task_access(&request.task_id, &context).await?;
        self.state.tasks.cancel_task(&request.task_id)
    }

    fn get_info(&self) -> ServerConfig {
        // Implementation / Icon are #[non_exhaustive], so build from
        // constructors + public-field assignment rather than a struct literal.
        let icon = Icon::new(HUB_ICON_DATA_URI.clone())
            .with_mime_type("image/png")
            .with_sizes(vec!["96x96".into()]);
        let mut server_info = Implementation::new("mcp-hub", env!("CARGO_PKG_VERSION"));
        server_info.title = Some("MCP Hub".into());
        server_info.icons = Some(vec![icon]);

        let mut info = ServerConfig::default();
        // The version echoed from `initialize`; a 2026-07-28 peer never gets
        // here (that revision dropped the handshake) and reads
        // `supported_protocol_versions` from `server/discover` instead.
        info.protocol_version = ProtocolVersion::LATEST_WITH_INITIALIZE;
        info.capabilities = ServerCapabilities::builder()
            .enable_tools()
            .enable_tool_list_changed()
            .enable_resources()
            .enable_resources_list_changed()
            .enable_prompts()
            .enable_prompts_list_changed()
            // A tool call that outruns the promotion deadline is handed back as
            // a task the client polls, so it can outlive the client's own call
            // timeout (see `call_tool`).
            .enable_tasks()
            .build();
        info.server_info = server_info;
        info.instructions = Some(HUB_INSTRUCTIONS.into());
        info
    }

    /// `initialize` as rmcp does it, but with instructions for the endpoint the
    /// client connected to (see [`HubProxy::instructions_for`]).
    async fn initialize(
        &self,
        request: InitializeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<InitializeResult, McpError> {
        context.peer.set_peer_info(request.clone());
        let mut result = self.negotiate_initialize(&request)?;
        result.instructions = Some(self.instructions_for(&context).await);
        Ok(result)
    }

    /// `server/discover` (2026-07-28 peers, which skip `initialize`), with the
    /// same per-endpoint instructions.
    async fn discover(
        &self,
        context: RequestContext<RoleServer>,
    ) -> Result<DiscoverResult, McpError> {
        let mut info = self.get_info();
        info.instructions = Some(self.instructions_for(&context).await);
        Ok(DiscoverResult::from_server_info(
            self.supported_protocol_versions().into_owned(),
            info,
        ))
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let t0 = std::time::Instant::now();
        // The base endpoint serves only the management tools; group endpoints
        // serve only their member backends' tools. Keeping the sets disjoint is
        // what lets every connector stay under client-side tool caps.
        let group_id = match Self::endpoint(&context)? {
            McpEndpoint::Management => {
                let authed = self.bind(&context).await?;
                return Ok(cacheable!(ListToolsResult::with_all_items(
                    management::tools(authed.admin,)
                )));
            }
            McpEndpoint::Group { group_id, .. } => group_id,
        };
        let backends = self.group_backends(&context, &group_id).await?;
        let denied = self.denied_instances(&context).await;

        let mut tools = Vec::new();
        // Fan the per-backend tools/list out concurrently so the warm-refresh
        // latency is the slowest single backend, not the sum. Results are
        // collected in backend order, so the aggregate list stays deterministic.
        let backends: Vec<&Arc<Backend>> = backends
            .iter()
            .filter(|b| !denied.contains(&b.instance_id))
            .collect();
        let lists = futures::future::join_all(backends.iter().map(|b| async move {
            let bt0 = std::time::Instant::now();
            let r = self.with_list_timeout(b.list_namespaced_tools()).await;
            (&b.namespace, bt0.elapsed().as_millis() as u64, r)
        }))
        .await;
        for (namespace, elapsed_ms, r) in lists {
            match r {
                Ok(mut t) => {
                    tracing::debug!(namespace = %namespace, elapsed_ms, count = t.len(), "listed backend tools");
                    tools.append(&mut t);
                }
                Err(e) => {
                    tracing::warn!(namespace = %namespace, error = %e, "list_tools failed")
                }
            }
        }
        // A stable order lets clients cache the list and keeps prompt caches
        // warm across reconnects (a SHOULD since 2026-07-28). Namespacing makes
        // the tool name a (server, tool) sort key already.
        tools.sort_by(|a, b| a.name.cmp(&b.name));
        tracing::info!(
            backends = backends.len(),
            tools = tools.len(),
            elapsed_ms = t0.elapsed().as_millis() as u64,
            "served tools/list"
        );
        Ok(cacheable!(ListToolsResult::with_all_items(tools)))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let group_id = match Self::endpoint(&context)? {
            McpEndpoint::Management => {
                // The base endpoint handles management tools in-process and
                // nothing else — backend tools live on the group endpoints.
                if !management::is_management_tool(&request.name) {
                    return Err(McpError::invalid_params(
                        "backend tools are served on your connector group endpoints \
                         (/mcp/<group>), not on /mcp; see hub__list_groups",
                        None,
                    ));
                }
                let authed = self.bind(&context).await?;
                let (user_id, handle, admin) = {
                    let guard = self.bound.lock().await;
                    let bound = guard.as_ref().expect("bound after bind");
                    (bound.user_id.clone(), bound.handle.clone(), bound.admin)
                };
                let op = request.name.strip_prefix("hub__").unwrap_or_default();
                let t0 = std::time::Instant::now();
                let user = if handle.is_empty() {
                    user_id.clone()
                } else {
                    handle.clone()
                };

                // Owned, so a management call that runs long — a git-sourced
                // server's rebuild, in practice — can be handed to a task and
                // finish after the request that asked for it. The calling client
                // and origin come from the live request token (a client may only
                // manage its own connection label), not from bound state.
                let dispatch = {
                    let state = self.state.clone();
                    let op = op.to_string();
                    let arguments = request.arguments;
                    let (user_id, handle) = (user_id.clone(), handle.clone());
                    let client_id = authed.client_id.clone();
                    let request_info = authed.request.clone();
                    async move {
                        let caller = management::Caller {
                            user_id: &user_id,
                            handle: &handle,
                            admin,
                            client_id: client_id.as_deref(),
                            request: &request_info,
                        };
                        management::dispatch(&state, &caller, &op, arguments).await
                    }
                };

                let result = match self.race_promotion(dispatch, &context, &request.name).await {
                    Promotion::Finished(outcome) => outcome?,
                    Promotion::Promoted(dispatch) => {
                        let state = self.state.clone();
                        let status = format!("hub__{op} is still running");
                        let (user, op) = (user.clone(), op.to_string());
                        return self
                            .promote_future(
                                move |_task| {
                                    Box::pin(run_promoted_management(state, user, op, t0, dispatch))
                                },
                                status,
                                // A management call runs in the hub, not against
                                // a backend, so there is no denial to re-check.
                                None,
                                &context,
                            )
                            .await;
                    }
                };
                let kind = match &result {
                    Err(_) => Some(crate::metrics::ErrorKind::Error),
                    Ok(r) if r.is_error == Some(true) => Some(crate::metrics::ErrorKind::ToolError),
                    Ok(_) => None,
                };
                self.state
                    .metrics
                    .record_call(&user, "hub", op, t0.elapsed(), kind);
                return result.map(CallToolResponse::from);
            }
            McpEndpoint::Group { group_id, .. } => {
                if management::is_management_tool(&request.name) {
                    return Err(McpError::invalid_params(
                        "hub management tools are only available on the base /mcp endpoint",
                        None,
                    ));
                }
                group_id
            }
        };
        let backends = self.group_backends(&context, &group_id).await?;

        let (ns, original) = request.name.split_once("__").ok_or_else(|| {
            McpError::invalid_params("tool name must be namespaced as <server>__<tool>", None)
        })?;

        let denied = self.denied_instances(&context).await;
        // Proxied backend tool calls are high-volume; keep them out of the
        // info-level audit stream and log them at debug instead.
        tracing::debug!(tool = %request.name, "proxied tool call");
        // A backend the credential is denied is treated as if it doesn't exist.
        let backend = backends
            .iter()
            .find(|b| b.namespace == ns && !denied.contains(&b.instance_id))
            .ok_or_else(|| {
                McpError::invalid_params(format!("no enabled server with namespace '{ns}'"), None)
            })?;

        // The usage-metrics user label: the bound handle (bound is set — the
        // group_backends call above binds), falling back to the raw user id.
        let user = {
            let guard = self.bound.lock().await;
            guard
                .as_ref()
                .map(|b| {
                    if b.handle.is_empty() {
                        b.user_id.clone()
                    } else {
                        b.handle.clone()
                    }
                })
                .unwrap_or_default()
        };
        // If the client is tracking this call's progress, tell the backend where
        // to send it. The request's `_meta` lives on the context — rmcp moves it
        // there when it dispatches — and everything in it apart from the
        // progress token (which the upstream request numbers itself) rides along
        // to the backend untouched.
        let mut meta = context.meta.clone();
        // A target even when the client asked for nothing: the SDK gives every
        // outbound request a progress token, so the backend reports regardless,
        // and a call that is later promoted turns those reports into the task's
        // status message.
        let progress = match meta.get_progress_token() {
            Some(token) => ProgressTarget::for_client(context.peer.clone(), token),
            None => ProgressTarget::discarded(),
        };
        meta.remove("progressToken");
        let meta = (!meta.is_empty()).then_some(meta);

        // Is this a retry of a call the backend could not finish? The client
        // echoes the hub's own sealed state, which carries the backend's.
        let round = self.continuation(&request, &context)?;

        // The call owns everything it needs, so it can be handed to the task
        // manager mid-flight without being restarted.
        let call = {
            let backend = backend.clone();
            let tool = original.to_string();
            let arguments = request.arguments.clone();
            let progress = progress.clone();
            async move {
                backend
                    .call_tool(tool, arguments, meta, Some(progress), round)
                    .await
            }
        };

        let t0 = std::time::Instant::now();
        let outcome = match self.race_promotion(call, &context, &request.name).await {
            Promotion::Finished(outcome) => outcome,
            // Still running at the deadline, and the caller can poll: hand the
            // call over to the task manager and answer with its handle.
            Promotion::Promoted(call) => {
                return self
                    .promote(
                        call,
                        PromotedCall {
                            backend: backend.clone(),
                            tool: original.to_string(),
                            arguments: request.arguments,
                            user: user.clone(),
                            namespace: ns.to_string(),
                            started: t0,
                            progress,
                        },
                        &context,
                    )
                    .await;
            }
        };
        let elapsed = t0.elapsed();
        let record = |kind| {
            self.state
                .metrics
                .record_call(&user, ns, original, elapsed, kind)
        };
        let result = match outcome {
            // with_call_timeout's own error is always the call timeout.
            Err(e) => {
                record(Some(crate::metrics::ErrorKind::Timeout));
                return Err(e);
            }
            Ok(Err(e)) => {
                record(Some(crate::metrics::ErrorKind::Error));
                tracing::warn!(
                    namespace = %ns,
                    tool = %request.name,
                    elapsed_ms = elapsed.as_millis() as u64,
                    error = %format!("{e:#}"),
                    "proxied tool call failed"
                );
                return Err(McpError::internal_error(format!("{e:#}"), None));
            }
            Ok(Ok(BackendCall::InputRequired(input_required))) => {
                record(None);
                tracing::debug!(
                    namespace = %ns,
                    tool = %request.name,
                    "backend asked the caller for input"
                );
                return self.relay_input_request(input_required, ns, &request.name, &context);
            }
            Ok(Ok(BackendCall::Complete(result))) => {
                record(if result.is_error == Some(true) {
                    Some(crate::metrics::ErrorKind::ToolError)
                } else {
                    None
                });
                result
            }
        };
        tracing::debug!(
            namespace = %ns,
            tool = %request.name,
            elapsed_ms = elapsed.as_millis() as u64,
            "proxied tool call done"
        );
        self.check_response_size(&result)?;
        Ok(result.into())
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        let group_id = match Self::endpoint(&context)? {
            McpEndpoint::Management => {
                self.bind(&context).await?;
                return Ok(cacheable!(ListResourcesResult::with_all_items(Vec::new())));
            }
            McpEndpoint::Group { group_id, .. } => group_id,
        };
        let backends = self.group_backends(&context, &group_id).await?;
        let denied = self.denied_instances(&context).await;
        let lists = futures::future::join_all(
            backends
                .iter()
                .filter(|b| !denied.contains(&b.instance_id))
                .map(|b| async move {
                    (
                        &b.namespace,
                        self.with_list_timeout(b.list_namespaced_resources()).await,
                    )
                }),
        )
        .await;
        let mut resources = Vec::new();
        for (namespace, r) in lists {
            match r {
                Ok(mut r) => resources.append(&mut r),
                // A backend without the resources capability errors here; that
                // is expected, so log at debug and move on.
                Err(e) => tracing::debug!(namespace = %namespace, error = %e, "no resources"),
            }
        }
        resources.sort_by(|a, b| a.uri.cmp(&b.uri));
        Ok(cacheable!(ListResourcesResult::with_all_items(resources)))
    }

    async fn list_resource_templates(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListResourceTemplatesResult, McpError> {
        let group_id = match Self::endpoint(&context)? {
            McpEndpoint::Management => {
                self.bind(&context).await?;
                return Ok(cacheable!(ListResourceTemplatesResult::with_all_items(
                    Vec::new(),
                )));
            }
            McpEndpoint::Group { group_id, .. } => group_id,
        };
        let backends = self.group_backends(&context, &group_id).await?;
        let denied = self.denied_instances(&context).await;
        let lists = futures::future::join_all(
            backends
                .iter()
                .filter(|b| !denied.contains(&b.instance_id))
                .map(|b| async move {
                    (
                        &b.namespace,
                        self.with_list_timeout(b.list_namespaced_resource_templates())
                            .await,
                    )
                }),
        )
        .await;
        let mut resource_templates = Vec::new();
        for (namespace, r) in lists {
            match r {
                Ok(mut t) => resource_templates.append(&mut t),
                Err(e) => tracing::debug!(namespace = %namespace, error = %e, "no templates"),
            }
        }
        resource_templates.sort_by(|a, b| a.uri_template.cmp(&b.uri_template));
        Ok(cacheable!(ListResourceTemplatesResult::with_all_items(
            resource_templates,
        )))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        let group_id = match Self::endpoint(&context)? {
            McpEndpoint::Management => {
                return Err(McpError::invalid_params(
                    "resources are served on your connector group endpoints (/mcp/<group>)",
                    None,
                ));
            }
            McpEndpoint::Group { group_id, .. } => group_id,
        };
        let backends = self.group_backends(&context, &group_id).await?;
        let (ns, original) = unwrap_uri(&request.uri).ok_or_else(|| {
            McpError::invalid_params(
                "resource URI must be namespaced as hub://<server>/<uri>",
                None,
            )
        })?;

        let denied = self.denied_instances(&context).await;
        let backend = backends
            .iter()
            .find(|b| b.namespace == ns && !denied.contains(&b.instance_id))
            .ok_or_else(|| {
                McpError::invalid_params(format!("no enabled server with namespace '{ns}'"), None)
            })?;
        let t0 = std::time::Instant::now();
        let result = self
            .with_call_timeout(&request.uri, backend.read_resource(original.to_string()))
            .await?
            .map_err(|e| {
                tracing::warn!(
                    namespace = %ns,
                    uri = %request.uri,
                    elapsed_ms = t0.elapsed().as_millis() as u64,
                    error = %format!("{e:#}"),
                    "proxied read_resource failed"
                );
                McpError::internal_error(format!("{e:#}"), None)
            })?;
        tracing::debug!(
            namespace = %ns,
            uri = %request.uri,
            elapsed_ms = t0.elapsed().as_millis() as u64,
            "proxied read_resource done"
        );
        self.check_response_size(&result)?;
        Ok(result.into())
    }

    async fn list_prompts(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, McpError> {
        let group_id = match Self::endpoint(&context)? {
            McpEndpoint::Management => {
                self.bind(&context).await?;
                return Ok(cacheable!(ListPromptsResult::with_all_items(Vec::new())));
            }
            McpEndpoint::Group { group_id, .. } => group_id,
        };
        let backends = self.group_backends(&context, &group_id).await?;
        let denied = self.denied_instances(&context).await;
        let lists = futures::future::join_all(
            backends
                .iter()
                .filter(|b| !denied.contains(&b.instance_id))
                .map(|b| async move {
                    (
                        &b.namespace,
                        self.with_list_timeout(b.list_namespaced_prompts()).await,
                    )
                }),
        )
        .await;
        let mut prompts = Vec::new();
        for (namespace, r) in lists {
            match r {
                Ok(mut p) => prompts.append(&mut p),
                Err(e) => tracing::debug!(namespace = %namespace, error = %e, "no prompts"),
            }
        }
        prompts.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(cacheable!(ListPromptsResult::with_all_items(prompts)))
    }

    async fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<GetPromptResponse, McpError> {
        let group_id = match Self::endpoint(&context)? {
            McpEndpoint::Management => {
                return Err(McpError::invalid_params(
                    "prompts are served on your connector group endpoints (/mcp/<group>)",
                    None,
                ));
            }
            McpEndpoint::Group { group_id, .. } => group_id,
        };
        let backends = self.group_backends(&context, &group_id).await?;
        let (ns, original) = request.name.split_once("__").ok_or_else(|| {
            McpError::invalid_params("prompt name must be namespaced as <server>__<prompt>", None)
        })?;

        let denied = self.denied_instances(&context).await;
        let backend = backends
            .iter()
            .find(|b| b.namespace == ns && !denied.contains(&b.instance_id))
            .ok_or_else(|| {
                McpError::invalid_params(format!("no enabled server with namespace '{ns}'"), None)
            })?;
        let t0 = std::time::Instant::now();
        let result = self
            .with_call_timeout(
                &request.name,
                backend.get_prompt(original.to_string(), request.arguments),
            )
            .await?
            .map_err(|e| {
                tracing::warn!(
                    namespace = %ns,
                    prompt = %request.name,
                    elapsed_ms = t0.elapsed().as_millis() as u64,
                    error = %format!("{e:#}"),
                    "proxied get_prompt failed"
                );
                McpError::internal_error(format!("{e:#}"), None)
            })?;
        tracing::debug!(
            namespace = %ns,
            prompt = %request.name,
            elapsed_ms = t0.elapsed().as_millis() as u64,
            "proxied get_prompt done"
        );
        self.check_response_size(&result)?;
        Ok(result.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server<'a>(
        namespace: &'a str,
        server: Option<&'a str>,
        custom: Option<&'a str>,
    ) -> ServerInstructions<'a> {
        ServerInstructions {
            namespace,
            display_name: namespace,
            server,
            custom,
        }
    }

    #[test]
    fn group_instructions_list_each_server_with_custom_text_last() {
        let text = compose_instructions(&[
            server("alpha", Some("Alpha says hi."), Some("  Be careful.  ")),
            server("beta", None, Some("Beta custom.")),
            server("gamma", Some("Gamma only."), None),
        ]);
        assert_eq!(
            text,
            format!(
                "{HUB_INSTRUCTIONS}\n\n\
                 ## alpha (tools prefixed alpha__)\n\nAlpha says hi.\n\nBe careful.\n\n\
                 ## beta (tools prefixed beta__)\n\nBeta custom.\n\n\
                 ## gamma (tools prefixed gamma__)\n\nGamma only."
            )
        );
    }

    #[test]
    fn servers_without_instructions_are_left_out() {
        let text = compose_instructions(&[
            server("quiet", None, Some("   ")),
            server("q2", Some(""), None),
        ]);
        assert_eq!(text, HUB_INSTRUCTIONS);
    }
}
