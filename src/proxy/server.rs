//! The aggregating MCP server handler. One instance per client session; it
//! lazily binds to the authenticated user and fans requests out to that user's
//! enabled backends, namespacing everything as `<server>__<tool>`. The
//! backends themselves are owned by the shared per-user pool
//! ([`crate::proxy::pool::BackendPool`]) — sessions only borrow snapshots, so
//! a reconnecting client reuses warm backends instead of cold-starting them.

use rmcp::model::{
    CacheScope, CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock,
    GetPromptRequestParams, GetPromptResponse, Icon, Implementation, InputRequiredResult,
    ListPromptsResult, ListResourceTemplatesResult, ListResourcesResult, ListToolsResult,
    PaginatedRequestParams, ProtocolVersion, ReadResourceRequestParams, ReadResourceResponse,
    SealOptions, ServerCapabilities, ServerConfig, SubscriptionFilter,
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
        let mb = self.state.config.limits.max_response_mb;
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
            .build();
        info.server_info = server_info;
        info.instructions = Some(
            "Aggregating MCP proxy. Tools and prompts are namespaced as \
             <server>__<name>, and resource URIs as hub://<server>/<uri>. \
             The base /mcp endpoint serves the hub__ management tools; each \
             connector group you define serves its servers' tools at \
             /mcp/<group> (see hub__list_groups)."
                .into(),
        );
        info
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
                // The calling client + origin come from the live request token (a
                // client may only manage its own connection label), not bound state.
                let caller = management::Caller {
                    user_id: &user_id,
                    handle: &handle,
                    admin,
                    client_id: authed.client_id.as_deref(),
                    request: &authed.request,
                };
                let op = request.name.strip_prefix("hub__").unwrap_or_default();
                let t0 = std::time::Instant::now();
                let result =
                    management::dispatch(&self.state, &caller, op, request.arguments).await;
                let kind = match &result {
                    Err(_) => Some(crate::metrics::ErrorKind::Error),
                    Ok(r) if r.is_error == Some(true) => Some(crate::metrics::ErrorKind::ToolError),
                    Ok(_) => None,
                };
                let user = if handle.is_empty() { &user_id } else { &handle };
                self.state
                    .metrics
                    .record_call(user, "hub", op, t0.elapsed(), kind);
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
        let progress_to = meta
            .get_progress_token()
            .map(|token| (context.peer.clone(), token));
        meta.remove("progressToken");
        let meta = (!meta.is_empty()).then_some(meta);

        // Is this a retry of a call the backend could not finish? The client
        // echoes the hub's own sealed state, which carries the backend's.
        let round = self.continuation(&request, &context)?;

        let t0 = std::time::Instant::now();
        let outcome = self
            .with_call_timeout(
                &request.name,
                backend.call_tool(
                    original.to_string(),
                    request.arguments,
                    meta,
                    progress_to,
                    round,
                ),
            )
            .await;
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
                return self.relay_input_request(input_required, &request.name, &context);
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
