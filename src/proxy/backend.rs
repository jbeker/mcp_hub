//! A single upstream backend connection (stdio subprocess or remote HTTP),
//! wrapped as an MCP client whose tools the hub re-exports under a namespace.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use axum::http::{header, HeaderValue};
use rmcp::model::{
    CallToolRequest, CallToolRequestParams, CallToolResult, ClientRequest, GetPromptRequestParams,
    GetPromptResult, Implementation, InitializeResult, InputRequiredResult, InputResponses,
    ProgressNotificationParam, Prompt, ProtocolVersion, ReadResourceRequestParams,
    ReadResourceResult, RequestMetaObject, Resource, ResourceContents, ResourceTemplate,
    ServerCapabilities, ServerResult, Tool,
};
use rmcp::service::{
    serve_client_with_lifecycle, ClientLifecycleMode, NotificationContext, PeerRequestOptions,
    RunningService,
};
use rmcp::transport::auth::{AuthClient, AuthorizationManager};
use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
use rmcp::transport::{ConfigureCommandExt, StreamableHttpClientTransport, TokioChildProcess};
use rmcp::RoleClient;
use tokio::sync::OwnedSemaphorePermit;

use crate::instances::ServerDef;
use crate::proxy::progress::{self, Progress, ProgressGuard, ProgressTarget};

/// What a backend answered a tool call with.
pub enum BackendCall {
    /// The call finished.
    Complete(CallToolResult),
    /// The call needs client-side input first; retry it with a [`CallRound`].
    InputRequired(InputRequiredResult),
}

/// One continuation of a multi round-trip call: what the client answered, and
/// the state the backend asked to have echoed back with it.
pub struct CallRound {
    pub input_responses: InputResponses,
    pub request_state: Option<String>,
}

/// A live connection to one backend MCP server.
pub struct Backend {
    /// The owning instance's stable id (for per-credential access control).
    pub instance_id: String,
    pub namespace: String,
    pub display_name: String,
    peer: RunningService<RoleClient, BackendClient>,
    /// Where this backend's progress notifications are routed from.
    progress: Progress,
    /// Released when the backend shuts down, freeing a global slot.
    _permit: OwnedSemaphorePermit,
}

impl Backend {
    /// Establish a connection for `def`, injecting `env` (decrypted secrets +
    /// non-secret config). The `permit` (a global backend slot) is held for the
    /// life of the connection. The backend is initialized and ready on success.
    /// `connect_timeout_secs` caps the spawn + `initialize` handshake (0 =
    /// unbounded); on expiry the half-started transport is dropped, killing a
    /// stdio child.
    #[allow(clippy::too_many_arguments)]
    pub async fn spawn(
        def: &ServerDef,
        env: &BTreeMap<String, String>,
        instance_id: String,
        namespace: String,
        display_name: String,
        permit: OwnedSemaphorePermit,
        sandbox: Option<&crate::sandbox::Sandbox>,
        env_dir: &str,
        config_file: Option<&str>,
        child_limits: crate::config::ChildLimits,
        connect_timeout_secs: u64,
        progress: Progress,
        oauth: Option<AuthorizationManager>,
    ) -> Result<Backend> {
        let peer = match def.transport.as_str() {
            "stdio" => {
                let cmd = stdio_command(
                    def,
                    env,
                    sandbox,
                    env_dir,
                    &instance_id,
                    config_file,
                    child_limits,
                )
                .with_context(|| format!("backend '{namespace}'"))?;
                let transport = TokioChildProcess::new(cmd)
                    .with_context(|| format!("spawning backend '{namespace}'"))?;
                init_with_timeout(
                    transport,
                    connect_timeout_secs,
                    progress.clone(),
                    instance_id.clone(),
                )
                .await
                .with_context(|| format!("initializing stdio backend '{namespace}'"))?
            }
            "http" => {
                let config = http_config(def, env, oauth.is_some())
                    .with_context(|| format!("backend '{namespace}'"))?;
                match oauth {
                    Some(manager) => init_with_timeout(
                        oauth_transport(manager, config)?,
                        connect_timeout_secs,
                        progress.clone(),
                        instance_id.clone(),
                    )
                    .await
                    .map_err(explain_auth_failure),
                    None => {
                        init_with_timeout(
                            StreamableHttpClientTransport::from_config(config),
                            connect_timeout_secs,
                            progress.clone(),
                            instance_id.clone(),
                        )
                        .await
                    }
                }
                .with_context(|| format!("connecting http backend '{namespace}'"))?
            }
            other => bail!("unsupported transport '{other}' for backend '{namespace}'"),
        };
        Ok(Backend {
            progress,
            instance_id,
            namespace,
            display_name,
            peer,
            _permit: permit,
        })
    }

    /// Try to start the backend once, complete the MCP `initialize` handshake,
    /// capture what the server advertises (a [`CapabilitiesSnapshot`]), then
    /// shut it straight back down — reporting why it failed. Unlike
    /// [`spawn`](Self::spawn), a failing stdio child's **stderr is captured** and
    /// folded into the error, so the caller sees the subprocess's own crash
    /// output (e.g. a Python traceback) rather than just "connection closed".
    /// Used by the "Test connection" and "Refresh capabilities" buttons so a
    /// user can verify a server starts without opening a fresh MCP client
    /// connection.
    ///
    /// [`CapabilitiesSnapshot`]: crate::instances::CapabilitiesSnapshot
    #[allow(clippy::too_many_arguments)]
    pub async fn probe(
        def: &ServerDef,
        env: &BTreeMap<String, String>,
        sandbox: Option<&crate::sandbox::Sandbox>,
        env_dir: &str,
        instance_id: &str,
        config_file: Option<&str>,
        child_limits: crate::config::ChildLimits,
        connect_timeout_secs: u64,
        oauth: Option<AuthorizationManager>,
    ) -> Result<crate::instances::CapabilitiesSnapshot> {
        match def.transport.as_str() {
            "stdio" => {
                let cmd = stdio_command(
                    def,
                    env,
                    sandbox,
                    env_dir,
                    instance_id,
                    config_file,
                    child_limits,
                )?;
                // Pipe stderr so we can surface the child's own error output if
                // it dies before answering `initialize`.
                let (transport, stderr) = TokioChildProcess::builder(cmd)
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                    .context("spawning backend")?;
                match init_with_timeout(
                    transport,
                    connect_timeout_secs,
                    Progress::default(),
                    instance_id.to_string(),
                )
                .await
                {
                    Ok(peer) => {
                        let snap = capture_snapshot(&peer).await;
                        let _ = peer.cancel().await;
                        Ok(snap)
                    }
                    Err(e) => {
                        let tail = match stderr {
                            Some(s) => read_stderr_tail(s).await,
                            None => String::new(),
                        };
                        if tail.is_empty() {
                            Err(e.context("initializing backend"))
                        } else {
                            Err(anyhow!("{e:#}\n--- server stderr ---\n{tail}"))
                        }
                    }
                }
            }
            "http" => {
                let config = http_config(def, env, oauth.is_some())?;
                let peer = match oauth {
                    Some(manager) => init_with_timeout(
                        oauth_transport(manager, config)?,
                        connect_timeout_secs,
                        Progress::default(),
                        instance_id.to_string(),
                    )
                    .await
                    .map_err(explain_auth_failure),
                    None => {
                        init_with_timeout(
                            StreamableHttpClientTransport::from_config(config),
                            connect_timeout_secs,
                            Progress::default(),
                            instance_id.to_string(),
                        )
                        .await
                    }
                }
                .context("connecting http backend")?;
                let snap = capture_snapshot(&peer).await;
                let _ = peer.cancel().await;
                Ok(snap)
            }
            other => bail!("unsupported transport '{other}'"),
        }
    }

    /// List this backend's tools, renamed into the hub namespace
    /// (`<namespace>__<tool>`).
    pub async fn list_namespaced_tools(&self) -> Result<Vec<Tool>> {
        let tools = self
            .peer
            .list_all_tools()
            .await
            .with_context(|| format!("listing tools for '{}'", self.namespace))?;
        Ok(tools
            .into_iter()
            .map(|mut t| {
                t.name = format!("{}__{}", self.namespace, t.name).into();
                t
            })
            .collect())
    }

    /// List this backend's resources, with each URI wrapped so it routes back
    /// here (`hub://<namespace>/<original-uri>`). A backend that exposes no
    /// resources (capability absent) contributes none rather than erroring.
    pub async fn list_namespaced_resources(&self) -> Result<Vec<Resource>> {
        let resources = self.peer.list_all_resources().await?;
        Ok(resources
            .into_iter()
            .map(|mut r| {
                r.uri = wrap_uri(&self.namespace, &r.uri);
                r
            })
            .collect())
    }

    /// List this backend's resource templates, with the URI template wrapped so
    /// that a filled-in URI still routes back here.
    pub async fn list_namespaced_resource_templates(&self) -> Result<Vec<ResourceTemplate>> {
        let templates = self.peer.list_all_resource_templates().await?;
        Ok(templates
            .into_iter()
            .map(|mut t| {
                t.uri_template = wrap_uri(&self.namespace, &t.uri_template);
                t
            })
            .collect())
    }

    /// Read a resource by its *original* (un-wrapped) URI. The URIs in the
    /// returned contents are re-wrapped so the client sees consistent identifiers.
    pub async fn read_resource(&self, original_uri: String) -> Result<ReadResourceResult> {
        let mut result = self
            .peer
            .read_resource(ReadResourceRequestParams::new(original_uri))
            .await
            .with_context(|| format!("reading resource on '{}'", self.namespace))?;
        for c in &mut result.contents {
            match c {
                ResourceContents::TextResourceContents { uri, .. }
                | ResourceContents::BlobResourceContents { uri, .. } => {
                    let wrapped = wrap_uri(&self.namespace, uri);
                    *uri = wrapped;
                }
                // ResourceContents is #[non_exhaustive] in rmcp 2.x; any future
                // variant without a URI to re-wrap passes through unchanged.
                _ => {}
            }
        }
        Ok(result)
    }

    /// List this backend's prompts, renamed into the hub namespace.
    pub async fn list_namespaced_prompts(&self) -> Result<Vec<Prompt>> {
        let prompts = self.peer.list_all_prompts().await?;
        Ok(prompts
            .into_iter()
            .map(|mut p| {
                p.name = format!("{}__{}", self.namespace, p.name);
                p
            })
            .collect())
    }

    /// Get a prompt by its *original* (un-namespaced) name.
    pub async fn get_prompt(
        &self,
        original_name: String,
        arguments: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> Result<GetPromptResult> {
        let mut params = GetPromptRequestParams::new(original_name);
        if let Some(arguments) = arguments {
            params = params.with_arguments(arguments);
        }
        self.peer
            .get_prompt(params)
            .await
            .with_context(|| format!("getting prompt on '{}'", self.namespace))
    }

    /// Call a tool on this backend by its *original* (un-namespaced) name.
    ///
    /// `meta` is the calling request's `_meta` minus its progress token, so any
    /// trace context (SEP-414) reaches the backend. `progress_to`, when set,
    /// says where this call's progress notifications go — the calling client, or
    /// the task that takes the call over; the route is registered under the token
    /// rmcp assigns to the upstream request, which is only knowable once the
    /// request is sent.
    /// `round` carries an MRTR continuation: the responses the client gave to
    /// this backend's previous input requests, and the state it asked to have
    /// echoed back.
    pub async fn call_tool(
        &self,
        original_name: String,
        arguments: Option<serde_json::Map<String, serde_json::Value>>,
        meta: Option<RequestMetaObject>,
        progress_to: Option<Arc<ProgressTarget>>,
        round: Option<CallRound>,
    ) -> Result<BackendCall> {
        let mut params = CallToolRequestParams::new(original_name);
        if let Some(arguments) = arguments {
            params = params.with_arguments(arguments);
        }
        params.meta = meta;
        if let Some(round) = round {
            params.input_responses = Some(round.input_responses);
            params.request_state = round.request_state;
        }
        let ctx = || format!("calling tool on '{}'", self.namespace);

        // Sent as a cancellable request purely to learn the progress token rmcp
        // assigned it; the response is then awaited exactly as `call_tool` does.
        let handle = self
            .peer
            .send_cancellable_request(
                ClientRequest::CallToolRequest(CallToolRequest::new(params)),
                PeerRequestOptions::no_options(),
            )
            .await
            .with_context(ctx)?;
        let _route: Option<ProgressGuard> = progress_to.and_then(|target| {
            self.progress.register(
                progress::route_key(&self.instance_id, &handle.progress_token),
                target,
            )
        });
        match handle.await_response().await.with_context(ctx)? {
            ServerResult::CallToolResult(result) => Ok(BackendCall::Complete(result)),
            // The backend needs something from a human before it can finish
            // (MRTR, SEP-2322). The hub does not answer it — the caller does —
            // so the request is handed back up untouched.
            ServerResult::InputRequiredResult(result) => Ok(BackendCall::InputRequired(result)),
            other => bail!("backend '{}' answered with {other:?}", self.namespace),
        }
    }

    /// Everything this live backend advertises (initialize result plus its
    /// tool/prompt/resource lists), for the persisted capabilities snapshot.
    /// Best-effort like [`probe`](Self::probe): a list that fails reads as empty.
    pub async fn capabilities_snapshot(&self) -> crate::instances::CapabilitiesSnapshot {
        capture_snapshot(&self.peer).await
    }

    /// Whether the connection's transport has closed underneath us (the stdio
    /// child died, the http stream dropped). A closed backend serves nothing
    /// and should be respawned.
    pub fn is_closed(&self) -> bool {
        self.peer.is_transport_closed()
    }

    /// Cleanly shut down the backend connection.
    pub async fn shutdown(self) {
        let _ = self.peer.cancel().await;
    }
}

/// The hub's MCP *client* side, one per backend connection.
///
/// It declares elicitation and nothing else: sampling and roots are deprecated
/// upstream and unsupported by Claude, while an elicitation is something a proxy
/// can genuinely carry — the backend's request goes to whichever client made the
/// call, and that client's answer comes back. Its other job is relaying progress
/// for an in-flight call.
#[derive(Clone)]
pub struct BackendClient {
    progress: Progress,
    /// This backend's instance id, which scopes its connection-local progress
    /// tokens in the shared routing table.
    instance_id: String,
}

impl BackendClient {
    pub fn new(progress: Progress, instance_id: String) -> Self {
        Self {
            progress,
            instance_id,
        }
    }
}

impl rmcp::ClientHandler for BackendClient {
    /// Tell backends the hub can carry an elicitation. The hub never answers
    /// one itself: it relays the request to whichever client made the call and
    /// relays the answer back (see `HubProxy::call_tool`). A pooled backend is
    /// shared between a user's clients, so this is a statement about the hub,
    /// not about the client on the other end — a caller that cannot answer gets
    /// a tool error saying so.
    fn get_info(&self) -> rmcp::model::ClientConfig {
        let mut info = rmcp::model::ClientConfig::default();
        info.capabilities.elicitation = Some(
            rmcp::model::ElicitationCapability::new()
                .with_form(rmcp::model::FormElicitationCapability::new())
                .with_url(rmcp::model::UrlElicitationCapability::new()),
        );
        info.client_info = Implementation::new("mcp-hub", env!("CARGO_PKG_VERSION"));
        info
    }

    async fn on_progress(
        &self,
        params: ProgressNotificationParam,
        _context: NotificationContext<RoleClient>,
    ) {
        let key = progress::route_key(&self.instance_id, &params.progress_token);
        self.progress.forward(&key, params).await;
    }
}

/// Run rmcp's client `initialize` handshake under a wall-clock cap (0 = no
/// cap). On expiry the half-built connection is dropped — for stdio that kills
/// the child via its cleanup guard — and a plain "timed out" error is returned.
async fn init_with_timeout<T, E, A>(
    transport: T,
    secs: u64,
    progress: Progress,
    instance_id: String,
) -> Result<RunningService<RoleClient, BackendClient>>
where
    T: rmcp::transport::IntoTransport<RoleClient, E, A>,
    E: std::error::Error + Send + Sync + 'static,
{
    // `Auto`: probe with `server/discover` and fall back to `initialize` when
    // the backend answers that it is legacy. 2026-07-28 is worth preferring
    // because only that revision lets a backend ask the user for input mid-call
    // (MRTR). A backend that answers the probe neither way delays the connect
    // until the SDK's ten-second discover timeout, which `secs` then bounds.
    let fut = serve_client_with_lifecycle(
        BackendClient::new(progress, instance_id),
        transport,
        ClientLifecycleMode::Auto {
            preferred_versions: vec![ProtocolVersion::V_2026_07_28],
            legacy_version: Some(ProtocolVersion::LATEST_WITH_INITIALIZE),
        },
    );
    if secs == 0 {
        return Ok(fut.await?);
    }
    match tokio::time::timeout(std::time::Duration::from_secs(secs), fut).await {
        Ok(r) => Ok(r?),
        Err(_) => Err(anyhow!("initialize timed out after {secs}s")),
    }
}

/// Read everything the just-initialized backend advertises. Each list call is
/// gated on the advertised capability *and* error-tolerant: a server that
/// doesn't support prompts/resources (or errors mid-list) contributes empty
/// lists rather than failing the probe — the probe's job is still "did it
/// start"; the snapshot is best-effort extra.
async fn capture_snapshot(
    peer: &RunningService<RoleClient, BackendClient>,
) -> crate::instances::CapabilitiesSnapshot {
    // What the peer told us at initialize. rmcp reports this as `ServerPeerInfo`,
    // whose `server_info` is optional (a 2026-07-28 peer need not identify
    // itself); the stored snapshot keeps the `initialize`-result shape, so an
    // anonymous peer gets an empty implementation rather than the hub's own.
    let server = match peer.peer_info().as_deref().cloned() {
        Some(info) => {
            let mut r = InitializeResult::new(info.capabilities)
                .with_protocol_version(info.protocol_version)
                // A peer that did not name itself gets an empty implementation,
                // never the hub's own (which is what the default would be).
                .with_server_info(info.server_info.unwrap_or(Implementation::new("", "")));
            if let Some(instructions) = info.instructions {
                r = r.with_instructions(instructions);
            }
            r
        }
        None => InitializeResult::new(ServerCapabilities::default()),
    };
    let caps = server.capabilities.clone();
    let tools = if caps.tools.is_some() {
        peer.list_all_tools().await.unwrap_or_else(|e| {
            tracing::warn!(error = %e, "listing tools for snapshot");
            Vec::new()
        })
    } else {
        Vec::new()
    };
    let prompts = if caps.prompts.is_some() {
        peer.list_all_prompts().await.unwrap_or_else(|e| {
            tracing::warn!(error = %e, "listing prompts for snapshot");
            Vec::new()
        })
    } else {
        Vec::new()
    };
    let (resources, resource_templates) = if caps.resources.is_some() {
        (
            peer.list_all_resources().await.unwrap_or_else(|e| {
                tracing::warn!(error = %e, "listing resources for snapshot");
                Vec::new()
            }),
            peer.list_all_resource_templates()
                .await
                .unwrap_or_else(|e| {
                    tracing::warn!(error = %e, "listing resource templates for snapshot");
                    Vec::new()
                }),
        )
    } else {
        (Vec::new(), Vec::new())
    };
    crate::instances::CapabilitiesSnapshot {
        fetched_at: crate::util::now_unix(),
        server,
        tools,
        prompts,
        resources,
        resource_templates,
    }
}

/// Build the `Command` for an stdio backend: the configured command + args, a
/// cleared environment with only the injected vars (+ `PATH`), and — when a
/// sandbox is active — a drop to the per-user UID with caches/HOME pointed at a
/// writable per-UID directory.
///
/// When `config_file` is set, its contents are written into a fresh per-instance
/// working directory (which becomes the child's `cwd`), and its absolute path is
/// injected as `MCP_CONFIG_FILE` — available both for `${MCP_CONFIG_FILE}`
/// expansion in the command line and to the child's environment.
fn stdio_command(
    def: &ServerDef,
    env: &BTreeMap<String, String>,
    sandbox: Option<&crate::sandbox::Sandbox>,
    env_dir: &str,
    instance_id: &str,
    config_file: Option<&str>,
    child_limits: crate::config::ChildLimits,
) -> Result<tokio::process::Command> {
    let program = def
        .command
        .clone()
        .ok_or_else(|| anyhow!("stdio backend has no command"))?;

    let mut env = env.clone();

    // Every stdio backend gets its own persistent HOME, so a tool that caches
    // credentials/state under `$HOME` (e.g. mcp-remote's `~/.mcp-auth`, keyed
    // only by destination URL) cannot collide with another instance of the same
    // server pointed at the same endpoint. Per-instance, never wiped between
    // spawns so the cached state can be reused across restarts.
    let home = ensure_home(env_dir, instance_id, sandbox).context("preparing instance HOME")?;

    // If a config file is attached, write it into a fresh working directory and
    // expose its path before expanding `${MCP_CONFIG_FILE}` in the command line.
    let workdir = match config_file {
        Some(content) => {
            let path = write_config_file(env_dir, instance_id, content, sandbox)
                .context("writing config file")?;
            env.insert(
                crate::instances::CONFIG_FILE_ENV.to_string(),
                path.0.to_string_lossy().into_owned(),
            );
            Some(path.1)
        }
        None => None,
    };

    // Substitute `${VAR}` references in the command line and in env-var *values*
    // against the configured env (secrets + non-secret config + MCP_CONFIG_FILE),
    // so a user can write e.g. `${TOOL_HOME}/bin/server` as the command or
    // `GOOGLE_APPLICATION_CREDENTIALS=${MCP_CONFIG_FILE}` as an env var. Each
    // value expands against the whole map in a single pass; unknown references
    // are left literal (see `expand_vars`).
    let program = crate::util::expand_vars(&program, &env);
    let args: Vec<String> = def
        .args
        .iter()
        .map(|a| crate::util::expand_vars(a, &env))
        .collect();
    let sandbox = sandbox.cloned();
    Ok(tokio::process::Command::new(&program).configure(|c| {
        c.args(&args);
        // Don't leak the hub's own environment into the child.
        c.env_clear();
        for (k, v) in &env {
            c.env(k, crate::util::expand_vars(v, &env));
        }
        // Preserve PATH so `uvx`/`npx` can find interpreters.
        if let Ok(path) = std::env::var("PATH") {
            c.env("PATH", path);
        }
        // Run from the per-instance working directory so a config file written
        // there is discoverable by tools that look in their cwd.
        if let Some(dir) = &workdir {
            c.current_dir(dir);
        }
        // Point HOME at the per-instance directory (always — even off-sandbox,
        // where the child would otherwise inherit the hub's HOME). This isolates
        // anything a backend caches under `$HOME`. Package caches stay shared via
        // the explicit UV_CACHE_DIR / npm_config_cache / XDG_CACHE_HOME below.
        c.env("HOME", &home);
        // Belt-and-suspenders for mcp-remote builds that resolve their config
        // dir before consulting HOME: pin it into the per-instance HOME too.
        c.env("MCP_REMOTE_CONFIG_DIR", home.join(".mcp-auth"));
        // Apply per-child resource caps in the forked child, before the uid
        // drop below (std runs user `pre_exec` hooks before its own uid/gid
        // change). Setting limits while still privileged is what lets them
        // hold against the unprivileged sandbox UID. No-op when nothing is set.
        if child_limits.any() {
            // SAFETY: the closure only calls `setrlimit`, which is a single
            // async-signal-safe syscall — valid in the post-fork/pre-exec child.
            unsafe {
                c.pre_exec(move || apply_child_limits(child_limits));
            }
        }
        // Drop the child to its per-user sandbox UID. HOME is the per-instance
        // dir set above; the package caches stay shared across this user's
        // instances (pointed at the sandbox cache_dir) so a duplicate server
        // doesn't trigger a fresh uv/npm download.
        if let Some(sb) = &sandbox {
            c.uid(sb.uid);
            c.gid(sb.gid);
            c.env("USER", "mcp-sandbox");
            c.env("XDG_CACHE_HOME", &sb.cache_dir);
            c.env("UV_CACHE_DIR", format!("{}/uv", sb.cache_dir));
            c.env("npm_config_cache", format!("{}/npm", sb.cache_dir));
        }
    }))
}

/// Apply the configured `setrlimit` caps. Runs in the forked child between
/// `fork` and `exec`, so it must stay async-signal-safe: it does nothing but
/// issue `setrlimit` syscalls. A failure aborts the spawn (the child reports
/// the errno back through the standard `pre_exec` channel).
#[cfg(unix)]
fn apply_child_limits(limits: crate::config::ChildLimits) -> std::io::Result<()> {
    // The resource-id type differs across platforms (glibc `__rlimit_resource_t`
    // vs `c_int`); leave it for the closure to infer from the `RLIMIT_*`
    // constants so this compiles on the dev host and the Linux target alike.
    let set = |resource, value: u64| -> std::io::Result<()> {
        let rl = libc::rlimit {
            rlim_cur: value as libc::rlim_t,
            rlim_max: value as libc::rlim_t,
        };
        // SAFETY: `rl` is a valid, fully-initialized rlimit for the duration
        // of the call.
        if unsafe { libc::setrlimit(resource, &rl) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    };
    if let Some(n) = limits.max_procs {
        set(libc::RLIMIT_NPROC, n)?;
    }
    if let Some(mb) = limits.max_mem_mb {
        set(libc::RLIMIT_DATA, mb.saturating_mul(1024 * 1024))?;
    }
    if let Some(s) = limits.max_cpu_secs {
        set(libc::RLIMIT_CPU, s)?;
    }
    if let Some(mb) = limits.max_file_mb {
        set(libc::RLIMIT_FSIZE, mb.saturating_mul(1024 * 1024))?;
    }
    Ok(())
}

/// The per-instance working directory used to host a config file.
fn workdir_path(env_dir: &str, instance_id: &str) -> std::path::PathBuf {
    std::path::Path::new(env_dir)
        .join("workdir")
        .join(instance_id)
}

/// The per-instance HOME directory. Unlike [`workdir_path`] (recreated on every
/// spawn to host a fresh config file), this persists so a backend can reuse the
/// state it caches under `$HOME` — e.g. mcp-remote's `~/.mcp-auth` — across
/// restarts. Keying it by `instance_id` keeps two instances of the same server
/// from sharing that state even when they target the identical endpoint.
fn home_path(env_dir: &str, instance_id: &str) -> std::path::PathBuf {
    std::path::Path::new(env_dir).join("home").join(instance_id)
}

/// Ensure the instance's HOME directory exists and, when a sandbox is active, is
/// owned by the sandbox UID and locked to `0700` so only that UID can read the
/// credentials a backend caches there. Idempotent — runs on every spawn, so an
/// existing directory is re-tightened. Returns the path to use as `HOME`.
fn ensure_home(
    env_dir: &str,
    instance_id: &str,
    sandbox: Option<&crate::sandbox::Sandbox>,
) -> std::io::Result<std::path::PathBuf> {
    let home = home_path(env_dir, instance_id);
    std::fs::create_dir_all(&home)?;
    if let Some(sb) = sandbox {
        crate::sandbox::chown(&home, sb.uid, sb.gid)?;
        crate::sandbox::set_private(&home)?;
    }
    Ok(home)
}

/// Best-effort removal of an instance's HOME directory (e.g. on delete), so the
/// credentials a backend cached there do not linger after the instance is gone.
pub fn remove_home(env_dir: &str, instance_id: &str) {
    let _ = std::fs::remove_dir_all(home_path(env_dir, instance_id));
}

/// (Re)create the instance's working directory and write `content` into it under
/// the fixed config-file name. Returns `(file_path, workdir)`. The directory is
/// recreated from scratch on every spawn so a stale file is never left behind.
/// When a sandbox is active the directory and file are chowned to the sandbox
/// UID and the directory locked to `0700`, so only that UID can read it.
fn write_config_file(
    env_dir: &str,
    instance_id: &str,
    content: &str,
    sandbox: Option<&crate::sandbox::Sandbox>,
) -> std::io::Result<(std::path::PathBuf, std::path::PathBuf)> {
    let workdir = workdir_path(env_dir, instance_id);
    let _ = std::fs::remove_dir_all(&workdir);
    std::fs::create_dir_all(&workdir)?;
    let file = workdir.join(crate::instances::CONFIG_FILE_NAME);
    std::fs::write(&file, content)?;
    if let Some(sb) = sandbox {
        crate::sandbox::chown(&workdir, sb.uid, sb.gid)?;
        crate::sandbox::chown(&file, sb.uid, sb.gid)?;
        crate::sandbox::set_private(&workdir)?;
    }
    Ok((file, workdir))
}

/// Best-effort removal of an instance's working directory (e.g. on delete), so a
/// decrypted config file does not linger on disk after the instance is gone.
pub fn remove_workdir(env_dir: &str, instance_id: &str) {
    let _ = std::fs::remove_dir_all(workdir_path(env_dir, instance_id));
}

/// Env var holding an http backend's credential, sent as the `Authorization`
/// header.
const AUTH_KEY: &str = "AUTHORIZATION";
/// Env var overriding the `Authorization` scheme. Defaults to `Bearer`.
const AUTH_METHOD_KEY: &str = "AUTHORIZATION_METHOD";

/// Build the Streamable-HTTP transport config for an http backend, applying the
/// `AUTHORIZATION` env var as the credential if present. The scheme is `Bearer`
/// unless `AUTHORIZATION_METHOD` overrides it (e.g. `Basic`). (Returns the
/// config rather than the transport so the concrete reqwest-backed type need not
/// be named at the call sites.)
///
/// `Bearer` goes through rmcp's `auth_header`, which its reqwest client turns
/// into `Authorization: Bearer <value>`; any other scheme has to be written as a
/// custom header, since `auth_header` cannot express one. The two are mutually
/// exclusive — setting both would emit two `Authorization` headers.
///
/// With `oauth` set the credential comes from the instance's stored grant
/// instead (see [`oauth_transport`]), and `AUTHORIZATION` is ignored: sending
/// both would put two credentials on one request.
fn http_config(
    def: &ServerDef,
    env: &BTreeMap<String, String>,
    oauth: bool,
) -> Result<StreamableHttpClientTransportConfig> {
    let url = def
        .url
        .clone()
        .ok_or_else(|| anyhow!("http backend has no url"))?;
    let mut config = StreamableHttpClientTransportConfig::with_uri(url);
    if oauth {
        return Ok(config);
    }
    if let Some(auth) = env.get(AUTH_KEY).filter(|v| !v.is_empty()) {
        let scheme = env
            .get(AUTH_METHOD_KEY)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("Bearer");
        if scheme.eq_ignore_ascii_case("Bearer") {
            config = config.auth_header(strip_scheme(auth, "Bearer"));
        } else {
            validate_scheme(scheme)?;
            let value = format!("{scheme} {}", strip_scheme(auth, scheme));
            let mut header_value = HeaderValue::from_str(&value).map_err(|_| {
                anyhow!("{AUTH_KEY} contains characters that are not valid in an HTTP header")
            })?;
            header_value.set_sensitive(true);
            config = config.custom_headers(HashMap::from([(header::AUTHORIZATION, header_value)]));
        }
    }
    Ok(config)
}

/// The Streamable-HTTP transport for a backend that authenticates with an
/// OAuth grant. rmcp's `AuthClient` asks the manager for an access token before
/// each request — refreshing it through the instance's credential store when it
/// is about to expire — and retries once with a fresh token if the server
/// rejects the one it sent.
///
/// The inner client refuses redirects. rmcp's default follows same-origin 307
/// and 308, but that client is not nameable from here, and a bearer token is
/// the one thing that should never follow a redirect it was not issued for.
fn oauth_transport(
    manager: AuthorizationManager,
    config: StreamableHttpClientTransportConfig,
) -> Result<StreamableHttpClientTransport<AuthClient<reqwest::Client>>> {
    let http = reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("building http client")?;
    Ok(StreamableHttpClientTransport::with_client(
        AuthClient::new(http, manager),
        config,
    ))
}

/// Turn an OAuth backend's connect failure into something a user can act on.
/// A grant that is gone, expired beyond refresh, or revoked surfaces from rmcp
/// as the server's 401 challenge; say what to do about it instead.
fn explain_auth_failure(e: anyhow::Error) -> anyhow::Error {
    let text = format!("{e:#}").to_ascii_lowercase();
    if text.contains("authorization required") || text.contains("auth required") {
        anyhow!("{}", crate::upstream_oauth::NEEDS_AUTHORIZATION)
    } else {
        e
    }
}

/// Reject an `AUTHORIZATION_METHOD` that is not a bare auth scheme. Per RFC 7235
/// a scheme is a `token`, so this also rules out the spaces and CR/LF that would
/// otherwise let a scheme smuggle extra headers into the request.
fn validate_scheme(scheme: &str) -> Result<()> {
    let is_token = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c);
    if scheme.chars().all(is_token) {
        Ok(())
    } else {
        Err(anyhow!(
            "{AUTH_METHOD_KEY} must be a bare auth scheme such as 'Bearer' or 'Basic', got '{scheme}'"
        ))
    }
}

/// Drain a failed child's stderr (bounded in time and size) and return the tail
/// — the end of a traceback is the useful part. Char-safe truncation.
async fn read_stderr_tail(mut stderr: tokio::process::ChildStderr) -> String {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        stderr.read_to_end(&mut buf),
    )
    .await;
    let text = String::from_utf8_lossy(&buf);
    // Keep the last ~3000 characters without splitting a UTF-8 boundary.
    let kept: Vec<char> = text.trim().chars().rev().take(3000).collect();
    kept.into_iter().rev().collect()
}

/// Wrap a backend resource URI so it routes back to its namespace.
///
/// Resources are identified by opaque URI (unlike tools/prompts, which have
/// names), so to fan `read_resource` back to the right backend we prefix the
/// URI with `hub://<namespace>/`. The client round-trips the wrapped string
/// verbatim — including after filling in a URI template — so [`unwrap_uri`]
/// always recovers the namespace and the original URI.
pub(crate) fn wrap_uri(namespace: &str, original: &str) -> String {
    format!("hub://{namespace}/{original}")
}

/// Recover `(namespace, original_uri)` from a wrapped URI. Returns `None` if the
/// URI was not produced by [`wrap_uri`]. Namespaces never contain `/`, so the
/// first segment is unambiguous.
pub(crate) fn unwrap_uri(wrapped: &str) -> Option<(&str, &str)> {
    wrapped.strip_prefix("hub://")?.split_once('/')
}

/// Strip a leading `<scheme> ` (case-insensitive) from a credential, so a value
/// entered as either `Basic abc` or `abc` yields the same header. Only the
/// scheme actually in use is stripped — a mismatched prefix is left alone rather
/// than guessed at.
fn strip_scheme(value: &str, scheme: &str) -> String {
    let trimmed = value.trim();
    match trimmed.split_once(' ') {
        Some((first, rest)) if first.eq_ignore_ascii_case(scheme) => rest.trim().to_string(),
        _ => trimmed.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stdio_def(command: &str, args: &[&str]) -> ServerDef {
        ServerDef {
            name: "t".into(),
            description: String::new(),
            transport: "stdio".into(),
            command: Some(command.into()),
            args: args.iter().map(|s| s.to_string()).collect(),
            url: None,
            runtime: "test".into(),
            repo: None,
            git_ref: None,
            entry: None,
            module: None,
            connect_timeout_secs: None,
            auth: None,
        }
    }

    /// A stdio backend that dies before answering `initialize` surfaces its own
    /// stderr in the probe error — this is what the Test-connection button shows.
    #[tokio::test]
    async fn probe_captures_stderr_from_a_crashing_backend() {
        let def = stdio_def("sh", &["-c", "echo BOOM_MARKER >&2; exit 1"]);
        let err = Backend::probe(
            &def,
            &BTreeMap::new(),
            None,
            "/tmp",
            "probe-test",
            None,
            Default::default(),
            20,
            None,
        )
        .await
        .expect_err("a backend that exits should fail to probe");
        let msg = format!("{err:#}");
        assert!(msg.contains("BOOM_MARKER"), "stderr not captured: {msg}");
    }

    /// A config file is written into the child's working directory and its path
    /// exposed as `$MCP_CONFIG_FILE`. The probe command reads the file via that
    /// var and, on a match, echoes a marker to stderr — which the probe captures.
    #[tokio::test]
    async fn config_file_is_written_and_exposed_via_env() {
        let env_dir = std::env::temp_dir().join(format!("mcphub-cfgtest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&env_dir);
        std::fs::create_dir_all(&env_dir).unwrap();

        let def = stdio_def(
            "sh",
            &[
                "-c",
                // Reads the file via $MCP_CONFIG_FILE and via the cwd-relative name.
                "if [ \"$(cat \"$MCP_CONFIG_FILE\")\" = \"FILECONTENT\" ] && \
                  [ \"$(cat config)\" = \"FILECONTENT\" ]; then echo CONFIG_OK >&2; fi; exit 1",
            ],
        );
        let err = Backend::probe(
            &def,
            &BTreeMap::new(),
            None,
            env_dir.to_str().unwrap(),
            "cfg-inst",
            Some("FILECONTENT"),
            Default::default(),
            20,
            None,
        )
        .await
        .expect_err("the probe command always exits 1");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("CONFIG_OK"),
            "config file/env not wired: {msg}"
        );

        // The file landed in the per-instance working directory.
        let file = env_dir.join("workdir").join("cfg-inst").join("config");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "FILECONTENT");
        std::fs::remove_dir_all(&env_dir).ok();
    }

    /// `${VAR}` references in env-var *values* are expanded against the launch
    /// env, including `${MCP_CONFIG_FILE}` — so a tool that reads its config path
    /// from an env var (Google ADC's GOOGLE_APPLICATION_CREDENTIALS) works
    /// without a shell wrapper. The probe command confirms the expanded value
    /// equals the real config path and that a plain cross-reference resolves.
    #[tokio::test]
    async fn env_values_expand_vars_including_config_file_path() {
        let env_dir = std::env::temp_dir().join(format!("mcphub-envexp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&env_dir);
        std::fs::create_dir_all(&env_dir).unwrap();

        let mut env = BTreeMap::new();
        // References the injected config-file path...
        env.insert("GAC".to_string(), "${MCP_CONFIG_FILE}".to_string());
        // ...and a plain cross-reference between two configured vars.
        env.insert("BASE".to_string(), "hello".to_string());
        env.insert("DERIVED".to_string(), "${BASE}-world".to_string());

        let def = stdio_def(
            "sh",
            &[
                "-c",
                "[ \"$GAC\" = \"$MCP_CONFIG_FILE\" ] && [ \"$DERIVED\" = \"hello-world\" ] \
                  && echo ENVEXPAND_OK >&2; exit 1",
            ],
        );
        let err = Backend::probe(
            &def,
            &env,
            None,
            env_dir.to_str().unwrap(),
            "envexp-inst",
            Some("CREDS"),
            Default::default(),
            20,
            None,
        )
        .await
        .expect_err("the probe command always exits 1");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("ENVEXPAND_OK"),
            "env values not expanded: {msg}"
        );
        std::fs::remove_dir_all(&env_dir).ok();
    }

    /// The `pre_exec` `setrlimit` hook actually reaches the subprocess: a child
    /// asked to report its own `RLIMIT_FSIZE` sees the configured cap rather
    /// than "unlimited". Reporting the observed limit is more robust than
    /// relying on SIGXFSZ timing through a shell. Linux-only — the limits are a
    /// no-op on the dev host's non-Linux targets.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn child_resource_limit_reaches_the_subprocess() {
        // `ulimit -f` prints the file-size limit (in blocks) the child runs
        // under; with no cap it would print "unlimited".
        let def = stdio_def(
            "sh",
            &["-c", "printf 'RLIMIT_F=%s\\n' \"$(ulimit -f)\" >&2; exit 1"],
        );
        let limits = crate::config::ChildLimits {
            max_file_mb: Some(1),
            ..Default::default()
        };
        let err = Backend::probe(
            &def,
            &BTreeMap::new(),
            None,
            "/tmp",
            "rlimit-inst",
            None,
            limits,
            20,
            None,
        )
        .await
        .expect_err("the probe command always exits 1");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("RLIMIT_F="),
            "child did not report its limit: {msg}"
        );
        assert!(
            !msg.contains("RLIMIT_F=unlimited"),
            "file-size limit was not applied: {msg}"
        );
    }

    /// Each stdio backend runs with `HOME` pointed at its own per-instance
    /// directory, so two instances of the same server (same command, same
    /// endpoint) can't collide on state a tool caches under `$HOME` — the
    /// mcp-remote `~/.mcp-auth` leak this guards against. The child echoes its
    /// `$HOME` to stderr, which the probe captures.
    #[tokio::test]
    async fn home_is_per_instance() {
        let env_dir = std::env::temp_dir().join(format!("mcphub-hometest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&env_dir);
        std::fs::create_dir_all(&env_dir).unwrap();

        let def = stdio_def("sh", &["-c", "printf 'HOME=%s\\n' \"$HOME\" >&2; exit 1"]);
        let env = BTreeMap::new();
        let ed = env_dir.to_str().unwrap();
        let a = format!(
            "{:#}",
            Backend::probe(
                &def,
                &env,
                None,
                ed,
                "inst-a",
                None,
                Default::default(),
                20,
                None
            )
            .await
            .expect_err("probe always exits 1")
        );
        let b = format!(
            "{:#}",
            Backend::probe(
                &def,
                &env,
                None,
                ed,
                "inst-b",
                None,
                Default::default(),
                20,
                None
            )
            .await
            .expect_err("probe always exits 1")
        );
        // Each child saw a HOME under <env_dir>/home/<its own id> — and the two
        // differ, which is the whole point.
        assert!(
            a.contains(&format!(
                "HOME={}",
                env_dir.join("home").join("inst-a").display()
            )),
            "{a}"
        );
        assert!(
            b.contains(&format!(
                "HOME={}",
                env_dir.join("home").join("inst-b").display()
            )),
            "{b}"
        );
        // The directories are created and persist (not wiped between spawns).
        assert!(env_dir.join("home").join("inst-a").is_dir());
        assert!(env_dir.join("home").join("inst-b").is_dir());
        std::fs::remove_dir_all(&env_dir).ok();
    }

    #[test]
    fn strip_scheme_is_case_insensitive_and_only_strips_its_own_scheme() {
        assert_eq!(strip_scheme("Bearer abc", "Bearer"), "abc");
        assert_eq!(strip_scheme("bearer  abc ", "Bearer"), "abc");
        assert_eq!(strip_scheme("abc", "Bearer"), "abc");
        assert_eq!(strip_scheme("Basic dXNlcjpwYXNz", "Basic"), "dXNlcjpwYXNz");
        // A prefix that is not the scheme in use is part of the credential.
        assert_eq!(strip_scheme("Bearer abc", "Basic"), "Bearer abc");
    }

    fn http_def(url: &str) -> ServerDef {
        ServerDef {
            name: "t".into(),
            description: String::new(),
            transport: "http".into(),
            command: None,
            args: Vec::new(),
            url: Some(url.into()),
            runtime: "test".into(),
            repo: None,
            git_ref: None,
            entry: None,
            module: None,
            connect_timeout_secs: None,
            auth: None,
        }
    }

    fn config_for(env: &[(&str, &str)]) -> Result<StreamableHttpClientTransportConfig> {
        let env: BTreeMap<String, String> = env
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        http_config(&http_def("https://example.net/mcp"), &env, false)
    }

    /// The custom `Authorization` header value, if one was set.
    fn custom_auth(config: &StreamableHttpClientTransportConfig) -> Option<&str> {
        config
            .custom_headers
            .get(&header::AUTHORIZATION)
            .map(|v| v.to_str().unwrap())
    }

    /// Without `AUTHORIZATION_METHOD` the credential stays on rmcp's bearer
    /// path, which re-adds the `Bearer ` prefix — so it is stripped here.
    #[test]
    fn bearer_is_the_default_scheme() {
        for env in [
            vec![("AUTHORIZATION", "t")],
            vec![("AUTHORIZATION", "Bearer t")],
            vec![("AUTHORIZATION", "t"), ("AUTHORIZATION_METHOD", "Bearer")],
            vec![("AUTHORIZATION", "t"), ("AUTHORIZATION_METHOD", "bearer")],
            // An empty override falls back to the default rather than erroring.
            vec![("AUTHORIZATION", "t"), ("AUTHORIZATION_METHOD", "  ")],
        ] {
            let config = config_for(&env).unwrap();
            assert_eq!(config.auth_header.as_deref(), Some("t"), "{env:?}");
            assert!(custom_auth(&config).is_none(), "{env:?}");
        }
    }

    /// A non-Bearer scheme moves to a custom header, and must not also set
    /// `auth_header` — that would send two `Authorization` headers.
    #[test]
    fn other_schemes_become_a_custom_authorization_header() {
        for (value, method, expected) in [
            ("dXNlcjpwYXNz", "Basic", "Basic dXNlcjpwYXNz"),
            // Already prefixed by the user: not doubled.
            ("Basic dXNlcjpwYXNz", "Basic", "Basic dXNlcjpwYXNz"),
            ("abc123", "Token", "Token abc123"),
            ("abc123", "ApiKey", "ApiKey abc123"),
        ] {
            let config =
                config_for(&[("AUTHORIZATION", value), ("AUTHORIZATION_METHOD", method)]).unwrap();
            assert_eq!(custom_auth(&config), Some(expected));
            assert_eq!(config.auth_header, None, "{method}");
        }
    }

    /// A scheme is a bare RFC 7235 token; anything else is a config error rather
    /// than a chance to smuggle a second header into the request.
    #[test]
    fn a_malformed_scheme_is_rejected() {
        for method in ["Bad Scheme", "Basic\r\nX-Evil: 1", "Ba,sic", "Basic\ttoken"] {
            let err = match config_for(&[("AUTHORIZATION", "t"), ("AUTHORIZATION_METHOD", method)])
            {
                Err(e) => e,
                Ok(c) => panic!("{method:?} should have been rejected, got {c:?}"),
            };
            assert!(
                err.to_string().contains("AUTHORIZATION_METHOD"),
                "{err} ({method:?})"
            );
        }
        // Surrounding whitespace is not malformed, just untidy.
        let config =
            config_for(&[("AUTHORIZATION", "t"), ("AUTHORIZATION_METHOD", " Basic\n")]).unwrap();
        assert_eq!(custom_auth(&config), Some("Basic t"));
    }

    /// The scheme alone authorizes nothing — without a credential no header is
    /// sent at all.
    #[test]
    fn no_credential_means_no_header() {
        for env in [
            vec![("AUTHORIZATION_METHOD", "Basic")],
            vec![("AUTHORIZATION", ""), ("AUTHORIZATION_METHOD", "Basic")],
            vec![],
        ] {
            let config = config_for(&env).unwrap();
            assert_eq!(config.auth_header, None, "{env:?}");
            assert!(custom_auth(&config).is_none(), "{env:?}");
        }
    }
}
