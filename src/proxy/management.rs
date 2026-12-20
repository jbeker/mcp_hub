//! The built-in management MCP interface, exposed under the reserved `hub`
//! namespace. These tools let any MCP client configure the hub programmatically,
//! acting on the token's user. Catalog/user administration is gated on `admin`.

use std::sync::Arc;

use std::collections::BTreeMap;

use rmcp::model::{CallToolResult, ContentBlock, JsonObject, Tool, ToolAnnotations};
use rmcp::ErrorData as McpError;
use serde_json::{json, Value};

use crate::auth::RequestInfo;
use crate::instances::{self, ServerDef};
use crate::AppState;
use crate::{invites, users};

/// Who is making a management call, for authorization and audit logging.
pub struct Caller<'a> {
    pub user_id: &'a str,
    pub handle: &'a str,
    pub admin: bool,
    /// The OAuth client this call came through (`None` for a personal token).
    pub client_id: Option<&'a str>,
    pub request: &'a RequestInfo,
}

/// Build the list of management tools available to the caller.
pub fn tools(admin: bool) -> Vec<Tool> {
    let mut t = vec![
        tool(
            "hub__whoami",
            "Show the current user and their configured servers.",
            schema(json!({}), &[]),
        ),
        tool(
            "hub__list_my_servers",
            "List your configured servers, their launch command and status. An \
             http server that authenticates with OAuth reports 'auth': 'oauth' \
             and whether the hub holds a grant ('oauth_status').",
            schema(json!({}), &[]),
        ),
        tool(
            "hub__add_server",
            "Add one of your own MCP servers. For stdio, give a 'command' line \
             (and optionally a 'repo' to build a cached environment from — Python \
             via uv or Go via go build, detected from pyproject.toml / go.mod; the \
             command's first word names the console script or built binary); for \
             http, give a 'url'. 'env' is a map of environment variables (encrypted). \
             An http server that requires OAuth takes auth='oauth': it is added \
             unauthorized, and the result's 'authorize_at' is a hub page the \
             user must open in a browser to sign in at the remote server.",
            schema(
                json!({
                    "namespace": {"type": "string", "description": "Unique tool-name prefix, e.g. 'zabbix'"},
                    "transport": {"type": "string", "enum": ["stdio", "http"]},
                    "command": {"type": "string", "description": "stdio: the command line, e.g. 'uvx zabbix-mcp-server'"},
                    "url": {"type": "string", "description": "http: the remote endpoint URL"},
                    "repo": {"type": "string", "description": "stdio (optional): git repo to build a cached environment from (Python or Go, auto-detected)"},
                    "git_ref": {"type": "string", "description": "branch/tag for 'repo' (default main)"},
                    "display_name": {"type": "string"},
                    "env": {"type": "object", "additionalProperties": {"type": "string"}, "description": "Values may reference ${VAR}, e.g. GOOGLE_APPLICATION_CREDENTIALS=${MCP_CONFIG_FILE}"},
                    "config_file": {"type": "string", "description": "stdio (optional): config file written to the server's working dir, path in MCP_CONFIG_FILE"},
                    "auth": {"type": "string", "enum": ["manual", "oauth"], "description": "http: 'manual' (default) sends the AUTHORIZATION env var; 'oauth' uses a grant the user authorizes in a browser"},
                    "oauth_client_id": {"type": "string", "description": "http + oauth (optional): a client ID pre-registered with the authorization server, for servers offering neither a client metadata document nor dynamic registration"},
                    "oauth_client_secret": {"type": "string", "description": "http + oauth (optional): the secret paired with oauth_client_id"},
                    "connect_timeout_secs": {"type": "integer", "minimum": 0, "description": "Seconds the hub waits for this server to start and answer initialize; omit to use the hub default (HUB_BACKEND_CONNECT_TIMEOUT_SECS), 0 = no limit"},
                    "custom_instructions": {"type": "string", "description": CUSTOM_INSTRUCTIONS_DESC}
                }),
                &["namespace", "transport"],
            ),
        ),
        tool(
            "hub__edit_server",
            "Change one of your servers' display_name/command/url/repo/\
             connect_timeout_secs/auth/custom_instructions (the namespace is \
             fixed; omitted fields are left unchanged; pass \
             connect_timeout_secs as null to go back to the hub default, and \
             custom_instructions as null or \"\" to clear it). The running \
             server is relaunched, except when display_name and/or \
             custom_instructions are the only fields given. Switching an http server to \
             auth='oauth', or changing an OAuth server's url, leaves it \
             unauthorized until the user opens 'authorize_at' in a browser.",
            schema(
                json!({
                    "namespace": {"type": "string", "description": "Identifies the server; cannot be changed"},
                    "display_name": {"type": "string", "description": "New human-readable name for the server"},
                    "command": {"type": "string"},
                    "url": {"type": "string"},
                    "repo": {"type": "string"},
                    "git_ref": {"type": "string"},
                    "auth": {"type": "string", "enum": ["manual", "oauth"], "description": "http: 'manual' (default) sends the AUTHORIZATION env var; 'oauth' uses a grant the user authorizes in a browser"},
                    "oauth_client_id": {"type": "string", "description": "http + oauth (optional): a client ID pre-registered with the authorization server, for servers offering neither a client metadata document nor dynamic registration"},
                    "oauth_client_secret": {"type": "string", "description": "http + oauth (optional): the secret paired with oauth_client_id"},
                    "connect_timeout_secs": {"type": ["integer", "null"], "minimum": 0, "description": "Seconds the hub waits for this server to start and answer initialize; 0 = no limit, null = hub default"},
                    "custom_instructions": {"type": ["string", "null"], "description": CUSTOM_INSTRUCTIONS_DESC}
                }),
                &["namespace"],
            ),
        ),
        tool(
            "hub__set_env",
            "Replace the full set of environment variables on one of your servers \
             (encrypted at rest). Pass the complete map; omitted keys are removed. \
             Values may reference ${VAR} (expanded at launch), including \
             ${MCP_CONFIG_FILE} for the config file's path. On an http server, \
             AUTHORIZATION is sent as the request's Authorization header, using \
             the Bearer scheme unless AUTHORIZATION_METHOD overrides it (e.g. \
             Basic); the credential is sent verbatim after the scheme. A server \
             set to OAuth ignores AUTHORIZATION. The running server is \
             relaunched with the new environment.",
            schema(
                json!({
                    "namespace": {"type": "string"},
                    "env": {"type": "object", "additionalProperties": {"type": "string"}}
                }),
                &["namespace", "env"],
            ),
        ),
        tool(
            "hub__set_config_file",
            "Set or clear the configuration file for one of your stdio servers \
             (encrypted at rest). At launch the file is written into the server's \
             working directory and its path exposed as the MCP_CONFIG_FILE \
             environment variable. Pass an empty 'content' (or omit it) to remove \
             the file. The running server is relaunched with the new file.",
            schema(
                json!({
                    "namespace": {"type": "string"},
                    "content": {"type": "string", "description": "File contents; empty/omitted clears it"}
                }),
                &["namespace"],
            ),
        ),
        tool(
            "hub__update_server",
            "Build or update a git-sourced server from its repository (fetches the \
             latest commit and rebuilds its environment). Run this after you push \
             changes; if the build changed, the running server is relaunched and \
             live sessions are told to re-list their tools.",
            schema(json!({"namespace": {"type": "string"}}), &["namespace"]),
        ),
        tool(
            "hub__list_git_credentials",
            "List the git hosts you have stored a credential for (metadata only \
             — the tokens are never shown again). These are used when building \
             git-sourced servers from private repositories.",
            schema(json!({}), &[]),
        ),
        tool(
            "hub__set_git_credential",
            "Store (or replace) the HTTPS token used to build git-sourced servers \
             from one git host, e.g. host 'github.com'. The token is encrypted at \
             rest and never returned. Note it will appear in this client's \
             transcript — prefer the Account web page if that matters. Use a \
             read-only, repo-scoped token with an expiry: building runs the \
             repository's own build code, which can read the token. 'username' \
             defaults to 'x-access-token' (GitLab: 'oauth2', Bitbucket: \
             'x-token-auth').",
            schema(
                json!({
                    "host": {"type": "string", "description": "Git host, e.g. 'github.com'; a full repo URL is also accepted"},
                    "token": {"type": "string", "description": "Personal access token with read access to the repositories"},
                    "username": {"type": "string", "description": "HTTP basic username (default 'x-access-token')"},
                    "label": {"type": "string", "description": "Optional note, e.g. which token this is"}
                }),
                &["host", "token"],
            ),
        ),
        tool(
            "hub__delete_git_credential",
            "Remove the stored git credential for a host. Git-sourced servers on \
             that host then build with anonymous access only.",
            schema(json!({"host": {"type": "string"}}), &["host"]),
        ),
        tool(
            "hub__enable",
            "Enable one of your servers.",
            schema(json!({"namespace": {"type": "string"}}), &["namespace"]),
        ),
        tool(
            "hub__disable",
            "Disable one of your servers.",
            schema(json!({"namespace": {"type": "string"}}), &["namespace"]),
        ),
        tool(
            "hub__remove",
            "Remove one of your servers.",
            schema(json!({"namespace": {"type": "string"}}), &["namespace"]),
        ),
        tool(
            "hub__list_tokens",
            "List your personal access tokens (metadata only — the token secrets \
             are never shown again). Create new ones from the Account web page.",
            schema(json!({}), &[]),
        ),
        tool(
            "hub__revoke_token",
            "Revoke one of your personal access tokens by its id (from \
             hub__list_tokens).",
            schema(json!({"token_id": {"type": "string"}}), &["token_id"]),
        ),
        tool(
            "hub__get_my_client",
            "Show how THIS MCP client (the one making the call) appears in your \
             connected-clients list: its client id, the name it registered with, \
             and any custom name and note you have set for it.",
            schema(json!({}), &[]),
        ),
        tool(
            "hub__list_groups",
            "List your connector groups: each is its own MCP endpoint at \
             /mcp/<slug> serving only its member servers' tools. Shows every \
             group's connector URL, member servers with tool counts (from the \
             last connect or capability probe), and whether the total fits \
             under claude.ai's 256-tool cap.",
            schema(json!({}), &[]),
        ),
        tool(
            "hub__create_group",
            "Create a connector group. Its endpoint becomes \
             <base>/mcp/<slug> — add that URL to your MCP client as a new \
             connector. 'servers' is a list of your server namespaces.",
            schema(
                json!({
                    "slug": {"type": "string", "description": "URL path segment: 1-64 lowercase letters/digits/hyphens"},
                    "name": {"type": "string", "description": "Optional display name"},
                    "servers": {"type": "array", "items": {"type": "string"}, "description": "Member server namespaces"}
                }),
                &["slug"],
            ),
        ),
        tool(
            "hub__update_group",
            "Update a connector group's display name and/or replace its full \
             member set. The slug itself is immutable (it is baked into the \
             connector URL and issued tokens) — delete and recreate to change it.",
            schema(
                json!({
                    "slug": {"type": "string"},
                    "name": {"type": "string", "description": "New display name"},
                    "servers": {"type": "array", "items": {"type": "string"}, "description": "Full replacement set of member namespaces"}
                }),
                &["slug"],
            ),
        ),
        tool(
            "hub__delete_group",
            "Delete a connector group. Clients connected to its /mcp/<slug> \
             endpoint lose access immediately; the member servers themselves \
             are untouched.",
            schema(json!({"slug": {"type": "string"}}), &["slug"]),
        ),
        tool(
            "hub__set_my_client",
            "Set the custom name and/or note for THIS MCP client only (the one \
             making the call). You cannot change any other client, even your own \
             others. Omitted fields are left unchanged; pass an empty string to \
             clear one. Only available to OAuth clients, not personal access tokens.",
            schema(
                json!({
                    "name": {"type": "string", "description": "Custom display name for this client ('' clears it)"},
                    "note": {"type": "string", "description": "Freeform note for this client ('' clears it)"}
                }),
                &[],
            ),
        ),
    ];
    if admin {
        t.push(tool(
            "hub__runtime_stats",
            "(admin) Show live backend-slot usage, active MCP session count, the \
             configured limits, and each backend's last-known runtime status.",
            schema(json!({}), &[]),
        ));
        t.push(tool(
            "hub__list_users",
            "(admin) List all hub users.",
            schema(json!({}), &[]),
        ));
        t.push(tool(
            "hub__create_invite",
            "(admin) Generate a single-use invite code for registration. The \
             plaintext code is returned once and cannot be retrieved later.",
            schema(
                json!({"note": {"type": "string", "description": "Optional label, e.g. who it is for"}}),
                &[],
            ),
        ));
        t.push(tool(
            "hub__list_invites",
            "(admin) List invite codes and their status (metadata only; the \
             codes themselves are never shown again).",
            schema(json!({}), &[]),
        ));
        t.push(tool(
            "hub__revoke_invite",
            "(admin) Revoke an unused invite by its id (the short id from \
             hub__list_invites).",
            schema(json!({"id": {"type": "string"}}), &["id"]),
        ));
        t.push(tool(
            "hub__create_recovery",
            "(admin) Issue a one-time recovery code so a user who lost their \
             passkey can enroll a new one on their existing account. The code is \
             returned once and cannot be retrieved later.",
            schema(json!({"handle": {"type": "string"}}), &["handle"]),
        ));
        t.push(tool(
            "hub__disable_user",
            "(admin) Disable a user: end their sessions, revoke their tokens, and \
             block sign-in. Cannot target yourself or the last admin.",
            schema(json!({"handle": {"type": "string"}}), &["handle"]),
        ));
        t.push(tool(
            "hub__enable_user",
            "(admin) Re-enable a disabled user.",
            schema(json!({"handle": {"type": "string"}}), &["handle"]),
        ));
        t.push(tool(
            "hub__delete_user",
            "(admin) Permanently delete a user and all their servers, secrets and \
             passkeys. Cannot target yourself or the last admin.",
            schema(json!({"handle": {"type": "string"}}), &["handle"]),
        ));
    }
    for tool in &mut t {
        tool.annotations = Some(annotations_for(&tool.name));
    }
    t
}

/// Behavioral-hint annotations for each management tool, keyed by full
/// `hub__`-prefixed name. New tools fall through to the "idempotent,
/// non-destructive update" default — recategorize here if that is wrong.
fn annotations_for(name: &str) -> ToolAnnotations {
    let a = ToolAnnotations::new();
    match name {
        "hub__whoami"
        | "hub__list_my_servers"
        | "hub__list_tokens"
        | "hub__get_my_client"
        | "hub__runtime_stats"
        | "hub__list_users"
        | "hub__list_invites"
        | "hub__list_groups"
        | "hub__list_git_credentials" => a
            .read_only(true)
            .destructive(false)
            .idempotent(true)
            .open_world(false),
        // Build from external git repos → open world.
        "hub__add_server" | "hub__update_server" => a
            .read_only(false)
            .destructive(false)
            .idempotent(false)
            .open_world(true),
        // Each returns a fresh one-time code → not idempotent.
        "hub__create_invite" | "hub__create_recovery" => a
            .read_only(false)
            .destructive(false)
            .idempotent(false)
            .open_world(false),
        "hub__remove"
        | "hub__revoke_token"
        | "hub__revoke_invite"
        | "hub__delete_user"
        | "hub__disable_user"
        | "hub__delete_group"
        | "hub__delete_git_credential" => a
            .read_only(false)
            .destructive(true)
            .idempotent(true)
            .open_world(false),
        // edit_server, set_env, set_config_file, enable, disable,
        // set_my_client, enable_user — and any future tool.
        _ => a
            .read_only(false)
            .destructive(false)
            .idempotent(true)
            .open_world(false),
    }
}

/// Whether a (full, `hub__`-prefixed) tool name is a management tool.
pub fn is_management_tool(full_name: &str) -> bool {
    full_name.starts_with("hub__")
}

/// Dispatch a management tool call. `op` is the name without the `hub__` prefix.
/// The caller's OAuth `client_id` (`None` for a personal access token) scopes the
/// self-service `*_my_client` tools. Mutating tools emit a structured audit event.
pub async fn dispatch(
    state: &AppState,
    caller: &Caller<'_>,
    op: &str,
    args: Option<JsonObject>,
) -> Result<CallToolResult, McpError> {
    let args = args.unwrap_or_default();
    let result = run(state, caller, op, &args).await;

    // Log mutating actions (reads return None from `action_for` and are skipped).
    if let Some(action) = action_for(op) {
        let object = if op == "set_my_client" {
            caller.client_id.unwrap_or("").to_string()
        } else {
            audit_object(&args)
        };
        let ev = crate::audit::event(action)
            .actor(caller.handle)
            .actor_id(caller.user_id)
            .client_id(caller.client_id)
            .request(caller.request)
            .object(&object);
        match &result {
            Ok(r) if r.is_error == Some(true) => ev.failed("tool_error"),
            Ok(_) => ev.ok(),
            Err(e) => ev.failed(e.message.as_ref()),
        }
    }
    result
}

async fn run(
    state: &AppState,
    caller: &Caller<'_>,
    op: &str,
    args: &JsonObject,
) -> Result<CallToolResult, McpError> {
    let user_id = caller.user_id;
    let admin = caller.admin;
    let client_id = caller.client_id;
    match op {
        "whoami" => whoami(state, user_id).await,
        "get_my_client" => get_my_client(state, user_id, client_id).await,
        "set_my_client" => set_my_client(state, user_id, client_id, args).await,
        "list_my_servers" => list_my_servers(state, user_id).await,
        "add_server" => add_server(state, user_id, args).await,
        "edit_server" => edit_server(state, user_id, args).await,
        "set_env" => set_env(state, user_id, args).await,
        "set_config_file" => set_config_file(state, user_id, args).await,
        "update_server" => update_server(state, user_id, args).await,
        "enable" => set_enabled(state, user_id, args, true).await,
        "disable" => set_enabled(state, user_id, args, false).await,
        "remove" => remove(state, user_id, args).await,
        "list_tokens" => list_tokens(state, user_id).await,
        "revoke_token" => revoke_token(state, user_id, args).await,
        "list_git_credentials" => list_git_credentials(state, user_id).await,
        "set_git_credential" => set_git_credential(state, user_id, args).await,
        "delete_git_credential" => delete_git_credential(state, user_id, args).await,
        "list_groups" => list_groups(state, user_id).await,
        "create_group" => create_group(state, user_id, args).await,
        "update_group" => update_group(state, user_id, args).await,
        "delete_group" => delete_group(state, user_id, args).await,
        "runtime_stats" => {
            require_admin(admin)?;
            runtime_stats(state).await
        }
        "list_users" => {
            require_admin(admin)?;
            list_users(state).await
        }
        "create_invite" => {
            require_admin(admin)?;
            create_invite(state, user_id, args).await
        }
        "list_invites" => {
            require_admin(admin)?;
            list_invites(state).await
        }
        "revoke_invite" => {
            require_admin(admin)?;
            revoke_invite(state, args).await
        }
        "create_recovery" => {
            require_admin(admin)?;
            create_recovery(state, user_id, args).await
        }
        "disable_user" => {
            require_admin(admin)?;
            set_user_disabled(state, user_id, args, true).await
        }
        "enable_user" => {
            require_admin(admin)?;
            set_user_disabled(state, user_id, args, false).await
        }
        "delete_user" => {
            require_admin(admin)?;
            delete_user(state, user_id, args).await
        }
        other => Err(McpError::invalid_params(
            format!("unknown management tool 'hub__{other}'"),
            None,
        )),
    }
}

/// Map a management op to its audit action verb. Read-only ops return `None`
/// (not logged); mutating ops share the same vocabulary as the web handlers.
fn action_for(op: &str) -> Option<&'static str> {
    Some(match op {
        "add_server" => "server.add",
        "edit_server" => "server.edit",
        "set_env" => "server.set_env",
        "set_config_file" => "server.set_config_file",
        "update_server" => "server.update",
        "enable" => "server.enable",
        "disable" => "server.disable",
        "remove" => "server.remove",
        "revoke_token" => "token.revoke",
        "set_git_credential" => "git_credential.set",
        "delete_git_credential" => "git_credential.delete",
        "create_group" => "group.create",
        "update_group" => "group.update",
        "delete_group" => "group.delete",
        "set_my_client" => "client.label",
        "create_invite" => "invite.create",
        "revoke_invite" => "invite.revoke",
        "create_recovery" => "recovery.create",
        "disable_user" => "user.disable",
        "enable_user" => "user.enable",
        "delete_user" => "user.delete",
        // Reads (whoami, list_*, get_my_client) are not audited.
        _ => return None,
    })
}

/// Best-effort identifier of the object a management call acted on, pulled from
/// the common argument keys.
fn audit_object(args: &JsonObject) -> String {
    for key in ["namespace", "handle", "token_id", "slug", "host", "id"] {
        if let Some(v) = args
            .get(key)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            return v.to_string();
        }
    }
    String::new()
}

// ---------------------------------------------------------------------------
// Tool implementations
// ---------------------------------------------------------------------------

async fn whoami(state: &AppState, user_id: &str) -> Result<CallToolResult, McpError> {
    let user = users::find_by_id(&state.db, user_id)
        .await
        .map_err(internal)?
        .ok_or_else(|| McpError::invalid_request("user not found", None))?;
    let servers = instances::list_for_user(&state.db, user_id)
        .await
        .map_err(internal)?
        .into_iter()
        .map(|i| json!({"namespace": i.namespace, "enabled": i.enabled}))
        .collect::<Vec<_>>();
    ok(json!({
        "handle": user.handle,
        "display_name": user.display_name,
        "admin": user.is_admin,
        "servers": servers,
    }))
}

/// Resolve the calling client's id, rejecting personal-access-token callers
/// (which are not tied to a registered OAuth client).
fn require_client(client_id: Option<&str>) -> Result<&str, McpError> {
    client_id.filter(|c| !c.is_empty()).ok_or_else(|| {
        McpError::invalid_request(
            "this tool is only available to OAuth-authenticated MCP clients, \
             not personal access tokens",
            None,
        )
    })
}

/// `hub__get_my_client` — show the calling client's own connection label.
async fn get_my_client(
    state: &AppState,
    user_id: &str,
    client_id: Option<&str>,
) -> Result<CallToolResult, McpError> {
    let client_id = require_client(client_id)?;
    let (name, note) = crate::oauth::store::get_client_label(&state.db, user_id, client_id)
        .await
        .map_err(internal)?;
    // The name the client declared at registration (DCR metadata), if any.
    let registered_name = crate::oauth::store::get_client(&state.db, client_id)
        .await
        .map_err(internal)?
        .and_then(|c| {
            c.metadata
                .get("client_name")
                .and_then(|v| v.as_str().map(String::from))
        });
    ok(json!({
        "client_id": client_id,
        "registered_name": registered_name,
        "name": name,
        "note": note,
    }))
}

/// `hub__set_my_client` — set the calling client's own name and/or note. Scoped
/// strictly to the authenticated client_id, so a client can never touch another
/// client's label, even one on the same account.
async fn set_my_client(
    state: &AppState,
    user_id: &str,
    client_id: Option<&str>,
    args: &JsonObject,
) -> Result<CallToolResult, McpError> {
    let client_id = require_client(client_id)?;
    // Only label a client the user actually has a live connection to (matches
    // the web Account page and avoids labelling stale ids).
    if !crate::oauth::store::user_has_connection(&state.db, user_id, client_id)
        .await
        .map_err(internal)?
    {
        return Err(McpError::invalid_request(
            "this client is not currently connected to your account",
            None,
        ));
    }
    // Partial update: start from the existing label and overwrite only the
    // fields that were supplied. A present-but-empty string clears that field.
    let (mut name, mut note) = crate::oauth::store::get_client_label(&state.db, user_id, client_id)
        .await
        .map_err(internal)?;
    let mut changed = false;
    if let Some(n) = args.get("name").and_then(|v| v.as_str()) {
        name = n.trim().chars().take(60).collect();
        changed = true;
    }
    if let Some(n) = args.get("note").and_then(|v| v.as_str()) {
        note = n.trim().chars().take(200).collect();
        changed = true;
    }
    if !changed {
        return Err(McpError::invalid_params(
            "provide 'name' and/or 'note' to set",
            None,
        ));
    }
    crate::oauth::store::set_client_label(&state.db, user_id, client_id, &name, &note)
        .await
        .map_err(internal)?;
    ok(json!({ "client_id": client_id, "name": name, "note": note }))
}

async fn list_my_servers(state: &AppState, user_id: &str) -> Result<CallToolResult, McpError> {
    let instances = instances::list_for_user(&state.db, user_id)
        .await
        .map_err(internal)?;
    let mut out = Vec::new();
    for i in instances {
        let env_keys = instances::secret_names(&state.db, &i.id)
            .await
            .map_err(internal)?;
        let def = instances::resolve_def(&state.db, &i).await.ok();
        // The exact launch command for stdio/git backends (None for http).
        let command = def.as_ref().and_then(|def| {
            crate::gitsrc::resolved_command(&state.config.env_dir, &i, def).map(
                |(program, args)| {
                    let mut v = vec![program];
                    v.extend(args);
                    v
                },
            )
        });
        // Connection outcome from the in-memory registry; missing entry means
        // no attempt this process — same shape as the old column defaults.
        let rs = state.runtime_status.get(&i.id);
        // Which stored git credential (if any) a build of this server would
        // use, so a failed build can be diagnosed without a second call.
        let git_credential_host = match def.as_ref().and_then(|d| d.repo.as_deref()) {
            Some(repo) => match crate::gitcreds::find(&state.db, user_id, repo).await {
                Ok(found) => found.map(|c| c.host),
                Err(_) => None,
            },
            None => None,
        };
        // For an OAuth server, whether the hub holds a grant. Never the grant.
        let oauth = match def.as_ref().filter(|d| d.uses_oauth()) {
            Some(_) => Some(crate::upstream_oauth::summary(state, &i.id).await),
            None => None,
        };
        out.push(json!({
            "namespace": i.namespace,
            "display_name": i.display_name,
            "enabled": i.enabled,
            "transport": def.as_ref().map(|d| d.transport.clone()),
            "url": def.as_ref().and_then(|d| d.url.clone()),
            "repo": def.as_ref().and_then(|d| d.repo.clone()),
            "connect_timeout_secs": def.as_ref().and_then(|d| d.connect_timeout_secs),
            "custom_instructions": i.custom_instructions,
            "auth": def.as_ref().filter(|d| d.transport == "http").map(|d| {
                if d.uses_oauth() { "oauth" } else { "manual" }
            }),
            "oauth_status": oauth.as_ref().map(|o| {
                if o.authorized { "authorized" } else { "unauthorized" }
            }),
            "authorize_at": oauth
                .as_ref()
                .filter(|o| !o.authorized)
                .map(|_| authorize_at(state, &i.id)),
            "command": command,
            "env_keys": env_keys,
            "build_status": i.build_status,
            "built_commit": i.built_commit,
            "git_credential_host": git_credential_host,
            "runtime_status": rs.as_ref().map_or("unknown", |s| s.state.as_str()),
            "runtime_detail": rs.as_ref().and_then(|s| s.detail.clone()),
            "runtime_checked_at": rs.as_ref().map(|s| s.checked_at),
        }));
    }
    ok(json!({ "servers": out }))
}

/// The hub page where the user authorizes an OAuth server. A link to a page
/// with a button, not to the flow itself: starting one is a state change, and
/// a GET that did it could be triggered by any page the user visits.
fn authorize_at(state: &AppState, instance_id: &str) -> String {
    format!("{}/servers/{instance_id}", state.config.base_url)
}

/// Parse the optional `auth` argument: `Some(true)` for oauth, `Some(false)`
/// for manual, `None` when absent.
fn auth_arg(args: &JsonObject) -> Result<Option<bool>, McpError> {
    match opt_str(args, "auth").as_deref() {
        None => Ok(None),
        Some("manual") => Ok(Some(false)),
        Some("oauth") => Ok(Some(true)),
        Some(_) => Err(McpError::invalid_params(
            "auth must be 'manual' or 'oauth'",
            None,
        )),
    }
}

/// What an OAuth server's add/edit result tells the caller to do next.
async fn oauth_next_step(state: &AppState, instance_id: &str) -> Value {
    if crate::upstream_oauth::summary(state, instance_id)
        .await
        .authorized
    {
        return Value::Null;
    }
    json!({
        "authorize_at": authorize_at(state, instance_id),
        "note": "This server authenticates with OAuth and is not authorized yet. \
                 Ask the user to open authorize_at in a browser, sign in to the hub \
                 if asked, and click Authorize. Its tools appear once that is done.",
    })
}

/// Build a `ServerDef` from add-server args (transport stdio | http).
fn def_from_args(args: &JsonObject, display_name: &str) -> Result<ServerDef, McpError> {
    let transport = req_str(args, "transport")?;
    let connect_timeout_secs = opt_secs(args, "connect_timeout_secs")?;
    if !matches!(transport.as_str(), "stdio" | "http") {
        return Err(McpError::invalid_params(
            "transport must be stdio or http",
            None,
        ));
    }
    if transport == "http" {
        let url = req_str(args, "url")?;
        instances::validate_remote_url(&url).map_err(bad_request)?;
        Ok(ServerDef {
            name: display_name.to_string(),
            description: String::new(),
            transport,
            command: None,
            args: vec![],
            url: Some(url),
            runtime: String::new(),
            repo: None,
            git_ref: None,
            entry: None,
            module: None,
            connect_timeout_secs,
            auth: auth_arg(args)?
                .unwrap_or(false)
                .then(|| crate::upstream_oauth::AUTH_OAUTH.to_string()),
        })
    } else {
        let line = req_str(args, "command")?;
        let (command, cmd_args) = instances::parse_command(&line).map_err(bad_request)?;
        if command.is_none() {
            return Err(McpError::invalid_params("a command line is required", None));
        }
        let repo = opt_str(args, "repo");
        if let Some(r) = &repo {
            url::Url::parse(r)
                .map_err(|_| McpError::invalid_params("repo must be a valid URL", None))?;
        }
        let git_ref = repo
            .as_ref()
            .map(|_| opt_str(args, "git_ref").unwrap_or_else(|| "main".into()));
        Ok(ServerDef {
            name: display_name.to_string(),
            description: String::new(),
            transport,
            command,
            args: cmd_args,
            url: None,
            runtime: String::new(),
            repo,
            git_ref,
            entry: None,
            module: None,
            connect_timeout_secs,
            auth: None,
        })
    }
}

/// Description of the `custom_instructions` argument on add/edit.
const CUSTOM_INSTRUCTIONS_DESC: &str =
    "Text added after this server's own MCP instructions in the \
     instructions its connector groups send to clients (max 8 KiB). Clients read \
     instructions when they connect, so a change reaches a client at its next connection.";

/// The optional `custom_instructions` argument: `None` when absent, `Some("")`
/// for null or an empty string (clear), else the text.
fn custom_instructions_arg(args: &JsonObject) -> Result<Option<String>, McpError> {
    match args.get("custom_instructions") {
        None => Ok(None),
        Some(Value::Null) => Ok(Some(String::new())),
        Some(Value::String(s)) if s.trim().len() > instances::MAX_CUSTOM_INSTRUCTIONS => {
            Err(McpError::invalid_params(
                format!(
                    "custom_instructions must be at most {} bytes",
                    instances::MAX_CUSTOM_INSTRUCTIONS
                ),
                None,
            ))
        }
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(McpError::invalid_params(
            "custom_instructions must be a string or null",
            None,
        )),
    }
}

/// Parse an `env` object argument into a validated KEY=VALUE map.
fn env_from_args(args: &JsonObject) -> Result<BTreeMap<String, String>, McpError> {
    let Some(obj) = args.get("env") else {
        return Ok(BTreeMap::new());
    };
    let obj = obj
        .as_object()
        .ok_or_else(|| McpError::invalid_params("'env' must be an object", None))?;
    let mut text = String::new();
    for (k, v) in obj {
        let value = v
            .as_str()
            .ok_or_else(|| McpError::invalid_params(format!("env '{k}' must be a string"), None))?;
        text.push_str(&format!("{k}={value}\n"));
    }
    instances::parse_env(&text).map_err(bad_request)
}

async fn add_server(
    state: &AppState,
    user_id: &str,
    args: &JsonObject,
) -> Result<CallToolResult, McpError> {
    let namespace = req_str(args, "namespace")?;
    let display_name = opt_str(args, "display_name").unwrap_or_else(|| namespace.clone());
    let def = def_from_args(args, &display_name)?;
    let env = env_from_args(args)?;
    let custom_instructions = custom_instructions_arg(args)?;

    let inst = instances::create(
        &state.db,
        user_id,
        None,
        Some(&def),
        &namespace,
        &display_name,
    )
    .await
    .map_err(bad_request)?;
    instances::replace_env(&state.db, &state.secrets, &inst.id, &env)
        .await
        .map_err(internal)?;
    if let Some(text) = custom_instructions.as_deref() {
        instances::set_custom_instructions(&state.db, &inst.id, text)
            .await
            .map_err(bad_request)?;
    }
    if let Some(content) = opt_str(args, "config_file").filter(|c| !c.is_empty()) {
        instances::set_config_file(&state.db, &state.secrets, &inst.id, &content)
            .await
            .map_err(internal)?;
    }
    if def.uses_oauth() {
        if let Some(client_id) = opt_str(args, "oauth_client_id") {
            crate::upstream_oauth::set_preregistered(
                state,
                &inst.id,
                &client_id,
                opt_str(args, "oauth_client_secret").as_deref(),
            )
            .await
            .map_err(bad_request)?;
        }
    }
    // Pooled backends outlive sessions; push the server-set change at them.
    state.backend_pool.mark_dirty(user_id);
    state.notify_tools_changed(user_id);
    let mut out = json!({ "added": true, "namespace": inst.namespace });
    if def.uses_oauth() {
        out["oauth"] = oauth_next_step(state, &inst.id).await;
    }
    ok(out)
}

async fn edit_server(
    state: &AppState,
    user_id: &str,
    args: &JsonObject,
) -> Result<CallToolResult, McpError> {
    let namespace = req_str(args, "namespace")?;
    let inst = find_instance(state, user_id, &namespace).await?;
    let mut def = instances::resolve_def(&state.db, &inst)
        .await
        .map_err(internal)?;
    let old = def.clone();
    // Validated before anything is written, so a bad value changes nothing.
    let custom_instructions = custom_instructions_arg(args)?;
    let display_name = opt_str(args, "display_name")
        .map(|n| instances::clean_display_name(&n))
        .transpose()
        .map_err(bad_request)?;

    if let Some(oauth) = auth_arg(args)? {
        if def.transport != "http" {
            return Err(McpError::invalid_params(
                "auth applies to http servers only",
                None,
            ));
        }
        def.auth = oauth.then(|| crate::upstream_oauth::AUTH_OAUTH.to_string());
    }
    if let Some(line) = opt_str(args, "command") {
        let (command, cmd_args) = instances::parse_command(&line).map_err(bad_request)?;
        def.command = command;
        def.args = cmd_args;
    }
    if let Some(url) = opt_str(args, "url") {
        instances::validate_remote_url(&url).map_err(bad_request)?;
        def.url = Some(url);
    }
    if let Some(repo) = opt_str(args, "repo") {
        url::Url::parse(&repo)
            .map_err(|_| McpError::invalid_params("repo must be a valid URL", None))?;
        def.repo = Some(repo);
        if def.git_ref.is_none() {
            def.git_ref = Some("main".into());
        }
    }
    if let Some(git_ref) = opt_str(args, "git_ref") {
        def.git_ref = Some(git_ref);
    }
    if args.contains_key("connect_timeout_secs") {
        // Present-but-null resets to the hub default; an integer overrides it.
        def.connect_timeout_secs = opt_secs(args, "connect_timeout_secs")?;
    }
    if let Some(text) = custom_instructions.as_deref() {
        instances::set_custom_instructions(&state.db, &inst.id, text)
            .await
            .map_err(bad_request)?;
    }
    if let Some(name) = display_name.as_deref() {
        def.name = name.to_string();
        instances::set_display_name(&state.db, &inst.id, name)
            .await
            .map_err(bad_request)?;
    }
    instances::update_def(&state.db, &inst.id, &def)
        .await
        .map_err(internal)?;
    // A grant does not survive a change of URL or a move away from OAuth. The
    // pre-registered client is only touched when the caller names one.
    let client_id = opt_str(args, "oauth_client_id");
    let client_secret = opt_str(args, "oauth_client_secret").unwrap_or_default();
    crate::web::sync_oauth_after_edit(
        state,
        &inst.id,
        &old,
        &def,
        client_id.as_deref().map(|id| (id, client_secret.as_str())),
    )
    .await
    .map_err(bad_request)?;
    // Pooled backends outlive sessions: relaunch the running one on the new
    // def and let live clients re-list. A disabled server has nothing running,
    // and the display name and custom instructions are read at each client's
    // initialize, so an edit that names only them leaves the backend alone.
    // Any other edit relaunches, even one that changes nothing (callers use
    // that to restart).
    let metadata_only = (custom_instructions.is_some() || display_name.is_some())
        && args.keys().all(|k| {
            matches!(
                k.as_str(),
                "namespace" | "custom_instructions" | "display_name"
            )
        });
    let restart = inst.enabled && !metadata_only;
    if restart {
        state.restart_backend(&inst.id, user_id);
    }
    let mut out = json!({ "edited": true, "namespace": namespace, "restarted": restart });
    if def.uses_oauth() {
        out["oauth"] = oauth_next_step(state, &inst.id).await;
    }
    ok(out)
}

async fn set_env(
    state: &AppState,
    user_id: &str,
    args: &JsonObject,
) -> Result<CallToolResult, McpError> {
    let namespace = req_str(args, "namespace")?;
    let inst = find_instance(state, user_id, &namespace).await?;
    let env = env_from_args(args)?;
    instances::replace_env(&state.db, &state.secrets, &inst.id, &env)
        .await
        .map_err(internal)?;
    if inst.enabled {
        state.restart_backend(&inst.id, user_id);
    }
    ok(json!({
        "set": true,
        "namespace": namespace,
        "keys": env.keys().collect::<Vec<_>>(),
        "restarted": inst.enabled,
    }))
}

async fn set_config_file(
    state: &AppState,
    user_id: &str,
    args: &JsonObject,
) -> Result<CallToolResult, McpError> {
    let namespace = req_str(args, "namespace")?;
    let inst = find_instance(state, user_id, &namespace).await?;
    let content = opt_str(args, "content").unwrap_or_default();
    let result = if content.is_empty() {
        instances::clear_config_file(&state.db, &inst.id)
            .await
            .map_err(internal)?;
        crate::proxy::backend::remove_workdir(&state.config.env_dir, &inst.id);
        json!({ "namespace": namespace, "cleared": true, "restarted": inst.enabled })
    } else {
        instances::set_config_file(&state.db, &state.secrets, &inst.id, &content)
            .await
            .map_err(internal)?;
        json!({ "namespace": namespace, "set": true, "restarted": inst.enabled })
    };
    // The running child still has the old file in its working directory.
    if inst.enabled {
        state.restart_backend(&inst.id, user_id);
    }
    ok(result)
}

async fn update_server(
    state: &AppState,
    user_id: &str,
    args: &JsonObject,
) -> Result<CallToolResult, McpError> {
    let namespace = req_str(args, "namespace")?;
    let inst = find_instance(state, user_id, &namespace).await?;
    let def = instances::resolve_def(&state.db, &inst)
        .await
        .map_err(internal)?;
    if !crate::gitsrc::is_git_source(&def) {
        return Err(McpError::invalid_params(
            format!("'{namespace}' is not a git-sourced server"),
            None,
        ));
    }
    // Serialize builds: they are slow and disk-bound.
    let _guard = state.build_lock.lock().await;
    // Fail closed: never build (which runs repo code) as root.
    let sandbox = state.sandbox_or_fail(user_id).await.map_err(internal)?;
    let report = crate::gitsrc::update_instance(
        &state.db,
        &state.secrets,
        &state.config.env_dir,
        &inst,
        &def,
        sandbox.as_ref(),
    )
    .await
    .map_err(bad_request)?;
    // The pooled child is still running the old build (the rebuild unlinked
    // its environment underneath it); relaunch it so the new code — and its
    // tool list — reaches clients without a hub restart.
    let restarted = report.changed && inst.enabled;
    if restarted {
        state.restart_backend(&inst.id, user_id);
    }
    ok(json!({
        "namespace": namespace,
        "updated": report.changed,
        "restarted": restarted,
        "commit": report.commit,
        "previous_commit": report.previous_commit,
        "note": if restarted {
            "rebuilt; the running server is being relaunched and live sessions were told to re-list"
        } else if report.changed {
            "rebuilt; the server is disabled and will run the new build once enabled"
        } else {
            "already up to date"
        },
    }))
}

async fn set_enabled(
    state: &AppState,
    user_id: &str,
    args: &JsonObject,
    enabled: bool,
) -> Result<CallToolResult, McpError> {
    let namespace = req_str(args, "namespace")?;
    let inst = find_instance(state, user_id, &namespace).await?;
    instances::set_enabled(&state.db, &inst.id, enabled)
        .await
        .map_err(internal)?;
    if !enabled {
        // A disabled backend's last status is meaningless; show "unknown".
        state.runtime_status.remove(&inst.id);
    }
    // Converge live pooled backends (spawn / tear down) on the change.
    state.backend_pool.mark_dirty(user_id);
    state.notify_tools_changed(user_id);
    ok(json!({ "namespace": namespace, "enabled": enabled }))
}

async fn remove(
    state: &AppState,
    user_id: &str,
    args: &JsonObject,
) -> Result<CallToolResult, McpError> {
    let namespace = req_str(args, "namespace")?;
    let inst = find_instance(state, user_id, &namespace).await?;
    instances::delete(&state.db, &inst.id)
        .await
        .map_err(internal)?;
    state.runtime_status.remove(&inst.id);
    // Mirror the web delete path: drop the built git venv, the config-file
    // working directory, and the per-instance HOME so nothing the instance
    // owned lingers on disk after removal.
    crate::gitsrc::remove_env(&state.config.env_dir, &inst.id);
    crate::proxy::backend::remove_workdir(&state.config.env_dir, &inst.id);
    crate::proxy::backend::remove_home(&state.config.env_dir, &inst.id);
    // Tear the pooled backend down now, not at the next reconnect.
    state.backend_pool.mark_dirty(user_id);
    state.notify_tools_changed(user_id);
    ok(json!({ "removed": true, "namespace": namespace }))
}

async fn list_tokens(state: &AppState, user_id: &str) -> Result<CallToolResult, McpError> {
    let tokens = crate::tokens::list_for_user(&state.db, user_id)
        .await
        .map_err(internal)?;
    let out = tokens
        .into_iter()
        .map(|t| {
            json!({
                "id": t.id,
                "name": t.name,
                "created_at": t.created_at,
                "last_used_at": t.last_used_at,
                "expires_at": t.expires_at,
            })
        })
        .collect::<Vec<_>>();
    ok(json!({ "tokens": out }))
}

async fn revoke_token(
    state: &AppState,
    user_id: &str,
    args: &JsonObject,
) -> Result<CallToolResult, McpError> {
    let token_id = req_str(args, "token_id")?;
    let revoked = crate::tokens::revoke(&state.db, user_id, &token_id)
        .await
        .map_err(internal)?;
    ok(json!({ "revoked": revoked }))
}

/// `hub__list_git_credentials` — metadata only; the tokens are never returned.
async fn list_git_credentials(state: &AppState, user_id: &str) -> Result<CallToolResult, McpError> {
    let creds = crate::gitcreds::list_for_user(&state.db, user_id)
        .await
        .map_err(internal)?;
    let out = creds
        .into_iter()
        .map(|c| {
            json!({
                "host": c.host,
                "username": if c.username.is_empty() {
                    crate::gitcreds::DEFAULT_USERNAME.to_string()
                } else {
                    c.username
                },
                "label": c.label,
                "created_at": c.created_at,
                "updated_at": c.updated_at,
                "last_used_at": c.last_used_at,
            })
        })
        .collect::<Vec<_>>();
    ok(json!({ "git_credentials": out }))
}

async fn set_git_credential(
    state: &AppState,
    user_id: &str,
    args: &JsonObject,
) -> Result<CallToolResult, McpError> {
    let host = req_str(args, "host")?;
    let token = req_str(args, "token")?;
    let cred = crate::gitcreds::upsert(
        &state.db,
        &state.secrets,
        user_id,
        &host,
        &opt_str(args, "username").unwrap_or_default(),
        &opt_str(args, "label").unwrap_or_default(),
        &token,
    )
    .await
    .map_err(bad_request)?;
    // Echo the host only — never the token, and never the username alongside it.
    ok(json!({ "host": cred.host, "stored": true }))
}

async fn delete_git_credential(
    state: &AppState,
    user_id: &str,
    args: &JsonObject,
) -> Result<CallToolResult, McpError> {
    let host = req_str(args, "host")?;
    let deleted = crate::gitcreds::delete(&state.db, user_id, &host)
        .await
        .map_err(bad_request)?;
    ok(json!({ "host": host, "deleted": deleted }))
}

/// `hub__runtime_stats` — live backend-slot usage, active session count, the
/// configured limits, and each backend's last-known runtime status.
async fn runtime_stats(state: &AppState) -> Result<CallToolResult, McpError> {
    let stats = crate::stats::gather(state).await;
    let value = serde_json::to_value(&stats).map_err(|e| internal(anyhow::anyhow!(e)))?;
    ok(value)
}

async fn list_users(state: &AppState) -> Result<CallToolResult, McpError> {
    let users = users::list(&state.db).await.map_err(internal)?;
    let out = users
        .into_iter()
        .map(|u| {
            json!({
                "handle": u.handle,
                "display_name": u.display_name,
                "admin": u.is_admin,
                "disabled": u.disabled,
            })
        })
        .collect::<Vec<_>>();
    ok(json!({ "users": out }))
}

/// Resolve the target of an admin user action, enforcing that it exists, is not
/// the caller, and is not the last administrator.
async fn admin_target(
    state: &AppState,
    caller_id: &str,
    handle: &str,
) -> Result<users::User, McpError> {
    let target = users::find_by_handle(&state.db, handle)
        .await
        .map_err(internal)?
        .ok_or_else(|| McpError::invalid_params(format!("no user with handle '{handle}'"), None))?;
    if target.id == caller_id {
        return Err(McpError::invalid_params(
            "you cannot disable or delete your own account",
            None,
        ));
    }
    if target.is_admin && users::count_admins(&state.db).await.map_err(internal)? <= 1 {
        return Err(McpError::invalid_params(
            "cannot disable or delete the last administrator",
            None,
        ));
    }
    Ok(target)
}

async fn set_user_disabled(
    state: &AppState,
    caller_id: &str,
    args: &JsonObject,
    disabled: bool,
) -> Result<CallToolResult, McpError> {
    let handle = req_str(args, "handle")?;
    if disabled {
        let target = admin_target(state, caller_id, &handle).await?;
        crate::web::deactivate_user(state, &target.id)
            .await
            .map_err(internal)?;
    } else {
        // Enabling has no self/last-admin hazard.
        let target = users::find_by_handle(&state.db, &handle)
            .await
            .map_err(internal)?
            .ok_or_else(|| {
                McpError::invalid_params(format!("no user with handle '{handle}'"), None)
            })?;
        users::set_disabled(&state.db, &target.id, false)
            .await
            .map_err(internal)?;
    }
    ok(json!({ "handle": handle, "disabled": disabled }))
}

async fn delete_user(
    state: &AppState,
    caller_id: &str,
    args: &JsonObject,
) -> Result<CallToolResult, McpError> {
    let handle = req_str(args, "handle")?;
    let target = admin_target(state, caller_id, &handle).await?;
    crate::web::purge_user(state, &target.id)
        .await
        .map_err(internal)?;
    ok(json!({ "deleted": true, "handle": handle }))
}

async fn create_invite(
    state: &AppState,
    user_id: &str,
    args: &JsonObject,
) -> Result<CallToolResult, McpError> {
    let note = opt_str(args, "note").unwrap_or_default();
    let (code, inv) = invites::create(&state.db, user_id, &note)
        .await
        .map_err(internal)?;
    ok(json!({
        "created": true,
        "code": code,
        "id": inv.short_id(),
        "note": inv.note,
        "note_advice": "single-use; this code is shown only once and cannot be retrieved later",
    }))
}

async fn list_invites(state: &AppState) -> Result<CallToolResult, McpError> {
    let out = invites::list(&state.db)
        .await
        .map_err(internal)?
        .into_iter()
        .map(|i| {
            json!({
                "id": i.short_id(),
                "note": i.note,
                "used": i.used(),
                "created_at": i.created_at,
                "used_at": i.used_at,
            })
        })
        .collect::<Vec<_>>();
    ok(json!({ "invites": out }))
}

async fn revoke_invite(state: &AppState, args: &JsonObject) -> Result<CallToolResult, McpError> {
    let id = req_str(args, "id")?;
    let revoked = invites::revoke(&state.db, &id).await.map_err(internal)?;
    if revoked {
        ok(json!({ "revoked": true, "id": id }))
    } else {
        Err(McpError::invalid_params(
            format!("no unused invite with id '{id}' (used invites cannot be revoked)"),
            None,
        ))
    }
}

async fn create_recovery(
    state: &AppState,
    user_id: &str,
    args: &JsonObject,
) -> Result<CallToolResult, McpError> {
    let handle = req_str(args, "handle")?;
    let target = users::find_by_handle(&state.db, &handle)
        .await
        .map_err(internal)?
        .ok_or_else(|| McpError::invalid_params(format!("no user with handle '{handle}'"), None))?;
    let (code, inv) = invites::create_recovery(&state.db, user_id, &target.id)
        .await
        .map_err(internal)?;
    ok(json!({
        "created": true,
        "code": code,
        "id": inv.short_id(),
        "for_handle": target.handle,
        "redeem_at": format!("{}/recover", state.config.base_url),
        "advice": "single-use; shown only once. The user enrolls a new passkey with their handle and this code.",
    }))
}

/// Render one group as JSON: connector URL, members with per-server tool
/// counts from the cached capability snapshots (probe-time data — `null` for a
/// never-probed server), and whether the sum fits claude.ai's 256-tool cap.
/// Group endpoints serve no `hub__` tools, so the member sum is the whole list.
async fn group_json(
    state: &AppState,
    group: &crate::groups::Group,
    instances_by_id: &std::collections::HashMap<String, &instances::Instance>,
) -> Result<Value, McpError> {
    let member_ids = crate::groups::member_instance_ids(&state.db, &group.id)
        .await
        .map_err(internal)?;
    let mut members = Vec::new();
    let mut total: Option<u64> = Some(0);
    for (id, inst) in instances_by_id {
        if !member_ids.contains(id) {
            continue;
        }
        let count = instances::get_capabilities_snapshot(&state.db, id)
            .await
            .map_err(internal)?
            .map(|s| s.tools.len() as u64);
        // An unprobed member makes the total unknowable.
        total = match (total, count) {
            (Some(t), Some(c)) => Some(t + c),
            _ => None,
        };
        members.push(json!({ "namespace": inst.namespace, "tool_count": count }));
    }
    members.sort_by(|a, b| a["namespace"].as_str().cmp(&b["namespace"].as_str()));
    Ok(json!({
        "slug": group.slug,
        "name": group.name,
        "connector_url": state.config.group_mcp_url(&group.slug),
        "servers": members,
        "total_tool_count": total,
        "fits_claude_ai": total.map(|t| t <= 256),
        "note": "tool counts come from each server's last connect or capability probe",
    }))
}

async fn list_groups(state: &AppState, user_id: &str) -> Result<CallToolResult, McpError> {
    let groups = crate::groups::list_for_user(&state.db, user_id)
        .await
        .map_err(internal)?;
    let instances = instances::list_for_user(&state.db, user_id)
        .await
        .map_err(internal)?;
    let by_id: std::collections::HashMap<String, &instances::Instance> =
        instances.iter().map(|i| (i.id.clone(), i)).collect();
    let mut out = Vec::new();
    for g in &groups {
        out.push(group_json(state, g, &by_id).await?);
    }
    ok(json!({
        "groups": out,
        "usage": "add a group's connector_url to your MCP client as its own connector; \
                  the base /mcp endpoint serves only these hub__ management tools",
    }))
}

/// Resolve a `servers` argument (array of namespaces) to owned instance ids.
/// An unknown namespace is an error, not a silent drop.
async fn instance_ids_from_args(
    state: &AppState,
    user_id: &str,
    args: &JsonObject,
) -> Result<Option<Vec<String>>, McpError> {
    let Some(v) = args.get("servers") else {
        return Ok(None);
    };
    let list = v.as_array().ok_or_else(|| {
        McpError::invalid_params("'servers' must be an array of namespaces", None)
    })?;
    let mut ids = Vec::new();
    for entry in list {
        let ns = entry
            .as_str()
            .ok_or_else(|| McpError::invalid_params("'servers' entries must be strings", None))?;
        ids.push(find_instance(state, user_id, ns).await?.id);
    }
    Ok(Some(ids))
}

async fn create_group(
    state: &AppState,
    user_id: &str,
    args: &JsonObject,
) -> Result<CallToolResult, McpError> {
    let slug = req_str(args, "slug")?;
    let name = opt_str(args, "name").unwrap_or_default();
    let ids = instance_ids_from_args(state, user_id, args).await?;
    let group = crate::groups::create(&state.db, user_id, &slug, &name)
        .await
        .map_err(bad_request)?;
    if let Some(ids) = ids {
        crate::groups::set_members(&state.db, user_id, &group.id, &ids)
            .await
            .map_err(internal)?;
    }
    state.notify_tools_changed(user_id);
    ok(json!({
        "created": true,
        "slug": group.slug,
        "connector_url": state.config.group_mcp_url(&group.slug),
        "next_step": "add the connector_url to your MCP client as a new connector and authenticate",
    }))
}

async fn update_group(
    state: &AppState,
    user_id: &str,
    args: &JsonObject,
) -> Result<CallToolResult, McpError> {
    let slug = req_str(args, "slug")?;
    let group = crate::groups::find_by_slug(&state.db, user_id, &slug)
        .await
        .map_err(internal)?
        .ok_or_else(|| McpError::invalid_params(format!("no group with slug '{slug}'"), None))?;
    let ids = instance_ids_from_args(state, user_id, args).await?;
    let name = opt_str(args, "name");
    if ids.is_none() && name.is_none() {
        return Err(McpError::invalid_params(
            "provide 'name' and/or 'servers' to update",
            None,
        ));
    }
    if let Some(name) = name {
        crate::groups::rename(&state.db, user_id, &group.id, &name)
            .await
            .map_err(internal)?;
    }
    if let Some(ids) = ids {
        crate::groups::set_members(&state.db, user_id, &group.id, &ids)
            .await
            .map_err(internal)?;
    }
    state.notify_tools_changed(user_id);
    ok(json!({ "updated": true, "slug": slug }))
}

async fn delete_group(
    state: &AppState,
    user_id: &str,
    args: &JsonObject,
) -> Result<CallToolResult, McpError> {
    let slug = req_str(args, "slug")?;
    let group = crate::groups::find_by_slug(&state.db, user_id, &slug)
        .await
        .map_err(internal)?
        .ok_or_else(|| McpError::invalid_params(format!("no group with slug '{slug}'"), None))?;
    crate::groups::delete(&state.db, user_id, &group.id)
        .await
        .map_err(internal)?;
    state.notify_tools_changed(user_id);
    ok(json!({ "deleted": true, "slug": slug }))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async fn find_instance(
    state: &AppState,
    user_id: &str,
    namespace: &str,
) -> Result<instances::Instance, McpError> {
    instances::list_for_user(&state.db, user_id)
        .await
        .map_err(internal)?
        .into_iter()
        .find(|i| i.namespace == namespace)
        .ok_or_else(|| {
            McpError::invalid_params(format!("no server with namespace '{namespace}'"), None)
        })
}

fn require_admin(admin: bool) -> Result<(), McpError> {
    if admin {
        Ok(())
    } else {
        Err(McpError::invalid_request(
            "this tool requires administrator privileges",
            None,
        ))
    }
}

fn schema(properties: Value, required: &[&str]) -> Arc<JsonObject> {
    let mut m = serde_json::Map::new();
    m.insert("type".into(), "object".into());
    m.insert("properties".into(), properties);
    if !required.is_empty() {
        m.insert(
            "required".into(),
            Value::Array(required.iter().map(|s| Value::from(*s)).collect()),
        );
    }
    Arc::new(m)
}

fn tool(name: &'static str, description: &'static str, input_schema: Arc<JsonObject>) -> Tool {
    // Tool is #[non_exhaustive] in rmcp 2.x; build via the constructor.
    // `annotations` are applied separately in `tools()`.
    Tool::new(name, description, input_schema)
}

fn ok(value: Value) -> Result<CallToolResult, McpError> {
    let text = serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string());
    // CallToolResult is #[non_exhaustive] in rmcp 2.x; start from `success`
    // (keeps the pretty-printed text mirror) and attach the structured payload.
    let mut result = CallToolResult::success(vec![ContentBlock::text(text)]);
    result.structured_content = Some(value);
    Ok(result)
}

fn internal(e: anyhow::Error) -> McpError {
    tracing::error!(error = %e, "management tool error");
    McpError::internal_error(e.to_string(), None)
}

fn bad_request(e: anyhow::Error) -> McpError {
    McpError::invalid_params(e.to_string(), None)
}

fn req_str(args: &JsonObject, key: &str) -> Result<String, McpError> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| McpError::invalid_params(format!("'{key}' is required"), None))
}

fn opt_str(args: &JsonObject, key: &str) -> Option<String> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
}

/// An optional non-negative whole number of seconds. Absent or `null` is
/// `None`; anything else must be an unsigned integer.
fn opt_secs(args: &JsonObject, key: &str) -> Result<Option<u64>, McpError> {
    match args.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| {
            McpError::invalid_params(
                format!("'{key}' must be a whole number of seconds (0 = no limit)"),
                None,
            )
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::tools;
    use super::{def_from_args, opt_secs};
    use serde_json::json;

    /// `connect_timeout_secs` is optional on add, must be a non-negative
    /// integer when given, and `null` reads as "not set".
    #[test]
    fn connect_timeout_argument_parsing() {
        let args = |v: serde_json::Value| v.as_object().unwrap().clone();

        let a = args(json!({"transport": "http", "url": "https://e.example/mcp"}));
        assert_eq!(def_from_args(&a, "x").unwrap().connect_timeout_secs, None);

        let a = args(
            json!({"transport": "stdio", "command": "uvx thing", "connect_timeout_secs": 120}),
        );
        assert_eq!(
            def_from_args(&a, "x").unwrap().connect_timeout_secs,
            Some(120)
        );

        let a = args(json!({"connect_timeout_secs": null}));
        assert_eq!(opt_secs(&a, "connect_timeout_secs").unwrap(), None);
        let a = args(json!({"connect_timeout_secs": 0}));
        assert_eq!(opt_secs(&a, "connect_timeout_secs").unwrap(), Some(0));
        for bad in [json!(-5), json!(1.5), json!("30")] {
            let a = args(json!({"connect_timeout_secs": bad}));
            assert!(
                opt_secs(&a, "connect_timeout_secs").is_err(),
                "{bad} accepted"
            );
        }
    }

    /// Every management tool carries behavioral-hint annotations, and the
    /// representative tools land in the right categories.
    #[test]
    fn management_tools_are_annotated() {
        let t = tools(true);
        let find = |name: &str| {
            t.iter()
                .find(|tool| tool.name == name)
                .and_then(|tool| tool.annotations.clone())
                .unwrap_or_else(|| panic!("{name} missing annotations"))
        };

        // Every tool is annotated.
        assert!(t.iter().all(|tool| tool.annotations.is_some()));

        // Reads are read-only.
        assert_eq!(find("hub__whoami").read_only_hint, Some(true));

        // Destructive tools are flagged destructive and idempotent.
        let remove = find("hub__remove");
        assert_eq!(remove.destructive_hint, Some(true));
        assert_eq!(remove.idempotent_hint, Some(true));

        // Git-sourced builds reach the open world.
        assert_eq!(find("hub__update_server").open_world_hint, Some(true));

        // Plain updates are idempotent and non-destructive.
        let enable = find("hub__enable");
        assert_eq!(enable.idempotent_hint, Some(true));
        assert_eq!(enable.destructive_hint, Some(false));
    }
}
