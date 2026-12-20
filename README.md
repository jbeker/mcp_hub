# MCP Hub

A multi-user management and proxy server for [Model Context Protocol](https://modelcontextprotocol.io) servers.

Run one hub, let your users sign in with **passkeys**, add their own MCP servers, and connect any MCP client (Claude Desktop, Claude Code, Claude iOS) to a **single OAuth-protected endpoint** that aggregates all of their servers.

## What it does

- **User-defined servers**: every user adds their own MCP servers — pick a transport (stdio or http) and fill in the details. No central catalog.
- **Per-user config**, encrypted at rest: a stdio server is a command line + an environment-variables block; an http server is a URL + env.
- **Connector groups**: each user defines named groups of their servers, and every group is its own Streamable HTTP endpoint at `/mcp/<slug>` exposing its members' **tools and prompts** namespaced as `<server>__<name>` and their **resources** as `hub://<server>/<uri>`. Splitting the catalog across endpoints keeps every connector under client-side tool caps (claude.ai truncates a connector's registry at 256 tools).
- **Built-in management interface**: the base `/mcp` endpoint serves the reserved `hub__` toolset (and nothing else), so servers and groups can be managed programmatically from any MCP client.
- **Standards-based auth**: passkeys (WebAuthn) authenticate humans; the hub is its own OAuth 2.1 Authorization Server (PKCE, Dynamic Client Registration, ES256 JWTs, JWKS) for MCP clients.
- **Sandboxed stdio**: each user's stdio subprocesses run as a distinct unprivileged UID, so a user's command cannot read the master key or other users' secrets.

A **stdio** server runs a command (`uvx …`, `npx …`) as a subprocess; it may optionally point at a **git repo**, which the hub builds once into a cached virtualenv. An **http** server is a remote endpoint the hub proxies, authenticating either with an `AUTHORIZATION` env var sent as the request header (`Bearer` by default) or with an OAuth grant the hub obtains and refreshes.

## Architecture

```
 Claude Desktop / Code / iOS
        │  Streamable HTTP MCP + OAuth 2.1 Bearer
        ▼
   reverse proxy (TLS — your responsibility)
        ▼
 ┌──────────────── MCP Hub (one binary) ─────────────────┐
 │ Web UI (passkey login, add/edit your own servers)     │
 │ OAuth 2.1 AS: /.well-known/* /authorize /token JWKS   │
 │ MCP proxy /mcp (hub__ tools) + /mcp/<group>:          │
 │   token → user → group's backend fan-out              │
 └───────────┬───────────────────────────┬───────────────┘
             ▼ stdio subprocess           ▼ remote HTTP
        zabbix, homeassistant, …      memory, …
             │
        SQLite (users, passkeys, server instances,
                encrypted secrets, OAuth state)
```

TLS is intentionally **out of scope** — run the hub behind a reverse proxy (Caddy, nginx, Traefik) that terminates TLS and forwards to port 8080.

## Quick start (Docker)

```bash
export HUB_BASE_URL="https://hub.example.com"          # public URL, no trailing slash
export HUB_MASTER_KEY="$(openssl rand -base64 32)"     # 32 bytes, base64 — keep this safe!
export HUB_BOOTSTRAP_ADMIN="yourhandle"                # first account must use this handle
docker compose up -d
```

Then open `https://hub.example.com/register`, create the admin account with a passkey (the **first** account needs no invite and becomes the admin), and start adding your own servers.

Registration is **invite-only**: every account after the first must redeem a single-use invite code. As the admin, generate codes under **Manage invites** on the dashboard (or with `hub__create_invite`) and hand them out. See [Inviting users](#inviting-users).

> The runtime image bundles **Node.js** (`npx`) and **uv** (`uvx`) because stdio backends run as child processes inside the container.

> **Optional runtime hardening.** The entrypoint can hide other users' `/proc` entries (`hidepid=2`) and firewall sandbox-UID network egress, but each needs a Linux capability the container isn't granted by default. To enable, add them to your compose service (the hub still starts without them, logging that each was skipped):
> ```yaml
>     cap_add:
>       - SYS_ADMIN   # HUB_HIDEPID: remount /proc hidepid=2
>       - NET_ADMIN   # HUB_EGRESS_HARDENING: sandbox-UID egress firewall
> ```

## Configuration

All configuration is via environment variables:

| Variable | Required | Default | Description |
|---|---|---|---|
| `HUB_BASE_URL` | yes | — | Public base URL; OAuth issuer, MCP resource id, WebAuthn origin. No trailing slash. |
| `HUB_MASTER_KEY` | yes | — | base64-encoded 32-byte key. Encrypts secrets at rest and signs cookies. |
| `HUB_RP_ID` | no | host of base URL | WebAuthn relying-party id (registrable domain). |
| `HUB_ALLOWED_HOSTS` | no | host of base URL | Comma-separated extra `Host` authorities accepted on `/mcp` (anti-DNS-rebinding). The base URL's own host is always allowed; set this only if your reverse proxy forwards a different `Host` (e.g. `hub.internal,hub.example.com:8443`). |
| `HUB_SESSION_IDLE_SECS` | no | `1800` (30 min) | Browser-session idle timeout: a login expires this long after its last request (each request slides it forward). Sessions also end on browser close. |
| `HUB_SESSION_ABSOLUTE_SECS` | no | `43200` (12 h) | Absolute cap on a browser session from login, regardless of activity. Clamped to be ≥ `HUB_SESSION_IDLE_SECS`. |
| `HUB_BOOTSTRAP_ADMIN` | no | — | If set, the first registration must use this handle (and becomes admin). |
| `HUB_ALLOW_OPEN_REGISTRATION` | no | `false` | Escape hatch: when `true`, anyone may self-register **without an invite**. Leave `false` to keep registration invite-only. |
| `HUB_SANDBOX_UID_BASE` | no | `20000` (in image) | Base UID for the per-user stdio sandbox; each user runs as `base + slot`. Requires the container to run as root (it does). `0`/unset disables it. |
| `HUB_DB_PATH` | no | `/data/hub.db` | SQLite database path. |
| `HUB_ENV_DIR` | no | `/data/envs` | Where prebuilt virtualenvs for git-sourced servers live (keep on the data volume). |
| `HUB_LISTEN` | no | `0.0.0.0:8080` | Bind address. |
| `HUB_SOURCE_URL` | no | upstream repo | Where the footer's **Source** link points. Set this to your own repository if you run a *modified* hub — AGPL §13 requires offering your users the corresponding source. Ignored unless it starts with `http://`/`https://`. |
| `HUB_HIDEPID` | no | `1` (in image) | Remount `/proc` with `hidepid=2` so a sandbox UID can't read another user's process `cmdline`/`environ`. Needs `CAP_SYS_ADMIN`; skipped (logged) without it. `0` disables. |
| `HUB_EGRESS_HARDENING` | no | `1` (in image) | Install nftables rules dropping sandbox-UID egress to link-local/cloud-metadata and the hub's own loopback port (RFC1918 stays allowed). Needs `CAP_NET_ADMIN`; skipped (logged) without it. `0` disables. |
| `HUB_MAX_BACKENDS_PER_USER` | no | `16` | Max live backends per user (shared across that user's sessions). |
| `HUB_MAX_BACKENDS_GLOBAL` | no | `128` | Max concurrent backends across all users. |
| `HUB_KEEP_WARM` | no | `true` | Keep every enabled user's backends pre-spawned: bound at startup and re-touched each minute, so a new connection always finds hot tools and crashed backends respawn on their own. `0`/`false`/`no` disables. |
| `HUB_KEEP_WARM_SECS` | no | `300` | How often the warmer exercises each backend with a real `tools/list`, keeping the child responsive (not just alive) and respawning one that fails 3 heartbeats in a row. `0` disables the deep heartbeat. |
| `HUB_BACKEND_IDLE_SECS` | no | `900` | A user's pooled backends are shut down after this long without an MCP request from them. `0` = never. Effectively inert while `HUB_KEEP_WARM` is on (the warmer's touch counts as use). |
| `HUB_BACKEND_CALL_TIMEOUT_SECS` | no | `90` | Wall-clock cap on one proxied tool call / resource read / prompt get. `0` = unbounded. |
| `HUB_BACKEND_CONNECT_TIMEOUT_SECS` | no | `20` | Default wall-clock cap on spawning + `initialize`-ing one backend; a hung handshake is marked failed instead of stalling the bind. `0` = unbounded. Any server can override it with its own connect timeout (the server form, or `connect_timeout_secs` on `hub__add_server` / `hub__edit_server`). |
| `HUB_BACKEND_LIST_TIMEOUT_SECS` | no | `10` | Wall-clock cap on one backend's tools/resources/prompts list call; a hung backend is skipped from the aggregate. `0` = unbounded. |
| `HUB_BIND_BUDGET_SECS` | no | `5` | How long a bind waits for backends before answering with whatever is ready; late backends keep connecting and announce via `tools/list_changed`. `0` = wait for all. |
| `HUB_MAX_RESPONSE_MB` | no | `0` (uncapped) | Cap on a single backend response's serialized size. |
| `HUB_TASK_PROMOTE_SECS` | no | `30` | A tool call still running after this long is handed back as a **task** the client polls, so it can outlive the client's own call timeout (240s on claude.ai). Only for clients that support the tasks extension; everyone else waits as before. `0` disables promotion. |
| `HUB_TASK_TTL_SECS` | no | `1800` | How long a promoted task is retained, running or finished. A task still running at expiry is marked failed, so this is the ceiling on a promoted call. |
| `HUB_MAX_TASKS_PER_USER` | no | `32` | Most live tasks one account may hold. A promoted call needs no client waiting on it, so this bounds how much work a client can leave running behind it. At the ceiling a long call is simply not promoted — the caller waits for it instead. `0` = unlimited. |

## Connecting a client

Backend tools are served on **connector group** endpoints. Create a group on the
dashboard (or with `hub__create_group`), tick its member servers, and point your
MCP client at the group's URL, e.g. `https://hub.example.com/mcp/monitoring`.
The hub speaks two protocol revisions. A client that sends `initialize` gets
**2025-11-25** and a session; one that calls `server/discover` gets
**2026-07-28**, served statelessly — there it subscribes with
`subscriptions/listen` instead of holding a session open, and a long tool call
can come back as a task to poll (see `HUB_TASK_PROMOTE_SECS`).

The client discovers the authorization server (RFC 9728 / RFC 8414), identifies
itself — either with a Client ID Metadata Document, an HTTPS URL the hub fetches
and validates, or by registering dynamically (RFC 7591) — and runs the OAuth
flow: you log in with your passkey and approve access in the browser.
Authorization responses carry `iss` (RFC 9207) so a client can confirm which
server answered. Each group you add to a client is its own connector with its own
OAuth grant.

Why groups? claude.ai silently truncates a connector's tool registry at **256
tools** — alphabetically, so a large backend's tail simply disappears. Keeping
each group's total under 256 (the dashboard shows a per-group count and warns
past the cap) makes every tool reachable. Other clients (e.g. Claude Code) have
no such cap, so a single "everything" group works fine there.

The base endpoint `https://hub.example.com/mcp` serves **only** the `hub__*`
management tools — add it as a connector too if you want to manage the hub from
inside a client.

Claude Code, for example:

```bash
claude mcp add --transport http hub https://hub.example.com/mcp          # management
claude mcp add --transport http hub-all https://hub.example.com/mcp/all  # an "everything" group
```

Once connected, a group's tools and prompts appear namespaced
(`zabbix__host_get`, …) and its resources as `hub://zabbix/…`.

> **Upgrading from the single-endpoint model:** existing connectors pointed at
> `/mcp` keep authenticating but now see only the `hub__*` tools. Create groups
> and re-add each `/mcp/<slug>` URL as a fresh connector. Personal access
> tokens are endpoint-independent (no audience) and work on every endpoint;
> re-point PAT-based scripts at a group URL. OAuth access tokens are
> audience-bound to the exact endpoint they were minted for.

### Keeping clients' tool lists current

Three freshness mechanisms, from most to least automatic:

- **Live sessions** get a `tools/list_changed` notification whenever servers or
  groups change (and when a slow backend joins the pool after connect), so an
  open Claude Code session or active claude.ai conversation re-fetches on its
  own. Editing a server's command, env, or config file, or rebuilding a
  git-sourced server, relaunches its pooled backend and sends the same
  notification — no manual Restart or reconnect needed.
- **New claude.ai conversations** fetch a fresh `tools/list` at session start,
  so per-chat freshness is automatic as long as the list is complete — the
  keep-warm loop's heartbeat exists to guarantee that.
- **The claude.ai connector registry** (the tool list in Settings → Connectors)
  only refreshes when the connector is reconnected. After adding or removing
  servers in a group, re-connect that connector in claude.ai settings — and
  keep the group under the 256-tool cap, or the registry drops the
  alphabetical tail silently. The `mcp_hub_group_tools` gauge on `/metrics`
  exists so a scraper can alert on that before it bites.

### Management tools (`hub__`)

| Tool | Who | Description |
|---|---|---|
| `hub__whoami` | user | Current user + configured servers |
| `hub__list_my_servers` | user | Your servers, their launch command and last connection status |
| `hub__add_server` | user | Add a server (`transport` + `command`/`url`/`repo`/`env`) |
| `hub__edit_server` | user | Change a server's display name / command / url / repo / custom instructions (the namespace is fixed) |
| `hub__set_env` | user | Replace a server's environment variables |
| `hub__update_server` | user | (Re)build a git-sourced server from its repo |
| `hub__list_git_credentials` / `hub__set_git_credential` / `hub__delete_git_credential` | user | Per-host tokens for building private repos |
| `hub__enable` / `hub__disable` / `hub__remove` | user | Manage your servers |
| `hub__list_groups` | user | Your connector groups: endpoint URLs, members, tool counts vs the 256 cap |
| `hub__create_group` / `hub__update_group` / `hub__delete_group` | user | Manage connector groups (slugs are immutable — delete and recreate) |
| `hub__list_users` | admin | List users (with admin/disabled status) |
| `hub__disable_user` / `hub__enable_user` / `hub__delete_user` | admin | Suspend or remove an account |
| `hub__create_invite` / `hub__list_invites` / `hub__revoke_invite` | admin | Manage invite codes |
| `hub__create_recovery` | admin | Issue a one-time account-recovery code |

Newly added/enabled servers take effect on the next client session.

## Adding servers

Every user manages their own servers — there is no shared catalog. Add one from
the dashboard (**+ Add a server**) or with `hub__add_server`:

- **stdio**: a command line (e.g. `uvx zabbix-mcp-server`) plus environment
  variables. Optionally give a **git repo**; the hub builds it once into a cached
  virtualenv and runs the command inside it (see below).
- **http**: a remote URL the hub proxies. Put the credential in the
  `AUTHORIZATION` env var and it is sent as the request's `Authorization` header,
  using the `Bearer` scheme. For a backend that wants a different scheme, set
  `AUTHORIZATION_METHOD` (e.g. `Basic`, `Token`, `ApiKey`). The credential is sent
  verbatim after the scheme — nothing is encoded for you, so a `Basic` credential
  must already be base64 (`printf 'user:pass' | base64`).

### Server instructions

A connector group's `initialize` result carries instructions for its clients:
the hub's own text, then a section per member server holding that server's own
instructions (as captured at its last connection) followed by any **custom
instructions** you add on the server form or with `custom_instructions` on
`hub__add_server` / `hub__edit_server` (up to 8 KiB). Use custom instructions
to steer how a model uses a server, e.g. "Prefer read-only tools unless asked
to make a change." Clients read instructions when they connect, so a change
reaches a client at its next connection. Editing only the custom instructions
(or the display name) through `hub__edit_server` does not relaunch the
backend.

### OAuth-protected http servers

The hub can also sign in to a remote server with OAuth 2.1 and keep the token
current. On the add form, enter the URL and click **Detect authentication** (it
also runs when you leave the URL field): the hub reads the server's OAuth
metadata and preselects one of three choices, which you can override.

- **OAuth** — saving sends your browser to the server's authorization server.
  After you approve, the hub stores the tokens (encrypted, like every other
  secret), connects, and refreshes the access token as needed. The server's page
  shows the grant's issuer, scopes and expiry, with **Authorize again** and
  **Disconnect** buttons.
- **Manual** — the `AUTHORIZATION` env var described above.
- **None** — the server accepts unauthenticated requests.

The hub identifies itself to the authorization server by the first of these that
applies, the order the MCP 2026-07-28 revision recommends:

1. A **pre-registered client** — a client ID (and optional secret) you obtained
   from the authorization server yourself and entered under *Advanced OAuth
   settings*. Register the redirect URI `<HUB_BASE_URL>/oauth/client/callback`.
2. A **Client ID Metadata Document**, when the authorization server supports
   them. The hub serves its own at `<HUB_BASE_URL>/oauth/client-metadata.json`;
   the authorization server must be able to fetch that URL, and `HUB_BASE_URL`
   must be https.
3. **Dynamic Client Registration**. Choose *Dynamic registration only* to skip
   step 2 when the authorization server cannot reach the hub.

A grant belongs to one URL: changing a server's URL discards its tokens, and
switching it to Manual discards the client as well. When a refresh token expires
or is revoked the server shows "authorization required" until you authorize
again. Over MCP, `hub__add_server` and `hub__edit_server` accept `auth: "oauth"`
and return an `authorize_at` link to the server's page, since only a browser can
complete the sign-in.

Environment variables are entered as `KEY=VALUE` lines, encrypted at rest, and
shown back to you (your own data) when editing.

## Inviting users

Registration is closed by default: the first account bootstraps the admin, and
every later account must redeem a **single-use invite code**.

As an admin, create a code one of two ways:

- **Web UI:** dashboard → **Manage invites** → *Generate invite*. The code is
  shown **once** — copy it then.
- **From an MCP client:** call `hub__create_invite` (optionally with a `note`);
  the returned `code` is shown once.

Hand the code to the new user. They register at `/register`, entering the code
alongside their handle and display name. The code is consumed the moment their
account is created, so it cannot be reused.

Only the SHA-256 of each code is stored, so codes can never be recovered from the
database — `hub__list_invites` and the web list show status and a short id, not
the code. Revoke an unused code with `hub__revoke_invite` (or the **Revoke**
button); used codes are kept for audit.

To allow open self-registration instead (no invite needed), set
`HUB_ALLOW_OPEN_REGISTRATION=true`.

## Passkeys and account recovery

Signing in needs no handle: `/login` arms a conditional (autofill) WebAuthn
request as soon as it loads, so the browser offers the passkeys it holds for the
hub and the chosen one identifies the account. Submitting the form with the
handle blank opens the browser's passkey picker instead. The handle field stays
as the fallback for credentials a browser cannot discover — a security key
enrolled without a resident key — and for browsers without conditional UI.

Auth is passkey-only, so a lost device must not mean a lost account. Two
safeguards:

- **Multiple passkeys.** On the **Account** page (`/account`), a signed-in user
  enrolls additional passkeys — a second device or a hardware key. The hub
  refuses to remove your *last* passkey, so you cannot lock yourself out from the
  UI. Enroll a backup key early.
- **Admin recovery codes.** If a user loses every passkey, an admin issues a
  one-time recovery code (Invites page → *Recovery code*, or
  `hub__create_recovery`). The user enters their handle and the code at
  `/recover` and enrolls a fresh passkey on their **existing** account. Recovery
  codes share the invite protections: 128-bit, stored only as a hash, single-use.

## Running a server from a GitHub repo

A stdio server with a **repository** is **built once** into a prebuilt environment on the
data volume — a virtualenv for Python repos, a directory of compiled binaries for Go repos
(detected from `pyproject.toml` vs `go.mod`). Connecting then runs that environment directly
— no fetch, no install — so startup stays fast. Updates are explicit: you push to GitHub,
then run an update.

Add it (web form, or `hub__add_server`):

```jsonc
{
  "namespace": "mine",
  "transport": "stdio",
  "command": "my-mcp",          // a console script your package defines, or `python -m pkg.server`
  "repo": "https://github.com/you/my-mcp",
  "git_ref": "main",            // branch/tag to track; pin a tag for reproducibility
  "env": { "MY_TOKEN": "..." }
}
```

The `command`'s first word resolves to the built environment's `bin/` (so a console
script, `python`, or a compiled Go binary comes from the repo's environment). Then:

1. `hub__update_server` → `{ "namespace": "mine" }` builds it (the one slow step).
2. Connect — the cached environment runs directly.

For a Go repo, the first word of `command` names a main package under `cmd/` (its
built binary). For example, [Teamwork's MCP server](https://github.com/Teamwork/mcp):

```jsonc
{
  "namespace": "teamwork",
  "transport": "stdio",
  "command": "mcp-stdio -toolsets project-manager -read-only",  // builds+runs cmd/mcp-stdio
  "repo": "https://github.com/Teamwork/mcp",
  "git_ref": "main",
  "env": {
    "TW_MCP_BEARER_TOKEN": "...",
    "TW_MCP_API_URL": "https://yoursite.teamwork.com"
  }
}
```

**Updating after you push:** run `hub__update_server` again (or the "Update from repository"
button on the server's page). It resolves the branch tip; if nothing changed it's a no-op,
otherwise it rebuilds, relaunches the running server on the new build, and pushes
`tools/list_changed` to your live sessions so they pick up any new tools. The previously
built version keeps serving until the rebuild succeeds.

Notes:
- Git sources support **Python (uv)** — the repo must be `pip`-installable (has a
  `pyproject.toml`) — and **Go** — the repo must have a `go.mod`; it is built with
  `CGO_ENABLED=0`, so pure-Go servers only. The image ships `git`, `uv`, and `go`;
  packages needing C build tools may need a customized image.
- Repo URLs must be `https`. SSH remotes and deploy keys are not handled.

### Private repositories

Store one HTTPS token per git host under **Git credentials** on the Account page (or with
`hub__set_git_credential`). Any git-sourced server of yours whose repo is on that host builds
with it — one GitHub PAT covers every private repo you have there, and rotating it is a single
edit. Leave the username blank for GitHub; GitLab wants `oauth2`, Bitbucket `x-token-auth`.

The token is encrypted at rest with the same key as your other secrets, and is used for all
three fetches a build makes: the hub's own clone, uv's re-fetch of `git+<repo>@<commit>`, and
`go`'s private-module fetches (for which `GOPRIVATE` is set to the credential's host, so those
bypass `proxy.golang.org`). It reaches git through the environment as a URL-scoped credential
helper, never on a command line — `/proc/<pid>/cmdline` is world readable — and it is never
written into the checkout's `.git/config`. Git only offers it to the exact host it was stored
for; anything else fails closed. Requires git ≥ 2.31 (the image ships a newer one).

**Use a read-only, repo-scoped token with an expiry.** Building runs the repository's own build
backend, which can read the token from its environment. Tokens are never shown again after they
are saved.

## Managing access

- **Your connections.** The **Account** page lists the MCP clients you have
  authorized and your active browser sessions. *Disconnect* revokes a client's
  refresh token; *Sign out other sessions* ends every browser session but the
  current one.
- **Admin user management.** The **Users** page (and `hub__disable_user` /
  `hub__enable_user` / `hub__delete_user`) let an admin suspend or remove an
  account. Disabling ends the user's sessions and revokes their tokens at once;
  deleting also removes their servers, secrets and passkeys. An admin cannot act
  on their own account or the last remaining admin.

Because access tokens are short-lived JWTs, a revoked or disabled user keeps any
already-issued access token until it expires — but the proxy re-checks the
account on every request, so revocation takes effect within seconds, well inside
the 15-minute token lifetime.

## Usage metrics

`GET /metrics` serves per-user/server/tool usage counters (calls, errors by
kind, cumulative duration) plus live health gauges in the Prometheus text
format, ready for a Zabbix HTTP-agent item or any Prometheus scraper. The
endpoint is gated by an API key sent as `Authorization: Bearer <key>`; the key
is generated on first startup, stored encrypted like other secrets, and shown
(and regenerable) in the **Metrics** section of the admin **Stats** page.
Counters are in-memory and reset on restart — use rate/delta preprocessing
(e.g. Zabbix *Change per second*) when graphing.

Reliability families worth alerting on: `mcp_hub_oauth_internal_errors_total`
(a token-endpoint 500 — claude.ai shows the connector as disconnected until it
retries), `mcp_hub_db_busy_retries_total` (SQLite write-lock pressure absorbed
by retry), and `mcp_hub_group_tools{owner,group}` (alert above 256, where
claude.ai starts silently dropping tools).

## Security notes

- Secrets **and the OAuth signing key** are encrypted at rest with XChaCha20-Poly1305 using
  `HUB_MASTER_KEY`; plaintext only exists in memory while a backend is being launched, and is
  never logged. A database compromise alone cannot decrypt secrets or forge tokens.
- **stdio servers run arbitrary commands**, so each user's stdio subprocesses are dropped to a
  distinct unprivileged UID (`HUB_SANDBOX_UID_BASE + slot`). A non-root child cannot read the
  hub's master key (`/proc/1/environ`), the secrets DB (locked to root), or another user's
  subprocess environment. Network and non-secret filesystem reads are *not* restricted, so keep
  the hub invite-only and trust your users. The container runs as **root on purpose** so it can
  drop children to those UIDs.
- Access tokens are short-lived (15 min) ES256 JWTs bound to the exact endpoint they were requested for — `/mcp` or one `/mcp/<group>` — as the resource (audience) and
  pinned to the active key id; refresh tokens are stored hashed and **rotated with reuse
  detection** — replaying a rotated token revokes the whole session.
- OAuth uses PKCE (S256, mandatory), exact-match `redirect_uri`, and a per-session **CSRF token**
  on the consent and management forms. Responses carry `X-Frame-Options`, `nosniff`, and a CSP
  that forbids inline scripts.
- Tokens the hub holds for **OAuth-protected http servers** are sealed with the same key and
  never shown or returned by a tool. The authorization callback must arrive in the browser
  session of the user who started it and carries a single-use `state`; PKCE (S256) and the
  RFC 9207 issuer are checked before a code is exchanged.
- Registration is invite-only. Invite codes carry 128 bits of entropy, are stored only as a
  SHA-256 hash, and are consumed by a single atomic update so a code cannot be redeemed twice.
- **Back up `HUB_MASTER_KEY`** — losing it makes every stored secret, signing key, and session
  unrecoverable. Run only behind a TLS-terminating reverse proxy, and rate-limit `/auth/*`,
  `/token`, and `/register` there.
- Some MCP servers are inherently local to a developer's machine (e.g. IDE bridges, desktop-app
  tools) and are not meant to be centralized here.

## Development

```bash
cargo test                                   # unit + integration tests
cargo build --example mock_mcp_server        # mock backend used by e2e tests
cargo run                                     # needs HUB_BASE_URL + HUB_MASTER_KEY
```

### Verifying against a real client

1. `cargo run` with `HUB_BASE_URL=http://localhost:8080` and a `HUB_MASTER_KEY`.
   (For passkeys over plain HTTP, `localhost` is treated as a secure context by browsers.)
2. Register an admin passkey at `http://localhost:8080/register`.
3. Add a server (e.g. `uvx zabbix-mcp-server` + env) via the web UI or `hub__add_server`.
4. Connect with the MCP Inspector or a Claude client and confirm the namespaced tools work:
   ```bash
   npx @modelcontextprotocol/inspector
   ```

## License

Copyright (C) 2026 Jeremy Beker.

MCP Hub is free software: you can redistribute it and/or modify it under the
terms of the GNU Affero General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version. The full text is in [LICENSE](LICENSE).

The AGPL's section 13 matters here: if you run a modified MCP Hub as a network
service, you must offer its users the modified source.

The hub icon is third-party and separately licensed — see
[ATTRIBUTION.md](ATTRIBUTION.md).
