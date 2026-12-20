# MCP protocol roadmap

Where the hub sits against the current specification, and what to do about it.
Written 2026-12-15 against spec revision **2026-07-28** and `rmcp` 3.14.0.

## Where the hub stands

`Cargo.toml` pins `rmcp = "3"` (resolved 3.14.0). The hub serves both lifecycles:
`initialize` clients negotiate 2025-11-25 and get a session, `server/discover`
clients get 2026-07-28 served statelessly. It declares tools, resources, prompts
and their `list_changed` notifications, and accepts `subscriptions/listen` for
the stateless equivalent.

Toward backends it connects with the `Auto` lifecycle — `server/discover` first,
`initialize` when the backend reports it is legacy — and the handler it gives them
relays progress and declares elicitation, so a backend can ask the caller for
input mid-call.

The 2026-07-28 revision is the largest change since authorization landed. It
removes `initialize`, `Mcp-Session-Id`, server-to-client requests, the HTTP GET
stream, `resources/subscribe`, `ping`, `logging/setLevel` and SSE resumability;
it adds `server/discover`, per-request `_meta`, `subscriptions/listen`, cache
hints and an extensions framework. Roots, Sampling, Logging and Dynamic Client
Registration are deprecated, with removal no earlier than 2027-07-28.

## 1. Protocol hygiene on the current SDK — *done 2026-12-15*

Each item here works on 2025-11-25, so none of it waited on the SDK upgrade.

- **Deterministic list order.** Returning tools in a stable order is a SHOULD in
  2026-07-28, for client-side caching and prompt-cache hits. The aggregate order
  used to follow pool order, which a late backend connect could change between
  reconnects. Tools, resources, templates and prompts are now sorted by their
  namespaced name. *(`src/proxy/server.rs`)*
- **Progress relay.** Backend `notifications/progress` died at the unit client
  handler, so a long backend call looked frozen under claude.ai's 240-second tool
  timeout. Backends now get a real `ClientHandler`, and each call registers a
  route from "(backend, the token rmcp assigned upstream)" to the calling
  client's peer and token; notifications are rewritten onto that token on the way
  back. rmcp numbers the upstream token itself, so the route is registered from
  the request handle rather than from a hub-chosen token.
  *(`src/proxy/progress.rs`, `src/proxy/backend.rs`, `src/proxy/server.rs`)*
- **`_meta` passthrough** on tool calls, so OpenTelemetry `traceparent` and
  friends survive the hop to the backend. *(`src/proxy/backend.rs`)*

Both items deferred to item 4 landed with it: list results now carry `ttlMs` and
`cacheScope: private`, and resource-not-found renumbers to `-32602`. The SDK
applies each per negotiated revision, so an older peer still sees the old shape.

## 2. OAuth authorization-server updates — *done 2026-12-15*

All independent of the SDK.

- **RFC 9207 `iss`** on every authorization response, success and error alike.
  Claude Code's v2 runtime validates the issuer and fails the flow when it is
  unexpected; the new revision makes it a SHOULD. *(`src/oauth/authorize.rs`)*
- **Client ID Metadata Documents.** CIMD now supersedes DCR, and Claude Code
  discovers it automatically. The hub accepts an HTTPS URL as `client_id`,
  fetches the document, validates that its `client_id` equals the URL, takes
  `redirect_uris` from it, and caches the result. DCR stays for Anthropic's
  hosted connector client, which still registers that way. Guard the fetch with
  the existing SSRF check (`instances::check_backend_host`), a body cap and a
  timeout, and treat `client_name` as untrusted on the consent screen.
  *(`src/oauth/cimd.rs`, `src/oauth/authorize.rs`, `src/oauth/metadata.rs`)*
- **`application_type` on DCR** (SEP-837): accept, store and echo it. The hub is
  not an OIDC server, so it imposes no redirect-URI constraints from it.
  *(`src/oauth/register.rs`)*
- **Advertise `offline_access`** in `scopes_supported`. Claude asks for that
  scope only when the metadata lists it, and the hub issues refresh tokens
  regardless. *(`src/oauth/metadata.rs`)*

Not covered, deliberately: CIMD documents are cached for a fixed hour rather than
by their HTTP cache headers (a SHOULD), and the fetch refuses redirects outright,
so a client whose metadata URL redirects must publish at the final URL.

## 3. Elicitation passthrough — *done 2026-12-15*

A backend that needs to ask a human something — `dndbeyond__setup_auth`, OAuth
setup flows generally — can now do it through the hub, on `tools/call`.

The hub connects to backends with the `Auto` lifecycle, preferring 2026-07-28 and
falling back to `initialize` when a backend reports it is legacy, and declares the
elicitation capability to them. A backend's `input_required` result is relayed to
the caller as the hub's own: the `inputRequests` pass through untouched, and the
backend's `requestState` is sealed into the hub's own handle (HMAC, keyed from the
master key, bound to the calling account and the tool name). On retry the hub
opens the handle, hands the backend back its own state along with the client's
`inputResponses`, and the backend finishes. A handle that does not open — forged,
or minted for another user or tool — is refused rather than guessed at.

Every relayed elicitation names the server that asked it, prefixed with the same
namespace its tools carry. Through an aggregating proxy an unattributed "enter
your password" reads as though the hub or the assistant asked; the prefix puts
the true source first. It is a label, not a proof — a backend can write anything,
including text that imitates another server's label — but it cannot remove the
label the hub puts ahead of its own words.

Two deliberate limits:

- **Only tool calls.** `resources/read` and `prompts/get` can carry input
  requests too, but the hub reads those through the SDK's own helpers, which
  fulfil an input request locally. With no human behind the hub's client handler
  the default decline applies, so a backend eliciting on those paths is told the
  user declined rather than being left waiting.
- **The caller must be on 2026-07-28.** The capability the hub declares to a
  backend is a statement about the hub, not about whichever of a user's clients
  made the call — a pooled backend is shared between them. A caller on an older
  revision gets a tool error naming the revision it would need, instead of the
  SDK's bare protocol error.

## 4. Upgrade `rmcp` 2.1 → 3.x and negotiate 2026-07-28 — *done 2026-12-15*

The hub runs on `rmcp` 3.14 and serves both lifecycles: a client that sends
`initialize` gets a session on 2025-11-25 as before, and a client that calls
`server/discover` gets 2026-07-28 served statelessly. What it took:

- **Nothing for `server/discover`** — the SDK derives it from
  `supported_protocol_versions` and `get_info`.
- **`subscriptions/listen`**, which replaces pushing to a session.
  `accepted_subscription_filter` accepts the three list-changed streams the hub
  advertises (never per-resource subscriptions, which it has never supported),
  and `listen` registers the subscription's sink against the calling user until
  the request ends. `notify_tools_changed` now fans out to both sessions and
  subscriptions. *(`src/proxy/server.rs`, `src/lib.rs`)*
- **Not binding a session where there is none.** A stateless request gets a
  fresh handler, so the per-session notification peer and the `mcp.bind` audit
  row — one per request — are recorded only for session-based revisions.
- **Observability**: `subscriptions` joins `active_sessions` in runtime stats
  and `/metrics`, since a 2026-07-28 client never appears in the latter.

Two of the original plan's items turned out to need nothing. The SDK's HTTP
client emits the SEP-2243 `Mcp-Method` / `Mcp-Name` headers itself, gated on the
negotiated revision. Pagination stays moot: the hub drains each backend's pages
(`list_all_*`) and answers with one complete list, which is what a client wants
from an aggregate. That leaves the Tasks extension (item 5).

One risk carried by item 3's switch to the `Auto` lifecycle for backends: a
backend that answers the `server/discover` probe neither with a result nor with
an error delays its connect until the SDK's ten-second discover timeout, which
the hub's own connect timeout then bounds. A backend that answers with
`-32601`, as SDK-based servers do, falls back immediately.

Both lifecycles stay supported in parallel: Anthropic's connector docs still cite
the 2025-03-26 / 06-18 / 11-25 authorization specs for the hosted client, and many
backends speak only the older revision.

## 5. Tasks extension (`io.modelcontextprotocol/tasks`) — *done 2026-12-15*

The hub declares the extension and promotes long calls rather than making
clients choose up front: a `tools/call` still running after
`HUB_TASK_PROMOTE_SECS` (30s by default) is handed to rmcp's `TaskManager` and
answered with its handle, and the call keeps running from there. Short calls are
untouched, so nothing pays for the feature except the calls that need it.

- **Both kinds of call promote.** A proxied backend call, and a management call
  — which matters most for a git-sourced server's rebuild, the hub's longest
  operation and one that currently has to finish inside the client's timeout.
- **A promoted call keeps asking.** If a backend wants input mid-call, the task
  surfaces it through `tasks/get` and takes the answer from `tasks/update`,
  which is a better fit than item 3's sealed `requestState` — the task holds the
  round's state server-side, so nothing needs sealing.
- **Tasks stay inside the access boundary.** The task manager has no notion of
  users or access control, so the hub records what each task is attached to and
  answers `tasks/get` as it would for a task that never existed unless the
  caller's account owns it *and* the caller's credential is allowed the backend
  the call runs against. Reading a task is reading that backend's output.
- **Bounded per account** (`HUB_MAX_TASKS_PER_USER`). A promoted call needs no
  client waiting on it, which removes the backpressure an open request used to
  provide; at the ceiling a long call is not promoted and the caller waits.
- **Only clients that declared the extension** are handed tasks; everyone else
  waits for the call under `HUB_BACKEND_CALL_TIMEOUT_SECS` as before.

Progress survives the handover. A call's progress destination is now a target
the call shares with whoever takes it over: reports go to the calling client
while it is listening, and become the task's `statusMessage` once the task owns
the call — the peer they were going to dies with the request. A call the client
never asked progress for still gets a target, because the SDK gives every
outbound request a progress token of its own, so a promoted call reports even
when the original caller wanted nothing.

## 6. OAuth client for http backends — *done 2026-12-20*

Until now an http backend could only be given a static credential, so a server
that required OAuth had to be wrapped in `mcp-remote` over stdio. The hub is now
an OAuth 2.1 client in its own right, built on rmcp's `auth` feature.

- **Discovery** through protected-resource metadata (RFC 9728) and
  authorization-server metadata (RFC 8414), offered on the add-server form as a
  detection step that preselects OAuth, a manual credential, or none.
- **Client identity** in the order the 2026-07-28 revision recommends:
  pre-registered client, Client ID Metadata Document (the hub serves one at
  `/oauth/client-metadata.json`), then Dynamic Client Registration.
- **Authorization code + PKCE** through the user's browser, with RFC 8707
  `resource` and RFC 9207 `iss` validation. One fixed redirect URI,
  `/oauth/client/callback`, serves every backend.
- **Tokens** sealed per instance and refreshed on use; a refresh is serialized
  per instance so a rotating refresh token is never spent twice.

*(`src/upstream_oauth.rs`, `src/proxy/backend.rs`, `tests/backend_oauth.rs`)*

Not done: token revocation at the authorization server on disconnect (the hub
forgets the tokens but does not call a revocation endpoint), and step-up
authorization when a backend answers 403 `insufficient_scope` mid-session.

## 7. Decided against, or waiting

- **Sampling and Roots** — deprecated upstream, and Anthropic lists sampling as
  unsupported. Do not implement. This closes the question the unit client handler
  leaves open.
- **Resource subscriptions** — unsupported by Claude, and replaced by
  `subscriptions/listen`.
- **MCP Apps** (`io.modelcontextprotocol/ui`) — Claude renders them, but a proxy's
  only job is to pass a backend's UI resources through untouched.
- **Skills over MCP** (`ext-skills`, Beta) — attractive for a hub, since each
  backend could ship usage instructions, but the community client matrix records
  no Claude support yet. Revisit.
- **Events** (`ext-events`) and **Server Cards** (`ext-server-card`) — niche for a
  private hub.
- **Group endpoints vs. tool search.** Claude Code's tool search loads only tool
  names up front and is on by default for 4.5-class models, which softens the
  problem the group split solves. Hosted claude.ai surfaces still load connector
  tools eagerly, so the groups stay. Re-measure the claude.ai tool cap before
  trimming them.

## Sources

- [MCP 2026-07-28 changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog)
- [Client registration (CIMD, DCR)](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration)
- [Extensions overview](https://modelcontextprotocol.io/extensions/overview) and
  [client matrix](https://modelcontextprotocol.io/extensions/client-matrix)
- [Claude Code MCP docs](https://code.claude.com/docs/en/mcp)
- [Build an MCP server for Claude](https://claude.com/docs/connectors/building)
