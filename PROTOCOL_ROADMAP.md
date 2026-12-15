# MCP protocol roadmap

Where the hub sits against the current specification, and what to do about it.
Written 2026-12-15 against spec revision **2026-07-28** and `rmcp` 3.14.0.

## Where the hub stands

`Cargo.toml` pins `rmcp = "2"` (resolved: 2.1.0). Its `ProtocolVersion::default()`
is **2025-11-25**, which is what `HubProxy::get_info` advertises. The hub declares
tools, resources, prompts and their `list_changed` notifications, and connects to
backends with `serve_client((), transport)` — the unit handler, which declares no
client capabilities, so backends cannot reach the user through the hub at all.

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

Deferred to item 4, with reasons:

- **`ttlMs` / `cacheScope` on list results.** 2025-11-25 has no field for them,
  and `rmcp` 2.x cannot express them. Worth real latency on a 457-tool list, so
  this is the first thing to add once the hub speaks 2026-07-28.
- **Resource-not-found `-32602`.** 2025-11-25 specifies `-32002`; changing it now
  would deviate from the revision the hub negotiates. Make it conditional on the
  negotiated version during the upgrade.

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

## 3. Elicitation passthrough

The largest user-visible gap. Backends that need to ask a human something
(`dndbeyond__setup_auth`, OAuth setup flows generally) cannot, because the hub
declares no elicitation capability to them and has no route to the real client.

Under 2026-07-28 this stops being a server-to-client request and becomes an
ordinary result: `resultType: "input_required"` carrying `inputRequests`,
answered by re-sending the original call with `inputResponses`. A proxy can
forward that almost verbatim, correlating retries through its own `requestState`.
Claude supports elicitation in Claude Code and in connectors, but only on
2026-07-28 — so this waits on item 4.

## 4. Upgrade `rmcp` 2.1 → 3.x and negotiate 2026-07-28

Gates items 3 and 5, and the largest piece of work. What it touches:

- `HubProxy` binds a user per session (`bound`, `session_key`, `client_peers`).
  With protocol sessions gone, identity comes from the bearer token on every
  request — which it already does — but the per-session caching and the client
  peer registry need rethinking.
- The `tools/list_changed` push to idle clients (`AppState::notify_tools_changed`,
  `src/lib.rs`) relies on a long-lived server-to-client stream. That becomes
  `subscriptions/listen`, with explicit client opt-in.
- The `transport-streamable-http-server-session` feature, `Mcp-Session-Id`
  handling and SSE resumability all go away. A broken stream now means the client
  re-issues the request with a fresh id.
- Outbound requests to backends must carry `Mcp-Method` / `Mcp-Name` headers and
  per-request `_meta`.
- `server/discover` becomes mandatory for the hub to implement.

Keep 2025-11-25 working alongside it in both directions: Anthropic's connector
docs still cite the 2025-03-26 / 06-18 / 11-25 authorization specs for the hosted
client, and many backends will speak only the older revision. `rmcp` 3.x keeps
`LATEST_WITH_INITIALIZE` for exactly this.

## 5. Tasks extension (`io.modelcontextprotocol/tasks`)

Beta, destined for core, supported by Claude Code 2.1.304+ for HTTP, stdio and
claude.ai connector servers. It fits two existing hub problems: backend cold
starts and git rebuilds that outrun the 240-second connector timeout, and
long-running backend tools generally. `rmcp` 3.x ships a `task_manager` module,
so the server side is mostly wiring. Follows item 4.

## 6. Decided against, or waiting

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
