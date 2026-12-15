# MCP protocol roadmap

Where the hub sits against the current specification, and what to do about it.
Written 2026-12-15 against spec revision **2026-07-28** and `rmcp` 3.14.0.

## Where the hub stands

`Cargo.toml` pins `rmcp = "3"` (resolved 3.14.0). The hub serves both lifecycles:
`initialize` clients negotiate 2025-11-25 and get a session, `server/discover`
clients get 2026-07-28 served statelessly. It declares tools, resources, prompts
and their `list_changed` notifications, and accepts `subscriptions/listen` for
the stateless equivalent.

Toward backends the hub is still a 2025-11-25 `initialize` client, and the
handler it gives them relays progress but declares no client capabilities — so a
backend cannot yet ask the user anything through the hub (item 3).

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

Still open from the original plan:

- The hub's own client connections to backends still use the `initialize`
  lifecycle. Moving them to `Discover`/`Auto` is what item 3 needs, and brings
  its own risk: the auto-probe waits on a backend that answers neither way.
- Pagination, `Mcp-Method`/`Mcp-Name` on outbound requests, and the Tasks
  extension remain untouched.

Both lifecycles stay supported in parallel: Anthropic's connector docs still cite
the 2025-03-26 / 06-18 / 11-25 authorization specs for the hosted client, and many
backends speak only the older revision.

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
