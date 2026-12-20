//! A minimal stdio MCP server used by the proxy integration tests.
//!
//! Exposes an `echo` tool (returns its `msg` argument), a `sleep` tool (for
//! call-timeout tests), and a `pid` tool (for backend-pooling tests). Reads
//! optional environment variables so tests can shape its behavior:
//! `MOCK_PREFIX` prefixes echo output (verifies per-instance config injection),
//! `MOCK_INIT_DELAY_MS` stalls startup before serving `initialize` (connect
//! timeout / bind budget tests), and `MOCK_LIST_DELAY_MS` stalls `tools/list`
//! (list timeout tests). A `progress` tool emits progress notifications, for
//! testing the hub's relay of them.

use rmcp::handler::server::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ElicitRequest,
    ElicitRequestParams, GetPromptRequestParams, GetPromptResult, InputRequest, InputRequests,
    InputRequiredResult, ListPromptsResult, ListResourcesResult, ListToolsResult,
    PaginatedRequestParams, ProgressNotificationParam, Prompt, PromptMessage,
    ReadResourceRequestParams, ReadResourceResult, Resource, ResourceContents, Role,
    ServerCapabilities, ServerConfig,
};
use rmcp::service::RequestContext;
use rmcp::{tool, tool_router, ErrorData as McpError, RoleServer, ServerHandler, ServiceExt};
use serde::Deserialize;

const RES_URI: &str = "mock://greeting";

/// Sleep for the number of milliseconds named by `var`, if set and non-zero.
async fn env_delay(var: &str) {
    let ms = std::env::var(var)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    if ms > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    }
}

#[derive(Clone)]
struct Mock {
    tool_router: ToolRouter<Self>,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct EchoArgs {
    msg: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct SleepArgs {
    ms: u64,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct ProgressArgs {
    /// How many progress notifications to emit (default 2).
    #[serde(default)]
    steps: Option<u32>,
    /// How long to wait between them, in milliseconds (default 0).
    #[serde(default)]
    ms: Option<u64>,
}

#[tool_router]
impl Mock {
    fn new() -> Self {
        Self {
            tool_router: Self::tool_router(),
        }
    }

    #[tool(description = "Echo a message back, optionally prefixed by MOCK_PREFIX")]
    async fn echo(
        &self,
        Parameters(args): Parameters<EchoArgs>,
    ) -> Result<CallToolResult, McpError> {
        let prefix = std::env::var("MOCK_PREFIX").unwrap_or_default();
        Ok(CallToolResult::success(vec![ContentBlock::text(format!(
            "{prefix}{}",
            args.msg
        ))]))
    }

    #[tool(
        description = "Sleep for `ms` milliseconds before replying (used to test call timeouts)"
    )]
    async fn sleep(
        &self,
        Parameters(args): Parameters<SleepArgs>,
    ) -> Result<CallToolResult, McpError> {
        tokio::time::sleep(std::time::Duration::from_millis(args.ms)).await;
        Ok(CallToolResult::success(vec![ContentBlock::text("slept")]))
    }

    #[tool(
        description = "Emit progress notifications before replying (used to test progress relay)"
    )]
    async fn progress(
        &self,
        Parameters(args): Parameters<ProgressArgs>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let steps = args.steps.unwrap_or(2);
        let gap = args.ms.unwrap_or(0);
        if let Some(token) = context.meta.get_progress_token() {
            for step in 1..=steps {
                if gap > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(gap)).await;
                }
                let note = ProgressNotificationParam::new(token.clone(), step as f64)
                    .with_total(steps as f64)
                    .with_message(format!("step {step}"));
                let _ = context.peer.notify_progress(note).await;
            }
        }
        Ok(CallToolResult::success(vec![ContentBlock::text("done")]))
    }

    /// Listed through the router so it appears in `tools/list`; the call itself
    /// is intercepted in `call_tool` above, which is where MRTR lives.
    #[tool(
        description = "Ask the caller who to greet, then greet them (tests MRTR relay). Optional `ms` delays the question."
    )]
    async fn ask(&self) -> Result<CallToolResult, McpError> {
        Ok(CallToolResult::success(vec![ContentBlock::text(
            "unreachable",
        )]))
    }

    #[tool(description = "Report this server process's PID (used to test backend pooling)")]
    async fn pid(&self) -> Result<CallToolResult, McpError> {
        Ok(CallToolResult::success(vec![ContentBlock::text(
            std::process::id().to_string(),
        )]))
    }
}

impl ServerHandler for Mock {
    /// Hand-written (so `#[tool_handler]` is not used) to let `ask` answer with
    /// an MRTR input request before it completes; every other tool goes to the
    /// router unchanged.
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        if request.name == "ask" {
            // An optional delay before asking, so a test can have the call
            // promoted to a task before the question arrives.
            if let Some(ms) = request
                .arguments
                .as_ref()
                .and_then(|a| a.get("ms"))
                .and_then(|v| v.as_u64())
            {
                tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
            }
            return Ok(
                match request.input_responses.as_ref().and_then(|r| r.get("who")) {
                    // Round two: the client answered, so finish with what it said.
                    Some(answer) => {
                        let name = answer
                            .get("content")
                            .and_then(|c| c.get("name"))
                            .and_then(|n| n.as_str())
                            .unwrap_or("nobody");
                        let state = request.request_state.as_deref().unwrap_or("none");
                        CallToolResult::success(vec![ContentBlock::text(format!(
                            "hello {name} (state {state})"
                        ))])
                        .into()
                    }
                    // Round one: ask who to greet.
                    None => {
                        let mut requests = InputRequests::new();
                        requests.insert(
                            "who".to_string(),
                            InputRequest::Elicitation(ElicitRequest::new(
                                ElicitRequestParams::FormElicitationParams {
                                    meta: None,
                                    message: "Who should I greet?".into(),
                                    requested_schema: serde_json::from_value(serde_json::json!({
                                        "type": "object",
                                        "properties": { "name": { "type": "string" } },
                                        "required": ["name"]
                                    }))
                                    .unwrap(),
                                },
                            )),
                        );
                        CallToolResponse::InputRequired(InputRequiredResult::new(
                            Some(requests),
                            Some("mock-round-1".into()),
                        ))
                    }
                },
            );
        }
        let tcc = rmcp::handler::server::tool::ToolCallContext::new(self, request, context);
        self.tool_router.call(tcc).await
    }

    // Defined by hand (the macro skips it) so `MOCK_LIST_DELAY_MS` can stall
    // the reply — exercising the hub's per-backend list timeout.
    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        env_delay("MOCK_LIST_DELAY_MS").await;
        Ok(ListToolsResult::with_all_items(self.tool_router.list_all()))
    }

    fn get_info(&self) -> ServerConfig {
        let mut info = ServerConfig::default();
        info.capabilities = ServerCapabilities::builder()
            .enable_tools()
            .enable_resources()
            .enable_prompts()
            .build();
        info.instructions = Some("Mock backend instructions.".into());
        info
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        Ok(ListResourcesResult::with_all_items(vec![Resource::new(
            RES_URI, "greeting",
        )]))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::ReadResourceResponse, McpError> {
        if request.uri != RES_URI {
            return Err(McpError::resource_not_found("no such resource", None));
        }
        Ok(
            ReadResourceResult::new(vec![ResourceContents::text("hello from mock", RES_URI)])
                .into(),
        )
    }

    async fn list_prompts(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, McpError> {
        Ok(ListPromptsResult::with_all_items(vec![Prompt::new(
            "hello",
            Some("A greeting prompt"),
            None,
        )]))
    }

    async fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::GetPromptResponse, McpError> {
        if request.name != "hello" {
            return Err(McpError::invalid_params("no such prompt", None));
        }
        Ok(GetPromptResult::new(vec![PromptMessage::new_text(
            Role::User,
            "Say hello to the user.",
        )])
        .with_description("A greeting prompt")
        .into())
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Stall before answering `initialize`, so tests can simulate a backend
    // with a slow (or hung) startup handshake.
    env_delay("MOCK_INIT_DELAY_MS").await;
    let service = Mock::new().serve(rmcp::transport::stdio()).await?;
    service.waiting().await?;
    Ok(())
}
