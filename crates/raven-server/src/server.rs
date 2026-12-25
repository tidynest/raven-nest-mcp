//! MCP server implementation - tool registration and request routing.
//!
//! [`RavenServer`] is the central struct that:
//! - Holds shared state (`Arc<RavenConfig>`, `ScanManager`, `FindingStore`,
//!   `TargetStore`, cookie jar).
//! - Registers all 49 MCP tools via the `#[tool_router]` macro (Metasploit and
//!   NetExec tools are always registered but gated at call time when disabled).
//! - Implements `ServerHandler` to provide server info and capabilities.
//!
//! Tool methods are thin wrappers that extract parameters and delegate to the
//! corresponding module in [`tools`](crate::tools). Long-running tools receive
//! a `Peer<RoleServer>` for progress notifications via [`ProgressTicker`](crate::progress::ProgressTicker).

use crate::budget::SessionBudget;
use crate::tools::diff::DiffScansRequest;
use crate::tools::scans::{LaunchScanRequest, ScanIdRequest, ScanResultsRequest};
use crate::tools::targets::TargetInfoRequest;
use crate::tools::{
    dalfox::DalfoxRequest,
    dnsrecon::DnsreconRequest,
    dnsx::DnsxRequest,
    engagement::SetEngagementRequest,
    enum4linux_ng::Enum4linuxRequest,
    evidence::AttachEvidenceRequest,
    feroxbuster::FeroxbusterRequest,
    ffuf::FfufRequest,
    findings::{
        FindingIdRequest, GenerateReportRequest, ListByScanRequest, OverrideSeverityRequest,
        SaveFindingRequest, SetFindingStatusRequest,
    },
    gitleaks::GitleaksRequest,
    http::HttpRequest,
    httpx::HttpxRequest,
    hydra::HydraRequest,
    john::JohnRequest,
    katana::KatanaRequest,
    masscan::MasscanRequest,
    msf_auxiliary::MsfAuxiliaryRequest,
    msf_exploit::MsfExploitRequest,
    msf_module_info::MsfModuleInfoRequest,
    msf_post::MsfPostRequest,
    msf_search::MsfSearchRequest,
    msf_sessions::MsfSessionsRequest,
    netexec::NetExecRequest,
    nikto::NiktoRequest,
    nmap::NmapRequest,
    nuclei::NucleiRequest,
    ping::PingRequest,
    sqlmap::SqlmapRequest,
    subfinder::SubfinderRequest,
    testssl::TestsslRequest,
    trufflehog::TrufflehogRequest,
    whatweb::WhatwebRequest,
    wpscan::WpscanRequest,
};

use rmcp::{
    Peer, RoleServer, ServerHandler,
    handler::server::{router::tool::ToolRouter, tool::ToolCallContext, wrapper::Parameters},
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, JsonObject,
        ListResourcesResult, PaginatedRequestParams, ReadResourceRequestParams,
        ReadResourceResponse, RequestMetaObject, ServerCapabilities, ServerConfig,
    },
    service::RequestContext,
    tool, tool_handler, tool_router,
};

/// Number of MCP tools registered by the `#[tool_router]`. Single source of
/// truth: `RavenServer::new` derives the budget overhead from it, the manifest
/// drift test (`tests/tool_manifest.rs`) asserts against it, and the README
/// badge mirrors it.
pub const TOOL_COUNT: usize = 49;

/// Central MCP server that owns all shared state and routes tool calls.
///
/// Cloned per-connection by rmcp - all inner state is behind `Arc`/`RwLock`.
#[derive(Clone)]
pub struct RavenServer {
    config: std::sync::Arc<raven_core::config::RavenConfig>,
    tool_router: ToolRouter<Self>,
    pub scan_manager: raven_core::scan_manager::ScanManager,
    finding_store: std::sync::Arc<std::sync::RwLock<raven_report::store::FindingStore>>,
    /// Host/service discovery tracker, fed from nmap scans. Swapped alongside
    /// the finding store when the engagement changes.
    target_store: std::sync::Arc<std::sync::RwLock<raven_report::targets::TargetStore>>,
    /// Background scan IDs already fed into the target store (dedup across
    /// repeated status polls; reset on restart, where re-recording is harmless).
    recorded_scans: std::sync::Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
    /// Shared cookie jar for `http_request` - persists cookies across requests within a session.
    cookie_jar: std::sync::Arc<reqwest::cookie::Jar>,
    /// Session-aware output budget tracker - dynamically adjusts per-tool caps.
    budget: std::sync::Arc<SessionBudget>,
    /// Metasploit RPC client - `None` when MSF is disabled in config.
    msf_client: Option<std::sync::Arc<raven_core::msf_client::MsfClient>>,
}

#[tool_router]
impl RavenServer {
    /// Create a new server instance, initialising all shared state.
    ///
    /// Creates the output directory, findings store, scan manager, and budget tracker.
    pub fn new(config: raven_core::config::RavenConfig) -> Self {
        let config = std::sync::Arc::new(config);
        // Install the engagement scope process-wide so safety::validate_target -
        // the chokepoint every tool and the scan launcher share - enforces it.
        raven_core::safety::init_scope(config.scope.clone());
        let scan_manager =
            raven_core::scan_manager::ScanManager::new(std::sync::Arc::clone(&config));
        let _ = raven_core::safety::ensure_dir_secure(&config.execution.output_dir);
        // ensure_dir_secure leaves an existing directory's mode alone.
        if let Some(mode) = raven_core::safety::loose_mode(&config.execution.output_dir) {
            tracing::warn!(
                "output_dir {} has mode {mode:o}, so other local users may reach findings, \
                 reports and scan output; run chmod 700 on it",
                config.execution.output_dir
            );
        }
        let findings_dir = std::path::PathBuf::from(&config.execution.output_dir).join("findings");
        let finding_store = std::sync::Arc::new(std::sync::RwLock::new(
            raven_report::store::FindingStore::new(findings_dir)
                .expect("failed to create findings directory"),
        ));
        let target_store = std::sync::Arc::new(std::sync::RwLock::new(
            raven_report::targets::TargetStore::new(
                std::path::PathBuf::from(&config.execution.output_dir).join("targets"),
            )
            .expect("failed to create targets directory"),
        ));
        let recorded_scans =
            std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
        let cookie_jar = std::sync::Arc::new(reqwest::cookie::Jar::default());

        // Restore session cookies from disk (survives context clears)
        let cookie_file =
            std::path::PathBuf::from(&config.execution.output_dir).join("session_cookies.json");
        if let Ok(data) = std::fs::read_to_string(&cookie_file)
            && let Ok(v) = serde_json::from_str::<serde_json::Value>(&data)
            && let (Some(url), Some(cookies)) = (v["url"].as_str(), v["cookies"].as_str())
            && let Ok(parsed) = url.parse::<reqwest::Url>()
        {
            for cookie in cookies.split("; ") {
                cookie_jar.add_cookie_str(cookie, &parsed);
            }
            tracing::info!("restored session cookies from disk");
        }

        let budget = std::sync::Arc::new(SessionBudget::new(
            config.safety.context_budget,
            TOOL_COUNT,
            config.safety.expected_tool_calls,
        ));

        let msf_client = if config.metasploit.enabled {
            Some(std::sync::Arc::new(raven_core::msf_client::MsfClient::new(
                &config.metasploit,
            )))
        } else {
            None
        };

        Self {
            config,
            scan_manager,
            tool_router: Self::tool_router(),
            finding_store,
            target_store,
            recorded_scans,
            cookie_jar,
            budget,
            msf_client,
        }
    }

    /// Get the MSF client or return an error if Metasploit is disabled.
    fn require_msf(
        &self,
    ) -> Result<&std::sync::Arc<raven_core::msf_client::MsfClient>, rmcp::ErrorData> {
        self.msf_client.as_ref().ok_or_else(|| {
            rmcp::ErrorData::new(
                rmcp::model::ErrorCode::INVALID_REQUEST,
                "Metasploit is disabled. Set [metasploit] enabled = true in config.",
                None,
            )
        })
    }

    /// Record a refused call in the audit log, with the reason. Any other
    /// error is left to the code that ran the call, which records it there.
    fn audit_refusal(&self, tool: &str, target: Option<&str>, err: &rmcp::ErrorData) {
        if crate::error::is_refusal(err) {
            raven_core::audit::record(
                &self.config,
                &raven_core::audit::AuditEntry {
                    tool,
                    target,
                    outcome: raven_core::audit::Outcome::Rejected,
                    reason: Some(err.message.to_string()),
                    ..Default::default()
                },
            );
        }
    }

    /// Apply budget enforcement to a tool result: measure, truncate, append status, record.
    ///
    /// Scan-execution tools are **refused** once the budget is exhausted - running
    /// another scan would overflow the context window. Management tools (findings,
    /// reports, scan polling) use [`wrap_result_ungated`] instead: their outputs
    /// are small, and saving findings / generating the report is exactly what the
    /// exhaustion message tells the model to do next - gating those too would
    /// dead-end the session with nothing persistable.
    fn wrap_result(
        &self,
        result: Result<CallToolResult, rmcp::ErrorData>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        // An error result passes through: hiding why a tool failed behind the
        // budget notice would tell the model the scan ran.
        if self.budget.is_exhausted() && result.as_ref().is_ok_and(|r| r.is_error != Some(true)) {
            return Ok(CallToolResult::success(vec![ContentBlock::text(
                "Context budget exhausted for scan tools - stop scanning. save_finding, generate_report, and the scan-status tools remain available.",
            )]));
        }
        self.wrap_result_inner(result)
    }

    /// Like [`wrap_result`] but never refused on budget exhaustion.
    ///
    /// Findings/report/engagement/scan-status handlers route through here so they
    /// stay usable when the budget is exhausted. Their text is still capped by the
    /// normal allocate/truncate path, and `structured_content` passes through
    /// uncapped, so full finding/report data remains reachable.
    fn wrap_result_ungated(
        &self,
        result: Result<CallToolResult, rmcp::ErrorData>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result_inner(result)
    }

    /// Shared tail of both wrap paths: strip ANSI, truncate to the allocated cap,
    /// append the budget status line, and record usage.
    fn wrap_result_inner(
        &self,
        result: Result<CallToolResult, rmcp::ErrorData>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let mut call_result = result?;
        let cap = self.budget.allocate();

        // Strip ANSI escape codes and truncate text content.
        // Centralised here so every tool response - parser output, error paths,
        // raw fallback, background scan results - is clean.
        let mut total_chars = 0usize;
        for content in &mut call_result.content {
            if let ContentBlock::Text(tc) = content {
                tc.text = crate::tools::strip_ansi(&tc.text);
                let text_len = tc.text.chars().count();
                if text_len > cap.max_chars {
                    tc.text = SessionBudget::truncate_to_cap(&tc.text, cap.max_chars);
                }
                total_chars += tc.text.chars().count();
            }
        }

        // Append budget status line
        if let Some(status) = self.budget.status_line() {
            call_result.content.push(ContentBlock::text(status));
            total_chars += 100; // approximate status line size
        }

        self.budget.record(total_chars);
        Ok(call_result)
    }

    // ── Fast tools (1-5s) ────────────────────────────────────────────

    #[tool(
        description = "Ping target for connectivity check",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = true
        )
    )]
    async fn ping_target(
        &self,
        Parameters(req): Parameters<PingRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result(crate::tools::ping::run(&self.config, req).await)
    }

    #[tool(
        description = "Whatweb tech identification",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = true
        )
    )]
    async fn run_whatweb(
        &self,
        Parameters(req): Parameters<WhatwebRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result(crate::tools::whatweb::run(&self.config, req).await)
    }

    #[tool(
        description = "Manual HTTP request",
        annotations(destructive_hint = false, open_world_hint = true)
    )]
    async fn http_request(
        &self,
        Parameters(req): Parameters<HttpRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result(crate::tools::http::run(&self.config, self.cookie_jar.clone(), req).await)
    }

    #[tool(
        description = "Ffuf web fuzzer (use FUZZ keyword in URL)",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = true
        )
    )]
    async fn run_ffuf(
        &self,
        Parameters(req): Parameters<FfufRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result(
            crate::tools::ffuf::run(&self.config, req, self.budget.scale_cap(40)).await,
        )
    }

    #[tool(
        description = "Masscan fast port scan (root required)",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = true
        )
    )]
    async fn run_masscan(
        &self,
        Parameters(req): Parameters<MasscanRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result(
            crate::tools::masscan::run(&self.config, req, self.budget.scale_cap(50)).await,
        )
    }

    // ── Medium/Slow tools (5-300s) ───────────────────────────────────

    #[tool(
        description = "Nmap port/service/vuln scanner",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = true
        )
    )]
    async fn run_nmap(
        &self,
        peer: Peer<RoleServer>,
        meta: RequestMetaObject,
        Parameters(req): Parameters<NmapRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let target = req.target.clone();
        let (result, findings) = crate::tools::nmap::run(
            &self.config,
            req,
            Some(peer),
            meta.get_progress_token(),
            self.budget.scale_cap(10),
            Some(&self.target_store),
        )
        .await?;
        crate::tools::extract::auto_save(
            &self.finding_store,
            &self.config,
            "nmap",
            &target,
            None,
            findings,
        );
        self.wrap_result(Ok(result))
    }

    #[tool(
        description = "Nuclei CVE/vuln template scanner",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = true
        )
    )]
    async fn run_nuclei(
        &self,
        peer: Peer<RoleServer>,
        meta: RequestMetaObject,
        Parameters(req): Parameters<NucleiRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let target = req.target.clone();
        let (result, findings) = crate::tools::nuclei::run(
            &self.config,
            req,
            Some(peer),
            meta.get_progress_token(),
            self.budget.scale_cap(25),
        )
        .await?;
        // Best-effort auto-save (no-op unless enabled in config); never blocks the response.
        crate::tools::extract::auto_save(
            &self.finding_store,
            &self.config,
            "nuclei",
            &target,
            None,
            findings,
        );
        self.wrap_result(Ok(result))
    }

    #[tool(
        description = "Nikto web server vuln scanner",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = true
        )
    )]
    async fn run_nikto(
        &self,
        peer: Peer<RoleServer>,
        meta: RequestMetaObject,
        Parameters(req): Parameters<NiktoRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let target = req.target.clone();
        let (result, findings) = crate::tools::nikto::run(
            &self.config,
            req,
            Some(peer),
            meta.get_progress_token(),
            self.budget.scale_cap(30),
        )
        .await?;
        crate::tools::extract::auto_save(
            &self.finding_store,
            &self.config,
            "nikto",
            &target,
            None,
            findings,
        );
        self.wrap_result(Ok(result))
    }

    #[tool(
        description = "Testssl TLS/SSL auditor",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = true
        )
    )]
    async fn run_testssl(
        &self,
        peer: Peer<RoleServer>,
        meta: RequestMetaObject,
        Parameters(req): Parameters<TestsslRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let target = req.target.clone();
        let (result, findings) =
            crate::tools::testssl::run(&self.config, req, Some(peer), meta.get_progress_token())
                .await?;
        crate::tools::extract::auto_save(
            &self.finding_store,
            &self.config,
            "testssl",
            &target,
            None,
            findings,
        );
        self.wrap_result(Ok(result))
    }

    #[tool(
        description = "Feroxbuster directory brute-force",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = true
        )
    )]
    async fn run_feroxbuster(
        &self,
        peer: Peer<RoleServer>,
        meta: RequestMetaObject,
        Parameters(req): Parameters<FeroxbusterRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result(
            crate::tools::feroxbuster::run(
                &self.config,
                req,
                Some(peer),
                meta.get_progress_token(),
                self.budget.scale_cap(40),
            )
            .await,
        )
    }

    #[tool(
        description = "Sqlmap SQL injection scanner",
        annotations(destructive_hint = false, open_world_hint = true)
    )]
    async fn run_sqlmap(
        &self,
        peer: Peer<RoleServer>,
        meta: RequestMetaObject,
        Parameters(req): Parameters<SqlmapRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let target = req.url.clone();
        let (result, findings) =
            crate::tools::sqlmap::run(&self.config, req, Some(peer), meta.get_progress_token())
                .await?;
        crate::tools::extract::auto_save(
            &self.finding_store,
            &self.config,
            "sqlmap",
            &target,
            None,
            findings,
        );
        self.wrap_result(Ok(result))
    }

    #[tool(
        description = "Hydra auth brute-forcer",
        annotations(destructive_hint = false, open_world_hint = true)
    )]
    async fn run_hydra(
        &self,
        peer: Peer<RoleServer>,
        meta: RequestMetaObject,
        Parameters(req): Parameters<HydraRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result(
            crate::tools::hydra::run(&self.config, req, Some(peer), meta.get_progress_token())
                .await,
        )
    }

    #[tool(
        description = "Enum4linux-ng SMB/AD enumerator",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = true
        )
    )]
    async fn run_enum4linux_ng(
        &self,
        peer: Peer<RoleServer>,
        meta: RequestMetaObject,
        Parameters(req): Parameters<Enum4linuxRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result(
            crate::tools::enum4linux_ng::run(
                &self.config,
                req,
                Some(peer),
                meta.get_progress_token(),
                self.budget.scale_cap(20),
            )
            .await,
        )
    }

    #[tool(
        description = "Dalfox XSS scanner",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = true
        )
    )]
    async fn run_dalfox(
        &self,
        Parameters(req): Parameters<DalfoxRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let target = req.target.clone();
        let (result, findings) =
            crate::tools::dalfox::run(&self.config, req, self.budget.scale_cap(20)).await?;
        crate::tools::extract::auto_save(
            &self.finding_store,
            &self.config,
            "dalfox",
            &target,
            None,
            findings,
        );
        self.wrap_result(Ok(result))
    }

    #[tool(
        description = "Dnsrecon DNS enumerator",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = true
        )
    )]
    async fn run_dnsrecon(
        &self,
        peer: Peer<RoleServer>,
        meta: RequestMetaObject,
        Parameters(req): Parameters<DnsreconRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result(
            crate::tools::dnsrecon::run(
                &self.config,
                req,
                Some(peer),
                meta.get_progress_token(),
                self.budget.scale_cap(30),
            )
            .await,
        )
    }

    #[tool(
        description = "Katana web crawler/endpoint discovery",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = true
        )
    )]
    async fn run_katana(
        &self,
        peer: Peer<RoleServer>,
        meta: RequestMetaObject,
        Parameters(req): Parameters<KatanaRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result(
            crate::tools::katana::run(
                &self.config,
                req,
                Some(peer),
                meta.get_progress_token(),
                self.budget.scale_cap(40),
            )
            .await,
        )
    }

    #[tool(
        description = "John password cracker",
        annotations(destructive_hint = false, open_world_hint = false)
    )]
    async fn run_john(
        &self,
        peer: Peer<RoleServer>,
        meta: RequestMetaObject,
        Parameters(req): Parameters<JohnRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result(
            crate::tools::john::run(&self.config, req, Some(peer), meta.get_progress_token()).await,
        )
    }

    #[tool(
        description = "Scan a directory or git history for committed secrets",
        annotations(destructive_hint = false, open_world_hint = false)
    )]
    async fn run_gitleaks(
        &self,
        peer: Peer<RoleServer>,
        meta: RequestMetaObject,
        Parameters(req): Parameters<GitleaksRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let target = req.path.clone();
        let (result, findings) =
            crate::tools::gitleaks::run(&self.config, req, Some(peer), meta.get_progress_token())
                .await?;
        crate::tools::extract::auto_save(
            &self.finding_store,
            &self.config,
            "gitleaks",
            &target,
            None,
            findings,
        );
        self.wrap_result(Ok(result))
    }

    #[tool(
        description = "trufflehog secret scanner with optional live verification",
        annotations(destructive_hint = false, open_world_hint = false)
    )]
    async fn run_trufflehog(
        &self,
        peer: Peer<RoleServer>,
        meta: RequestMetaObject,
        Parameters(req): Parameters<TrufflehogRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let target = req.path.clone();
        let (result, findings) =
            crate::tools::trufflehog::run(&self.config, req, Some(peer), meta.get_progress_token())
                .await?;
        crate::tools::extract::auto_save(
            &self.finding_store,
            &self.config,
            "trufflehog",
            &target,
            None,
            findings,
        );
        self.wrap_result(Ok(result))
    }

    #[tool(
        description = "Subfinder subdomain enumerator",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = true
        )
    )]
    async fn run_subfinder(
        &self,
        Parameters(req): Parameters<SubfinderRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result(
            crate::tools::subfinder::run(&self.config, req, self.budget.scale_cap(50)).await,
        )
    }

    #[tool(
        description = "Httpx HTTP prober/fingerprinter",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = true
        )
    )]
    async fn run_httpx(
        &self,
        Parameters(req): Parameters<HttpxRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result(
            crate::tools::httpx::run(&self.config, req, self.budget.scale_cap(30)).await,
        )
    }

    #[tool(
        description = "Dnsx DNS record resolver",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = true
        )
    )]
    async fn run_dnsx(
        &self,
        Parameters(req): Parameters<DnsxRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result(
            crate::tools::dnsx::run(&self.config, req, self.budget.scale_cap(30)).await,
        )
    }

    #[tool(
        description = "Wpscan WordPress vuln scanner",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = true
        )
    )]
    async fn run_wpscan(
        &self,
        peer: Peer<RoleServer>,
        meta: RequestMetaObject,
        Parameters(req): Parameters<WpscanRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result(
            crate::tools::wpscan::run(
                &self.config,
                req,
                Some(peer),
                meta.get_progress_token(),
                self.budget.scale_cap(20),
            )
            .await,
        )
    }

    // ── Metasploit tools ──────────────────────────────────────────────

    #[tool(
        description = "Search Metasploit modules",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn msf_search(
        &self,
        Parameters(req): Parameters<MsfSearchRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result(
            crate::tools::msf_search::run(self.require_msf()?, &self.config, req).await,
        )
    }

    #[tool(
        description = "Get Metasploit module info",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn msf_module_info(
        &self,
        Parameters(req): Parameters<MsfModuleInfoRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result(
            crate::tools::msf_module_info::run(self.require_msf()?, &self.config, req).await,
        )
    }

    #[tool(
        description = "Run Metasploit exploit (requires confirmation)",
        annotations(destructive_hint = true, open_world_hint = true)
    )]
    async fn msf_exploit(
        &self,
        peer: Peer<RoleServer>,
        Parameters(req): Parameters<MsfExploitRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result(
            crate::tools::msf_exploit::run(self.require_msf()?, &self.config, req, Some(peer))
                .await,
        )
    }

    #[tool(
        description = "Run Metasploit auxiliary module",
        annotations(destructive_hint = false, open_world_hint = true)
    )]
    async fn msf_auxiliary(
        &self,
        Parameters(req): Parameters<MsfAuxiliaryRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result(
            crate::tools::msf_auxiliary::run(self.require_msf()?, &self.config, req).await,
        )
    }

    #[tool(
        description = "Manage Metasploit sessions",
        annotations(destructive_hint = false, open_world_hint = false)
    )]
    async fn msf_sessions(
        &self,
        Parameters(req): Parameters<MsfSessionsRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result(
            crate::tools::msf_sessions::run(self.require_msf()?, &self.config, req).await,
        )
    }

    #[tool(
        description = "Run Metasploit post-exploitation module",
        annotations(destructive_hint = true, open_world_hint = false)
    )]
    async fn msf_post(
        &self,
        Parameters(req): Parameters<MsfPostRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result(crate::tools::msf_post::run(self.require_msf()?, &self.config, req).await)
    }

    // ── Background scan management ───────────────────────────────────

    #[tool(
        description = "Launch background scan",
        annotations(destructive_hint = false, open_world_hint = true)
    )]
    fn launch_scan(
        &self,
        Parameters(req): Parameters<LaunchScanRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result(crate::tools::scans::launch(&self.scan_manager, req))
    }

    #[tool(
        description = "Check scan status",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    fn get_scan_status(
        &self,
        Parameters(req): Parameters<ScanIdRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        // Feed completed background nmap scans into the target store (no-op for
        // other tools / still-running scans / already-recorded scans).
        crate::tools::targets::record_completed_nmap(
            &self.target_store,
            &self.recorded_scans,
            &self.scan_manager,
            &req.scan_id,
        );
        self.wrap_result_ungated(crate::tools::scans::status(&self.scan_manager, req))
    }

    #[tool(
        description = "Get scan results (paginated)",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    fn get_scan_results(
        &self,
        Parameters(req): Parameters<ScanResultsRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result_ungated(crate::tools::scans::results(&self.scan_manager, req))
    }

    #[tool(
        description = "Cancel scan",
        annotations(destructive_hint = true, open_world_hint = false)
    )]
    fn cancel_scan(
        &self,
        Parameters(req): Parameters<ScanIdRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result_ungated(crate::tools::scans::cancel(&self.scan_manager, req))
    }

    #[tool(
        description = "List scans",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    fn list_scans(&self) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result_ungated(crate::tools::scans::list_scans(&self.scan_manager))
    }

    // ── Findings management ──────────────────────────────────────────

    #[tool(
        description = "Save finding",
        annotations(destructive_hint = false, open_world_hint = false)
    )]
    fn save_finding(
        &self,
        Parameters(req): Parameters<SaveFindingRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let allowed =
            crate::tools::engagement::allowed_custom_fields(&self.finding_store, &self.config)?;
        let finding = crate::tools::findings::new_finding(req, allowed)?;
        let target = finding.target.clone();
        let severity = finding.severity.to_string().to_lowercase();
        let title = finding.title.clone();
        let result = crate::tools::findings::save_finding(&self.finding_store, finding);
        let args: Vec<String> = structured_str(&result, "finding_id")
            .into_iter()
            .chain([severity, title])
            .collect();
        crate::tools::audit_call(
            &self.config,
            "save_finding",
            Some(&target),
            &args,
            None,
            &result,
        );
        self.wrap_result_ungated(result)
    }

    #[tool(
        description = "Get finding by ID",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    fn get_finding(
        &self,
        Parameters(req): Parameters<FindingIdRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result_ungated(crate::tools::findings::get_finding(
            &self.finding_store,
            req,
        ))
    }

    #[tool(
        description = "List findings by severity",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    fn list_findings(&self) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result_ungated(crate::tools::findings::list_findings(&self.finding_store))
    }

    #[tool(
        description = "List findings for a scan ID",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    fn list_findings_by_scan(
        &self,
        Parameters(req): Parameters<ListByScanRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result_ungated(crate::tools::findings::list_findings_by_scan(
            &self.finding_store,
            req,
        ))
    }

    #[tool(
        description = "Delete finding",
        annotations(destructive_hint = true, open_world_hint = false)
    )]
    fn delete_finding(
        &self,
        Parameters(req): Parameters<FindingIdRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let args = [req.finding_id.clone()];
        let result = crate::tools::findings::delete_finding(&self.finding_store, req);
        crate::tools::audit_call(&self.config, "delete_finding", None, &args, None, &result);
        self.wrap_result_ungated(result)
    }

    #[tool(
        description = "Override a finding's severity with a reason",
        annotations(destructive_hint = false, open_world_hint = false)
    )]
    fn override_severity(
        &self,
        Parameters(req): Parameters<OverrideSeverityRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let args = [req.finding_id.clone(), req.severity.clone()];
        let result = crate::tools::findings::override_severity(&self.finding_store, req);
        crate::tools::audit_call(
            &self.config,
            "override_severity",
            structured_str(&result, "target").as_deref(),
            &args,
            None,
            &result,
        );
        self.wrap_result_ungated(result)
    }

    #[tool(
        description = "Mark a finding remediated or open, with retest evidence",
        annotations(destructive_hint = false, open_world_hint = false)
    )]
    fn set_finding_status(
        &self,
        Parameters(req): Parameters<SetFindingStatusRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let args = [req.finding_id.clone(), req.status.clone()];
        let result = crate::tools::findings::set_finding_status(&self.finding_store, req);
        crate::tools::audit_call(
            &self.config,
            "set_finding_status",
            structured_str(&result, "target").as_deref(),
            &args,
            None,
            &result,
        );
        self.wrap_result_ungated(result)
    }

    #[tool(
        description = "Attach an evidence file to a finding, from text or a file in the output directory",
        annotations(destructive_hint = false, open_world_hint = false)
    )]
    fn attach_evidence(
        &self,
        Parameters(req): Parameters<AttachEvidenceRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let args = [req.finding_id.clone(), req.name.clone()];
        let result =
            crate::tools::evidence::attach_evidence(&self.finding_store, &self.config, req);
        crate::tools::audit_call(
            &self.config,
            "attach_evidence",
            structured_str(&result, "target").as_deref(),
            &args,
            None,
            &result,
        );
        self.wrap_result_ungated(result)
    }

    #[tool(
        description = "Generate pentest report",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    fn generate_report(
        &self,
        Parameters(req): Parameters<GenerateReportRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let format = req.format.clone().unwrap_or_else(|| "markdown".into());
        let result = crate::tools::findings::generate_report(&self.finding_store, req);
        let args: Vec<String> = std::iter::once(format)
            .chain(structured_str(&result, "path"))
            .collect();
        crate::tools::audit_call(&self.config, "generate_report", None, &args, None, &result);
        self.wrap_result_ungated(result)
    }

    // ── Engagement scoping ───────────────────────────────────────────

    #[tool(
        description = "Switch the active engagement (separate findings + report scope per client/target); creates it on first use",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    fn set_engagement(
        &self,
        Parameters(req): Parameters<SetEngagementRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result_ungated(crate::tools::engagement::set_engagement(
            &self.finding_store,
            &self.target_store,
            &self.config,
            req,
        ))
    }

    #[tool(
        description = "List engagements and show which is active",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    fn list_engagements(&self) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result_ungated(crate::tools::engagement::list_engagements(
            &self.finding_store,
            &self.config,
        ))
    }

    // ── Target discovery tracking + scan diffing ────────────────────

    #[tool(
        description = "Get discovered services and technologies for a tracked host",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    fn get_target_info(
        &self,
        Parameters(req): Parameters<TargetInfoRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result_ungated(crate::tools::targets::get_target_info(
            &self.target_store,
            req,
        ))
    }

    #[tool(
        description = "List hosts discovered across scans",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    fn list_targets(&self) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result_ungated(crate::tools::targets::list_targets(&self.target_store))
    }

    #[tool(
        description = "Compare two completed nmap scans (added/removed hosts, ports, service changes)",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    fn diff_scans(
        &self,
        Parameters(req): Parameters<DiffScansRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result_ungated(crate::tools::diff::diff_scans(&self.scan_manager, req))
    }

    // ── NetExec (gated, credentialed) ────────────────────────────────

    #[tool(
        description = "NetExec: authenticate + read-only enumerate a single host (gated, off by default). Single scalar credential; no command/module execution.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = true
        )
    )]
    async fn run_netexec(
        &self,
        peer: Peer<RoleServer>,
        meta: RequestMetaObject,
        Parameters(req): Parameters<NetExecRequest>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.wrap_result(
            crate::tools::netexec::run(&self.config, req, Some(peer), meta.get_progress_token())
                .await,
        )
    }
}

#[tool_handler]
impl ServerHandler for RavenServer {
    fn get_info(&self) -> ServerConfig {
        let mut info = ServerConfig::default();
        info.capabilities = ServerCapabilities::builder()
            .enable_tools()
            .enable_resources()
            .build();
        // Advertise the product identity (not the rmcp SDK default) so clients
        // read the real name/version from the handshake. Matches the MCP
        // registry name in server.json so external scanners can correlate.
        info.server_info.name = "io.github.tidynest/raven-nest-mcp".into();
        info.server_info.version = env!("CARGO_PKG_VERSION").into();
        info.instructions = Some(SERVER_INSTRUCTIONS.into());
        info
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, rmcp::ErrorData> {
        Ok(crate::tools::resources::list(
            &self.finding_store,
            &self.scan_manager,
        ))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, rmcp::ErrorData> {
        crate::tools::resources::read(&request.uri, &self.finding_store, &self.scan_manager)
            .map(Into::into)
    }

    /// Route a tool call, stop it when the client cancels or disconnects, and
    /// record a refusal in the audit log.
    ///
    /// Every call passes here, so a call turned away before anything ran, such
    /// as an out-of-scope target, a tool missing from the allowlist, a gate
    /// that is off or arguments that do not parse, is recorded once in this
    /// place with the MCP tool name, the target and the reason, instead of in
    /// each handler.
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, rmcp::ErrorData> {
        let tool = request.name.clone();
        let target = request_target(request.arguments.as_ref());
        // rmcp cancels this token on `notifications/cancelled` and when the
        // client disconnects, and leaves the handler running. Dropping the
        // handler here is what stops the scanner behind it.
        let cancelled = context.ct.clone();
        let result = tokio::select! {
            biased;
            () = cancelled.cancelled() => Err(rmcp::ErrorData::internal_error(
                format!("{tool} cancelled by the client"),
                None,
            )),
            result = self.tool_router.call(ToolCallContext::new(self, request, context)) => result,
        };
        if let Err(err) = &result {
            self.audit_refusal(&tool, target.as_deref(), err);
        }
        result
    }
}

/// The target a tool call names, for the audit line of a refusal: `target`,
/// or `url` for sqlmap and `http_request`.
fn request_target(args: Option<&JsonObject>) -> Option<String> {
    let args = args?;
    let value = args.get("target").or_else(|| args.get("url"))?;
    value.as_str().map(str::to_owned)
}

/// A string field of a successful result's structured content, such as the
/// new finding's ID or the report path.
fn structured_str(result: &Result<CallToolResult, rmcp::ErrorData>, key: &str) -> Option<String> {
    let structured = result.as_ref().ok()?.structured_content.as_ref()?;
    structured.get(key)?.as_str().map(str::to_owned)
}

/// Instructions sent to the MCP client on connection, guiding tool usage order
/// and parallelism strategy.
pub(crate) const SERVER_INSTRUCTIONS: &str = "\
Raven Nest - pentesting toolkit.

## Workflow
1. ping_target first to verify connectivity.
2. Recon: nmap, masscan (root), whatweb, httpx (HTTP probe/fingerprint), subfinder (subdomains), dnsx (DNS records), enum4linux-ng (SMB/AD), dnsrecon (DNS).
3. Web: katana (crawl/endpoints), nuclei, nikto, feroxbuster, ffuf, wpscan (WordPress), dalfox (XSS), sqlmap, hydra. testssl for TLS.
4. Credentials and secrets: john (hash cracking), netexec (network authentication), gitleaks and trufflehog (secret scanning).
5. Exploit: msf_search > msf_module_info > msf_exploit (if Metasploit enabled).
6. Targets: bare hostnames/IPs for nmap/ping/masscan; full URLs for web tools.
7. Start with less aggressive scans. Check output for empty/rate-limited results.
8. save_finding for each vuln (pass scan_id to link it to a launched scan; list_findings_by_scan recalls them; a template fills in common ones; custom_fields takes only names the operator declared), then generate_report. override_severity corrects a severity, with a reason. After a retest, set_finding_status records remediated or open with the new evidence. attach_evidence keeps a file with a finding.
9. Discovery: nmap results accumulate per host - list_targets / get_target_info recall ports, services, versions. diff_scans compares two completed nmap scans (launch_scan + get_scan_status) for changes.

## Tool Timing
- Fast (1-5s): ping_target, run_whatweb, http_request, run_ffuf, run_masscan, run_subfinder, run_httpx, run_dnsx, run_dalfox, msf_sessions
- Medium (5-30s): run_nmap (quick/service), run_wpscan, run_dnsrecon, msf_search, msf_module_info
- Slow (30-300s): run_nmap (os/vuln), run_nuclei, run_nikto, run_testssl, run_feroxbuster, run_katana, run_sqlmap, run_hydra, run_enum4linux_ng, run_john, run_gitleaks, run_trufflehog, run_netexec, msf_exploit, msf_auxiliary, msf_post

## Context Budget
Watch the [budget: ...] line in responses. When mode switches to compact/minimal, prioritize saving findings over running more scans.

## Authenticated Scanning
http_request cookie jar persists within a session. Subprocess tools (sqlmap, nikto, etc.) do NOT share it - pass cookies via each tool's `cookie` parameter.";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::findings::SaveFindingRequest;

    fn server_with_budget(dir: &std::path::Path, context_budget: usize) -> RavenServer {
        let mut config = raven_core::config::RavenConfig::default();
        config.execution.output_dir = dir.to_string_lossy().into_owned();
        config.safety.context_budget = context_budget;
        RavenServer::new(config)
    }

    fn text_of(result: &CallToolResult) -> String {
        result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .unwrap_or_default()
    }

    /// The exhaustion gate must refuse scan output but NOT the management tools
    /// the refusal message points at - previously every tool (including
    /// save_finding / generate_report) was blocked, dead-ending the session.
    #[test]
    fn exhaustion_gate_refuses_scans_but_not_management() {
        let dir = tempfile::tempdir().unwrap();
        // 100K leaves ~66K usable after the 49-tool schema + reasoning overhead.
        let server = server_with_budget(dir.path(), 100_000);
        assert!(!server.budget.is_exhausted());

        // Burn the whole budget in one recorded call.
        server.budget.record(1_000_000);
        assert!(server.budget.is_exhausted());

        // Gated path (scan tools): refused, and the refusal names the tools
        // that remain available.
        let gated = server
            .wrap_result(Ok(CallToolResult::success(vec![ContentBlock::text(
                "nmap output",
            )])))
            .unwrap();
        let gated_text = text_of(&gated);
        assert!(
            gated_text.contains("exhausted"),
            "gated result should be the refusal: {gated_text}"
        );
        assert!(
            gated_text.contains("save_finding"),
            "refusal should point at the still-available tools: {gated_text}"
        );

        // Ungated path (findings/report/scan-status): real content passes through.
        let ungated = server
            .wrap_result_ungated(Ok(CallToolResult::success(vec![ContentBlock::text(
                "Finding saved. ID: x",
            )])))
            .unwrap();
        let ungated_text = text_of(&ungated);
        assert!(
            ungated_text.contains("Finding saved"),
            "ungated result should carry content: {ungated_text}"
        );
    }

    /// End-to-end through the real handler: save_finding must succeed when the
    /// budget is exhausted (it routes through wrap_result_ungated).
    #[test]
    fn save_finding_works_when_budget_exhausted() {
        let dir = tempfile::tempdir().unwrap();
        let server = server_with_budget(dir.path(), 100_000);
        server.budget.record(1_000_000);

        let req = SaveFindingRequest {
            template: None,
            title: Some("XSS".into()),
            severity: Some("high".into()),
            description: Some("test".into()),
            target: "192.168.1.1".into(),
            tool: "nmap".into(),
            evidence: None,
            remediation: None,
            cvss: None,
            cve: None,
            owasp_category: None,
            scan_id: None,
            custom_fields: None,
        };
        let result = server.save_finding(Parameters(req)).unwrap();
        let text = text_of(&result);
        assert!(
            text.contains("Finding saved"),
            "save_finding must survive budget exhaustion: {text}"
        );
    }

    /// Every scanner and Metasploit tool needs a line in the instructions'
    /// Tool Timing section, or a client has no idea how long to wait for it.
    /// Five tools went missing there before this check existed.
    #[test]
    fn every_scan_tool_has_a_timing_hint() {
        let timing = SERVER_INSTRUCTIONS
            .split("## Tool Timing")
            .nth(1)
            .and_then(|s| s.split("\n## ").next())
            .expect("instructions have a Tool Timing section");
        // Whole words only, so a future run_dns cannot hide behind run_dnsx.
        let listed: Vec<&str> = timing
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .collect();
        let missing: Vec<String> = RavenServer::tool_router()
            .list_all()
            .into_iter()
            .map(|t| t.name.into_owned())
            .filter(|n| n.starts_with("run_") || n.starts_with("msf_"))
            .filter(|n| !listed.contains(&n.as_str()))
            .collect();
        assert!(missing.is_empty(), "no Tool Timing entry for {missing:?}");
    }

    // --- audit log ---

    type Wire = tokio::io::DuplexStream;

    /// A server on an in-memory pipe, past the handshake, for tests that
    /// drive the real dispatch path, `call_tool`, with raw JSON-RPC lines.
    struct Session {
        lines: tokio::io::Lines<tokio::io::BufReader<tokio::io::ReadHalf<Wire>>>,
        write: tokio::io::WriteHalf<Wire>,
        server: tokio::task::JoinHandle<()>,
    }

    impl Session {
        async fn open(config: raven_core::config::RavenConfig) -> Self {
            use rmcp::ServiceExt;
            use tokio::io::AsyncBufReadExt;

            let (client, server_io) = tokio::io::duplex(64 * 1024);
            let server = tokio::spawn(async move {
                let running = RavenServer::new(config).serve(server_io).await.unwrap();
                let _ = running.waiting().await;
            });
            let (read, write) = tokio::io::split(client);
            let lines = tokio::io::BufReader::new(read).lines();
            let mut session = Self {
                lines,
                write,
                server,
            };
            session
                .send(
                    serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                    "clientInfo": {"name": "test", "version": "0"}}}),
                )
                .await;
            session.reply().await;
            session
                .send(serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
                .await;
            session
        }

        async fn send(&mut self, msg: serde_json::Value) {
            use tokio::io::AsyncWriteExt;
            self.write
                .write_all(format!("{msg}\n").as_bytes())
                .await
                .unwrap();
        }

        async fn call(&mut self, id: u32, name: &str, arguments: serde_json::Value) {
            self.send(
                serde_json::json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
                "params": {"name": name, "arguments": arguments}}),
            )
            .await;
        }

        /// The next message that answers a request.
        async fn reply(&mut self) -> serde_json::Value {
            loop {
                let line = self.lines.next_line().await.unwrap().expect("a reply");
                let reply: serde_json::Value = serde_json::from_str(&line).unwrap();
                if reply.get("id").is_some() {
                    return reply;
                }
            }
        }
    }

    /// Both calls are refused before any process starts.
    #[tokio::test]
    async fn a_refused_call_is_audited_once_at_dispatch() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = raven_core::config::RavenConfig::default();
        config.execution.output_dir = dir.path().to_string_lossy().into_owned();
        config.safety.allowed_tools.retain(|t| t != "ping");
        let mut session = Session::open(config).await;
        // Shell metacharacter: refused by target validation.
        session
            .call(
                2,
                "ping_target",
                serde_json::json!({"target": "127.0.0.1;id"}),
            )
            .await;
        // ping is off the allowlist: refused by the executor's gate.
        session
            .call(3, "ping_target", serde_json::json!({"target": "127.0.0.1"}))
            .await;
        session.reply().await;
        session.reply().await;
        session.server.abort();

        let log = crate::tools::audit_lines(dir.path());
        assert_eq!(log.len(), 2, "one line per refusal: {log:?}");
        for entry in &log {
            assert_eq!(entry["tool"], "ping_target");
            assert_eq!(entry["outcome"], "rejected");
            assert_eq!(entry["success"], false);
        }
        assert_eq!(log[0]["target"], "127.0.0.1;id");
        assert!(
            log[0]["reason"]
                .as_str()
                .unwrap()
                .contains("invalid target")
        );
        assert_eq!(log[1]["target"], "127.0.0.1");
        assert!(
            log[1]["reason"]
                .as_str()
                .unwrap()
                .contains("tool not allowed: ping")
        );
    }

    /// A `ping_target` call whose `ping` is a script that records its PID and
    /// then sleeps. Returns the session and that PID once the script runs.
    async fn session_with_a_running_scan(dir: &std::path::Path) -> (Session, String) {
        use std::os::unix::fs::PermissionsExt;

        let pid_file = dir.join("pid");
        let script = dir.join("slow-ping");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\necho $$ > {}\nexec sleep 300\n",
                pid_file.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut config = raven_core::config::RavenConfig::default();
        config.execution.output_dir = dir.to_string_lossy().into_owned();
        config
            .safety
            .tool_paths
            .insert("ping".into(), script.to_string_lossy().into_owned());
        let mut session = Session::open(config).await;
        session
            .call(2, "ping_target", serde_json::json!({"target": "127.0.0.1"}))
            .await;
        for _ in 0..100 {
            if let Ok(pid) = std::fs::read_to_string(&pid_file)
                && !pid.trim().is_empty()
            {
                return (session, pid.trim().to_owned());
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("the scan never started");
    }

    /// Wait for the process to stop and for its audit line, and return the
    /// line's outcome.
    async fn outcome_once_stopped(dir: &std::path::Path, pid: &str) -> serde_json::Value {
        let stat = format!("/proc/{pid}/stat");
        for _ in 0..100 {
            let log = crate::tools::audit_lines(dir);
            if !std::path::Path::new(&stat).exists() && !log.is_empty() {
                return log[0]["outcome"].clone();
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        panic!("process {pid} outlived its call");
    }

    #[tokio::test]
    async fn a_cancelled_call_stops_its_scan() {
        let dir = tempfile::tempdir().unwrap();
        let (mut session, pid) = session_with_a_running_scan(dir.path()).await;
        session
            .send(
                serde_json::json!({"jsonrpc": "2.0", "method": "notifications/cancelled",
                "params": {"requestId": 2, "reason": "test"}}),
            )
            .await;
        assert_eq!(outcome_once_stopped(dir.path(), &pid).await, "cancelled");
        session.server.abort();
    }

    #[tokio::test]
    async fn a_client_that_disconnects_stops_its_scan() {
        let dir = tempfile::tempdir().unwrap();
        let (session, pid) = session_with_a_running_scan(dir.path()).await;
        // Closing the pipe is what a client that exits or is killed does.
        let Session { lines, write, .. } = session;
        drop((lines, write));
        assert_eq!(outcome_once_stopped(dir.path(), &pid).await, "cancelled");
    }

    /// The audit line of a templated finding names what was saved, not the gaps
    /// in the request.
    #[test]
    fn a_templated_finding_is_audited_with_its_resolved_values() {
        let dir = tempfile::tempdir().unwrap();
        let server = server_with_budget(dir.path(), 0);
        let req: SaveFindingRequest = serde_json::from_value(serde_json::json!({
            "template": "directory-listing",
            "target": "192.168.1.1",
            "tool": "nikto",
        }))
        .unwrap();
        server.save_finding(Parameters(req)).unwrap();

        let log = crate::tools::audit_lines(dir.path());
        assert_eq!(log.len(), 1);
        assert_eq!(log[0]["args"][1], "medium");
        assert_eq!(log[0]["args"][2], "Directory listing enabled");
    }

    #[test]
    fn findings_changes_and_reports_are_audited() {
        let dir = tempfile::tempdir().unwrap();
        let server = server_with_budget(dir.path(), 0);
        let req = SaveFindingRequest {
            template: None,
            title: Some("XSS".into()),
            severity: Some("high".into()),
            description: Some("test".into()),
            target: "192.168.1.1".into(),
            tool: "nuclei".into(),
            evidence: Some("password=hunter2".into()),
            remediation: None,
            cvss: None,
            cve: None,
            owasp_category: None,
            scan_id: None,
            custom_fields: None,
        };
        let saved = server.save_finding(Parameters(req)).unwrap();
        let id = saved.structured_content.unwrap()["finding_id"]
            .as_str()
            .unwrap()
            .to_owned();
        server
            .override_severity(Parameters(OverrideSeverityRequest {
                finding_id: id.clone(),
                severity: "low".into(),
                reason: "needs the admin login".into(),
            }))
            .unwrap();
        server
            .set_finding_status(Parameters(SetFindingStatusRequest {
                finding_id: id.clone(),
                status: "remediated".into(),
                evidence: Some("password=hunter2".into()),
                scan_id: None,
            }))
            .unwrap();
        server
            .attach_evidence(Parameters(AttachEvidenceRequest {
                finding_id: id.clone(),
                name: "login.txt".into(),
                content: Some("password=hunter2".into()),
                source_path: None,
            }))
            .unwrap();
        server
            .delete_finding(Parameters(crate::tools::findings::FindingIdRequest {
                finding_id: id.clone(),
            }))
            .unwrap();
        server
            .generate_report(Parameters(crate::tools::findings::GenerateReportRequest {
                title: None,
                format: Some("json".into()),
                fail_on: None,
            }))
            .unwrap();
        // A refusal is left to the dispatch hook, so the handler writes nothing.
        let refused =
            server.generate_report(Parameters(crate::tools::findings::GenerateReportRequest {
                title: None,
                format: Some("pdf".into()),
                fail_on: None,
            }));
        assert!(refused.is_err());

        let log = crate::tools::audit_lines(dir.path());
        let tools: Vec<&str> = log.iter().map(|e| e["tool"].as_str().unwrap()).collect();
        assert_eq!(
            tools,
            [
                "save_finding",
                "override_severity",
                "set_finding_status",
                "attach_evidence",
                "delete_finding",
                "generate_report"
            ]
        );
        assert!(log.iter().all(|e| e["outcome"] == "completed"));
        assert_eq!(log[0]["args"], serde_json::json!([id, "high", "XSS"]));
        assert_eq!(log[0]["target"], "192.168.1.1");
        assert_eq!(log[1]["args"], serde_json::json!([id, "low"]));
        assert_eq!(log[1]["target"], "192.168.1.1");
        assert_eq!(log[2]["args"], serde_json::json!([id, "remediated"]));
        assert_eq!(log[2]["target"], "192.168.1.1");
        assert_eq!(log[3]["args"], serde_json::json!([id, "login.txt"]));
        assert_eq!(log[3]["target"], "192.168.1.1");
        assert_eq!(log[4]["args"], serde_json::json!([id]));
        assert_eq!(log[5]["args"][0], "json");
        // Evidence and the override reason are never written to the log.
        for private in ["hunter2", "admin login"] {
            assert!(!log.iter().any(|e| e.to_string().contains(private)));
        }
    }
}
