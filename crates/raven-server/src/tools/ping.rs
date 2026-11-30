//! ICMP ping handler - verifies target connectivity and measures latency.
//!
//! This is typically the first tool invoked in a pentest session. Like every
//! other wrapped tool it runs through [`executor::run`](raven_core::executor::run),
//! so it gets the allowlist check, launch cooldowns, the parallel-execution
//! limit, the timeout, output truncation and an audit log line.

use raven_core::{config::RavenConfig, safety};
use rmcp::{model::CallToolResult, schemars};

/// MCP request schema for `ping_target`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PingRequest {
    #[schemars(description = "Target IP address or hostname")]
    pub target: String,
    #[schemars(description = "Number of ping packets (1-10), default 4)")]
    #[serde(default, deserialize_with = "super::lenient::option_number")]
    pub count: Option<u8>,
}

/// Run ping against the target and return the output.
pub async fn run(
    config: &RavenConfig,
    req: PingRequest,
) -> Result<CallToolResult, rmcp::ErrorData> {
    safety::validate_target(&req.target).map_err(crate::error::to_mcp)?;

    // Clamp packet count to prevent abuse (1-10 range)
    let count = req.count.unwrap_or(4).clamp(1, 10).to_string();
    super::run_and_format(
        config,
        "ping",
        Some(req.target.as_str()),
        &["-c", &count, &req.target],
        None,
        |_| None,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A config whose `ping` is coreutils `echo`, so the test runs the real
    /// executor path without sending a packet anywhere.
    fn echo_config(dir: &std::path::Path) -> RavenConfig {
        let mut config = RavenConfig::default();
        config.execution.output_dir = dir.to_string_lossy().into_owned();
        config
            .safety
            .tool_paths
            .insert("ping".into(), "echo".into());
        config
    }

    fn text(result: &CallToolResult) -> &str {
        result.content[0]
            .as_text()
            .map(|t| t.text.as_str())
            .unwrap_or("")
    }

    #[tokio::test]
    async fn ping_runs_through_the_executor_and_is_audited() {
        let dir = tempfile::tempdir().unwrap();
        let req = PingRequest {
            target: "127.0.0.1".into(),
            count: Some(42),
        };
        let result = run(&echo_config(dir.path()), req).await.unwrap();
        // echo prints the argument list: the count is clamped to 10.
        assert!(text(&result).contains("-c 10 127.0.0.1"), "{result:?}");

        let log = super::super::audit_lines(dir.path());
        assert_eq!(log.len(), 1);
        assert_eq!(log[0]["tool"], "ping");
        assert_eq!(log[0]["args"], serde_json::json!(["-c", "10", "127.0.0.1"]));
        assert_eq!(log[0]["target"], "127.0.0.1");
        assert_eq!(log[0]["outcome"], "completed");
    }

    #[tokio::test]
    async fn ping_is_refused_when_not_allowlisted() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = echo_config(dir.path());
        config.safety.allowed_tools.retain(|t| t != "ping");
        let req = PingRequest {
            target: "127.0.0.1".into(),
            count: None,
        };
        let err = run(&config, req).await.unwrap_err();
        assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_REQUEST);
    }
}
