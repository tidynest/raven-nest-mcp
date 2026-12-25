//! Secret scanning via gitleaks.
//!
//! Scans a directory's working tree (`gitleaks dir`) or a repo's full commit
//! history (`gitleaks git`) for committed secrets - API keys, tokens, private
//! keys. The scan path is confined to the configured output directory (plus
//! `/usr/share`, `/usr/lib`) by [`validate_file_path`](super::validate_file_path),
//! so clone target repos into the engagement workspace before scanning.
//!
//! Secret values are redacted by default and never printed by the parser
//! (location + rule id only); set `show_secrets` to reveal them in the raw
//! report. Slow tool - uses a [`ProgressTicker`](crate::progress::ProgressTicker).
//!
//! NOTE: path confined to output_dir; if operators need arbitrary scan
//! roots, add a config path-allowlist. Report is read from `/dev/stdout`
//! (Linux); a Windows port would need a temp report file instead.

use raven_core::{config::RavenConfig, executor};
use rmcp::model::{CallToolResult, ContentBlock};
use rmcp::schemars;

/// MCP request schema for `run_gitleaks`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GitleaksRequest {
    #[schemars(description = "Directory or git repo to scan (must be under the output directory)")]
    pub path: String,
    #[schemars(
        description = "Scan full git commit history instead of just the working tree (default false)"
    )]
    pub scan_git_history: Option<bool>,
    #[schemars(description = "Reveal secret values instead of redacting them (default false)")]
    pub show_secrets: Option<bool>,
}

/// Execute gitleaks to detect committed secrets.
pub async fn run(
    config: &RavenConfig,
    req: GitleaksRequest,
    peer: Option<rmcp::Peer<rmcp::RoleServer>>,
    progress_token: Option<rmcp::model::ProgressToken>,
) -> Result<(CallToolResult, Vec<crate::tools::extract::ExtractedFinding>), rmcp::ErrorData> {
    // Confine the scan root to the engagement workspace (same gate as john).
    super::validate_file_path(&req.path, &config.execution.output_dir)?;

    let args = scan_args(&req);

    let _ticker = crate::progress::ProgressTicker::start(
        peer,
        progress_token,
        "gitleaks".into(),
        req.path.clone(),
    );

    let result = executor::run(config, "gitleaks", None, &args, Some(300))
        .await
        .map_err(crate::error::to_mcp)?;

    // Exit 0 is a clean scan and exit 1 means leaks found. gitleaks also exits
    // 1 when the scan itself failed (no git binary, or a repo git refuses as
    // another user's), with an empty report and the cause on stderr, so only
    // exit 1 with findings counts as leaks found.
    let findings = crate::tools::extract::extract_gitleaks(&result.stdout);
    let call_result = match result.exit_code {
        Some(0) => CallToolResult::success(vec![ContentBlock::text("No secrets detected.")]),
        Some(1) if !findings.is_empty() => {
            let output = parse_gitleaks(&result.stdout).unwrap_or_else(|| result.stdout.clone());
            CallToolResult::success(vec![ContentBlock::text(output)])
        }
        _ => CallToolResult::error(vec![ContentBlock::text(crate::error::format_result(
            "gitleaks", &result,
        ))]),
    };
    Ok((call_result, findings))
}

/// gitleaks arguments for one scan. `dir` scans the working tree and also
/// works on a plain directory; `git` walks the commit history. The JSON
/// report goes to stdout and gitleaks' own logs to stderr.
fn scan_args(req: &GitleaksRequest) -> Vec<&str> {
    let mut args = if req.scan_git_history.unwrap_or(false) {
        // `git log -p` obeys the scanned repo's own .git/config, where a
        // textconv driver or a gpg.program runs any command, and a .git
        // pulled from an exposed web server is written by the target. Switch
        // both off. --log-opts replaces gitleaks' default `--all
        // --full-history`, so those go back in.
        vec![
            "git",
            req.path.as_str(),
            "--log-opts=--all --full-history --no-textconv --no-ext-diff --no-show-signature",
        ]
    } else {
        vec!["dir", req.path.as_str()]
    };
    args.extend([
        "--report-format",
        "json",
        "--report-path",
        "/dev/stdout",
        "--no-banner",
    ]);
    // Redact secret values in the report unless explicitly asked to reveal them.
    if !req.show_secrets.unwrap_or(false) {
        args.push("--redact");
    }
    args
}

/// One entry from a gitleaks JSON report. Only the fields used in the summary
/// are deserialized; the `Secret`/`Match` fields are deliberately ignored so a
/// live secret value can never reach the summary text.
#[derive(serde::Deserialize)]
struct GitleaksFinding {
    #[serde(rename = "RuleID")]
    rule_id: String,
    #[serde(rename = "Description")]
    description: String,
    #[serde(rename = "File")]
    file: String,
    #[serde(rename = "StartLine")]
    start_line: i64,
    #[serde(rename = "Commit", default)]
    commit: String,
}

/// Parse a gitleaks JSON report into a compact summary: one line per finding
/// with rule id, file:line, short commit (history mode), and description.
/// Returns `None` on parse failure so the caller falls back to the raw output.
fn parse_gitleaks(json: &str) -> Option<String> {
    let findings: Vec<GitleaksFinding> = serde_json::from_str(json.trim()).ok()?;
    if findings.is_empty() {
        return Some("No secrets detected.".to_string());
    }
    let mut out = format!("{} secret(s) detected:\n", findings.len());
    for f in &findings {
        let loc = if f.commit.is_empty() {
            format!("{}:{}", f.file, f.start_line)
        } else {
            format!(
                "{}:{} (commit {})",
                f.file,
                f.start_line,
                &f.commit[..f.commit.len().min(8)]
            )
        };
        out.push_str(&format!("- [{}] {} - {}\n", f.rule_id, loc, f.description));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_gitleaks_summarizes_without_leaking_secrets() {
        let json = r#"[
          {"RuleID":"generic-api-key","Description":"API key","File":"src/config.js","StartLine":12,"Secret":"AKIALEAKEDVALUE","Match":"key=AKIALEAKEDVALUE","Commit":"abcdef1234567890"},
          {"RuleID":"private-key","Description":"Private key","File":"id_rsa","StartLine":1,"Secret":"-----BEGINKEY","Commit":""}
        ]"#;
        let out = parse_gitleaks(json).unwrap();
        assert!(out.contains("2 secret(s)"));
        assert!(out.contains("generic-api-key"));
        assert!(out.contains("src/config.js:12"));
        assert!(out.contains("commit abcdef12")); // short commit in history mode
        assert!(out.contains("id_rsa:1"));
        // The secret value must never appear in the summary.
        assert!(!out.contains("AKIALEAKEDVALUE"));
        assert!(!out.contains("BEGINKEY"));
    }

    #[test]
    fn parse_gitleaks_handles_empty_report() {
        assert_eq!(parse_gitleaks("[]").unwrap(), "No secrets detected.");
    }

    #[test]
    fn parse_gitleaks_rejects_non_json() {
        assert!(parse_gitleaks("gitleaks: command failed").is_none());
    }

    fn request(path: &str, history: bool, show: bool) -> GitleaksRequest {
        GitleaksRequest {
            path: path.into(),
            scan_git_history: Some(history),
            show_secrets: Some(show),
        }
    }

    #[test]
    fn scan_args_dir_mode_redacts_by_default() {
        let req = request("/out/repo", false, false);
        assert_eq!(
            scan_args(&req),
            [
                "dir",
                "/out/repo",
                "--report-format",
                "json",
                "--report-path",
                "/dev/stdout",
                "--no-banner",
                "--redact"
            ]
        );
    }

    #[test]
    fn scan_args_history_mode_disables_repo_controlled_commands() {
        let req = request("/out/repo", true, true);
        let args = scan_args(&req);
        assert_eq!(args[..2], ["git", "/out/repo"]);
        let log_opts = args.iter().find(|a| a.starts_with("--log-opts=")).unwrap();
        for opt in [
            "--all",
            "--full-history",
            "--no-textconv",
            "--no-ext-diff",
            "--no-show-signature",
        ] {
            assert!(
                log_opts.split([' ', '=']).any(|o| o == opt),
                "missing {opt}"
            );
        }
        assert!(!args.contains(&"--redact"));
    }

    /// End to end against the host's gitleaks and git: a history scan of a
    /// repo whose own config sets a textconv driver and an external diff finds
    /// the planted secret and runs neither. Skips when either binary is missing.
    #[test]
    fn history_scan_finds_secret_without_running_repo_config() {
        // A git hook, and a linked worktree, export GIT_DIR, GIT_WORK_TREE and
        // their siblings. Clear them so git and gitleaks act on the temp repo
        // below, not on whatever repo invoked the test.
        fn cmd(bin: &str) -> std::process::Command {
            let mut c = std::process::Command::new(bin);
            for var in [
                "GIT_DIR",
                "GIT_WORK_TREE",
                "GIT_INDEX_FILE",
                "GIT_COMMON_DIR",
                "GIT_PREFIX",
            ] {
                c.env_remove(var);
            }
            c
        }
        let installed = |bin: &str| cmd(bin).arg("version").output().is_ok();
        if !installed("git") || !installed("gitleaks") {
            eprintln!("skipping: git or gitleaks is not installed");
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let trap = tmp.path().join("trap-fired");
        std::fs::create_dir(&repo).unwrap();
        let git = |args: &[&str]| {
            let status = cmd("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .arg("-C")
                .arg(&repo)
                .args(args)
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?} failed");
        };
        git(&["init", "-q"]);
        // Built at run time so no scanner flags this source file.
        let token = format!("ghp_{}", "8sK2mQ7vX4pL9wR3tY6uN1bE5cH0jA2dF7gZ");
        std::fs::write(repo.join(".gitattributes"), "*.env diff=trap\n").unwrap();
        std::fs::write(repo.join("app.env"), format!("GITHUB_TOKEN={token}\n")).unwrap();
        git(&["add", "."]);
        git(&[
            "-c",
            "user.name=lab",
            "-c",
            "user.email=lab@example.com",
            "commit",
            "-qm",
            "init",
        ]);
        let fire = format!("touch '{}' && cat", trap.display());
        git(&["config", "diff.trap.textconv", &fire]);
        git(&["config", "diff.external", &fire]);

        let path = repo.to_str().unwrap();
        let out = cmd("gitleaks")
            .args(scan_args(&request(path, true, false)))
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            out.status.code(),
            Some(1),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            parse_gitleaks(&stdout).unwrap().contains("app.env:1"),
            "{stdout}"
        );
        assert!(!stdout.contains(&token), "secret was not redacted");
        assert!(!trap.exists(), "the repo's own config ran a command");
    }
}
