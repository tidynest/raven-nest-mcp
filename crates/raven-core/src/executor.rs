//! Sandboxed command execution for external pentesting tools.
//!
//! This module is the single point through which all tool invocations pass.
//! It enforces the safety pipeline:
//!
//! 1. **Allowlist check** - via [`safety::check_allowlist`](crate::safety::check_allowlist).
//! 2. **Timeout containment** - per-tool or global, enforced with `tokio::time::timeout`.
//! 3. **Proxy injection** - sets `HTTP_PROXY`/`HTTPS_PROXY` env vars from [`NetworkConfig`](crate::config::NetworkConfig).
//! 4. **Output truncation** - via [`safety::truncate_output`](crate::safety::truncate_output).
//! 5. **Quality assessment** - detects empty results, rate-limiting, and missing
//!    completion indicators so the MCP client can warn the user.
//! 6. **Audit** - one line in the audit log per launch, however it ends.
//!
//! Tool handlers in `raven-server::tools` call [`run`] and receive a
//! [`CommandResult`] that is then formatted by [`raven_server::error::format_result`].

use crate::audit::{AuditEntry, Outcome};
use crate::config::RavenConfig;
use crate::error::PentestError;
use crate::leash::Leash;
use crate::safety;
use std::collections::BTreeMap;
use std::process::Stdio;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};
use tokio::process::Command;
use tokio::sync::Semaphore;

/// Process-wide cap on concurrent *synchronous* tool executions. Sized from
/// `max_concurrent_execs` on first use. Background scans use [`run_unmetered`]
/// and are bounded separately by `max_concurrent_scans`.
static EXEC_SEM: OnceLock<Semaphore> = OnceLock::new();

/// Timestamp of the most recent tool launch, for the proactive inter-tool gap
/// (`min_exec_gap_ms`): one global queue that paces every launch.
static LAST_LAUNCH: Mutex<Option<Instant>> = Mutex::new(None);

/// Reserved next-launch times per host, for the per-target gap
/// (`per_target_min_gap_ms`). Independent hosts get independent cooldowns,
/// so multi-target engagements aren't serialised by the global gap alone.
/// Stale reservations are pruned on insert (see [`reserve_slot`]).
static PER_TARGET_LAUNCH: Mutex<BTreeMap<String, Instant>> = Mutex::new(BTreeMap::new());

/// Sleep just long enough to keep consecutive tool launches at least `gap` apart.
///
/// The next allowed launch time is reserved under the lock (so concurrent
/// callers queue in order rather than all waking at once), then the lock is
/// released before sleeping - it is never held across the `.await`.
async fn enforce_launch_gap(gap: Duration) {
    if gap.is_zero() {
        return;
    }
    let wait = {
        let mut last = LAST_LAUNCH.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let at = last.map_or(now, |prev| (prev + gap).max(now));
        *last = Some(at);
        at.saturating_duration_since(now)
    };
    if !wait.is_zero() {
        tokio::time::sleep(wait).await;
    }
}

/// Normalise a target to its rate-limit key. URLs collapse to their bare host
/// (scheme, port, path, userinfo dropped) so repeated requests to different
/// paths of one host share a cooldown; bare hosts, IPs, and CIDRs parse as
/// non-URLs and are used verbatim.
fn host_key(target: &str) -> String {
    url::Url::parse(target)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_else(|| target.to_string())
}

/// Reserve the next launch slot for `key`, returning how long to wait so this
/// launch lands at least `gap` after the previous one for the same key.
///
/// Reservations are made under the caller's lock (concurrent callers queue in
/// order). An entry reserved for `at` can only delay launches until `at + gap`
/// has passed - after that it is pruned here, so the map stays bounded on
/// long-lived servers without a background sweeper.
fn reserve_slot(slots: &mut BTreeMap<String, Instant>, key: &str, gap: Duration) -> Duration {
    let now = Instant::now();
    slots.retain(|_, at| at.checked_add(gap).is_some_and(|deadline| deadline > now));
    let at = slots.get(key).map_or(now, |prev| (*prev + gap).max(now));
    slots.insert(key.to_owned(), at);
    at.saturating_duration_since(now)
}

/// Per-target counterpart of [`enforce_launch_gap`] for one host key.
async fn enforce_target_gap(gap: Duration, target: &str) {
    if gap.is_zero() {
        return;
    }
    let key = host_key(target);
    let wait = {
        let mut slots = PER_TARGET_LAUNCH
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        reserve_slot(&mut slots, &key, gap)
    };
    if !wait.is_zero() {
        tokio::time::sleep(wait).await;
    }
}

/// Apply the proactive launch pacing: the global gap (`min_exec_gap_ms`),
/// then the per-target gap (`per_target_min_gap_ms`) when a target is known.
/// Both are no-ops at 0 (the default).
///
/// Called by [`run_inner`] for every subprocess launch, and directly by
/// in-process tools that bypass the executor (`http_request`) but hit the
/// network all the same - they share one pacing state.
pub async fn enforce_launch_pacing(config: &RavenConfig, target: Option<&str>) {
    enforce_launch_gap(Duration::from_millis(config.execution.min_exec_gap_ms)).await;
    if let Some(target) = target {
        enforce_target_gap(
            Duration::from_millis(config.execution.per_target_min_gap_ms),
            target,
        )
        .await;
    }
}

/// Describes how trustworthy the tool output is.
///
/// Surfaced as a warning in the MCP response so the LLM can decide whether
/// to retry with different parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutputQuality {
    /// Tool ran to completion and output looks healthy.
    Complete,
    /// Output below [`MIN_OUTPUT_LEN`] - likely a silent failure.
    Empty,
    /// Output present but missing expected completion markers for the tool.
    Partial,
    /// Output contains rate-limiting or WAF indicators.
    RateLimited,
}

impl OutputQuality {
    /// The name written to the audit log's `quality` field.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Complete => "Complete",
            Self::Empty => "Empty",
            Self::Partial => "Partial",
            Self::RateLimited => "RateLimited",
        }
    }
}

/// The audit line for one launch, written when this is dropped.
///
/// [`run_inner`] creates it just before the process starts and updates
/// `entry` on the way out. Because the write happens in `Drop`, every exit
/// leaves exactly one line, including a future dropped mid-run by a cancelled
/// scan, which keeps the initial [`Outcome::Cancelled`].
struct RunRecord<'a> {
    config: &'a RavenConfig,
    start: Instant,
    entry: AuditEntry<'a>,
}

impl RunRecord<'_> {
    /// Mark the run as ended by `err` and hand the error back to return it.
    fn fail(&mut self, outcome: Outcome, err: PentestError) -> PentestError {
        self.entry.outcome = outcome;
        self.entry.reason = Some(err.to_string());
        err
    }
}

impl Drop for RunRecord<'_> {
    fn drop(&mut self) {
        self.entry.duration_ms = self.start.elapsed().as_millis();
        crate::audit::record(self.config, &self.entry);
    }
}

/// Result of a single tool execution, returned by [`run`].
///
/// Consumed by `raven-server::error::format_result` to build the MCP response,
/// and by `raven-core::scan_manager` for background scans.
pub struct CommandResult {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub success: bool,
    pub quality: OutputQuality,
    /// Human-readable quality warning, if any (appended to MCP response).
    pub warning: Option<String>,
}

/// How much of stderr [`CommandResult::stderr_excerpt`] keeps.
const STDERR_EXCERPT_LINES: usize = 5;
const STDERR_EXCERPT_CHARS: usize = 600;

impl CommandResult {
    /// True when the tool exited non-zero and wrote next to nothing to stdout,
    /// which means it never ran its scan (bad option, missing file, no raw
    /// socket). A non-zero exit WITH output stays a result: gitleaks exits 1
    /// when it finds a leak.
    pub fn failed_without_output(&self) -> bool {
        !self.success && self.quality == OutputQuality::Empty
    }

    /// The first non-empty lines of stderr, capped, or `None` when stderr is
    /// blank. Used to say why a run produced nothing.
    pub fn stderr_excerpt(&self) -> Option<String> {
        let lines: Vec<&str> = self
            .stderr
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .take(STDERR_EXCERPT_LINES)
            .collect();
        if lines.is_empty() {
            return None;
        }
        let joined = lines.join("\n");
        Some(match joined.char_indices().nth(STDERR_EXCERPT_CHARS) {
            Some((cut, _)) => format!("{}…", &joined[..cut]),
            None => joined,
        })
    }
}

/// Minimum stdout length (chars) below which output is flagged as [`OutputQuality::Empty`].
const MIN_OUTPUT_LEN: usize = 50;

/// Substrings that suggest the target is rate-limiting or blocking requests.
/// The HTTP 429 status is matched separately (as a complete number) so digits
/// embedded in larger numbers don't trigger a false positive.
const RATE_LIMIT_INDICATORS: &[&str] = &[
    "rate limit",
    "too many requests",
    "blocked",
    "forbidden",
    "access denied",
    "waf",
    "firewall",
];

/// True if `status` (an HTTP status like "429") appears in `text` as a complete
/// digit run - not as a substring of a longer number (port 4290, byte counts,
/// timings must not match).
fn contains_http_status(text: &str, status: &str) -> bool {
    let mut rest = text;
    while let Some(i) = rest.find(status) {
        let before_ok = rest[..i]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_ascii_digit());
        let after = &rest[i + status.len()..];
        let after_ok = after.chars().next().is_none_or(|c| !c.is_ascii_digit());
        if before_ok && after_ok {
            return true;
        }
        rest = after;
    }
    false
}

/// Check for rate-limiting or WAF indicators in combined output.
fn detect_rate_limit(stdout: &str, stderr: &str) -> bool {
    let combined = format!("{stdout}\n{stderr}").to_lowercase();
    RATE_LIMIT_INDICATORS
        .iter()
        .any(|ind| combined.contains(ind))
        || contains_http_status(&combined, "429")
}

/// Assess output quality after a successful command execution.
///
/// Uses tool-specific heuristics (e.g. nmap should contain "Nmap done") to
/// detect partial scans that exit 0 but produced incomplete results.
fn assess_quality(tool: &str, stdout: &str, stderr: &str) -> (OutputQuality, Option<String>) {
    if stdout.chars().count() < MIN_OUTPUT_LEN {
        return (
            OutputQuality::Empty,
            Some(format!(
                "{tool} returned minimal output ({} chars) - scan may have failed silently",
                stdout.chars().count()
            )),
        );
    }

    if detect_rate_limit(stdout, stderr) {
        return (
            OutputQuality::RateLimited,
            Some("target may be rate-limiting requests - consider increasing scan delays or reducing aggressiveness".into()),
        );
    }

    // Tool-specific success indicators
    let has_indicator = match tool {
        "nmap" => stdout.contains("Nmap done") || stdout.contains("Nmap scan report"),
        "nuclei" => {
            stdout.contains("templates loaded")
                || stdout.contains("found")
                || stdout.lines().count() > 1
        }
        "nikto" => stdout.contains("host(s) tested") || stdout.contains("Target"),
        "whatweb" => stdout.contains("http") || stdout.contains("HTTP"),
        "subfinder" => {
            stdout.contains("subdomain") || stdout.contains("Found") || stdout.lines().count() > 1
        }
        "wpscan" => {
            stdout.contains("Scan Aborted")
                || stdout.contains("WordPress")
                || stdout.contains("URL")
        }
        "enum4linux-ng" => {
            stdout.contains("ENUM4LINUX") || stdout.contains("Target") || stdout.lines().count() > 3
        }
        "dalfox" => {
            stdout.contains("XSS") || stdout.contains("inject_type") || stdout.contains("payload")
        }
        "dnsrecon" => {
            stdout.contains("type") || stdout.contains("address") || stdout.starts_with('[')
        }
        "john" => {
            stdout.contains("password") || stdout.contains("cracked") || stdout.contains("Session")
        }
        _ => true,
    };

    if !has_indicator {
        return (
            OutputQuality::Partial,
            Some(format!(
                "{tool} output missing expected completion indicators - results may be incomplete"
            )),
        );
    }

    (OutputQuality::Complete, None)
}

/// Execute an external tool, bounded by the global concurrent-execution cap.
///
/// This is the entry point for **synchronous** tool handlers. It acquires a
/// permit from [`EXEC_SEM`] (sized from `max_concurrent_execs`) so an LLM firing
/// many tool calls at once cannot spawn unbounded subprocesses, then delegates to
/// [`run_inner`]. The permit is held for the whole subprocess lifetime.
///
/// `target` is the network target (host, IP, CIDR, or URL), when the tool has
/// one: it drives the per-host cooldown (`per_target_min_gap_ms`). Pass `None`
/// for tools whose argument is not a network target (hash files, repo paths).
pub async fn run(
    config: &RavenConfig,
    tool: &str,
    target: Option<&str>,
    args: &[&str],
    timeout: Option<u64>,
) -> Result<CommandResult, PentestError> {
    let sem = EXEC_SEM.get_or_init(|| Semaphore::new(config.execution.max_concurrent_execs.max(1)));
    let _permit = sem
        .acquire()
        .await
        .map_err(|_| PentestError::CommandFailed("executor semaphore closed".into()))?;
    run_inner(config, tool, target, args, timeout).await
}

/// Like [`run`] but **without** acquiring the global execution permit.
///
/// Used by [`ScanManager`](crate::scan_manager::ScanManager) background tasks,
/// which are already bounded by `max_concurrent_scans`. If those tasks also
/// competed for exec permits, long-running scans could hold every permit and
/// starve (or deadlock) synchronous tool calls.
pub async fn run_unmetered(
    config: &RavenConfig,
    tool: &str,
    target: Option<&str>,
    args: &[&str],
    timeout: Option<u64>,
) -> Result<CommandResult, PentestError> {
    run_inner(config, tool, target, args, timeout).await
}

/// The actual execution pipeline, and the only function that spawns subprocesses.
/// 1. Allowlist gate
/// 2. Timeout resolution (explicit → per-tool config → global default)
/// 3. Binary path resolution (custom path → `$PATH`)
/// 4. Proxy env var injection from [`NetworkConfig`](crate::config::NetworkConfig)
/// 5. `kill_on_drop(true)` and a [`Leash`] stop the child, its own children and
///    a root child behind `sudo` when the future is dropped or the server dies
/// 6. Output truncation to `max_output_chars`
/// 7. Quality assessment on successful exits
/// 8. One audit line per launch, through [`RunRecord`], with an `outcome` of
///    completed, timeout, spawn_failed or cancelled
async fn run_inner(
    config: &RavenConfig,
    tool: &str,
    target: Option<&str>,
    args: &[&str],
    timeout: Option<u64>,
) -> Result<CommandResult, PentestError> {
    // A refusal here is returned, not recorded: the server's dispatch hook
    // writes it with the MCP tool name and the reason, once.
    safety::check_allowlist(tool, &config.safety)?;

    // Proactive cooldown: space launches so back-to-back tools don't hammer a
    // target's WAF/rate-limiter (global queue + per-host spacing).
    enforce_launch_pacing(config, target).await;

    let timeout =
        Duration::from_secs(timeout.unwrap_or_else(|| config.execution.timeout_for(tool)));
    let binary = config.safety.resolve_tool_binary(tool);

    // Prepend sudo for tools that need privilege escalation (e.g. masscan, nmap -O).
    // Requires passwordless sudo configured for these binaries.
    let used_sudo = config.safety.needs_sudo(tool);
    let mut record = RunRecord {
        config,
        start: Instant::now(),
        entry: AuditEntry {
            tool,
            args,
            target,
            sudo: used_sudo,
            outcome: Outcome::Cancelled,
            ..Default::default()
        },
    };
    let mut cmd = if used_sudo {
        // `-n` fails at once where sudo would ask for a password. The leash
        // below gives the child a terminal, and sudo would wait on it.
        let mut c = Command::new("sudo");
        c.args(["-n", binary]);
        c
    } else {
        Command::new(binary)
    };
    // Null the child's stdin: raven-server's own stdin is the stdio MCP pipe,
    // which never reaches EOF during a session. Tools that probe stdin when it's
    // a pipe (e.g. ProjectDiscovery httpx, even with -u) would otherwise block
    // forever waiting on it. No wrapped tool is fed data via stdin.
    cmd.args(args).stdin(Stdio::null()).kill_on_drop(true);
    // Held until this function returns or its future is dropped. Without a
    // pty, as in a container with no devpts, the run goes ahead unleashed.
    let _leash = Leash::attach(&mut cmd)
        .inspect_err(|e| {
            tracing::warn!("{tool}: no pty, a cancelled run may outlive its call: {e}")
        })
        .ok();

    // Inject proxy env vars (both cases for tool compatibility)
    if let Some(ref proxy) = config.network.http_proxy {
        cmd.env("HTTP_PROXY", proxy);
        cmd.env("http_proxy", proxy);
    }
    if let Some(ref proxy) = config.network.https_proxy {
        cmd.env("HTTPS_PROXY", proxy);
        cmd.env("https_proxy", proxy);
    }
    if !config.network.no_proxy.is_empty() {
        let no_proxy = config.network.no_proxy.join(",");
        cmd.env("NO_PROXY", &no_proxy);
        cmd.env("no_proxy", &no_proxy);
    }

    let output = match tokio::time::timeout(timeout, cmd.output()).await {
        Ok(Ok(output)) => output,
        Ok(Err(e)) => {
            let err = PentestError::CommandFailed(format!("{tool}: {e}"));
            return Err(record.fail(Outcome::SpawnFailed, err));
        }
        Err(_) => {
            let err = PentestError::CommandTimeout(format!("{tool} after {}s", timeout.as_secs()));
            return Err(record.fail(Outcome::Timeout, err));
        }
    };

    let stdout = safety::truncate_output(
        &String::from_utf8_lossy(&output.stdout),
        config.safety.effective_max_output_chars(),
    );
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();

    // Assess quality: successful exits get full analysis; failed exits with
    // empty output are flagged so tool handlers can surface the failure.
    let (quality, warning) = if output.status.success() {
        assess_quality(tool, &stdout, &stderr)
    } else if stdout.chars().count() < MIN_OUTPUT_LEN {
        (
            OutputQuality::Empty,
            Some(format!(
                "{tool} exited with error (code {:?}) and produced no output",
                output.status.code()
            )),
        )
    } else {
        (OutputQuality::Complete, None)
    };

    let entry = &mut record.entry;
    entry.outcome = Outcome::Completed;
    entry.exit_code = output.status.code();
    entry.success = output.status.success();
    entry.bytes_out = output.stdout.len() + output.stderr.len();
    entry.quality = Some(quality.as_str());

    Ok(CommandResult {
        exit_code: output.status.code(),
        success: output.status.success(),
        stdout,
        stderr,
        quality,
        warning,
    })
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    #[test]
    fn rate_limit_matches_real_429_not_embedded_digits() {
        use super::{contains_http_status, detect_rate_limit};
        // Genuine rate limiting / blocking indicators.
        assert!(detect_rate_limit("HTTP/1.1 429 Too Many Requests", ""));
        assert!(detect_rate_limit("", "error: got 429 from host"));
        assert!(detect_rate_limit("rate limit exceeded", ""));
        assert!(detect_rate_limit("request blocked by waf", ""));
        // Digits embedded in larger numbers must NOT trigger (port numbers,
        // byte counts, timings are common in scanner output).
        assert!(!detect_rate_limit("4290/tcp open  http", ""));
        assert!(!detect_rate_limit("Sent 1429 packets in 42918ms", ""));
        assert!(!contains_http_status("4290 abc", "429"));
        assert!(!contains_http_status("a1429", "429"));
        // Boundary cases: the status as a complete number matches.
        assert!(contains_http_status("a 429 b", "429"));
        assert!(contains_http_status("code=429,", "429"));
        assert!(contains_http_status("429", "429"));
    }

    #[tokio::test]
    async fn launch_gap_spaces_consecutive_calls() {
        *super::LAST_LAUNCH.lock().unwrap() = None; // isolate from other runs
        let gap = Duration::from_millis(60);
        let t0 = Instant::now();
        super::enforce_launch_gap(gap).await; // first: last=None → no wait
        super::enforce_launch_gap(gap).await; // second: must wait ~gap
        assert!(
            t0.elapsed() >= gap,
            "second launch should be delayed by the gap"
        );
    }

    #[tokio::test]
    async fn launch_gap_zero_is_noop() {
        let t0 = Instant::now();
        super::enforce_launch_gap(Duration::ZERO).await;
        assert!(t0.elapsed() < Duration::from_millis(20)); // returns immediately
    }

    #[test]
    fn host_key_normalises_urls_to_bare_host() {
        use super::host_key;
        assert_eq!(host_key("http://example.com:8080/app?q=1"), "example.com");
        assert_eq!(
            host_key("https://user:pw@sub.example.com/a/b"),
            "sub.example.com"
        );
        // No scheme: bare host, IP, and CIDR are used verbatim (Url::parse
        // rejects them, and "example.com:8080" parses as a bogus scheme).
        assert_eq!(host_key("example.com"), "example.com");
        assert_eq!(host_key("10.0.0.1"), "10.0.0.1");
        assert_eq!(host_key("10.0.0.0/24"), "10.0.0.0/24");
        assert_eq!(host_key("example.com:8080"), "example.com:8080");
    }

    #[test]
    fn reserve_slot_first_launch_waits_nothing() {
        let mut slots = std::collections::BTreeMap::new();
        assert_eq!(
            super::reserve_slot(&mut slots, "a", Duration::from_millis(100)),
            Duration::ZERO
        );
    }

    #[test]
    fn reserve_slot_queues_same_key_in_order() {
        let mut slots = std::collections::BTreeMap::new();
        super::reserve_slot(&mut slots, "a", Duration::from_millis(100));
        let wait = super::reserve_slot(&mut slots, "a", Duration::from_millis(100));
        assert!(wait > Duration::from_millis(50), "must wait ~gap: {wait:?}");
        assert!(wait <= Duration::from_millis(100));
    }

    #[test]
    fn reserve_slot_keys_are_independent() {
        let mut slots = std::collections::BTreeMap::new();
        super::reserve_slot(&mut slots, "a", Duration::from_millis(100));
        assert_eq!(
            super::reserve_slot(&mut slots, "b", Duration::from_millis(100)),
            Duration::ZERO
        );
    }

    #[test]
    fn reserve_slot_prunes_stale_entries() {
        let mut slots = std::collections::BTreeMap::new();
        slots.insert("stale".into(), Instant::now() - Duration::from_secs(1));
        super::reserve_slot(&mut slots, "fresh", Duration::from_millis(100));
        assert!(!slots.contains_key("stale"), "expired reservation pruned");
        assert_eq!(slots.len(), 1);
    }

    #[tokio::test]
    async fn per_target_gap_spaces_same_host_not_others() {
        super::PER_TARGET_LAUNCH.lock().unwrap().clear(); // isolate from other runs
        let gap = Duration::from_millis(60);
        let t0 = Instant::now();
        super::enforce_target_gap(gap, "http://example.com/a").await;
        // Independent host: must not wait.
        super::enforce_target_gap(gap, "http://other.example/b").await;
        assert!(
            t0.elapsed() < Duration::from_millis(20),
            "independent host must not wait"
        );
        // Same host via a different URL path: must wait ~gap.
        super::enforce_target_gap(gap, "http://example.com/b").await;
        assert!(t0.elapsed() >= gap, "same host must be spaced by the gap");
    }

    #[tokio::test]
    async fn per_target_gap_zero_is_noop() {
        let t0 = Instant::now();
        super::enforce_target_gap(Duration::ZERO, "example.com").await;
        assert!(t0.elapsed() < Duration::from_millis(20));
    }

    #[test]
    fn proxy_env_vars_set_on_command() {
        use std::process::Command;
        let mut cmd = Command::new("echo");
        let proxy = "http://proxy:3128";
        cmd.env("HTTP_PROXY", proxy);
        cmd.env("http_proxy", proxy);
        let envs: Vec<_> = cmd.get_envs().collect();
        assert!(
            envs.iter()
                .any(|(k, v)| *k == "HTTP_PROXY" && *v == Some(std::ffi::OsStr::new(proxy)))
        );
        assert!(
            envs.iter()
                .any(|(k, v)| *k == "http_proxy" && *v == Some(std::ffi::OsStr::new(proxy)))
        );
    }

    // --- one audit line per launch ---
    // coreutils `echo` and `sleep` stand in for scanners, so these stay offline.

    fn audit_config(dir: &std::path::Path) -> crate::config::RavenConfig {
        let mut config = crate::config::RavenConfig::default();
        config.execution.output_dir = dir.to_string_lossy().into_owned();
        config.safety.allowed_tools = ["echo", "sleep", "missing", "sh"].map(Into::into).into();
        config
            .safety
            .tool_paths
            .insert("missing".into(), "/nonexistent/raven-missing".into());
        config
    }

    /// Run `tool` in a fresh output directory and return its audit lines.
    async fn audited(
        tool: &str,
        args: &[&str],
        timeout: Option<u64>,
    ) -> (
        Result<super::CommandResult, crate::error::PentestError>,
        Vec<serde_json::Value>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let result = super::run(
            &audit_config(dir.path()),
            tool,
            Some("127.0.0.1"),
            args,
            timeout,
        )
        .await;
        (result, crate::audit::read_log(dir.path()))
    }

    #[tokio::test]
    async fn a_completed_run_is_audited_with_target_and_quality() {
        let (result, log) = audited("echo", &["hello"], None).await;
        assert!(result.unwrap().success);
        assert_eq!(log.len(), 1);
        assert_eq!(log[0]["outcome"], "completed");
        assert_eq!(log[0]["target"], "127.0.0.1");
        assert_eq!(log[0]["exit_code"], 0);
        assert_eq!(log[0]["quality"], "Empty");
    }

    #[tokio::test]
    async fn a_timed_out_run_is_audited() {
        let (result, log) = audited("sleep", &["5"], Some(1)).await;
        assert!(matches!(
            result,
            Err(crate::error::PentestError::CommandTimeout(_))
        ));
        assert_eq!(log.len(), 1);
        assert_eq!(log[0]["outcome"], "timeout");
        assert!(log[0]["reason"].as_str().unwrap().contains("after 1s"));
        assert_eq!(log[0]["exit_code"], serde_json::Value::Null);
    }

    #[tokio::test]
    async fn a_run_that_could_not_start_is_audited() {
        let (result, log) = audited("missing", &[], None).await;
        assert!(matches!(
            result,
            Err(crate::error::PentestError::CommandFailed(_))
        ));
        assert_eq!(log.len(), 1);
        assert_eq!(log[0]["outcome"], "spawn_failed");
        assert!(log[0]["reason"].as_str().is_some());
    }

    #[tokio::test]
    async fn a_run_dropped_mid_flight_is_audited_as_cancelled() {
        let dir = tempfile::tempdir().unwrap();
        let config = audit_config(dir.path());
        // Dropping the future is what aborting a background scan does.
        let run = super::run(&config, "sleep", None, &["5"], None);
        assert!(
            tokio::time::timeout(Duration::from_millis(200), run)
                .await
                .is_err()
        );
        let log = crate::audit::read_log(dir.path());
        assert_eq!(log.len(), 1);
        assert_eq!(log[0]["outcome"], "cancelled");
        assert_eq!(log[0]["success"], false);
    }

    /// Whether `pid` is still running. A zombie has already stopped.
    fn alive(pid: &str) -> bool {
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .is_ok_and(|stat| !stat.rsplit(')').next().unwrap_or("").starts_with(" Z"))
    }

    /// Start a shell that leaves a `sleep` child behind, drop the run mid-way
    /// and report whether that child stopped.
    async fn dropped_run_stops_its_child(config: &crate::config::RavenConfig) -> bool {
        let pid_file = std::path::Path::new(&config.execution.output_dir).join("pid");
        let script = format!("sleep 300 & echo $! > {}; wait", pid_file.display());
        let args = ["-c", script.as_str()];
        let run = super::run(config, "sh", None, &args, None);
        assert!(
            tokio::time::timeout(Duration::from_millis(1500), run)
                .await
                .is_err()
        );
        let pid = std::fs::read_to_string(&pid_file).expect("the shell never started");
        for _ in 0..50 {
            if !alive(pid.trim()) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        false
    }

    #[tokio::test]
    async fn a_dropped_run_stops_the_whole_process_tree() {
        let dir = tempfile::tempdir().unwrap();
        assert!(dropped_run_stops_its_child(&audit_config(dir.path())).await);
    }

    /// A server started under `nohup` ignores SIGHUP and hands that down.
    #[tokio::test]
    async fn a_dropped_run_stops_the_tree_under_an_ignored_hangup() {
        // SAFETY: changes one signal disposition of the test process, which
        // no test relies on.
        unsafe { libc::signal(libc::SIGHUP, libc::SIG_IGN) };
        let dir = tempfile::tempdir().unwrap();
        assert!(dropped_run_stops_its_child(&audit_config(dir.path())).await);
    }

    /// Needs passwordless sudo, which CI runners have. Skipped elsewhere.
    #[tokio::test]
    async fn a_dropped_sudo_run_stops_the_root_child() {
        let passwordless = std::process::Command::new("sudo")
            .args(["-n", "true"])
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !passwordless {
            eprintln!("skipped: no passwordless sudo");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let mut config = audit_config(dir.path());
        config.safety.sudo_tools = vec!["sh".into()];
        assert!(dropped_run_stops_its_child(&config).await);
    }

    #[tokio::test]
    async fn an_allowlist_refusal_is_left_to_the_caller() {
        // The server's dispatch hook records it with the MCP tool name, so the
        // executor writing it too would give one refusal two lines.
        let (result, log) = audited("nmap", &[], None).await;
        assert!(matches!(
            result,
            Err(crate::error::PentestError::ToolNotAllowed(_))
        ));
        assert!(log.is_empty());
    }

    fn result(success: bool, quality: super::OutputQuality, stderr: &str) -> super::CommandResult {
        super::CommandResult {
            exit_code: Some(if success { 0 } else { 1 }),
            stdout: String::new(),
            stderr: stderr.into(),
            success,
            quality,
            warning: None,
        }
    }

    #[test]
    fn failed_without_output_needs_both_a_failure_and_no_output() {
        use super::OutputQuality::{Complete, Empty};
        assert!(result(false, Empty, "").failed_without_output());
        // gitleaks exits 1 with a report: that is a result, not a failure.
        assert!(!result(false, Complete, "").failed_without_output());
        // Exit 0 with nothing found is a quality warning, not a failure.
        assert!(!result(true, Empty, "").failed_without_output());
    }

    #[test]
    fn stderr_excerpt_skips_blank_lines_and_caps_length() {
        use super::OutputQuality::Empty;
        assert_eq!(result(false, Empty, " \n\n").stderr_excerpt(), None);
        assert_eq!(
            result(false, Empty, "\nfirst\n\n second \n")
                .stderr_excerpt()
                .as_deref(),
            Some("first\nsecond")
        );
        let many = (1..=9).map(|i| format!("line {i}\n")).collect::<String>();
        let excerpt = result(false, Empty, &many).stderr_excerpt().unwrap();
        assert_eq!(excerpt.lines().count(), super::STDERR_EXCERPT_LINES);
        let long = "é".repeat(2 * super::STDERR_EXCERPT_CHARS);
        let excerpt = result(false, Empty, &long).stderr_excerpt().unwrap();
        assert_eq!(excerpt.chars().count(), super::STDERR_EXCERPT_CHARS + 1);
        assert!(excerpt.ends_with('…'));
    }
}
