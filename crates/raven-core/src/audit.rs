//! Append-only audit trail of every tool invocation.
//!
//! Each line records which tool ran with which arguments against which target
//! and how it ended, in a `0600` JSON-lines file at `{output_dir}/audit.log`.
//! The server performs intrusive, sometimes `sudo`-privileged actions on an
//! operator's behalf; the trail makes those actions accountable and
//! reconstructable after the fact.
//!
//! Writers:
//! - [`executor::run_inner`](crate::executor) for every subprocess, whether it
//!   completed, timed out, failed to start or was cancelled,
//! - `raven-server` for refused calls, `http_request`, Metasploit RPC actions
//!   and changes to findings and reports.
//!
//! Best-effort by design: a write failure is logged via `tracing` and never
//! fails the tool call. Credential-bearing arguments are redacted (see
//! [`redact`]); the target itself is *not* a secret and stays visible.

use crate::config::RavenConfig;
use std::io::Write;
use std::sync::{Mutex, OnceLock};

/// Flags whose *following* argument is a secret regardless of tool
/// (e.g. `--password hunter2`, sqlmap `--cookie ...`).
const SECRET_FLAGS: &[&str] = &[
    "--cookie",
    "--data",
    "--auth-cred",
    "--password",
    "--passlist",
    "--token",
    "--api-key",
    "--auth",
    "--header",
    "--api-token", // wpscan API token
    "-b",          // cookie jar (feroxbuster / ffuf)
    "-H",          // header (nuclei cookie) / NTLM hash (nxc) - always credential-bearing
];

/// Short flags that carry a credential ONLY for credential-brute tools
/// (hydra `-p <pass>` / `-P <passlist>`). Elsewhere `-p` is benign - e.g.
/// nmap `-p 80,443` is a port list - so gating by tool keeps non-secret
/// args in the trail instead of over-redacting them.
const CRED_SHORT_FLAGS: &[&str] = &["-p", "-P"];

/// Tools for which [`CRED_SHORT_FLAGS`] are treated as secret-bearing
/// (hydra `-p`/`-P`, NetExec `-p` password).
const CRED_TOOLS: &[&str] = &["hydra", "nxc", "enum4linux-ng"];

/// Substrings marking an inline argument as carrying a credential
/// (e.g. a hydra form string `user=^USER^&pass=^PASS^`).
const SECRET_SUBSTRINGS: &[&str] = &[
    "password=",
    "passwd=",
    "pass=",
    "pwd=",
    "token=",
    "secret=",
    "authorization:",
    "cookie:",
    "cookie=", // Metasploit `HttpCookie=...` style options
    "key=",    // `API_KEY=`, `PRIVATE_KEY=`, `?apikey=`
];

/// Rotate the log once it grows past this size (single generation kept as `.1`).
const AUDIT_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// Serializes rotation-check + append so two concurrent records can't race the
/// rename. The file is opened per-write (tool calls are infrequent), so no
/// long-lived handle is held.
static AUDIT_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

/// How a recorded call ended. Serialised in `snake_case` as `outcome`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The tool ran and exited, whatever its exit code, or an RPC or store
    /// call returned without error.
    #[default]
    Completed,
    /// Killed when the timeout ran out.
    Timeout,
    /// The process could not be started.
    SpawnFailed,
    /// The call was dropped while the process ran: a cancelled scan, or a
    /// client that cancelled the request.
    Cancelled,
    /// Refused before anything ran, such as an out-of-scope target or a tool
    /// missing from the allowlist. `reason` says why.
    Rejected,
    /// A Metasploit RPC call or a findings write that returned an error.
    Failed,
}

/// One audit record, serialised as a single JSON line.
///
/// Fields that do not apply to a record keep their default and are written as
/// `null`, `false` or `0`, so every line has the same keys.
#[derive(Debug, Default)]
pub struct AuditEntry<'a> {
    pub tool: &'a str,
    pub args: &'a [&'a str],
    /// Network target, when the call has one. Redacted like an argument.
    pub target: Option<&'a str>,
    pub outcome: Outcome,
    /// Why the call was rejected or failed. Redacted like an argument.
    pub reason: Option<String>,
    /// Metasploit job ID, for module runs that return one.
    pub job_id: Option<u64>,
    pub exit_code: Option<i32>,
    pub success: bool,
    pub duration_ms: u128,
    pub sudo: bool,
    pub bytes_out: usize,
    /// Output quality, for runs that produced output to assess.
    pub quality: Option<&'a str>,
}

/// Redact secret-bearing arguments: the value after a [`SECRET_FLAGS`] flag, and
/// any argument containing a [`SECRET_SUBSTRINGS`] marker. Everything else
/// (notably the target) passes through verbatim.
fn redact(tool: &str, args: &[&str]) -> Vec<String> {
    let cred_tool = CRED_TOOLS.contains(&tool);
    let mut out = Vec::with_capacity(args.len());
    let mut redact_next = false;
    for &a in args {
        if redact_next {
            out.push("<redacted>".to_string());
            redact_next = false;
            continue;
        }
        if SECRET_FLAGS.contains(&a) || (cred_tool && CRED_SHORT_FLAGS.contains(&a)) {
            out.push(a.to_string());
            redact_next = true;
            continue;
        }
        let lower = a.to_ascii_lowercase();
        if SECRET_SUBSTRINGS.iter().any(|s| lower.contains(s)) {
            out.push("<redacted>".to_string());
        } else {
            out.push(a.to_string());
        }
    }
    out
}

/// Append one JSON line to `{output_dir}/audit.log`, rotating if oversized.
fn append_line(config: &RavenConfig, line: &str) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let path = std::path::Path::new(&config.execution.output_dir).join("audit.log");
    if let Ok(meta) = std::fs::metadata(&path)
        && meta.len() > AUDIT_MAX_BYTES
    {
        let _ = std::fs::rename(&path, path.with_extension("log.1"));
    }
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(&path)?;
    writeln!(f, "{line}")
}

/// Redact one free-text value, a target or a reason, by the argument rules.
fn redact_one(tool: &str, value: &str) -> String {
    redact(tool, &[value]).swap_remove(0)
}

/// Record one tool invocation. Best-effort - never fails the caller.
pub fn record(config: &RavenConfig, entry: &AuditEntry) {
    let line = serde_json::json!({
        "ts": crate::time::Timestamp::now().to_rfc3339(),
        "tool": entry.tool,
        "args": redact(entry.tool, entry.args),
        "target": entry.target.map(|t| redact_one(entry.tool, t)),
        "outcome": entry.outcome,
        "reason": entry.reason.as_deref().map(|r| redact_one(entry.tool, r)),
        "job_id": entry.job_id,
        "exit_code": entry.exit_code,
        "success": entry.success,
        "duration_ms": entry.duration_ms,
        "sudo": entry.sudo,
        "bytes_out": entry.bytes_out,
        "quality": entry.quality,
    })
    .to_string();

    let lock = AUDIT_LOCK.get_or_init(|| Mutex::new(()));
    let _guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Err(e) = append_line(config, &line) {
        tracing::warn!("audit log write failed: {e}");
    }
}

/// Every line of `{dir}/audit.log` parsed as JSON, for tests in this crate.
#[cfg(test)]
pub(crate) fn read_log(dir: &std::path::Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(dir.join("audit.log"))
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str(l).expect("audit line is JSON"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_credential_options_written_as_key_value() {
        let args = [
            "exploit/multi/http/example",
            "HttpCookie=session=abc",
            "API_KEY=abc123",
            "SMBPass=hunter2",
            "RHOSTS=10.0.0.1",
        ];
        let red = redact("msf_exploit", &args);
        assert_eq!(red[0], "exploit/multi/http/example");
        assert_eq!(red[1..4], ["<redacted>", "<redacted>", "<redacted>"]);
        assert_eq!(red[4], "RHOSTS=10.0.0.1");
    }

    #[test]
    fn every_line_has_the_old_keys_and_the_new_ones() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = RavenConfig::default();
        config.execution.output_dir = dir.path().to_string_lossy().into_owned();
        record(
            &config,
            &AuditEntry {
                tool: "run_nmap",
                target: Some("http://example.com/?token=abc"),
                outcome: Outcome::Rejected,
                reason: Some("target out of scope".into()),
                ..Default::default()
            },
        );
        let log = read_log(dir.path());
        let entry = log[0].as_object().unwrap();
        for key in [
            "ts",
            "tool",
            "args",
            "exit_code",
            "success",
            "duration_ms",
            "sudo",
            "bytes_out",
            "quality",
            "target",
            "outcome",
            "reason",
            "job_id",
        ] {
            assert!(entry.contains_key(key), "missing {key}");
        }
        assert_eq!(entry["outcome"], "rejected");
        assert_eq!(entry["reason"], "target out of scope");
        // The target goes through the same redaction as an argument.
        assert_eq!(entry["target"], "<redacted>");
        assert_eq!(entry["quality"], serde_json::Value::Null);
    }

    #[test]
    fn redacts_value_after_secret_flag() {
        let args = [
            "-l",
            "admin",
            "-P",
            "/wordlists/rockyou.txt",
            "ssh://10.0.0.1",
        ];
        let red = redact("hydra", &args);
        assert_eq!(red[2], "-P");
        assert_eq!(red[3], "<redacted>");
        // target stays visible
        assert_eq!(red[4], "ssh://10.0.0.1");
        // non-secret flag value stays
        assert_eq!(red[1], "admin");
    }

    #[test]
    fn redacts_inline_credential_substrings() {
        let args = ["--data", "user=admin&pass=secret", "http://x/login"];
        let red = redact("sqlmap", &args);
        // --data flag redacts the NEXT arg regardless
        assert_eq!(red[1], "<redacted>");
        assert_eq!(red[2], "http://x/login");
    }

    #[test]
    fn passes_through_benign_args() {
        let args = ["-sV", "-T4", "scanme.nmap.org"];
        assert_eq!(redact("nmap", &args), vec!["-sV", "-T4", "scanme.nmap.org"]);
    }

    #[test]
    fn cred_short_flag_is_tool_scoped() {
        // nmap: `-p` is a port list, must NOT be redacted
        let nmap = redact("nmap", &["-p", "80,443", "scanme.nmap.org"]);
        assert_eq!(nmap[1], "80,443");
        // hydra: `-p` is a password, MUST be redacted
        let hydra = redact("hydra", &["-p", "hunter2", "ssh://10.0.0.1"]);
        assert_eq!(hydra[1], "<redacted>");
    }

    #[test]
    fn redacts_netexec_credentials() {
        // nxc password (-p) and hash (-H) must both be redacted; target stays.
        let pw = redact(
            "nxc",
            &["smb", "10.0.0.1", "-u", "admin", "-p", "Secret123"],
        );
        assert_eq!(pw[4], "-p");
        assert_eq!(pw[5], "<redacted>");
        assert_eq!(pw[1], "10.0.0.1");
        let h = redact(
            "nxc",
            &["smb", "10.0.0.1", "-u", "admin", "-H", "aabbcc:ddeeff"],
        );
        assert_eq!(h[4], "-H");
        assert_eq!(h[5], "<redacted>");
    }

    #[test]
    fn redacts_enum4linux_wpscan_and_cookie_flags() {
        // enum4linux-ng -p password (via CRED_TOOLS), wpscan --api-token and
        // feroxbuster/ffuf -b cookie (via SECRET_FLAGS) must all be redacted;
        // targets stay visible.
        let e4l = redact(
            "enum4linux-ng",
            &["-A", "-u", "admin", "-p", "Secret123", "10.0.0.1"],
        );
        assert_eq!(e4l[3], "-p");
        assert_eq!(e4l[4], "<redacted>");
        assert_eq!(e4l[5], "10.0.0.1");

        let wp = redact("wpscan", &["--url", "http://x", "--api-token", "TOKEN123"]);
        assert_eq!(wp[2], "--api-token");
        assert_eq!(wp[3], "<redacted>");

        let fx = redact("feroxbuster", &["-u", "http://x", "-b", "PHPSESSID=abc"]);
        assert_eq!(fx[2], "-b");
        assert_eq!(fx[3], "<redacted>");
    }
}
