//! Tool handler modules - one per external pentesting tool.
//!
//! Each module exports a `run()` async function that:
//! 1. Validates input via [`safety::validate_target`](raven_core::safety::validate_target).
//! 2. Optionally starts a [`ProgressTicker`](crate::progress::ProgressTicker) for long-running tools.
//! 3. Builds CLI arguments with safety-capped parameters.
//! 4. Delegates execution to [`executor::run`](raven_core::executor::run).
//! 5. Formats output via [`error::format_result`](crate::error::format_result).
//!
//! Additionally, [`scans`] handles background scan launch/poll/cancel, and
//! [`findings`] manages finding persistence and report generation, with
//! [`evidence`] for the files attached to a finding.

use raven_core::audit::{self, AuditEntry, Outcome};
use raven_core::{config::RavenConfig, executor};
use rmcp::model::{CallToolResult, ContentBlock};
use std::path::Path;

/// Refuse a scan that needs raw sockets unless something provides them: the
/// server runs as root, the tool goes through `sudo`, or the operator listed
/// the binary in `raw_socket_tools` because it carries file capabilities.
///
/// `what` names the thing being refused in the error, for example `masscan` or
/// `scan_type 'os'`.
pub(crate) fn require_raw_sockets(
    config: &RavenConfig,
    tool: &str,
    what: &str,
) -> Result<(), rmcp::ErrorData> {
    // SAFETY: geteuid is a trivial read-only syscall with no invariants
    let is_root = unsafe { libc::geteuid() } == 0;
    if is_root || config.safety.has_raw_socket_access(tool) {
        return Ok(());
    }
    Err(rmcp::ErrorData::invalid_params(
        format!(
            "{what} requires root privileges - either run the server as root or add \"{tool}\" to \
             sudo_tools in config (or to raw_socket_tools if the binary has raw-socket file capabilities)"
        ),
        None,
    ))
}

/// Look up a named preset in `table`. `None` picks `default`. An unknown name
/// is an invalid-params error that lists the allowed names: a model that asks
/// for a scan the server does not have must not get the default and believe
/// it got what it asked for (#36).
pub(crate) fn preset<T: Copy>(
    field: &str,
    value: Option<&str>,
    default: &str,
    table: &[(&str, T)],
) -> Result<T, rmcp::ErrorData> {
    let name = value.unwrap_or(default);
    table
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, v)| *v)
        .ok_or_else(|| {
            let allowed: Vec<&str> = table.iter().map(|(n, _)| *n).collect();
            rmcp::ErrorData::invalid_params(
                format!(
                    "unknown {field} '{name}' - use one of: {}",
                    allowed.join(", ")
                ),
                None,
            )
        })
}

/// Run a subprocess tool and format the MCP response.
///
/// Collapses the ~12-line skeleton every `run_*` handler repeated: execute via
/// [`executor::run`], and on success apply `parse` (falling back to raw stdout)
/// and append any quality warning; on failure defer to [`error::format_result`](crate::error::format_result).
///
/// `parse` is a closure so callers can capture context (e.g. a budget-scaled
/// result cap) or pass `|_| None` for tools with no structured parser. A
/// [`ProgressTicker`](crate::progress::ProgressTicker) held in the caller stays
/// alive across the `.await` here, so long-running handlers keep ticking.
pub(crate) async fn run_and_format(
    config: &RavenConfig,
    tool: &str,
    target: Option<&str>,
    args: &[&str],
    timeout: Option<u64>,
    parse: impl FnOnce(&str) -> Option<String>,
) -> Result<CallToolResult, rmcp::ErrorData> {
    let result = executor::run(config, tool, target, args, timeout)
        .await
        .map_err(crate::error::to_mcp)?;
    Ok(format_output(tool, &result, parse))
}

/// Turn a completed tool run into the MCP result.
///
/// A run that exited non-zero with no output never ran its scan, so it comes
/// back with `isError` set and the tool's stderr. Otherwise apply `parse`
/// (falling back to raw stdout) and append any quality warning; a failed run
/// that still produced output defers to
/// [`error::format_result`](crate::error::format_result). Shared by
/// [`run_and_format`] and the auto-save scanner handlers, which also return
/// extracted findings.
pub(crate) fn format_output(
    tool: &str,
    result: &executor::CommandResult,
    parse: impl FnOnce(&str) -> Option<String>,
) -> CallToolResult {
    if result.failed_without_output() {
        return CallToolResult::error(vec![ContentBlock::text(crate::error::format_result(
            tool, result,
        ))]);
    }
    let text = if result.success {
        let mut out = parse(&result.stdout).unwrap_or_else(|| result.stdout.clone());
        if let Some(ref warning) = result.warning {
            out.push_str(&format!("\n\n⚠ {warning}"));
            // A tool that exits 0 on a rejected option leaves the reason on
            // stderr only (whatweb did this with an unknown aggression level).
            if result.quality == executor::OutputQuality::Empty
                && let Some(excerpt) = result.stderr_excerpt()
            {
                out.push_str(&format!("\nstderr: {excerpt}"));
            }
        }
        out
    } else {
        crate::error::format_result(tool, result)
    };
    CallToolResult::success(vec![ContentBlock::text(text)])
}

/// Record a call that starts no subprocess, a Metasploit RPC action or a
/// change to findings and reports, with how it ended.
///
/// A refusal is skipped: the dispatch hook in `server.rs` writes that one, so
/// each call still leaves a single line. `args` go through the same redaction
/// as subprocess arguments.
pub(crate) fn audit_call<T>(
    config: &RavenConfig,
    tool: &str,
    target: Option<&str>,
    args: &[String],
    job_id: Option<u64>,
    result: &Result<T, rmcp::ErrorData>,
) {
    let (outcome, reason) = match result {
        Ok(_) => (Outcome::Completed, None),
        Err(e) if crate::error::is_refusal(e) => return,
        Err(e) => (Outcome::Failed, Some(e.message.to_string())),
    };
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    audit::record(
        config,
        &AuditEntry {
            tool,
            args: &args,
            target,
            outcome,
            success: reason.is_none(),
            reason,
            job_id,
            ..Default::default()
        },
    );
}

/// Option names a Metasploit handler sets from its own validated parameters.
/// `RHOST` is Metasploit's alias for `RHOSTS`.
pub(crate) const MSF_TARGET_OPTIONS: [&str; 3] = ["RHOSTS", "RHOST", "RPORT"];

/// Refuse an `options` entry that would replace a value the handler sets.
///
/// Metasploit matches option names without regard to case, so `rhosts` names
/// the same option as `RHOSTS`. A name with a space in it is refused too: the
/// console's `set` reads the first word as the name and the rest as the value.
pub(crate) fn refuse_reserved_options(
    options: Option<&std::collections::HashMap<String, String>>,
    reserved: &[&str],
) -> Result<(), rmcp::ErrorData> {
    let taken = |k: &&String| {
        k.contains(char::is_whitespace) || reserved.iter().any(|r| r.eq_ignore_ascii_case(k))
    };
    match options.into_iter().flatten().map(|(k, _)| k).find(taken) {
        Some(k) => Err(rmcp::ErrorData::invalid_params(
            format!("option {k:?} cannot be passed in `options`, use the tool's own parameter"),
            None,
        )),
        None => Ok(()),
    }
}

/// A Metasploit module call as audit arguments: the module path, then each
/// option as `KEY=VALUE`, so a credential option is redacted like `pass=` in
/// a subprocess argument.
pub(crate) fn msf_args(
    module: &str,
    opts: &serde_json::Map<String, serde_json::Value>,
) -> Vec<String> {
    std::iter::once(module.to_string())
        .chain(opts.iter().map(|(k, v)| match v.as_str() {
            Some(s) => format!("{k}={s}"),
            None => format!("{k}={v}"),
        }))
        .collect()
}

/// Record a Metasploit `module.execute` launch and return the job ID msfrpcd
/// gave it, if any.
pub(crate) fn audit_msf_launch(
    config: &RavenConfig,
    tool: &str,
    target: Option<&str>,
    module: &str,
    opts: &serde_json::Map<String, serde_json::Value>,
    launched: &Result<serde_json::Value, rmcp::ErrorData>,
) -> Option<u64> {
    let job_id = launched
        .as_ref()
        .ok()
        .and_then(|r| r.get("job_id"))
        .and_then(serde_json::Value::as_u64);
    audit_call(
        config,
        tool,
        target,
        &msf_args(module, opts),
        job_id,
        launched,
    );
    job_id
}

/// First `n` characters of `s`, on a char boundary.
///
/// Byte-slicing `&s[..n]` panics when `n` splits a multibyte UTF-8 char; this
/// returns the whole string when it has fewer than `n` characters.
pub(crate) fn char_prefix(s: &str, n: usize) -> &str {
    match s.char_indices().nth(n) {
        Some((byte_idx, _)) => &s[..byte_idx],
        None => s,
    }
}

/// Detect whether a target URL points to localhost.
///
/// Used by [`feroxbuster`] and [`ffuf`] to reduce default thread counts for
/// local targets, preventing self-DoS during development testing.
pub(crate) fn is_localhost(target: &str) -> bool {
    let lower = target.to_lowercase();
    let host_part = lower
        .strip_prefix("http://")
        .or_else(|| lower.strip_prefix("https://"))
        .unwrap_or(&lower);
    host_part.starts_with("localhost")
        || host_part.starts_with("127.0.0.1")
        || host_part.starts_with("[::1]")
}

/// Strip ANSI escape codes from tool output.
///
/// Many CLI tools emit terminal control codes (colors, cursor movement) even
/// in non-interactive mode. These waste context tokens and confuse parsers.
pub(crate) fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            // CSI sequence: ESC [ ... final_byte
            if chars.peek() == Some(&'[') {
                chars.next();
                while let Some(&c) = chars.peek() {
                    chars.next();
                    if c.is_ascii_alphabetic() || c == '~' {
                        break;
                    }
                }
            } else if matches!(chars.peek(), Some(&'(' | &')' | &'*' | &'+')) {
                chars.next();
                chars.next();
            } else {
                chars.next();
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Files of the server itself, directly under `output_dir`, that hold cookies
/// or the audit trail. No tool may read them for a caller.
pub(crate) const PRIVATE_FILES: [&str; 4] = [
    "audit.log",
    "audit.log.1",
    "session_cookies.json",
    "session_cookies.json.tmp",
];

/// True if `path` is one of [`PRIVATE_FILES`], as it is written or once every
/// symlink is resolved.
pub(crate) fn is_private_file(path: &Path, output_dir: &Path) -> bool {
    let is_private = |path: &Path, root: &Path| {
        path.strip_prefix(root)
            .is_ok_and(|file| PRIVATE_FILES.iter().any(|f| file == Path::new(f)))
    };
    is_private(path, output_dir)
        || matches!(
            (std::fs::canonicalize(path), std::fs::canonicalize(output_dir)),
            (Ok(path), Ok(root)) if is_private(&path, &root)
        )
}

/// Validate that a file path is within allowed directories.
///
/// Pentesting tools like hydra, john, feroxbuster, and ffuf accept file paths
/// for wordlists and hash files. Without validation, an LLM could read arbitrary
/// files (e.g. `/etc/shadow`) by passing them as wordlist paths.
///
/// Allowed prefixes: `/usr/share/`, `/usr/lib/`, and the configured `output_dir`.
/// Rejects paths containing `..` or shell metacharacters, and the server's own
/// [`PRIVATE_FILES`]: A tool would send each line of a wordlist to its target.
pub(crate) fn validate_file_path(path: &str, output_dir: &str) -> Result<(), rmcp::ErrorData> {
    if path.is_empty() {
        return Err(rmcp::ErrorData::invalid_params("file path is empty", None));
    }
    // Reject path traversal
    if path.contains("..") {
        return Err(rmcp::ErrorData::invalid_params(
            "file path must not contain '..'",
            None,
        ));
    }
    // Reject shell metacharacters
    if path.contains(|c: char| ";&|`$(){}<!>\n".contains(c)) {
        return Err(rmcp::ErrorData::invalid_params(
            "file path contains invalid characters",
            None,
        ));
    }
    // Check allowed directory prefixes (ensure trailing slash to prevent
    // sibling-directory bypass: /tmp/raven-nest vs /tmp/raven-nestevil/)
    let output_dir_slash = if output_dir.ends_with('/') {
        output_dir.to_string()
    } else {
        format!("{output_dir}/")
    };
    let allowed_prefixes: [&str; 3] = ["/usr/share/", "/usr/lib/", &output_dir_slash];
    if !allowed_prefixes
        .iter()
        .any(|prefix| path.starts_with(prefix))
    {
        return Err(rmcp::ErrorData::invalid_params(
            format!(
                "file path must be under /usr/share/, /usr/lib/, or the configured output directory ({})",
                output_dir
            ),
            None,
        ));
    }
    if is_private_file(Path::new(path), Path::new(output_dir)) {
        return Err(rmcp::ErrorData::invalid_params(
            "file path must not be the audit log or the cookie file",
            None,
        ));
    }
    Ok(())
}

/// Validate a wordlist or other input file a tool will read: it must pass
/// [`validate_file_path`] and it must exist.
///
/// Without the second check a missing list only shows up as the tool's own
/// terse failure, or as empty output that reads like "nothing found".
pub(crate) fn require_input_file(path: &str, output_dir: &str) -> Result<(), rmcp::ErrorData> {
    validate_file_path(path, output_dir)?;
    if !Path::new(path).is_file() {
        return Err(rmcp::ErrorData::invalid_params(
            format!(
                "file not found: {path} - install it (the default wordlists come from the \
                 seclists package) or pass a file that exists under /usr/share/, /usr/lib/ \
                 or the output directory. The container image ships no wordlists: mount \
                 them, for example `-v /usr/share/seclists:/usr/share/seclists:ro`"
            ),
            None,
        ));
    }
    Ok(())
}

/// Validate that a port specification contains only digits, commas, and hyphens.
///
/// Nmap and masscan accept port specs like `80,443` or `1-1000`. While
/// `Command::arg()` prevents shell injection, validating the format is
/// defense-in-depth against tools that might split arguments internally.
pub(crate) fn validate_port_spec(spec: &str) -> Result<(), rmcp::ErrorData> {
    if spec.is_empty() {
        return Err(rmcp::ErrorData::invalid_params("port spec is empty", None));
    }
    if !spec
        .chars()
        .all(|c| c.is_ascii_digit() || c == ',' || c == '-')
    {
        return Err(rmcp::ErrorData::invalid_params(
            "port spec must contain only digits, commas, and hyphens (e.g. '80,443' or '1-1000')",
            None,
        ));
    }
    Ok(())
}

/// Every line of `{dir}/audit.log` parsed as JSON, for tests.
#[cfg(test)]
pub(crate) fn audit_lines(dir: &Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(dir.join("audit.log"))
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str(l).expect("audit line is JSON"))
        .collect()
}

/// A [`executor::CommandResult`] for tests, with the quality the executor
/// would assign to `stdout`.
#[cfg(test)]
pub(crate) fn cmd_result(exit: i32, stdout: &str, stderr: &str) -> executor::CommandResult {
    let quality = if stdout.chars().count() < 50 {
        executor::OutputQuality::Empty
    } else {
        executor::OutputQuality::Complete
    };
    executor::CommandResult {
        exit_code: Some(exit),
        stdout: stdout.into(),
        stderr: stderr.into(),
        success: exit == 0,
        warning: (quality == executor::OutputQuality::Empty).then(|| "minimal output".into()),
        quality,
    }
}

#[cfg(test)]
mod preset_tests {
    const TABLE: &[(&str, u8)] = &[("quick", 1), ("deep", 2)];

    #[test]
    fn none_is_the_default_and_names_are_looked_up() {
        assert_eq!(super::preset("scan_type", None, "quick", TABLE).unwrap(), 1);
        assert_eq!(
            super::preset("scan_type", Some("deep"), "quick", TABLE).unwrap(),
            2
        );
    }

    #[test]
    fn an_unknown_name_is_refused_with_the_allowed_names() {
        let err = super::preset("scan_type", Some("stealth"), "quick", TABLE).unwrap_err();
        assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert!(err.message.contains("'stealth'") && err.message.contains("quick, deep"));
    }
}

#[cfg(test)]
mod format_output_tests {
    use super::{cmd_result, format_output};

    fn text(r: &rmcp::model::CallToolResult) -> &str {
        r.content[0]
            .as_text()
            .map(|t| t.text.as_str())
            .unwrap_or("")
    }

    #[test]
    fn a_run_that_never_scanned_is_an_error_with_its_stderr() {
        let r = format_output(
            "ffuf",
            &cmd_result(1, "", "Encountered error(s): bad -w"),
            |_| None,
        );
        assert_eq!(r.is_error, Some(true));
        assert!(text(&r).contains("bad -w"));
    }

    #[test]
    fn a_failed_run_with_output_stays_a_result() {
        let out = "x".repeat(80);
        let r = format_output("wpscan", &cmd_result(5, &out, ""), |_| None);
        assert_ne!(r.is_error, Some(true));
    }

    #[test]
    fn exit_zero_with_no_output_shows_stderr_under_the_warning() {
        let r = format_output(
            "whatweb",
            &cmd_result(0, "", "Unknown aggression level 9"),
            |_| None,
        );
        assert_ne!(r.is_error, Some(true));
        assert!(text(&r).contains("stderr: Unknown aggression level 9"));
    }

    #[test]
    fn a_healthy_run_goes_through_the_parser() {
        let out = "y".repeat(80);
        let r = format_output("httpx", &cmd_result(0, &out, ""), |_| Some("parsed".into()));
        assert_eq!(text(&r), "parsed");
    }
}

#[cfg(test)]
mod tests {
    use super::is_localhost;

    #[test]
    fn localhost_variants() {
        assert!(is_localhost("http://localhost:3000"));
        assert!(is_localhost("http://127.0.0.1:8080/path"));
        assert!(is_localhost("https://localhost/foo"));
        assert!(is_localhost("http://[::1]:3000"));
        assert!(is_localhost("localhost"));
    }

    #[test]
    fn remote_targets() {
        assert!(!is_localhost("http://example.com"));
        assert!(!is_localhost("https://10.0.0.1:443"));
        assert!(!is_localhost("remote.example.com"));
    }

    #[test]
    fn char_prefix_is_boundary_safe() {
        assert_eq!(super::char_prefix("hello", 3), "hel");
        assert_eq!(super::char_prefix("hi", 10), "hi"); // fewer chars than n
        assert_eq!(super::char_prefix("", 5), "");
        // Byte-slicing &s[..2] here would panic mid-char (each 🔥 is 4 bytes).
        assert_eq!(super::char_prefix("🔥🔥🔥", 2), "🔥🔥");
    }
}

#[cfg(test)]
mod path_validation_tests {
    use super::*;

    #[test]
    fn accepts_seclists_wordlist() {
        assert!(
            validate_file_path(
                "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
                "/tmp/raven-nest"
            )
            .is_ok()
        );
    }

    #[test]
    fn accepts_output_dir_path() {
        assert!(validate_file_path("/tmp/raven-nest/hashes.txt", "/tmp/raven-nest").is_ok());
    }

    #[test]
    fn accepts_usr_lib_path() {
        assert!(validate_file_path("/usr/lib/john/password.lst", "/tmp/raven-nest").is_ok());
    }

    #[test]
    fn rejects_etc_shadow() {
        assert!(validate_file_path("/etc/shadow", "/tmp/raven-nest").is_err());
    }

    #[test]
    fn rejects_path_traversal() {
        assert!(validate_file_path("/usr/share/../../etc/passwd", "/tmp/raven-nest").is_err());
    }

    #[test]
    fn rejects_relative_traversal() {
        assert!(validate_file_path("../../etc/passwd", "/tmp/raven-nest").is_err());
    }

    #[test]
    fn rejects_metacharacters() {
        assert!(validate_file_path("/usr/share/test;rm -rf /", "/tmp/raven-nest").is_err());
        assert!(validate_file_path("/usr/share/test$(whoami)", "/tmp/raven-nest").is_err());
    }

    #[test]
    fn rejects_empty_path() {
        assert!(validate_file_path("", "/tmp/raven-nest").is_err());
    }

    /// Also through a symlink, and also before the file exists.
    #[test]
    fn rejects_the_servers_own_private_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap();
        for name in PRIVATE_FILES {
            let link = dir.path().join(format!("link-{name}"));
            std::os::unix::fs::symlink(dir.path().join(name), &link).unwrap();
            let direct = [format!("{root}/{name}"), format!("{root}/.//{name}")];
            for path in &direct {
                assert!(validate_file_path(path, root).is_err(), "{path}");
            }
            std::fs::write(&direct[0], "x").unwrap();
            for path in direct.iter().map(String::as_str).chain(link.to_str()) {
                let err = require_input_file(path, root).unwrap_err();
                assert!(err.message.contains("audit log"), "{path}: {err:?}");
            }
        }
        // The same name in another folder is an ordinary file.
        let other = dir.path().join("evidence");
        std::fs::create_dir(&other).unwrap();
        std::fs::write(other.join("audit.log"), "x").unwrap();
        assert!(require_input_file(&format!("{root}/evidence/audit.log"), root).is_ok());
    }

    #[test]
    fn rejects_home_directory() {
        assert!(validate_file_path("/home/user/wordlist.txt", "/tmp/raven-nest").is_err());
    }
}

#[cfg(test)]
mod port_validation_tests {
    use super::*;

    #[test]
    fn accepts_single_port() {
        assert!(validate_port_spec("80").is_ok());
    }

    #[test]
    fn accepts_port_list() {
        assert!(validate_port_spec("80,443,8080").is_ok());
    }

    #[test]
    fn accepts_port_range() {
        assert!(validate_port_spec("1-1000").is_ok());
    }

    #[test]
    fn accepts_mixed_spec() {
        assert!(validate_port_spec("22,80,443,8000-9000").is_ok());
    }

    #[test]
    fn rejects_spaces() {
        assert!(validate_port_spec("80 443").is_err());
    }

    #[test]
    fn rejects_flags() {
        assert!(validate_port_spec("80 -sV").is_err());
    }

    #[test]
    fn rejects_semicolons() {
        assert!(validate_port_spec("80;nmap").is_err());
    }

    #[test]
    fn rejects_empty() {
        assert!(validate_port_spec("").is_err());
    }
}

pub mod lenient;

pub mod dalfox;
pub mod diff;
pub mod dnsrecon;
pub mod dnsx;
pub mod engagement;
pub mod enum4linux_ng;
pub mod evidence;
pub mod extract;
pub mod feroxbuster;
pub mod ffuf;
pub mod findings;
pub mod gitleaks;
pub mod http;
pub mod httpx;
pub mod hydra;
pub mod john;
pub mod katana;
pub mod masscan;
pub mod msf_auxiliary;
pub mod msf_exploit;
pub mod msf_module_info;
pub mod msf_post;
pub mod msf_search;
pub mod msf_sessions;
pub mod netexec;
pub mod nikto;
pub mod nmap;
pub mod nuclei;
pub mod ping;
pub mod resources;
pub mod scans;
pub mod sqlmap;
pub mod subfinder;
pub mod targets;
pub mod testssl;
pub mod trufflehog;
pub mod whatweb;
pub mod wpscan;
