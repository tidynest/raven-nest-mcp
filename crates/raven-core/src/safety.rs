//! Input validation and output sanitisation - the security backbone of Raven Nest.
//!
//! Every tool invocation passes through at least two of these gates:
//!
//! 1. [`check_allowlist`] - rejects tools not in `SafetyConfig::allowed_tools`.
//! 2. [`validate_target`] - rejects shell metacharacters, validates IPs, CIDRs,
//!    URLs, and hostnames to prevent command injection.
//! 3. [`truncate_output`] - caps output at `max_output_chars`, preserving both
//!    the head (metadata) and tail (summary) of long results.
//!
//! These functions are called by [`executor::run`](crate::executor::run) and
//! directly by tool handlers in `raven-server::tools` for early validation.

use crate::config::{SafetyConfig, ScopeConfig};
use crate::error::PentestError;
use ipnet::{IpNet, Ipv4Net};
use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::Duration;

/// Reject if the tool isn't in the operator's allowlist.
///
/// This is the first gate in the safety pipeline. Without this, an LLM could
/// invoke arbitrary binaries through the MCP interface.
pub fn check_allowlist(tool: &str, config: &SafetyConfig) -> Result<(), PentestError> {
    if config.allowed_tools.iter().any(|t| t == tool) {
        Ok(())
    } else {
        Err(PentestError::ToolNotAllowed(tool.to_string()))
    }
}

/// Create a directory (and parents) with owner-only permissions (0700).
///
/// Output directories often live under world-writable locations like `/tmp`, so
/// they must not be group/other-readable - findings and scan spill files within
/// would otherwise be exposed to other local users. The mode is applied at
/// creation time only.
// NOTE: create-time 0700 only; a pre-existing/symlinked dir is not re-chmod'd -
// upgrade to an explicit lstat + set_permissions if /tmp symlink TOCTOU matters.
pub fn ensure_dir_secure(path: impl AsRef<std::path::Path>) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
}

/// Write `data` to `path` with owner-only permissions (0600).
///
/// The mode is also forced on the open handle, so a file left behind with a
/// looser mode by an older version is tightened rather than kept.
pub fn write_file_secure(
    path: impl AsRef<std::path::Path>,
    data: impl AsRef<[u8]>,
) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    f.write_all(data.as_ref())
}

/// [`write_file_secure`] to `{path}.tmp`, then rename over `path`.
///
/// Rename is atomic within a directory, so a crash or full disk mid-write
/// leaves only the `.tmp` file and never a truncated `path`.
pub fn write_file_atomic_secure(
    path: impl AsRef<std::path::Path>,
    data: impl AsRef<[u8]>,
) -> std::io::Result<()> {
    let path = path.as_ref();
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    write_file_secure(&tmp, data)?;
    std::fs::rename(&tmp, path)
}

/// Return the mode bits of `path` when group or other have any access to it.
///
/// Used at startup to warn about an `output_dir` that already existed with a
/// looser mode, which [`ensure_dir_secure`] leaves as it is.
pub fn loose_mode(path: impl AsRef<std::path::Path>) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path).ok()?.permissions().mode() & 0o777;
    (mode & 0o077 != 0).then_some(mode)
}

/// Process-wide engagement scope, installed once at startup via [`init_scope`].
/// When unset (e.g. in unit tests) or disabled, [`validate_target`] applies no
/// scope gating, preserving the original behaviour.
static SCOPE: OnceLock<ScopeConfig> = OnceLock::new();

/// Install the engagement scope for the process. Called once at server startup;
/// later calls are ignored (config is immutable after load).
pub fn init_scope(scope: ScopeConfig) {
    let _ = SCOPE.set(scope);
}

/// Validate a target's syntax, then enforce the configured engagement scope.
///
/// Accepts: IPv4/v6 addresses, CIDR ranges, `host:port`, HTTP(S) URLs (including
/// query strings with `&`), bare hostnames.
/// Rejects: empty strings, shell metacharacters (`;|&$\`(){}<!>\n`), unsupported
/// schemes, and - when [`init_scope`] enabled a scope - out-of-scope targets.
///
/// This is the single target-aware chokepoint every tool handler and the
/// background scan launcher pass through, so the scope gate here covers all paths.
pub fn validate_target(target: &str) -> Result<(), PentestError> {
    validate_syntax(target)?;
    if let Some(scope) = SCOPE.get() {
        check_scope(target, scope)?;
    }
    Ok(())
}

/// Syntax-only validation (IP/hostname/CIDR/URL, no shell metacharacters).
///
/// URLs are parsed first so that query-string characters like `&` are not
/// rejected - `Command::arg()` passes them as a single argument with no shell.
fn validate_syntax(target: &str) -> Result<(), PentestError> {
    if target.is_empty() {
        return Err(PentestError::InvalidTarget("empty target".into()));
    }

    // URL validation first - query strings may contain characters (like &)
    // that are banned in non-URL targets but safe inside a parsed URL.
    if (target.starts_with("http://") || target.starts_with("https://"))
        && let Ok(parsed) = url::Url::parse(target)
    {
        // Validate host and path portions only (query string is safe)
        let host = parsed
            .host_str()
            .ok_or_else(|| PentestError::InvalidTarget("URL has no host".into()))?;
        let to_check = format!("{}{}", host, parsed.path());
        const BANNED: &[char] = &[
            ';', '|', '&', '$', '`', '(', ')', '{', '}', '<', '>', '!', '\n',
        ];
        if let Some(c) = to_check.chars().find(|c| BANNED.contains(c)) {
            return Err(PentestError::InvalidTarget(format!(
                "forbidden character in URL host/path: '{c}'"
            )));
        }
        return Ok(());
    }

    // Non-URL targets: full metacharacter check
    const BANNED: &[char] = &[
        ';', '|', '&', '$', '`', '(', ')', '{', '}', '<', '>', '!', '\n',
    ];
    if let Some(c) = target.chars().find(|c| BANNED.contains(c)) {
        return Err(PentestError::InvalidTarget(format!(
            "forbidden character: '{c}'"
        )));
    }

    // Plain IP address
    if target.parse::<IpAddr>().is_ok() {
        return Ok(());
    }

    // CIDR notation (e.g. 192.168.1.0/24, fe80::/10) with correct max prefix per IP version
    if let Some((ip_part, mask)) = target.split_once('/')
        && let Ok(ip) = ip_part.parse::<IpAddr>()
    {
        let max_bits: u8 = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if mask.parse::<u8>().is_ok_and(|bits| bits <= max_bits) {
            return Ok(());
        }
    }

    // host:port (e.g. "example.com:443") - split on last colon to handle IPv6 correctly
    if let Some((host, port_str)) = target.rsplit_once(':')
        && !host.is_empty()
        && port_str.parse::<u16>().is_ok()
    {
        return validate_hostname(host);
    }

    // Bare hostname
    validate_hostname(target)
}

/// Validate a bare hostname (no scheme, no port).
///
/// Allows ASCII alphanumerics, hyphens, and dots. Rejects leading/trailing
/// hyphens and hostnames longer than 253 chars (DNS limit).
fn validate_hostname(host: &str) -> Result<(), PentestError> {
    if host.len() <= 253
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        && !host.starts_with('-')
        && !host.ends_with('-')
        && host
            .split('.')
            .all(|label| !label.is_empty() && !label.starts_with('-') && !label.ends_with('-'))
    {
        Ok(())
    } else {
        Err(PentestError::InvalidTarget(host.to_string()))
    }
}

/// How long [`check_scope`] waits for a hostname to resolve when
/// `scope.resolve` is on. A slower answer refuses the target.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);

/// Enforce the engagement scope on a syntactically valid target.
///
/// Deny rules win over allow rules. Loopback targets bypass the lists when
/// `allow_localhost` is set. Returns [`PentestError::OutOfScope`] with an
/// explicit non-retryable message - local models otherwise loop, reformatting
/// an out-of-scope target.
///
/// With `scope.resolve` on, a hostname that passed the domain rules is also
/// resolved through the system resolver, and every address must pass the CIDR
/// rules. The wrapped tool resolves the name again on its own, so a record that
/// changes between the two lookups is not caught.
pub fn check_scope(target: &str, scope: &ScopeConfig) -> Result<(), PentestError> {
    check_scope_with(target, scope, system_resolve)
}

/// [`check_scope`] with the resolver passed in, so tests feed fixed addresses.
fn check_scope_with(
    target: &str,
    scope: &ScopeConfig,
    resolve: impl Fn(&str) -> Result<Vec<IpAddr>, String>,
) -> Result<(), PentestError> {
    if !scope.enabled {
        return Ok(());
    }
    let host = scope_host(target);

    // IP literal or CIDR target: match against the CIDR lists, never resolved.
    if let Some(net) = parse_net(&host) {
        return net_in_scope(&net, scope, false).map_err(|why| out_of_scope(target, why));
    }

    // Otherwise treat as a domain. The name rules run first, so a name that is
    // already out of scope is never looked up.
    let host = host.to_ascii_lowercase();
    if !(scope.allow_localhost && is_localhost_name(&host)) {
        if scope
            .denied_domains
            .iter()
            .any(|d| domain_matches(&host, d))
        {
            return Err(out_of_scope(target, "matches a denied domain"));
        }
        if !scope
            .allowed_domains
            .iter()
            .any(|d| domain_matches(&host, d))
        {
            return Err(out_of_scope(target, "not in the allowed domains"));
        }
    }
    if !scope.resolve {
        return Ok(());
    }

    // Fail closed: without an answer no address could be checked.
    let addrs = resolve(&host)
        .map_err(|e| out_of_scope(target, &format!("its name did not resolve: {e}")))?;
    if addrs.is_empty() {
        return Err(out_of_scope(target, "its name resolved to no address"));
    }
    // A scope defined by name alone has no allowed ranges; its addresses then
    // only have to stay clear of denied_cidrs.
    let deny_only = scope.allowed_cidrs.is_empty();
    for ip in addrs {
        let net = canonical_net(IpNet::from(ip));
        net_in_scope(&net, scope, deny_only).map_err(|why| {
            out_of_scope(
                target,
                &format!("it resolves to {}, which {why}", net.addr()),
            )
        })?;
    }
    Ok(())
}

/// CIDR rules for one address or range: loopback passes when allowed, then a
/// deny wins, then an allowed range must contain it unless `deny_only` is set.
/// `Err` carries the reason.
fn net_in_scope(net: &IpNet, scope: &ScopeConfig, deny_only: bool) -> Result<(), &'static str> {
    if scope.allow_localhost && net.network().is_loopback() {
        return Ok(());
    }
    if scope
        .denied_cidrs
        .iter()
        .any(|d| parse_net(d).is_some_and(|d| nets_overlap(&d, net)))
    {
        return Err("matches a denied IP range");
    }
    if deny_only
        || scope
            .allowed_cidrs
            .iter()
            .any(|a| parse_net(a).is_some_and(|a| a.contains(net)))
    {
        Ok(())
    } else {
        Err("is not inside an allowed IP range")
    }
}

/// Resolve `host` with the system resolver, giving up after [`RESOLVE_TIMEOUT`].
///
/// `getaddrinfo` blocks and has no timeout of its own, so it runs on a helper
/// thread. A lookup that outlives the timeout finishes there and is discarded.
/// Every caller is synchronous, including the reqwest redirect policy, so on a
/// multi-thread tokio runtime the wait goes through `block_in_place` and the
/// worker's other tasks move to another thread instead of stalling.
fn system_resolve(host: &str) -> Result<Vec<IpAddr>, String> {
    use std::net::ToSocketAddrs;
    use tokio::runtime::{Handle, RuntimeFlavor};

    let (tx, rx) = std::sync::mpsc::channel();
    let name = host.to_string();
    std::thread::Builder::new()
        .name("scope-resolve".into())
        .spawn(move || {
            let addrs = (name.as_str(), 0)
                .to_socket_addrs()
                .map(|it| it.map(|sa| sa.ip()).collect());
            let _ = tx.send(addrs);
        })
        .map_err(|e| e.to_string())?;

    let wait = || rx.recv_timeout(RESOLVE_TIMEOUT);
    let answer = match Handle::try_current() {
        Ok(h) if h.runtime_flavor() == RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(wait)
        }
        _ => wait(),
    };
    match answer {
        Ok(addrs) => addrs.map_err(|e| e.to_string()),
        Err(_) => Err(format!("no answer within {}s", RESOLVE_TIMEOUT.as_secs())),
    }
}

fn out_of_scope(target: &str, why: &str) -> PentestError {
    PentestError::OutOfScope(format!(
        "{target} is outside the authorized engagement scope ({why}); this is an \
         authorization boundary - do not retry with a reformatted target"
    ))
}

/// Extract the host token from a target (strips scheme, path, and `:port`),
/// leaving IP literals and CIDRs intact.
fn scope_host(target: &str) -> String {
    if (target.starts_with("http://") || target.starts_with("https://"))
        && let Ok(url) = url::Url::parse(target)
        && let Some(host) = url.host_str()
    {
        return host.to_string();
    }
    // Leave IPs and CIDRs untouched (they legitimately contain ':' and '/').
    if target.parse::<IpNet>().is_ok() || target.parse::<IpAddr>().is_ok() {
        return target.to_string();
    }
    // host:port → strip the port (skip when the host itself is colon-y, i.e. IPv6).
    if let Some((host, port)) = target.rsplit_once(':')
        && !host.is_empty()
        && !host.contains(':')
        && port.parse::<u16>().is_ok()
    {
        return host.to_string();
    }
    target.to_string()
}

/// Parse a bare IP (as a host route - /32 or /128) or a CIDR into an [`IpNet`].
fn parse_net(s: &str) -> Option<IpNet> {
    let net = match s.parse::<IpNet>() {
        Ok(net) => net,
        Err(_) => IpNet::from(s.parse::<IpAddr>().ok()?),
    };
    Some(canonical_net(net))
}

/// An IPv4-mapped IPv6 net (`::ffff:a.b.c.d/n`, n >= 96) as the IPv4 net it
/// carries, so `::ffff:169.254.169.254` meets the rules written for
/// `169.254.169.254` instead of slipping past them as IPv6.
fn canonical_net(net: IpNet) -> IpNet {
    match net {
        IpNet::V6(v6) if v6.prefix_len() >= 96 => v6
            .network()
            .to_ipv4_mapped()
            .and_then(|v4| Ipv4Net::new(v4, v6.prefix_len() - 96).ok())
            .map_or(net, IpNet::V4),
        _ => net,
    }
}

/// Two CIDR blocks overlap iff either contains the other's network address.
fn nets_overlap(a: &IpNet, b: &IpNet) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

/// True for `localhost` and `*.localhost`. Expects a lowercased host.
fn is_localhost_name(host: &str) -> bool {
    host == "localhost" || host.ends_with(".localhost")
}

/// Domain suffix match: `host == domain` or `host` ends with `.domain`
/// (so `example.com` matches `api.example.com` but not `notexample.com`).
fn domain_matches(host: &str, domain: &str) -> bool {
    let domain = domain.trim().trim_start_matches('.').to_ascii_lowercase();
    !domain.is_empty() && (host == domain || host.ends_with(&format!(".{domain}")))
}

/// Truncate long output while preserving the most useful parts.
///
/// Keeps the first 70% (headers, metadata, early results) and last 30%
/// (summary lines, final statistics) of the output. The middle section is
/// replaced with a `--- truncated N chars ---` marker.
///
/// Uses char-level indexing to avoid panicking on multi-byte UTF-8.
pub fn truncate_output(output: &str, max_chars: usize) -> String {
    let char_count = output.chars().count();
    if char_count <= max_chars {
        return output.to_string();
    }

    let head_chars = max_chars * 7 / 10;
    let tail_chars = max_chars - head_chars;

    // Find byte offset of the head_chars-th character
    let head_end = output
        .char_indices()
        .nth(head_chars)
        .map_or(output.len(), |(i, _)| i);

    // Find byte offset for the tail start (char_count - tail_chars from start)
    let tail_start = output
        .char_indices()
        .nth(char_count - tail_chars)
        .map_or(output.len(), |(i, _)| i);

    let omitted = char_count - max_chars;
    format!(
        "{}\n\n--- truncated {omitted} chars ---\n\n{}",
        &output[..head_end],
        &output[tail_start..]
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{SafetyConfig, ScopeConfig};

    fn test_config() -> SafetyConfig {
        SafetyConfig {
            allowed_tools: vec!["nmap".into(), "ping".into()],
            max_output_chars: 50_000,
            tool_paths: std::collections::HashMap::new(),
            sqlmap_max_level: 2,
            sqlmap_max_risk: 1,
            hydra_max_tasks: 4,
            masscan_max_rate: 1000,
            context_budget: 0,
            sudo_tools: Vec::new(),
            raw_socket_tools: Vec::new(),
            expected_tool_calls: 10,
            auto_save_findings: false,
            auto_save_min_severity: "medium".into(),
            auto_save_max_per_scan: 25,
        }
    }

    // --- check_allowlist ---

    #[test]
    fn allowlist_accepts_listed_tool() {
        assert!(check_allowlist("nmap", &test_config()).is_ok());
    }

    #[test]
    fn allowlist_rejects_unlisted_tool() {
        assert!(check_allowlist("sqlmap", &test_config()).is_err());
    }

    // --- validate_target: valid inputs ---

    #[test]
    fn target_accepts_ipv4() {
        assert!(validate_target("192.168.1.1").is_ok());
    }

    #[test]
    fn target_accepts_ipv6() {
        assert!(validate_target("::1").is_ok());
    }

    #[test]
    fn target_accepts_http_url() {
        assert!(validate_target("http://example.com").is_ok());
    }

    #[test]
    fn target_accepts_https_url() {
        assert!(validate_target("https://example.com/path").is_ok());
    }

    #[test]
    fn target_accepts_hostname() {
        assert!(validate_target("scan.example.com").is_ok());
    }

    #[test]
    fn target_accepts_cidr_v4() {
        assert!(validate_target("10.0.0.0/8").is_ok());
        assert!(validate_target("192.168.1.0/32").is_ok());
    }

    #[test]
    fn target_accepts_cidr_v6() {
        assert!(validate_target("fe80::/10").is_ok());
        assert!(validate_target("::1/128").is_ok());
    }

    // --- validate_target: CIDR boundary enforcement ---

    #[test]
    fn target_rejects_ipv4_cidr_over_32() {
        assert!(validate_target("192.168.1.0/33").is_err());
        assert!(validate_target("10.0.0.0/128").is_err());
    }

    #[test]
    fn target_rejects_ipv6_cidr_over_128() {
        assert!(validate_target("fe80::/129").is_err());
    }

    // --- validate_target: shell injection ---

    #[test]
    fn target_rejects_shell_metacharacters() {
        let payloads = [
            "127.0.0.1; rm -rf /",
            "target | cat /etc/passwd",
            "host & whoami",
            "$(command)",
            "`whoami`",
            "host\ninjected",
        ];
        for payload in &payloads {
            assert!(
                validate_target(payload).is_err(),
                "should reject: {payload}"
            );
        }
    }

    #[test]
    fn target_allows_url_query_ampersand() {
        assert!(validate_target("http://localhost/sqli.php?title=test&action=search").is_ok());
        assert!(validate_target("https://example.com/page?a=1&b=2&c=3").is_ok());
    }

    // --- check_scope ---

    fn scoped() -> ScopeConfig {
        ScopeConfig {
            enabled: true,
            allowed_cidrs: vec!["10.0.0.0/8".into()],
            allowed_domains: vec!["example.com".into()],
            denied_cidrs: vec!["10.6.6.0/24".into()],
            denied_domains: vec!["secret.example.com".into()],
            allow_localhost: true,
            resolve: false,
        }
    }

    fn resolving() -> ScopeConfig {
        ScopeConfig {
            resolve: true,
            denied_cidrs: vec!["10.6.6.0/24".into(), "169.254.169.254/32".into()],
            ..scoped()
        }
    }

    /// A resolver that answers every name with `addrs`.
    fn answers(addrs: &[&str]) -> impl Fn(&str) -> Result<Vec<IpAddr>, String> {
        let addrs: Vec<IpAddr> = addrs.iter().map(|a| a.parse().unwrap()).collect();
        move |_| Ok(addrs.clone())
    }

    /// A resolver that fails the test if it is ever called.
    fn no_lookup(host: &str) -> Result<Vec<IpAddr>, String> {
        panic!("unexpected lookup of {host}")
    }

    fn refused(target: &str, s: &ScopeConfig, r: impl Fn(&str) -> Result<Vec<IpAddr>, String>) {
        assert!(
            matches!(
                check_scope_with(target, s, r),
                Err(PentestError::OutOfScope(_))
            ),
            "should be out of scope: {target}"
        );
    }

    #[test]
    fn resolve_refuses_allowed_name_pointing_at_denied_address() {
        // The case from issue #31: the name matches, the address is denied.
        let meta = answers(&["169.254.169.254"]);
        assert!(check_scope_with("meta.example.com", &scoped(), &meta).is_ok());
        refused("meta.example.com", &resolving(), &meta);
        refused("http://meta.example.com/latest", &resolving(), &meta);
    }

    #[test]
    fn resolve_requires_every_address_in_allowed_ranges() {
        let s = resolving();
        assert!(
            check_scope_with("api.example.com", &s, answers(&["10.1.2.3", "10.9.9.9"])).is_ok()
        );
        // One address outside allowed_cidrs is enough to refuse.
        refused("api.example.com", &s, answers(&["10.1.2.3", "192.0.2.7"]));
        // Denied range inside an allowed one: deny wins.
        refused("api.example.com", &s, answers(&["10.6.6.5"]));
    }

    #[test]
    fn resolve_without_allowed_ranges_checks_only_the_deny_list() {
        // The issue's own config: names allowed, one address denied, no ranges.
        let s = ScopeConfig {
            allowed_cidrs: Vec::new(),
            ..resolving()
        };
        assert!(check_scope_with("api.example.com", &s, answers(&["192.0.2.7"])).is_ok());
        refused("meta.example.com", &s, answers(&["169.254.169.254"]));
        // IP literals still need an allowed range, as before.
        refused("192.0.2.7", &s, no_lookup);
    }

    #[test]
    fn resolve_fails_closed() {
        let s = resolving();
        refused("api.example.com", &s, |_: &str| Err("NXDOMAIN".to_string()));
        refused("api.example.com", &s, answers(&[]));
    }

    #[test]
    fn resolve_skips_ip_literals_and_out_of_scope_names() {
        let s = resolving();
        assert!(check_scope_with("10.1.2.3", &s, no_lookup).is_ok());
        assert!(check_scope_with("10.1.0.0/16", &s, no_lookup).is_ok());
        assert!(check_scope_with("https://10.1.2.3:8443/x", &s, no_lookup).is_ok());
        refused("169.254.169.254", &s, no_lookup);
        // Name rules refuse before any lookup, so nothing leaks for these.
        refused("evil.org", &s, no_lookup);
        refused("secret.example.com", &s, no_lookup);
    }

    #[test]
    fn resolve_looks_up_the_url_host_only() {
        let r = |host: &str| {
            assert_eq!(host, "api.example.com");
            Ok(vec!["10.1.2.3".parse().unwrap()])
        };
        assert!(
            check_scope_with("https://API.example.com:8443/login?a=1", &resolving(), r).is_ok()
        );
        assert!(check_scope_with("api.example.com:22", &resolving(), r).is_ok());
    }

    #[test]
    fn resolve_checks_mapped_ipv6_as_ipv4() {
        refused(
            "api.example.com",
            &resolving(),
            answers(&["::ffff:169.254.169.254"]),
        );
        assert!(
            check_scope_with(
                "api.example.com",
                &resolving(),
                answers(&["::ffff:10.1.2.3"])
            )
            .is_ok()
        );
    }

    #[test]
    fn resolve_holds_localhost_names_to_loopback() {
        let s = resolving();
        assert!(check_scope_with("localhost", &s, answers(&["127.0.0.1", "::1"])).is_ok());
        // A *.localhost name mapped elsewhere must pass the CIDR rules like any other.
        refused("app.localhost", &s, answers(&["192.0.2.7"]));
        // A normal allowed name that resolves to loopback rides on allow_localhost.
        assert!(check_scope_with("dev.example.com", &s, answers(&["127.0.0.1"])).is_ok());
        let strict = ScopeConfig {
            allow_localhost: false,
            ..resolving()
        };
        refused("dev.example.com", &strict, answers(&["127.0.0.1"]));
    }

    #[test]
    fn system_resolve_answers_localhost_with_loopback() {
        let addrs = system_resolve("localhost").expect("localhost resolves");
        assert!(!addrs.is_empty());
        assert!(addrs.iter().all(|a| a.is_loopback()));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn check_scope_resolves_inside_a_multi_thread_runtime() {
        assert!(check_scope("localhost", &resolving()).is_ok());
    }

    #[tokio::test]
    async fn check_scope_resolves_inside_a_current_thread_runtime() {
        assert!(check_scope("localhost", &resolving()).is_ok());
    }

    #[test]
    fn scope_disabled_allows_anything() {
        let s = ScopeConfig::default();
        assert!(check_scope("8.8.8.8", &s).is_ok());
        assert!(check_scope("evil.com", &s).is_ok());
    }

    #[test]
    fn scope_allows_in_range_ip_and_domain() {
        let s = scoped();
        assert!(check_scope("10.1.2.3", &s).is_ok());
        assert!(check_scope("example.com", &s).is_ok());
        assert!(check_scope("api.example.com", &s).is_ok());
        assert!(check_scope("https://example.com/login", &s).is_ok());
        assert!(check_scope("example.com:8443", &s).is_ok());
    }

    #[test]
    fn scope_rejects_out_of_range() {
        let s = scoped();
        for t in [
            "8.8.8.8",
            "notexample.com",
            "evil.org",
            "https://evil.org/x",
        ] {
            assert!(
                matches!(check_scope(t, &s), Err(PentestError::OutOfScope(_))),
                "should be out of scope: {t}"
            );
        }
    }

    #[test]
    fn scope_deny_wins_over_allow() {
        let s = scoped();
        // 10.6.6.5 is inside allowed 10.0.0.0/8 but also inside denied 10.6.6.0/24
        assert!(matches!(
            check_scope("10.6.6.5", &s),
            Err(PentestError::OutOfScope(_))
        ));
        assert!(matches!(
            check_scope("secret.example.com", &s),
            Err(PentestError::OutOfScope(_))
        ));
    }

    #[test]
    fn scope_cidr_target_must_be_contained() {
        let s = scoped();
        assert!(check_scope("10.1.0.0/16", &s).is_ok()); // inside 10.0.0.0/8
        assert!(matches!(
            check_scope("192.168.0.0/16", &s),
            Err(PentestError::OutOfScope(_))
        ));
    }

    #[test]
    fn mapped_ipv6_literals_meet_the_ipv4_rules() {
        // Allowing all of IPv6 must not let a denied IPv4 address back in.
        let s = ScopeConfig {
            allowed_cidrs: vec!["10.0.0.0/8".into(), "::/0".into()],
            denied_cidrs: vec!["10.6.6.0/24".into(), "169.254.169.254/32".into()],
            ..scoped()
        };
        for t in [
            "::ffff:169.254.169.254",
            "::ffff:a9fe:a9fe",
            "::ffff:169.254.169.0/120",
            "::ffff:10.6.6.5",
        ] {
            assert!(
                matches!(check_scope(t, &s), Err(PentestError::OutOfScope(_))),
                "should be out of scope: {t}"
            );
        }
        assert!(check_scope("::ffff:10.1.2.3", &s).is_ok());
        assert!(check_scope("2001:db8::1", &s).is_ok());
        // A rule written in mapped form also covers the plain IPv4 address.
        let s = ScopeConfig {
            allowed_cidrs: vec!["169.254.0.0/16".into()],
            denied_cidrs: vec!["::ffff:169.254.169.254/128".into()],
            ..scoped()
        };
        assert!(matches!(
            check_scope("169.254.169.254", &s),
            Err(PentestError::OutOfScope(_))
        ));
    }

    #[test]
    fn scope_localhost_honours_flag() {
        let s = scoped();
        for t in ["127.0.0.1", "localhost", "::1", "http://localhost:3000/x"] {
            assert!(check_scope(t, &s).is_ok(), "localhost should pass: {t}");
        }
        let mut blocked = scoped();
        blocked.allow_localhost = false;
        assert!(matches!(
            check_scope("127.0.0.1", &blocked),
            Err(PentestError::OutOfScope(_))
        ));
    }

    #[test]
    fn target_rejects_metacharacters_in_url_host_path() {
        assert!(validate_target("http://localhost/$(whoami)").is_err());
        assert!(validate_target("http://evil;host/path").is_err());
    }

    #[test]
    fn target_rejects_empty() {
        assert!(validate_target("").is_err());
    }

    #[test]
    fn target_rejects_unsupported_scheme() {
        assert!(validate_target("ftp://files.example.com").is_err());
    }

    // --- validate_target: host:port ---

    #[test]
    fn target_accepts_host_port() {
        assert!(validate_target("example.com:443").is_ok());
        assert!(validate_target("scan.example.com:8080").is_ok());
    }

    #[test]
    fn target_rejects_invalid_host_port() {
        assert!(validate_target(":443").is_err()); // empty host
        assert!(validate_target("example.com:99999").is_err()); // port > u16
    }

    // --- truncate_output ---

    #[test]
    fn truncate_returns_short_output_unchanged() {
        let input = "short output";
        assert_eq!(truncate_output(input, 100), input);
    }

    #[test]
    fn truncate_preserves_head_and_tail() {
        let input: String = (0..100).map(|i| char::from(b'a' + (i % 26))).collect();
        let result = truncate_output(&input, 20);
        // 70% of 20 = 14 head chars, 30% = 6 tail chars
        assert!(result.starts_with(&input[..14]));
        assert!(result.ends_with(&input[94..]));
        assert!(result.contains("--- truncated 80 chars ---"));
    }

    #[test]
    fn truncate_handles_multibyte_utf8() {
        // Each emoji is 4 bytes - this would panic with byte-based slicing
        let input: String = "🔥".repeat(50);
        let result = truncate_output(&input, 20);
        // Should not panic, and should contain valid UTF-8
        assert!(result.contains("--- truncated"));
        // Verify head has 14 fire emojis (70% of 20)
        assert!(result.starts_with(&"🔥".repeat(14)));
    }

    #[test]
    fn truncate_handles_empty_string() {
        assert_eq!(truncate_output("", 10), "");
    }

    #[test]
    fn truncate_exact_boundary() {
        let input = "a".repeat(100);
        // Exactly at limit - should return unchanged
        assert_eq!(truncate_output(&input, 100), input);
        // One over - should truncate
        let result = truncate_output(&input, 99);
        assert!(result.contains("--- truncated 1 chars ---"));
    }

    #[test]
    fn truncate_mixed_multibyte() {
        // Mix of ASCII (1 byte), 2-byte, 3-byte, and 4-byte chars
        let input = "aé中🔥".repeat(10); // 4 chars x 10 = 40 chars
        let result = truncate_output(&input, 20);
        assert!(result.contains("--- truncated"));
        // No panic = success for boundary safety
    }

    // --- validate_target: property / fuzz (the injection invariant) ---

    /// Core security invariant: any *non-URL* target `validate_target` accepts must
    /// contain no shell metacharacter, no whitespace, and must not begin with '-'
    /// (CLI-flag injection). Generated combinatorially over a token pool mixing safe
    /// and dangerous fragments - deterministic and reproducible, no proptest dep.
    #[test]
    fn property_accepted_non_url_targets_are_injection_safe() {
        const BANNED: &[char] = &[
            ';', '|', '&', '$', '`', '(', ')', '{', '}', '<', '>', '!', '\n',
        ];
        // No "http(s)://" token, so every candidate exercises the non-URL path
        // (where the full metacharacter ban applies).
        const POOL: &[&str] = &[
            "a", "9", "z", "10", "255", ".", "-", "x9", "host", ";", "|", "&", "$", "`", "(", ")",
            "{", "}", "<", ">", "!", "\n", " ", "\t", "/", "=", "@",
        ];
        let mut accepted = 0u32;
        for &x in POOL {
            for &y in POOL {
                for &z in POOL {
                    let s = format!("{x}{y}{z}");
                    if validate_target(&s).is_ok() {
                        accepted += 1;
                        assert!(
                            !s.chars().any(|c| BANNED.contains(&c)),
                            "accepted target with shell metacharacter: {s:?}"
                        );
                        assert!(
                            !s.chars().any(char::is_whitespace),
                            "accepted non-URL target with whitespace: {s:?}"
                        );
                        assert!(
                            !s.starts_with('-'),
                            "accepted target starting with '-' (flag injection): {s:?}"
                        );
                    }
                }
            }
        }
        // Guard against a vacuously-green test: the pool must reach the accept path.
        assert!(accepted > 0, "generator never produced an accepted target");
    }

    /// Leading-dash targets must always be rejected - else a target like
    /// `-oN/tmp/evil` is parsed by the tool as a flag, not a host. (This negative
    /// case previously had no explicit coverage.)
    #[test]
    fn target_rejects_leading_dash_flag_injection() {
        for t in [
            "-oN/tmp/evil",
            "--script=http-evil",
            "-Pn",
            "-h",
            "-",
            "--",
            "-host.example.com",
            "-1.2.3.4",
        ] {
            assert!(
                validate_target(t).is_err(),
                "must reject flag-like target: {t}"
            );
        }
    }

    /// Whitespace, control bytes, and non-ASCII never pass the (non-URL) gate.
    #[test]
    fn target_rejects_whitespace_control_and_non_ascii() {
        for t in [
            "ex ample.com",
            "tab\there",
            "null\0byte",
            "bell\u{7}",
            "café.com",
            "\u{202e}rtl",
            "host\r\n",
        ] {
            assert!(validate_target(t).is_err(), "must reject: {t:?}");
        }
        // Over the 253-char DNS length limit.
        assert!(validate_target(&"a".repeat(300)).is_err());
    }

    fn mode_of(path: &std::path::Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// Every directory `ensure_dir_secure` creates on the way down is 0700.
    #[test]
    fn ensure_dir_secure_creates_nested_dirs_0700() {
        let tmp = tempfile::tempdir().unwrap();
        let leaf = tmp.path().join("engagements").join("acme").join("findings");
        ensure_dir_secure(&leaf).unwrap();
        assert_eq!(mode_of(&tmp.path().join("engagements")), 0o700);
        assert_eq!(mode_of(&leaf), 0o700);
    }

    /// New files are 0600, and a 0644 file from an older version is tightened.
    #[test]
    fn write_file_secure_sets_0600_on_new_and_existing_files() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let fresh = tmp.path().join("fresh.json");
        write_file_secure(&fresh, "{}").unwrap();
        assert_eq!(mode_of(&fresh), 0o600);

        let old = tmp.path().join("old.md");
        std::fs::write(&old, "old").unwrap();
        std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_file_secure(&old, "new").unwrap();
        assert_eq!(mode_of(&old), 0o600);
        assert_eq!(std::fs::read_to_string(&old).unwrap(), "new");
    }

    /// The atomic write lands at 0600 and leaves no `.tmp` behind.
    #[test]
    fn write_file_atomic_secure_renames_into_place() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("abc.json");
        write_file_atomic_secure(&path, "{\"a\":1}").unwrap();
        assert_eq!(mode_of(&path), 0o600);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"a\":1}");
        assert!(!tmp.path().join("abc.json.tmp").exists());
    }

    /// A directory that already existed at 0755 is reported, 0700 is not.
    #[test]
    fn loose_mode_flags_group_or_other_access() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("out");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        ensure_dir_secure(&dir).unwrap();
        assert_eq!(loose_mode(&dir), Some(0o755));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(loose_mode(&dir), None);
        assert_eq!(loose_mode(tmp.path().join("missing")), None);
    }
}
