//! Masscan high-speed port scanner handler.
//!
//! Masscan can scan the entire internet in under 6 minutes. Because of this
//! power, it has strict safety controls:
//! - Requires root (raw socket access for SYN scanning).
//! - Packet rate is capped by [`SafetyConfig::masscan_max_rate`](raven_core::config::SafetyConfig::masscan_max_rate)
//!   to prevent network saturation.
//! - `--open` flag is always set (only report open ports).
//!
//! This is a fast tool (1-5s for small ranges) and doesn't use a
//! [`ProgressTicker`](crate::progress::ProgressTicker).

use raven_core::{config::RavenConfig, safety};
use rmcp::{model::CallToolResult, schemars};

/// MCP request schema for `run_masscan`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MasscanRequest {
    #[schemars(description = "Target CIDR range (e.g. '10.0.0.0/24')")]
    pub target: String,
    #[schemars(description = "Port spec (e.g. '80,443' or '0-65535')")]
    pub ports: String,
    #[schemars(description = "Packets per second (capped by config, default 100)")]
    #[serde(default, deserialize_with = "super::lenient::option_number")]
    pub rate: Option<u32>,
    #[schemars(
        description = "Network interface to send from, e.g. 'eth0' (default: the one with the default route)"
    )]
    pub interface: Option<String>,
    #[schemars(
        description = "MAC of the next hop, e.g. 'aa:bb:cc:dd:ee:ff'. Needed when masscan finds no router, such as on a network with no default route"
    )]
    pub router_mac: Option<String>,
}

/// Execute masscan with root-privilege check and rate-capped packet transmission.
pub async fn run(
    config: &RavenConfig,
    req: MasscanRequest,
    result_limit: usize,
) -> Result<CallToolResult, rmcp::ErrorData> {
    safety::validate_target(&req.target).map_err(crate::error::to_mcp)?;

    // masscan needs raw sockets for SYN scanning.
    super::require_raw_sockets(config, "masscan", "masscan")?;

    // Cap packet rate to configured maximum to prevent network saturation
    let rate = req
        .rate
        .unwrap_or(100)
        .clamp(1, config.safety.masscan_max_rate);

    super::validate_port_spec(&req.ports)?;

    let mut args = vec![
        req.target.clone(),
        "-p".to_string(),
        req.ports,
        "--rate".into(),
        rate.to_string(),
        "--open".into(), // only report open ports
    ];
    args.extend(link_args(req.interface, req.router_mac)?);

    let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    super::run_and_format(
        config,
        "masscan",
        Some(req.target.as_str()),
        &arg_refs,
        None,
        |s| parse_masscan_output(s, result_limit),
    )
    .await
}

/// `--adapter` and `--router-mac` for a scan from a chosen interface, each
/// checked first, so a value can never be read as another flag.
fn link_args(
    interface: Option<String>,
    router_mac: Option<String>,
) -> Result<Vec<String>, rmcp::ErrorData> {
    let mut args = Vec::new();
    if let Some(name) = interface {
        let ok = (1..=15).contains(&name.len())
            && !name.starts_with('-')
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
        if !ok {
            return Err(rmcp::ErrorData::invalid_params(
                "interface must be 1 to 15 letters, digits, '.', '_' or '-', not starting with '-'",
                None,
            ));
        }
        args.extend(["--adapter".into(), name]);
    }
    if let Some(mac) = router_mac {
        let pairs: Vec<&str> = mac.split([':', '-']).collect();
        let ok = pairs.len() == 6
            && pairs
                .iter()
                .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()));
        if !ok {
            return Err(rmcp::ErrorData::invalid_params(
                "router_mac must be six hex pairs split by ':' or '-', e.g. 'aa:bb:cc:dd:ee:ff'",
                None,
            ));
        }
        args.extend(["--router-mac".into(), mac]);
    }
    Ok(args)
}

/// Parse masscan output, extracting discovered open ports.
///
/// Result lines start with "Discovered open port" and contain the
/// port/protocol and target IP. Banner, timing, and status lines
/// are discarded.
pub fn parse_masscan_output(raw: &str, max_results: usize) -> Option<String> {
    let ports: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("Discovered open port"))
        .collect();

    if ports.is_empty() {
        None
    } else {
        let total = ports.len();
        let cap = max_results;
        let shown: Vec<_> = ports.into_iter().take(cap).collect();
        let extra = if total > cap {
            format!("\n+{} more port(s)", total - cap)
        } else {
            String::new()
        };
        Some(format!(
            "{total} open port(s) found:\n{}{extra}",
            shown.join("\n")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_masscan_extracts_ports() {
        let raw = r#"Starting masscan 1.3.2 (http://bit.ly/14GZzcT)
Initiating SYN Stealth Scan
Scanning 1 hosts [100 ports/host]
Discovered open port 22/tcp on 10.0.0.1
Discovered open port 80/tcp on 10.0.0.1
Discovered open port 443/tcp on 10.0.0.2"#;
        let result = parse_masscan_output(raw, 50).unwrap();
        assert!(result.contains("3 open port(s) found:"));
        assert!(result.contains("22/tcp on 10.0.0.1"));
        assert!(result.contains("80/tcp on 10.0.0.1"));
        assert!(result.contains("443/tcp on 10.0.0.2"));
        assert!(!result.contains("Starting masscan"));
        assert!(!result.contains("Initiating"));
    }

    #[test]
    fn parse_masscan_no_ports_returns_none() {
        let raw = "Starting masscan 1.3.2\nScanning 1 hosts [100 ports/host]\n";
        assert!(parse_masscan_output(raw, 50).is_none());
    }

    #[test]
    fn parse_masscan_empty_returns_none() {
        assert!(parse_masscan_output("", 50).is_none());
    }

    fn link(interface: Option<&str>, mac: Option<&str>) -> Result<Vec<String>, rmcp::ErrorData> {
        link_args(interface.map(Into::into), mac.map(Into::into))
    }

    #[test]
    fn link_args_empty_without_fields() {
        assert!(link(None, None).unwrap().is_empty());
    }

    #[test]
    fn link_args_passes_valid_interface_and_mac() {
        assert_eq!(
            link(Some("eth0"), Some("e6:11:E3:85:26:5e")).unwrap(),
            ["--adapter", "eth0", "--router-mac", "e6:11:E3:85:26:5e"]
        );
        assert_eq!(
            link(Some("br-1a2b.10"), None).unwrap(),
            ["--adapter", "br-1a2b.10"]
        );
        // The router MAC stands alone too, and takes `-` separators.
        assert_eq!(
            link(None, Some("aa-bb-cc-dd-ee-ff")).unwrap(),
            ["--router-mac", "aa-bb-cc-dd-ee-ff"]
        );
    }

    #[test]
    fn link_args_refuses_bad_interface() {
        for bad in [
            "",
            "-eth0",
            "--excludefile=/x",
            "eth0 x",
            "a/b",
            "sixteen-chars-xx",
        ] {
            assert!(link(Some(bad), None).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn link_args_refuses_bad_mac() {
        for bad in [
            "",
            "aa:bb:cc:dd:ee",
            "aa:bb:cc:dd:ee:ff:00",
            "aa:bb:cc:dd:ee:fg",
            "aaa:bb:cc:dd:ee:f",
            "--router-ip=1.2.3.4",
        ] {
            assert!(link(None, Some(bad)).is_err(), "accepted {bad:?}");
        }
    }
}
