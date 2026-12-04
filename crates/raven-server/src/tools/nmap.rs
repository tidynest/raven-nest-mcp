//! Nmap port scanner handler with XML output parsing.
//!
//! Supports four scan types: `quick` (default, `-T4 -F`), `service` (`-sV`),
//! `os` (`-O`, requires root), and `vuln` (`-sV --script=vuln`). All output
//! is requested in XML format (`-oX -`) and parsed into a structured text
//! summary via [`parse_nmap_xml`].
//!
//! Falls back to raw text output if XML parsing fails (e.g. when nmap emits
//! warnings before the XML document).
//!
//! The `os` scan type needs raw sockets, so it is refused before launch unless
//! [`require_raw_sockets`](super::require_raw_sockets) finds a way to get them.
//! When they come from a file capability, the scan also gets `--privileged`.

use raven_core::{config::RavenConfig, executor, safety};
use rmcp::{
    Peer, RoleServer,
    model::{CallToolResult, ContentBlock},
    schemars,
};

/// MCP request schema for `run_nmap`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NmapRequest {
    #[schemars(description = "Target IP, hostname, or CIDR range")]
    pub target: String,
    #[schemars(description = "Port spec (e.g. '80,443' or '1-1000')")]
    pub ports: Option<String>,
    #[schemars(description = "Scan type: 'quick', 'service', 'os', 'vuln'")]
    pub scan_type: Option<String>,
}

/// `scan_type` presets and the nmap flags each one adds.
const SCAN_TYPES: &[(&str, &[&str])] = &[
    ("quick", &["-T4"]),
    ("service", &["-sV"]),
    ("os", &["-O"]),
    ("vuln", &["-sV", "--script=vuln"]),
];

/// Execute an nmap scan, parse XML output, and return structured results.
///
/// When `targets` is provided, a successful XML parse is also merged into the
/// target store (host/port/service discovery tracking) - best-effort, never
/// fails the tool response.
pub async fn run(
    config: &RavenConfig,
    req: NmapRequest,
    peer: Option<Peer<RoleServer>>,
    progress_token: Option<rmcp::model::ProgressToken>,
    result_limit: usize,
    targets: Option<&std::sync::RwLock<raven_report::targets::TargetStore>>,
) -> Result<(CallToolResult, Vec<crate::tools::extract::ExtractedFinding>), rmcp::ErrorData> {
    safety::validate_target(&req.target).map_err(crate::error::to_mcp)?;
    let scan_type = req.scan_type.as_deref().unwrap_or("quick");
    let preset = super::preset("scan_type", req.scan_type.as_deref(), "quick", SCAN_TYPES)?;

    let _ticker = crate::progress::ProgressTicker::start(
        peer,
        progress_token,
        "nmap".into(),
        req.target.clone(),
    );

    let mut args: Vec<String> = preset.iter().map(|a| a.to_string()).collect();
    // OS detection needs raw sockets.
    if scan_type == "os" {
        super::require_raw_sockets(config, "nmap", "scan_type 'os'")?;
        // nmap looks at its user ID, not its capabilities, and refuses `-O`
        // for anyone but root unless it is told the privilege is there.
        if config.safety.uses_file_capability("nmap") {
            args.push("--privileged".into());
        }
    }
    // The quick scan sticks to the top 100 ports unless the caller named ports.
    if scan_type == "quick" && req.ports.is_none() {
        args.push("-F".into());
    }

    // Request XML output to stdout for structured parsing
    args.extend_from_slice(&["-oX".into(), "-".into()]);

    if let Some(ports) = req.ports {
        super::validate_port_spec(&ports)?;
        args.push("-p".into());
        args.push(ports.clone());
    }

    args.push(req.target.clone());

    let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let result = executor::run(config, "nmap", Some(req.target.as_str()), &arg_refs, None)
        .await
        .map_err(crate::error::to_mcp)?;

    // A failed run must not reach the parsers: its XML still holds a summary
    // ("1 up") that reads like a scan that found nothing.
    if let Some(reason) = nmap_failure(&result) {
        return Ok((
            CallToolResult::error(vec![ContentBlock::text(reason)]),
            Vec::new(),
        ));
    }

    // Try structured XML parsing; fall back to raw output on failure
    let mut findings = Vec::new();
    let structured = parse_nmap_xml(&result.stdout, result_limit);
    let output = match structured {
        Some(summary) => {
            findings = crate::tools::extract::extract_nmap(&result.stdout);
            let mut out = summary;
            if let Some(ref warning) = result.warning {
                out.push_str(&format!("\n\n⚠ {warning}"));
            }
            out
        }
        None => crate::error::format_result("nmap", &result),
    };

    // Machine-readable form for MCP clients (and the target store / scan diff):
    // same XML walk as the text parser, exposed as `structured_content`.
    let mut call_result = CallToolResult::success(vec![ContentBlock::text(output)]);
    if let Some(scan) = parse_nmap_xml_structured(&result.stdout) {
        if let Some(targets) = targets {
            super::targets::record_from_scan(targets, &scan);
        }
        if let Ok(value) = serde_json::to_value(&scan) {
            call_result.structured_content = Some(value);
        }
    }

    Ok((call_result, findings))
}

/// Why an nmap run did not scan, or `None` if it did.
///
/// nmap reports its own fatal errors, such as a raw socket it may not open, in
/// `<finished exit="error" errormsg="...">` with plenty of XML around it, so
/// the generic empty-output check misses them. A non-zero exit fails too.
fn nmap_failure(result: &executor::CommandResult) -> Option<String> {
    let xml_error = parse_doc(&result.stdout).and_then(|doc| {
        doc.descendants()
            .find(|n| n.has_tag_name("finished") && n.attribute("exit") == Some("error"))
            .map(|f| {
                f.attribute("errormsg")
                    .unwrap_or("no reason given")
                    .to_string()
            })
    });
    let mut msg = match (xml_error, result.success) {
        (Some(reason), _) => format!("nmap could not run the scan: {reason}"),
        (None, false) => format!("nmap failed (exit {:?})", result.exit_code),
        (None, true) => return None,
    };
    if let Some(excerpt) = result.stderr_excerpt() {
        msg.push_str(&format!("\nstderr: {excerpt}"));
    }
    Some(msg)
}

/// Compress multi-line script output to a single line with "+N more" suffix.
///
/// Keeps the first line (trimmed) and appends how many additional lines were
/// omitted. If the first line exceeds `max_len`, it is truncated with "…".
fn summarize_script_output(output: &str, max_len: usize) -> String {
    let lines: Vec<&str> = output
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return String::new();
    }
    let first = if lines[0].len() > max_len {
        format!("{}…", super::char_prefix(lines[0], max_len))
    } else {
        lines[0].to_string()
    };
    if lines.len() > 1 {
        format!("{first} (+{} more lines)", lines.len() - 1)
    } else {
        first
    }
}

/// Extract `(CVE id, CVSS score)` pairs from a `vulners` NSE `<script>` node.
///
/// Walks the nested `<table key="cpe:…"><table><elem key="id">/<elem key="cvss">`
/// structure. Shared by the display path ([`format_nse_script`]) and
/// auto-extraction ([`collect_vulners`]).
fn vulners_pairs(script: &roxmltree::Node) -> Vec<(String, f32)> {
    let mut cves = Vec::new();
    for outer_table in script.children().filter(|n| n.tag_name().name() == "table") {
        for entry in outer_table
            .children()
            .filter(|n| n.tag_name().name() == "table")
        {
            let cve_id = entry
                .children()
                .find(|e| e.tag_name().name() == "elem" && e.attribute("key") == Some("id"))
                .and_then(|e| e.text());
            let cvss = entry
                .children()
                .find(|e| e.tag_name().name() == "elem" && e.attribute("key") == Some("cvss"))
                .and_then(|e| e.text())
                .and_then(|s| s.parse::<f32>().ok());
            if let (Some(id), Some(score)) = (cve_id, cvss) {
                cves.push((id.to_string(), score));
            }
        }
    }
    cves
}

/// Strip anything before the XML declaration / root element (nmap warnings,
/// banners) so the document parses leniently.
fn strip_xml_prefix(xml: &str) -> &str {
    xml.find("<?xml")
        .or_else(|| xml.find("<nmaprun"))
        .map(|i| &xml[i..])
        .unwrap_or(xml)
}

/// Parse nmap XML into a document, tolerating a non-XML prefix and the DOCTYPE
/// nmap emits. `None` when the input isn't parseable nmap XML.
fn parse_doc(xml: &str) -> Option<roxmltree::Document<'_>> {
    let opts = roxmltree::ParsingOptions {
        allow_dtd: true,
        ..Default::default()
    };
    roxmltree::Document::parse_with_options(strip_xml_prefix(xml), opts).ok()
}

/// Collect `(CVE, CVSS)` pairs from every `vulners` script in nmap XML output.
///
/// Strips any non-XML prefix and parses leniently (same as [`parse_nmap_xml`]);
/// returns an empty vec if the XML doesn't parse. Used by auto-extraction.
pub fn collect_vulners(xml: &str) -> Vec<(String, f32)> {
    let Some(doc) = parse_doc(xml) else {
        return Vec::new();
    };
    doc.root_element()
        .descendants()
        .filter(|n| n.tag_name().name() == "script" && n.attribute("id") == Some("vulners"))
        .flat_map(|s| vulners_pairs(&s))
        .collect()
}

/// Structured nmap scan result, exposed as `structured_content` on the
/// `run_nmap` response and reused by the target store and `diff_scans`.
#[derive(Debug, serde::Serialize)]
pub struct NmapScan {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub args: Option<String>,
    pub hosts: Vec<NmapHost>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stats: Option<NmapStats>,
}

/// One scanned host: address, liveness, hostnames, OS guesses, and ports.
#[derive(Debug, serde::Serialize)]
pub struct NmapHost {
    pub ip: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hostnames: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub os: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<NmapPort>,
}

/// One port entry. All states are kept (consumers filter on `state`).
#[derive(Debug, serde::Serialize)]
pub struct NmapPort {
    pub proto: String,
    pub port: u16,
    pub state: String,
    pub service: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cves: Vec<NmapCve>,
}

/// A `vulners` NSE result: CVE id with its CVSS score.
#[derive(Debug, serde::Serialize)]
pub struct NmapCve {
    pub id: String,
    pub cvss: f32,
}

/// Run statistics from `<runstats>`.
#[derive(Debug, serde::Serialize)]
pub struct NmapStats {
    pub elapsed_secs: Option<f64>,
    pub hosts_up: Option<u32>,
    pub hosts_down: Option<u32>,
}

/// Parse nmap XML output into a machine-readable [`NmapScan`].
///
/// Mirrors [`parse_nmap_xml`] but keeps the data structured instead of
/// formatting it as text: hosts with ports/services/versions, `vulners` CVEs,
/// hostnames, top OS guesses, and run statistics. Returns `None` when the
/// input isn't valid nmap XML (the caller falls back to raw output).
pub fn parse_nmap_xml_structured(xml: &str) -> Option<NmapScan> {
    let doc = parse_doc(xml)?;
    let root = doc.root_element();
    if root.tag_name().name() != "nmaprun" {
        return None;
    }

    let mut hosts = Vec::new();
    for host in root.children().filter(|n| n.tag_name().name() == "host") {
        let ip = host
            .children()
            .find(|n| n.tag_name().name() == "address")
            .and_then(|a| a.attribute("addr"))
            .unwrap_or("unknown")
            .to_string();
        let status = host
            .children()
            .find(|n| n.tag_name().name() == "status")
            .and_then(|s| s.attribute("state"))
            .unwrap_or("unknown")
            .to_string();

        let hostnames: Vec<String> = host
            .children()
            .find(|n| n.tag_name().name() == "hostnames")
            .into_iter()
            .flat_map(|hn| hn.children().filter(|n| n.tag_name().name() == "hostname"))
            .filter_map(|h| h.attribute("name").map(str::to_string))
            .collect();

        let os: Vec<String> = host
            .children()
            .find(|n| n.tag_name().name() == "os")
            .into_iter()
            .flat_map(|os| os.children().filter(|n| n.tag_name().name() == "osmatch"))
            .take(3)
            .map(|m| {
                format!(
                    "{} ({}%)",
                    m.attribute("name").unwrap_or("?"),
                    m.attribute("accuracy").unwrap_or("?")
                )
            })
            .collect();

        let mut ports = Vec::new();
        if let Some(ports_node) = host.children().find(|n| n.tag_name().name() == "ports") {
            for port in ports_node
                .children()
                .filter(|n| n.tag_name().name() == "port")
            {
                let state = port
                    .children()
                    .find(|n| n.tag_name().name() == "state")
                    .and_then(|s| s.attribute("state"))
                    .unwrap_or("?")
                    .to_string();
                let (service, version) = port
                    .children()
                    .find(|n| n.tag_name().name() == "service")
                    .map(|svc| {
                        let name = svc.attribute("name").unwrap_or("").to_string();
                        let product = svc.attribute("product").unwrap_or("");
                        let ver = svc.attribute("version").unwrap_or("");
                        let version = [product, ver]
                            .iter()
                            .filter(|s| !s.is_empty())
                            .copied()
                            .collect::<Vec<_>>()
                            .join(" ");
                        (name, version)
                    })
                    .unwrap_or_default();
                let cves = port
                    .children()
                    .filter(|n| {
                        n.tag_name().name() == "script" && n.attribute("id") == Some("vulners")
                    })
                    .flat_map(|s| vulners_pairs(&s))
                    .map(|(id, cvss)| NmapCve { id, cvss })
                    .collect();
                ports.push(NmapPort {
                    proto: port.attribute("protocol").unwrap_or("?").to_string(),
                    port: port
                        .attribute("portid")
                        .and_then(|p| p.parse().ok())
                        .unwrap_or(0),
                    state,
                    service,
                    version,
                    cves,
                });
            }
        }

        hosts.push(NmapHost {
            ip,
            status,
            hostnames,
            os,
            ports,
        });
    }

    let stats = root
        .children()
        .find(|n| n.tag_name().name() == "runstats")
        .map(|rs| {
            let elapsed_secs = rs
                .children()
                .find(|n| n.tag_name().name() == "finished")
                .and_then(|f| f.attribute("elapsed"))
                .and_then(|e| e.parse().ok());
            let (hosts_up, hosts_down) = rs
                .children()
                .find(|n| n.tag_name().name() == "hosts")
                .map(|h| {
                    (
                        h.attribute("up").and_then(|v| v.parse().ok()),
                        h.attribute("down").and_then(|v| v.parse().ok()),
                    )
                })
                .unwrap_or((None, None));
            NmapStats {
                elapsed_secs,
                hosts_up,
                hosts_down,
            }
        });

    if hosts.is_empty() && stats.is_none() {
        return None;
    }
    Some(NmapScan {
        args: root.attribute("args").map(str::to_string),
        hosts,
        stats,
    })
}

/// Format an NSE `<script>` element into a compact one- or few-line summary.
///
/// Special handling for `vulners`: parses the nested `<table>/<elem>` structure
/// to extract CVE IDs and CVSS scores, showing only the top 5 by severity.
/// All other scripts use the `output` attribute, compressed via
/// [`summarize_script_output`].
fn format_nse_script(script: &roxmltree::Node) -> Option<String> {
    let id = script.attribute("id")?;

    if id == "vulners" {
        let mut cves = vulners_pairs(script);
        if cves.is_empty() {
            // Fall back to output attribute if structured parsing found nothing
            let out = script.attribute("output").unwrap_or("");
            return Some(format!("  {id}: {}", summarize_script_output(out, 150)));
        }
        // Sort by CVSS descending, show top 5
        cves.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        let top: Vec<String> = cves
            .iter()
            .take(5)
            .map(|(id, s)| format!("{id}({s})"))
            .collect();
        let summary = top.join(", ");
        let extra = if cves.len() > 5 {
            format!(" +{} more", cves.len() - 5)
        } else {
            String::new()
        };
        Some(format!("  vulners: {summary}{extra}"))
    } else {
        let out = script.attribute("output").unwrap_or("");
        if out.is_empty() {
            return None;
        }
        Some(format!("  {id}: {}", summarize_script_output(out, 150)))
    }
}

/// Collect and format all `<script>` children of a node into compact lines.
fn collect_scripts(parent: &roxmltree::Node) -> Vec<String> {
    parent
        .children()
        .filter(|n| n.tag_name().name() == "script")
        .filter_map(|s| format_nse_script(&s))
        .collect()
}

/// Parse nmap XML output (`-oX -`) into a human-readable text summary.
///
/// Extracts: command line, host addresses, port states with service/version,
/// NSE script results (per-port and host-level), OS detection matches (top 3),
/// and run statistics (elapsed time, host counts).
///
/// For `vulners` scripts, parses the structured CVE table and shows the top 5
/// entries by CVSS score. All other scripts are compressed to single-line
/// summaries.
///
/// If the input contains non-XML content before the XML document (e.g. nmap
/// warnings), the parser strips the prefix to find `<?xml` or `<nmaprun`.
///
/// Returns `None` if the input isn't valid nmap XML.
pub fn parse_nmap_xml(xml: &str, max_hosts: usize) -> Option<String> {
    // Strip any non-XML prefix (nmap warnings, etc.)
    let doc = parse_doc(xml)?;
    let root = doc.root_element();

    if root.tag_name().name() != "nmaprun" {
        return None;
    }

    let mut output = String::new();

    if let Some(args) = root.attribute("args") {
        output.push_str(&format!("Command: {args}\n"));
    }

    let mut host_count = 0usize;
    for host in root.children().filter(|n| n.tag_name().name() == "host") {
        host_count += 1;
        if host_count > max_hosts {
            output.push_str(&format!(
                "\n(+{} more hosts - use get_scan_results for full output)\n",
                root.children()
                    .filter(|n| n.tag_name().name() == "host")
                    .count()
                    - max_hosts
            ));
            break;
        }
        // Host address
        if let Some(addr) = host.children().find(|n| n.tag_name().name() == "address") {
            let ip = addr.attribute("addr").unwrap_or("unknown");
            let addr_type = addr.attribute("addrtype").unwrap_or("");
            output.push_str(&format!("\n── Host: {ip} ({addr_type}) ──\n"));
        }

        // Host status
        if let Some(status) = host.children().find(|n| n.tag_name().name() == "status") {
            let state = status.attribute("state").unwrap_or("unknown");
            output.push_str(&format!("Status: {state}\n"));
        }

        // Port table + per-port scripts
        let mut port_scripts: Vec<(String, Vec<String>)> = Vec::new();
        if let Some(ports) = host.children().find(|n| n.tag_name().name() == "ports") {
            output.push_str("\nPORT       STATE    SERVICE    VERSION\n");
            for port in ports.children().filter(|n| n.tag_name().name() == "port") {
                let proto = port.attribute("protocol").unwrap_or("?");
                let portid = port.attribute("portid").unwrap_or("?");

                let state = port
                    .children()
                    .find(|n| n.tag_name().name() == "state")
                    .and_then(|n| n.attribute("state"))
                    .unwrap_or("?");

                let (service_name, version) = port
                    .children()
                    .find(|n| n.tag_name().name() == "service")
                    .map(|svc| {
                        let name = svc.attribute("name").unwrap_or("?");
                        let product = svc.attribute("product").unwrap_or("");
                        let ver = svc.attribute("version").unwrap_or("");
                        let version_str = [product, ver]
                            .iter()
                            .filter(|s| !s.is_empty())
                            .copied()
                            .collect::<Vec<_>>()
                            .join(" ");
                        (name, version_str)
                    })
                    .unwrap_or(("?", String::new()));

                output.push_str(&format!(
                    "{portid}/{proto:<4}  {state:<8} {service_name:<10} {version}\n"
                ));

                // Collect per-port scripts
                let scripts = collect_scripts(&port);
                if !scripts.is_empty() {
                    port_scripts.push((format!("{portid}/{proto}"), scripts));
                }
            }
        }

        // Print per-port script results
        if !port_scripts.is_empty() {
            output.push_str("\nScripts:\n");
            for (port_label, scripts) in &port_scripts {
                output.push_str(&format!(" {port_label}:\n"));
                for line in scripts {
                    output.push_str(&format!("{line}\n"));
                }
            }
        }

        // Host-level scripts (<hostscript>)
        if let Some(hostscript) = host
            .children()
            .find(|n| n.tag_name().name() == "hostscript")
        {
            let scripts = collect_scripts(&hostscript);
            if !scripts.is_empty() {
                output.push_str("\nHost scripts:\n");
                for line in &scripts {
                    output.push_str(&format!("{line}\n"));
                }
            }
        }

        // OS detection results (top 3 matches)
        for osmatch in host
            .children()
            .find(|n| n.tag_name().name() == "os")
            .into_iter()
            .flat_map(|os| os.children().filter(|n| n.tag_name().name() == "osmatch"))
            .take(3)
        {
            let name = osmatch.attribute("name").unwrap_or("?");
            let accuracy = osmatch.attribute("accuracy").unwrap_or("?");
            output.push_str(&format!("OS: {name} (accuracy: {accuracy}%)\n"));
        }
    }

    // Run statistics
    if let Some(runstats) = root.children().find(|n| n.tag_name().name() == "runstats") {
        if let Some(finished) = runstats
            .children()
            .find(|n| n.tag_name().name() == "finished")
        {
            let elapsed = finished.attribute("elapsed").unwrap_or("?");
            output.push_str(&format!("\nScan completed in {elapsed}s\n"));
        }
        if let Some(hosts) = runstats.children().find(|n| n.tag_name().name() == "hosts") {
            let up = hosts.attribute("up").unwrap_or("0");
            let down = hosts.attribute("down").unwrap_or("0");
            output.push_str(&format!("Hosts: {up} up, {down} down\n"));
        }
    }

    if output.is_empty() {
        None
    } else {
        Some(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::cmd_result;

    /// The arguments an `os` scan passes, read back from coreutils `echo`
    /// standing in for nmap.
    async fn os_scan_args(dir: &std::path::Path, raw_socket_tools: &[&str]) -> String {
        let mut config = RavenConfig::default();
        config.execution.output_dir = dir.to_string_lossy().into_owned();
        config
            .safety
            .tool_paths
            .insert("nmap".into(), "echo".into());
        config.safety.sudo_tools.clear();
        config.safety.raw_socket_tools = raw_socket_tools.iter().map(|t| t.to_string()).collect();
        let req = NmapRequest {
            target: "127.0.0.1".into(),
            ports: None,
            scan_type: Some("os".into()),
        };
        match run(&config, req, None, None, 10, None).await {
            Ok((result, _)) => result.content[0].as_text().unwrap().text.clone(),
            Err(e) => e.message.into_owned(),
        }
    }

    #[tokio::test]
    async fn an_os_scan_on_a_file_capability_tells_nmap_it_is_privileged() {
        let dir = tempfile::tempdir().unwrap();
        let args = os_scan_args(dir.path(), &["nmap"]).await;
        assert!(args.contains("-O --privileged"), "{args}");
    }

    /// Root needs no flag. Anyone else is refused before launch, so the flag
    /// never reaches an nmap that has no capability to back it.
    #[tokio::test]
    async fn an_os_scan_without_a_capability_gets_no_privileged_flag() {
        let dir = tempfile::tempdir().unwrap();
        let args = os_scan_args(dir.path(), &[]).await;
        assert!(!args.contains("--privileged"), "{args}");
    }

    #[test]
    fn xml_exit_error_is_a_failure_that_quotes_nmap() {
        let xml = r#"<?xml version="1.0"?><nmaprun><runstats><finished elapsed="0.01" exit="error" errormsg="Couldn't open a raw socket. Error: Operation not permitted (1)"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>"#;
        let reason = nmap_failure(&cmd_result(0, xml, "")).expect("failure");
        assert!(reason.contains("raw socket"), "{reason}");
    }

    #[test]
    fn nonzero_exit_is_a_failure_with_stderr() {
        let reason = nmap_failure(&cmd_result(1, "", "Failed to resolve \"nohost\".")).unwrap();
        assert!(
            reason.contains("exit Some(1)") && reason.contains("nohost"),
            "{reason}"
        );
    }

    #[test]
    fn successful_xml_is_not_a_failure() {
        let xml = r#"<?xml version="1.0"?><nmaprun><runstats><finished elapsed="0.02" exit="success"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>"#;
        assert!(nmap_failure(&cmd_result(0, xml, "")).is_none());
    }

    #[test]
    fn parse_valid_xml_extracts_host_and_ports() {
        let xml = r#"<?xml version="1.0"?>
<nmaprun args="nmap -sV 10.0.0.1">
  <host>
    <address addr="10.0.0.1" addrtype="ipv4"/>
    <status state="up"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.9"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="nginx"/>
      </port>
    </ports>
  </host>
  <runstats>
    <finished elapsed="1.23"/>
    <hosts up="1" down="0"/>
  </runstats>
</nmaprun>"#;
        let result = parse_nmap_xml(xml, 10).unwrap();
        assert!(result.contains("10.0.0.1"));
        assert!(result.contains("22"));
        assert!(result.contains("ssh"));
        assert!(result.contains("OpenSSH 8.9"));
        assert!(result.contains("80"));
        assert!(result.contains("nginx"));
        assert!(result.contains("1.23s"));
        assert!(result.contains("1 up"));
    }

    #[test]
    fn parse_xml_with_os_detection() {
        let xml = r#"<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="10.0.0.1" addrtype="ipv4"/>
    <os>
      <osmatch name="Linux 5.4" accuracy="95"/>
      <osmatch name="Linux 5.10" accuracy="90"/>
    </os>
  </host>
</nmaprun>"#;
        let result = parse_nmap_xml(xml, 10).unwrap();
        assert!(result.contains("Linux 5.4"));
        assert!(result.contains("95%"));
    }

    #[test]
    fn parse_malformed_xml_returns_none() {
        assert!(parse_nmap_xml("this is not xml at all", 10).is_none());
        assert!(parse_nmap_xml("<unclosed>", 10).is_none());
    }

    #[test]
    fn parse_wrong_root_tag_returns_none() {
        let xml = r#"<?xml version="1.0"?><other/>"#;
        assert!(parse_nmap_xml(xml, 10).is_none());
    }

    #[test]
    fn parse_empty_nmaprun_returns_none() {
        let xml = r#"<?xml version="1.0"?><nmaprun/>"#;
        // No hosts, no runstats - output is empty
        assert!(parse_nmap_xml(xml, 10).is_none());
    }

    #[test]
    fn parse_real_localhost_xml_with_doctype() {
        // Real nmap output from `nmap -T4 -F -oX - 127.0.0.1`
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/bin/../share/nmap/nmap.xsl" type="text/xsl"?>
<!-- Nmap 7.98 scan initiated as: nmap -T4 -F -oX - 127.0.0.1 -->
<nmaprun scanner="nmap" args="nmap -T4 -F -oX - 127.0.0.1" start="1773049936" version="7.98">
<scaninfo type="connect" protocol="tcp" numservices="100" services="7,9,13,21-23"/>
<verbose level="0"/>
<debugging level="0"/>
<hosthint><status state="up" reason="unknown-response" reason_ttl="0"/>
<address addr="127.0.0.1" addrtype="ipv4"/>
<hostnames/>
</hosthint>
<host starttime="1773049936" endtime="1773049936"><status state="up" reason="syn-ack" reason_ttl="0"/>
<address addr="127.0.0.1" addrtype="ipv4"/>
<hostnames><hostname name="localhost" type="PTR"/></hostnames>
<ports><extraports state="closed" count="97">
<extrareasons reason="conn-refused" count="97" proto="tcp" ports="7,9,13"/>
</extraports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack" reason_ttl="0"/><service name="ssh" method="table" conf="3"/></port>
<port protocol="tcp" portid="80"><state state="open" reason="syn-ack" reason_ttl="0"/><service name="http" method="table" conf="3"/></port>
<port protocol="tcp" portid="631"><state state="open" reason="syn-ack" reason_ttl="0"/><service name="ipp" method="table" conf="3"/></port>
</ports>
<times srtt="94" rttvar="97" to="100000"/>
</host>
<runstats><finished time="1773049936" elapsed="0.02" exit="success"/><hosts up="1" down="0" total="1"/></runstats>
</nmaprun>"#;
        let result = parse_nmap_xml(xml, 10);
        println!("Result: {result:?}");
        assert!(result.is_some(), "Parser returned None on real nmap XML!");
        let text = result.unwrap();
        println!("--- Parsed output ---\n{text}");
        assert!(text.contains("127.0.0.1"));
        assert!(text.contains("22"));
        assert!(text.contains("ssh"));
    }

    #[test]
    fn parse_vuln_scan_with_scripts() {
        // Realistic vuln scan XML with vulners, slowloris, http-enum, cookie-flags
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sV --script=vuln -p 80 10.0.0.1" start="1773050000" version="7.98">
<host starttime="1773050000" endtime="1773050120">
  <address addr="10.0.0.1" addrtype="ipv4"/>
  <status state="up"/>
  <ports>
    <port protocol="tcp" portid="80">
      <state state="open"/>
      <service name="http" product="Apache" version="2.4.25"/>
      <script id="vulners" output="cpe:/a:apache:http_server:2.4.25:&#xa;  CVE-2017-9798  7.5&#xa;  CVE-2021-44790  9.8&#xa;  CVE-2019-0211  7.8">
        <table key="cpe:/a:apache:http_server:2.4.25">
          <table>
            <elem key="id">CVE-2021-44790</elem>
            <elem key="cvss">9.8</elem>
            <elem key="type">cve</elem>
          </table>
          <table>
            <elem key="id">CVE-2019-0211</elem>
            <elem key="cvss">7.8</elem>
            <elem key="type">cve</elem>
          </table>
          <table>
            <elem key="id">CVE-2017-9798</elem>
            <elem key="cvss">7.5</elem>
            <elem key="type">cve</elem>
          </table>
          <table>
            <elem key="id">CVE-2021-26691</elem>
            <elem key="cvss">7.5</elem>
            <elem key="type">cve</elem>
          </table>
          <table>
            <elem key="id">CVE-2020-11984</elem>
            <elem key="cvss">7.5</elem>
            <elem key="type">cve</elem>
          </table>
          <table>
            <elem key="id">CVE-2018-1312</elem>
            <elem key="cvss">6.8</elem>
            <elem key="type">cve</elem>
          </table>
          <table>
            <elem key="id">CVE-2017-15715</elem>
            <elem key="cvss">6.8</elem>
            <elem key="type">cve</elem>
          </table>
        </table>
      </script>
      <script id="http-slowloris-check" output="VULNERABLE:&#xa;  Slowloris DoS attack&#xa;    State: LIKELY VULNERABLE"/>
      <script id="http-enum" output="/icons/: Potentially interesting directory&#xa;/manual/: Web server manual"/>
      <script id="http-cookie-flags" output="/login.php: Set-Cookie: PHPSESSID - httponly flag not set"/>
    </port>
  </ports>
  <hostscript>
    <script id="clock-skew" output="mean: 0s, deviation: 0s, median: 0s"/>
  </hostscript>
</host>
<runstats>
  <finished elapsed="120.45"/>
  <hosts up="1" down="0"/>
</runstats>
</nmaprun>"#;
        let result = parse_nmap_xml(xml, 10).unwrap();
        println!("--- Vuln scan parsed output ---\n{result}");

        // Port table still works
        assert!(result.contains("80"));
        assert!(result.contains("Apache 2.4.25"));

        // Vulners: top 5 CVEs sorted by CVSS, with "+2 more"
        assert!(result.contains("vulners:"));
        assert!(result.contains("CVE-2021-44790(9.8)"));
        assert!(result.contains("CVE-2019-0211(7.8)"));
        assert!(result.contains("+2 more"));
        // 6th and 7th CVEs should NOT appear in summary
        assert!(!result.contains("CVE-2018-1312"));
        assert!(!result.contains("CVE-2017-15715"));

        // Other scripts compressed to single lines
        assert!(result.contains("http-slowloris-check:"));
        assert!(result.contains("http-enum:"));
        assert!(result.contains("http-cookie-flags:"));

        // Host-level scripts
        assert!(result.contains("Host scripts:"));
        assert!(result.contains("clock-skew:"));

        // Output should be compact - well under 1000 chars
        assert!(
            result.len() < 1200,
            "Parsed vuln output too large: {} chars",
            result.len()
        );
    }

    #[test]
    fn parse_xml_with_warning_prefix() {
        // nmap sometimes prints warnings before XML
        let xml = "WARNING: No targets were specified\n\
                   Starting Nmap 7.98\n\
                   <?xml version=\"1.0\"?>\n\
                   <nmaprun args=\"nmap -sV 10.0.0.1\">\n\
                   <host><address addr=\"10.0.0.1\" addrtype=\"ipv4\"/></host>\n\
                   </nmaprun>";
        let result = parse_nmap_xml(xml, 10);
        assert!(result.is_some(), "Should strip non-XML prefix");
        assert!(result.unwrap().contains("10.0.0.1"));
    }

    #[test]
    fn summarize_long_output() {
        let output = "Line one is here\nLine two\nLine three\nLine four";
        let summary = summarize_script_output(output, 300);
        assert!(summary.contains("Line one"));
        assert!(summary.contains("+3 more lines"));
    }

    #[test]
    fn structured_parses_hosts_ports_os_and_stats() {
        let xml = r#"<?xml version="1.0"?>
<nmaprun args="nmap -sV 10.0.0.1">
  <host>
    <address addr="10.0.0.1" addrtype="ipv4"/>
    <status state="up"/>
    <hostnames><hostname name="web01.example.com" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.9"/>
      </port>
      <port protocol="tcp" portid="8081">
        <state state="closed"/>
      </port>
    </ports>
    <os><osmatch name="Linux 5.4" accuracy="95"/></os>
  </host>
  <runstats>
    <finished elapsed="1.23"/>
    <hosts up="1" down="0"/>
  </runstats>
</nmaprun>"#;
        let scan = parse_nmap_xml_structured(xml).unwrap();
        assert_eq!(scan.args.as_deref(), Some("nmap -sV 10.0.0.1"));
        assert_eq!(scan.hosts.len(), 1);
        let host = &scan.hosts[0];
        assert_eq!(host.ip, "10.0.0.1");
        assert_eq!(host.status, "up");
        assert_eq!(host.hostnames, vec!["web01.example.com"]);
        assert_eq!(host.os, vec!["Linux 5.4 (95%)"]);
        assert_eq!(host.ports.len(), 2);
        assert_eq!(host.ports[0].port, 22);
        assert_eq!(host.ports[0].proto, "tcp");
        assert_eq!(host.ports[0].state, "open");
        assert_eq!(host.ports[0].service, "ssh");
        assert_eq!(host.ports[0].version, "OpenSSH 8.9");
        // All port states kept - consumers filter.
        assert_eq!(host.ports[1].port, 8081);
        assert_eq!(host.ports[1].state, "closed");
        let stats = scan.stats.as_ref().unwrap();
        assert_eq!(stats.elapsed_secs, Some(1.23));
        assert_eq!(stats.hosts_up, Some(1));
        assert_eq!(stats.hosts_down, Some(0));
    }

    #[test]
    fn structured_extracts_vulners_cves_per_port() {
        let xml = r#"<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="10.0.0.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="Apache" version="2.4.25"/>
        <script id="vulners" output="...">
          <table key="cpe:/a:apache:http_server:2.4.25">
            <table>
              <elem key="id">CVE-2021-44790</elem>
              <elem key="cvss">9.8</elem>
            </table>
            <table>
              <elem key="id">CVE-2019-0211</elem>
              <elem key="cvss">7.8</elem>
            </table>
          </table>
        </script>
      </port>
    </ports>
  </host>
</nmaprun>"#;
        let scan = parse_nmap_xml_structured(xml).unwrap();
        let cves = &scan.hosts[0].ports[0].cves;
        assert_eq!(cves.len(), 2);
        assert_eq!(cves[0].id, "CVE-2021-44790");
        assert_eq!(cves[0].cvss, 9.8);
        assert_eq!(cves[1].id, "CVE-2019-0211");
    }

    #[test]
    fn structured_rejects_non_nmap_xml() {
        assert!(parse_nmap_xml_structured("not xml").is_none());
        assert!(parse_nmap_xml_structured("<?xml version=\"1.0\"?><other/>").is_none());
        // Empty nmaprun (no hosts, no stats) has nothing to report.
        assert!(parse_nmap_xml_structured("<?xml version=\"1.0\"?><nmaprun/>").is_none());
    }

    #[test]
    fn structured_serialises_to_json_with_expected_fields() {
        let xml = r#"<?xml version="1.0"?>
<nmaprun><host><address addr="10.0.0.1" addrtype="ipv4"/><status state="up"/>
<ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports>
</host></nmaprun>"#;
        let value = serde_json::to_value(parse_nmap_xml_structured(xml).unwrap()).unwrap();
        assert_eq!(value["hosts"][0]["ip"], "10.0.0.1");
        assert_eq!(value["hosts"][0]["ports"][0]["port"], 443);
        assert_eq!(value["hosts"][0]["ports"][0]["service"], "https");
        // Empty optional collections are skipped, not serialised as [].
        assert!(value["hosts"][0].get("os").is_none());
        assert!(value["hosts"][0].get("hostnames").is_none());
    }
}
