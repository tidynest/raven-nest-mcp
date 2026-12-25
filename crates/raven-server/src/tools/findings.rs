//! Finding management handlers (save, get, list, delete, severity override,
//! status, report generation).
//!
//! These handlers bridge the MCP interface to [`FindingStore`] for persistence
//! and [`ReportFormat`](raven_report::report::ReportFormat) for report output
//! (markdown, JSON, SARIF, or HTML). The store is protected by `RwLock` - reads
//! (list, get) take a shared lock, writes (save, delete, override, status) take
//! an exclusive lock.
//!
//! Reports are saved to disk in the active engagement's directory as
//! `report-{timestamp}.{ext}` (default store → `{output_dir}`) and a compact
//! summary is returned in the MCP response.

use raven_report::finding::{Finding, FindingMeta, FindingStatus, Severity};
use raven_report::report::ReportFormat;
use raven_report::store::FindingStore;
use raven_report::templates::{self, FindingTemplate};
use rmcp::{
    model::{CallToolResult, ContentBlock},
    schemars,
};
use std::collections::BTreeMap;
use std::sync::RwLock;

/// Longest value a custom field may have, in characters.
const MAX_CUSTOM_FIELD_CHARS: usize = 1000;

/// MCP request schema for `save_finding`.
// Title, severity and description may only be left out when `template` fills
// them, which `new_finding` checks. Not a doc comment, since those reach the
// client in the schema.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SaveFindingRequest {
    #[schemars(
        description = "Template that fills the fields left out: 'directory-listing', 'missing-security-headers', 'default-credentials'"
    )]
    pub template: Option<String>,
    #[schemars(description = "Finding title (required without a template)")]
    pub title: Option<String>,
    #[schemars(
        description = "Severity: 'critical', 'high', 'medium', 'low', 'info' (required without a template)"
    )]
    pub severity: Option<String>,
    #[schemars(
        description = "Detailed description of the vulnerability (required without a template)"
    )]
    pub description: Option<String>,
    #[schemars(description = "Affected target (IP, URL, hostname)")]
    pub target: String,
    #[schemars(description = "Tool that discovered this finding")]
    pub tool: String,
    #[schemars(description = "Evidence (e.g. raw output excerpt)")]
    pub evidence: Option<String>,
    #[schemars(description = "Suggested remediation")]
    pub remediation: Option<String>,
    #[schemars(description = "CVSS score (0.0-10.0)")]
    pub cvss: Option<f32>,
    #[schemars(description = "CVE identifier (e.g. CVE-2024-1234)")]
    pub cve: Option<String>,
    #[schemars(description = "OWASP Top 10 category (e.g. 'A03:2021 Injection')")]
    pub owasp_category: Option<String>,
    #[serde(default)]
    #[schemars(
        description = "Originating scan ID (UUID), if this finding came from a launched scan"
    )]
    pub scan_id: Option<String>,
    #[schemars(
        description = "Extra fields as name: text, only names the operator declared in the config"
    )]
    pub custom_fields: Option<BTreeMap<String, String>>,
}

/// MCP request schema for `get_finding` and `delete_finding`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FindingIdRequest {
    #[schemars(description = "Finding ID")]
    pub finding_id: String,
}

/// MCP request schema for `override_severity`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OverrideSeverityRequest {
    #[schemars(description = "Finding ID")]
    pub finding_id: String,
    #[schemars(description = "New severity: 'critical', 'high', 'medium', 'low', 'info'")]
    pub severity: String,
    #[schemars(description = "Why the severity changes (shown in reports as the analyst note)")]
    pub reason: String,
}

/// MCP request schema for `set_finding_status`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetFindingStatusRequest {
    #[schemars(description = "Finding ID")]
    pub finding_id: String,
    #[schemars(description = "New status: 'open' or 'remediated'")]
    pub status: String,
    #[schemars(description = "Retest evidence (e.g. raw output excerpt)")]
    pub evidence: Option<String>,
    #[schemars(description = "Scan ID (UUID) of the retest, if it was a launched scan")]
    pub scan_id: Option<String>,
}

/// MCP request schema for `list_findings_by_scan`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListByScanRequest {
    #[schemars(description = "Scan ID (UUID) to list findings for")]
    pub scan_id: String,
}

/// MCP request schema for `generate_report`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GenerateReportRequest {
    #[schemars(description = "Report title")]
    pub title: Option<String>,
    #[schemars(description = "Report format: 'markdown' (default), 'json', 'sarif', 'html'")]
    pub format: Option<String>,
    #[schemars(
        description = "Also report whether an open finding is at or above this severity: 'critical', 'high', 'medium', 'low', 'info'"
    )]
    pub fail_on: Option<String>,
}

/// Parse a severity string (case-insensitive) into a [`Severity`] enum.
fn parse_severity(s: &str) -> Result<Severity, rmcp::ErrorData> {
    match s.to_lowercase().as_str() {
        "critical" => Ok(Severity::Critical),
        "high" => Ok(Severity::High),
        "medium" => Ok(Severity::Medium),
        "low" => Ok(Severity::Low),
        "info" => Ok(Severity::Info),
        other => Err(rmcp::ErrorData::invalid_params(
            format!("invalid severity '{other}' - must be: critical, high, medium, low, info"),
            None,
        )),
    }
}

/// Parse a status string (case-insensitive) into a [`FindingStatus`] enum.
fn parse_status(s: &str) -> Result<FindingStatus, rmcp::ErrorData> {
    match s.to_lowercase().as_str() {
        "open" => Ok(FindingStatus::Open),
        "remediated" => Ok(FindingStatus::Remediated),
        other => Err(rmcp::ErrorData::invalid_params(
            format!("invalid status '{other}' - must be: open, remediated"),
            None,
        )),
    }
}

/// Refuse a scan ID that is not a UUID, the form every launched scan has.
fn check_scan_id(scan_id: &str) -> Result<(), rmcp::ErrorData> {
    uuid::Uuid::parse_str(scan_id).map(drop).map_err(|_| {
        rmcp::ErrorData::invalid_params(
            format!("invalid scan_id '{scan_id}' - must be a UUID"),
            None,
        )
    })
}

/// The refusal for a change to a finding that is not in the store.
pub(crate) fn unknown_finding(id: &str) -> rmcp::ErrorData {
    rmcp::ErrorData::invalid_params(format!("invalid finding_id '{id}' - no such finding"), None)
}

/// Build a success result carrying both human-readable text and a machine-readable
/// `structured_content` object, so clients can read fields instead of parsing prose.
/// `wrap_result` only mutates text content, so the structured payload passes through
/// uncapped.
pub(crate) fn success_with(
    text: impl Into<String>,
    structured: serde_json::Value,
) -> CallToolResult {
    let mut result = CallToolResult::success(vec![ContentBlock::text(text.into())]);
    result.structured_content = Some(structured);
    result
}

/// Look up a finding template, or refuse the ID with the list of valid ones.
fn find_template(id: &str) -> Result<&'static FindingTemplate, rmcp::ErrorData> {
    templates::find(id).ok_or_else(|| {
        let valid: Vec<&str> = templates::TEMPLATES.iter().map(|t| t.id).collect();
        rmcp::ErrorData::invalid_params(
            format!("invalid template '{id}' - must be: {}", valid.join(", ")),
            None,
        )
    })
}

/// The refusal for a field that neither the request nor a template sets.
fn missing_field(name: &str) -> rmcp::ErrorData {
    rmcp::ErrorData::invalid_params(
        format!("missing field '{name}' - required without a template"),
        None,
    )
}

/// Refuse a custom field that is not in `allowed`, or whose value is too long.
fn check_custom_fields(
    fields: &BTreeMap<String, String>,
    allowed: &[String],
) -> Result<(), rmcp::ErrorData> {
    for (name, value) in fields {
        let problem = if !allowed.contains(name) {
            let declared = if allowed.is_empty() {
                "none".to_owned()
            } else {
                allowed.join(", ")
            };
            format!("not declared in the config, allowed here: {declared}")
        } else if value.chars().count() > MAX_CUSTOM_FIELD_CHARS {
            format!("longer than {MAX_CUSTOM_FIELD_CHARS} characters")
        } else {
            continue;
        };
        return Err(rmcp::ErrorData::invalid_params(
            format!("invalid custom_fields entry '{name}' - {problem}"),
            None,
        ));
    }
    Ok(())
}

/// Build the finding a request describes, without saving it.
///
/// A field of the request wins over the same field of its template.
/// `allowed_custom` names the custom fields the active engagement accepts.
pub fn new_finding(
    req: SaveFindingRequest,
    allowed_custom: &[String],
) -> Result<Finding, rmcp::ErrorData> {
    let template = req.template.as_deref().map(find_template).transpose()?;
    let from_template =
        |field: fn(&FindingTemplate) -> &'static str| template.map(|t| field(t).to_owned());

    let title = req
        .title
        .or_else(|| from_template(|t| t.title))
        .ok_or_else(|| missing_field("title"))?;
    let severity = match req.severity {
        Some(s) => parse_severity(&s)?,
        None => template
            .map(|t| t.severity.clone())
            .ok_or_else(|| missing_field("severity"))?,
    };
    let description = req
        .description
        .or_else(|| from_template(|t| t.description))
        .ok_or_else(|| missing_field("description"))?;

    let mut finding = Finding::new(title, severity, description, req.target, req.tool);
    finding.evidence = req.evidence;
    finding.remediation = req.remediation.or_else(|| from_template(|t| t.remediation));
    finding.cvss = req.cvss;
    finding.cve = req.cve;
    finding.owasp_category = req
        .owasp_category
        .or_else(|| from_template(|t| t.owasp_category));
    if let Some(scan_id) = req.scan_id {
        // Keeps the scan reverse-index consistent with launched scan IDs.
        // source stays Manual (the Finding::new default).
        check_scan_id(&scan_id)?;
        finding.scan_id = Some(scan_id);
    }
    finding.custom_fields = req.custom_fields.unwrap_or_default();
    check_custom_fields(&finding.custom_fields, allowed_custom)?;
    Ok(finding)
}

/// Save a new finding to the store. Returns its ID, or that of the finding it
/// duplicates.
pub fn save_finding(
    store: &RwLock<FindingStore>,
    finding: Finding,
) -> Result<CallToolResult, rmcp::ErrorData> {
    let mut store = store
        .write()
        .map_err(|_| rmcp::ErrorData::internal_error("store lock poisoned", None))?;
    let (id, inserted) = store
        .insert_dedup(finding)
        .map_err(|e| rmcp::ErrorData::internal_error(e, None))?;
    let status = store.meta(&id).map(|m| m.status).unwrap_or_default();

    let msg = match (inserted, status) {
        (true, _) => format!("Finding saved. ID: {id}"),
        (false, FindingStatus::Open) => {
            format!("Duplicate of an existing finding. ID: {id}")
        }
        (false, FindingStatus::Remediated) => format!(
            "Duplicate of a finding marked remediated. ID: {id}\n\
             It was not reopened. If the problem is back, call set_finding_status with status 'open'."
        ),
    };
    Ok(success_with(
        msg,
        serde_json::json!({ "finding_id": id, "deduplicated": !inserted, "status": status }),
    ))
}

/// Retrieve a finding by ID, returning its full JSON representation.
pub fn get_finding(
    store: &RwLock<FindingStore>,
    req: FindingIdRequest,
) -> Result<CallToolResult, rmcp::ErrorData> {
    let store = store
        .read()
        .map_err(|_| rmcp::ErrorData::internal_error("store lock poisoned", None))?;

    let (text, structured) = match store.get(&req.finding_id) {
        Some(f) => (
            serde_json::to_string_pretty(&f)
                .unwrap_or_else(|e| format!("serialisation error: {e}")),
            serde_json::json!({ "found": true, "finding": f }),
        ),
        None => (
            "finding not found".to_string(),
            serde_json::json!({ "found": false }),
        ),
    };

    Ok(success_with(text, structured))
}

/// One `ID | [Severity] Title` line per finding, with a remediated one marked.
fn listing(findings: &[&FindingMeta]) -> String {
    let lines: Vec<String> = findings
        .iter()
        .map(|f| {
            let mark = match f.status {
                FindingStatus::Open => "",
                FindingStatus::Remediated => " (remediated)",
            };
            format!("{} | [{}] {}{mark}", f.id, f.severity, f.title)
        })
        .collect();
    lines.join("\n")
}

/// List all findings as `ID | [Severity] Title`, sorted by severity.
pub fn list_findings(store: &RwLock<FindingStore>) -> Result<CallToolResult, rmcp::ErrorData> {
    let store = store
        .read()
        .map_err(|_| rmcp::ErrorData::internal_error("store lock poisoned", None))?;

    let findings = store.list();
    if findings.is_empty() {
        return Ok(success_with(
            "no findings",
            serde_json::json!({ "findings": [] }),
        ));
    }

    Ok(success_with(
        listing(&findings),
        serde_json::json!({ "findings": findings }),
    ))
}

/// List findings produced by a given scan, sorted by severity.
///
/// Mirrors [`list_findings`] but scopes the results to one scan via
/// [`FindingStore::list_by_scan`]. The `scan_id` must be a UUID.
pub fn list_findings_by_scan(
    store: &RwLock<FindingStore>,
    req: ListByScanRequest,
) -> Result<CallToolResult, rmcp::ErrorData> {
    check_scan_id(&req.scan_id)?;

    let store = store
        .read()
        .map_err(|_| rmcp::ErrorData::internal_error("store lock poisoned", None))?;

    let findings = store.list_by_scan(&req.scan_id);
    if findings.is_empty() {
        return Ok(success_with(
            "no findings for scan",
            serde_json::json!({ "scan_id": req.scan_id, "findings": [] }),
        ));
    }

    Ok(success_with(
        listing(&findings),
        serde_json::json!({ "scan_id": req.scan_id, "findings": findings }),
    ))
}

/// Delete a finding by ID from the store and disk, with its evidence files.
pub fn delete_finding(
    store: &RwLock<FindingStore>,
    req: FindingIdRequest,
) -> Result<CallToolResult, rmcp::ErrorData> {
    let mut store = store
        .write()
        .map_err(|_| rmcp::ErrorData::internal_error("store lock poisoned", None))?;
    let deleted = store.delete(&req.finding_id);
    if !deleted && store.meta(&req.finding_id).is_some() {
        return Err(rmcp::ErrorData::internal_error(
            "finding not deleted - its evidence files could not be removed, see the server log",
            None,
        ));
    }

    let text = if deleted {
        "finding deleted"
    } else {
        "finding not found"
    };
    Ok(success_with(
        text,
        serde_json::json!({ "deleted": deleted, "finding_id": req.finding_id }),
    ))
}

/// Override a finding's severity. The original stays on record with the reason.
pub fn override_severity(
    store: &RwLock<FindingStore>,
    req: OverrideSeverityRequest,
) -> Result<CallToolResult, rmcp::ErrorData> {
    let severity = parse_severity(&req.severity)?;
    if req.reason.trim().is_empty() {
        return Err(rmcp::ErrorData::invalid_params(
            "invalid reason - must not be blank",
            None,
        ));
    }

    let finding = store
        .write()
        .map_err(|_| rmcp::ErrorData::internal_error("store lock poisoned", None))?
        .override_severity(&req.finding_id, severity, req.reason)
        .map_err(|e| rmcp::ErrorData::internal_error(e, None))?
        .ok_or_else(|| unknown_finding(&req.finding_id))?;

    let original = finding
        .severity_override
        .as_ref()
        .map_or(&finding.severity, |note| &note.original);
    Ok(success_with(
        format!(
            "Severity set to {} (original: {original}). ID: {}",
            finding.severity, finding.id
        ),
        serde_json::json!({
            "finding_id": finding.id,
            "target": finding.target,
            "severity": finding.severity,
            "original_severity": original,
        }),
    ))
}

/// Record that a finding was fixed or is open again, with the retest's evidence.
///
/// Only the result is recorded. The caller runs the retest itself, through the
/// scanner tools.
pub fn set_finding_status(
    store: &RwLock<FindingStore>,
    req: SetFindingStatusRequest,
) -> Result<CallToolResult, rmcp::ErrorData> {
    let status = parse_status(&req.status)?;
    if let Some(scan_id) = &req.scan_id {
        check_scan_id(scan_id)?;
    }

    let (finding, changed) = store
        .write()
        .map_err(|_| rmcp::ErrorData::internal_error("store lock poisoned", None))?
        .set_status(&req.finding_id, status, req.evidence, req.scan_id)
        .map_err(|e| rmcp::ErrorData::internal_error(e, None))?
        .ok_or_else(|| unknown_finding(&req.finding_id))?;

    let msg = if changed {
        format!("Status set to {status}. ID: {}", finding.id)
    } else {
        format!(
            "Status was already {status}, nothing recorded. ID: {}",
            finding.id
        )
    };
    Ok(success_with(
        msg,
        serde_json::json!({
            "finding_id": finding.id,
            "target": finding.target,
            "status": status,
            "changed": changed,
        }),
    ))
}

/// Count the open findings at or above `fail_on`, as the keys for
/// `structured_content` and a line for the summary text.
fn check_threshold(
    findings: &[&FindingMeta],
    fail_on: &Severity,
) -> (serde_json::Map<String, serde_json::Value>, String) {
    // `Severity` orders Critical first, so `<=` means equal or worse.
    let matching = findings
        .iter()
        .filter(|f| f.status == FindingStatus::Open && f.severity <= *fail_on)
        .count();
    let exceeded = matching > 0;
    let name = fail_on.to_string().to_lowercase();
    let verdict = if exceeded { "Reached" } else { "Not reached" };
    let line = format!("\nThreshold {name}: {verdict}, {matching} open finding(s) at or above it");
    let keys = serde_json::Map::from_iter([
        ("fail_on".to_owned(), name.into()),
        ("threshold_exceeded".to_owned(), exceeded.into()),
        ("matching".to_owned(), matching.into()),
    ]);
    (keys, line)
}

/// Generate a report from all stored findings and save it to disk.
///
/// The output format is chosen via `req.format` (`markdown` default, plus
/// `json`, `sarif`, `html`) and the file is persisted to the active engagement's
/// directory as `report-{timestamp}.{ext}`. On disk-write failure the markdown
/// body is still returned (legacy behavior); the other formats return an
/// internal error rather than dumping a large body into the response.
///
/// With `req.fail_on` the result also says whether an open finding reaches that
/// severity. Reaching it is not an error, since the report was written.
pub fn generate_report(
    store: &RwLock<FindingStore>,
    req: GenerateReportRequest,
) -> Result<CallToolResult, rmcp::ErrorData> {
    let format = match req.format.as_deref() {
        None => ReportFormat::default(),
        Some(s) => ReportFormat::parse(s).ok_or_else(|| {
            rmcp::ErrorData::invalid_params(
                format!("invalid format '{s}' - must be: markdown, json, sarif, html"),
                None,
            )
        })?,
    };
    let fail_on = req
        .fail_on
        .as_deref()
        .map(parse_severity)
        .transpose()
        .map_err(|e| {
            rmcp::ErrorData::invalid_params(format!("invalid fail_on - {}", e.message), None)
        })?;

    let store = store
        .read()
        .map_err(|_| rmcp::ErrorData::internal_error("store lock poisoned", None))?;

    // Counted from the index, so a finding whose file can no longer be read
    // still reaches the threshold.
    let threshold = fail_on.map(|s| check_threshold(&store.list(), &s));
    let all = store.load_all();
    let refs: Vec<&Finding> = all.iter().collect();
    let title = req.title.as_deref().unwrap_or("Penetration Test Report");
    let report = format.render(&refs, title);

    // Persist to disk alongside findings
    let date = raven_core::time::local_file_stamp();
    let filename = format!("report-{date}.{}", format.extension());
    // Write into the active engagement's directory (default store -> output_dir).
    let path = store.base_dir().join(&filename);

    if let Err(e) = raven_core::safety::write_file_secure(&path, &report) {
        tracing::warn!("failed to write report: {e}");
        // Markdown keeps the legacy behavior of returning the body so the
        // operator still receives the report; other formats can be large and
        // machine-oriented, so surface an error instead.
        return match format {
            ReportFormat::Markdown => {
                let mut result = CallToolResult::success(vec![ContentBlock::text(report)]);
                result.structured_content = threshold.map(|(keys, _)| keys.into());
                Ok(result)
            }
            _ => Err(rmcp::ErrorData::internal_error(
                format!("failed to write report to {}: {e}", path.display()),
                None,
            )),
        };
    }

    // Return a compact summary instead of the full report to save context.
    // The full report is on disk for the operator to review.
    let mut severity_counts = std::collections::HashMap::<&str, usize>::new();
    for f in &refs {
        let sev = match f.severity {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
            Severity::Info => "info",
        };
        *severity_counts.entry(sev).or_default() += 1;
    }
    let breakdown: Vec<String> = ["critical", "high", "medium", "low", "info"]
        .iter()
        .filter_map(|s| severity_counts.get(s).map(|c| format!("{c} {s}")))
        .collect();

    let summary = if refs.is_empty() {
        "0 finding(s)".to_string()
    } else {
        format!("{} finding(s): {}", refs.len(), breakdown.join(", "))
    };
    let (mut structured, threshold_line) = threshold.unwrap_or_default();
    structured.extend([
        ("path".to_owned(), path.display().to_string().into()),
        ("total".to_owned(), refs.len().into()),
        ("counts".to_owned(), serde_json::json!(severity_counts)),
    ]);
    let output = format!(
        "Report saved to: {}\n{summary}{threshold_line}",
        path.display()
    );
    Ok(success_with(output, structured.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_severity_valid_values() {
        assert_eq!(parse_severity("critical").unwrap(), Severity::Critical);
        assert_eq!(parse_severity("high").unwrap(), Severity::High);
        assert_eq!(parse_severity("medium").unwrap(), Severity::Medium);
        assert_eq!(parse_severity("low").unwrap(), Severity::Low);
        assert_eq!(parse_severity("info").unwrap(), Severity::Info);
    }

    #[test]
    fn parse_severity_case_insensitive() {
        assert_eq!(parse_severity("CRITICAL").unwrap(), Severity::Critical);
        assert_eq!(parse_severity("High").unwrap(), Severity::High);
        assert_eq!(parse_severity("MeDiUm").unwrap(), Severity::Medium);
    }

    #[test]
    fn parse_severity_rejects_invalid() {
        assert!(parse_severity("urgent").is_err());
        assert!(parse_severity("").is_err());
        assert!(parse_severity("severe").is_err());
        assert!(parse_severity("1").is_err());
    }

    #[test]
    fn parse_status_knows_two_values() {
        assert_eq!(parse_status("open").unwrap(), FindingStatus::Open);
        assert_eq!(
            parse_status("Remediated").unwrap(),
            FindingStatus::Remediated
        );
        for bad in ["fixed", "", " open"] {
            assert!(parse_status(bad).is_err(), "{bad:?}");
        }
    }

    /// A `save_finding` request as a client sends it.
    fn request(fields: serde_json::Value) -> SaveFindingRequest {
        let mut args = serde_json::json!({ "target": "app.example.com", "tool": "nikto" });
        args.as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        serde_json::from_value(args).unwrap()
    }

    #[test]
    fn every_template_makes_a_finding_and_is_in_the_schema() {
        let schema = serde_json::to_string(&schemars::schema_for!(SaveFindingRequest)).unwrap();
        for t in &templates::TEMPLATES {
            let f = new_finding(request(serde_json::json!({ "template": t.id })), &[]).unwrap();
            assert_eq!(f.title, t.title);
            assert_eq!(f.severity, t.severity);
            assert_eq!(f.description, t.description);
            assert_eq!(f.remediation.as_deref(), Some(t.remediation));
            assert_eq!(f.owasp_category.as_deref(), Some(t.owasp_category));
            assert_eq!(f.target, "app.example.com");
            assert!(schema.contains(&format!("'{}'", t.id)), "{}", t.id);
        }
    }

    #[test]
    fn request_fields_win_over_the_template() {
        let f = new_finding(
            request(serde_json::json!({
                "template": "directory-listing",
                "title": "Backups listed",
                "severity": "high",
                "description": "d",
                "remediation": "r",
                "owasp_category": "o",
            })),
            &[],
        )
        .unwrap();
        assert_eq!(f.title, "Backups listed");
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.description, "d");
        assert_eq!(f.remediation.as_deref(), Some("r"));
        assert_eq!(f.owasp_category.as_deref(), Some("o"));
    }

    #[test]
    fn without_a_template_the_three_fields_are_required() {
        let full = serde_json::json!({ "title": "t", "severity": "low", "description": "d" });
        let f = new_finding(request(full.clone()), &[]).unwrap();
        assert_eq!((f.title.as_str(), f.description.as_str()), ("t", "d"));
        assert_eq!(f.remediation, None);
        assert_eq!(f.owasp_category, None);

        for name in ["title", "severity", "description"] {
            let mut fields = full.clone();
            fields.as_object_mut().unwrap().remove(name);
            let err = new_finding(request(fields), &[]).unwrap_err();
            assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
            assert!(err.message.contains(&format!("'{name}'")), "{name}");
        }
    }

    #[test]
    fn a_declared_custom_field_is_kept_and_others_are_refused() {
        let save = |fields: serde_json::Value, allowed: &[String]| {
            let req = serde_json::json!({
                "template": "directory-listing",
                "custom_fields": fields,
            });
            new_finding(request(req), allowed)
        };
        let allowed = ["business_impact".to_owned(), "affected_users".to_owned()];
        let longest = "å".repeat(MAX_CUSTOM_FIELD_CHARS);
        let f = save(serde_json::json!({ "business_impact": longest }), &allowed).unwrap();
        assert_eq!(f.custom_fields["business_impact"], longest);

        for (fields, allowed, parts) in [
            (
                serde_json::json!({ "owner": "x" }),
                &allowed[..],
                ["'owner'", "business_impact, affected_users"],
            ),
            (
                serde_json::json!({ "owner": "x" }),
                &allowed[..0],
                ["'owner'", "allowed here: none"],
            ),
            (
                serde_json::json!({ "business_impact": format!("{longest}x") }),
                &allowed[..],
                ["'business_impact'", "longer than 1000"],
            ),
        ] {
            let err = save(fields, allowed).unwrap_err();
            assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
            for part in parts {
                assert!(err.message.contains(part), "{}", err.message);
            }
        }
    }

    #[test]
    fn an_unknown_template_is_refused_with_the_valid_ids() {
        let err = new_finding(request(serde_json::json!({ "template": "xss" })), &[]).unwrap_err();
        assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert!(err.message.contains("invalid template 'xss'"));
        for t in &templates::TEMPLATES {
            assert!(err.message.contains(t.id), "{}", err.message);
        }
    }

    #[test]
    fn parse_severity_error_message() {
        let err = parse_severity("urgent").unwrap_err();
        assert!(err.message.contains("invalid severity"));
        assert!(err.message.contains("urgent"));
    }
}
