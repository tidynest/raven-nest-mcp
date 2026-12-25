//! Integration tests for the findings management pipeline.
//!
//! Tests the full path from MCP handler → FindingStore → disk, verifying:
//! - Save and retrieve round-trips.
//! - Optional fields (CVSS, CVE, evidence, remediation).
//! - Severity-sorted listing.
//! - Severity override, status changes and their refusals.
//! - Delete (existing and nonexistent).
//! - Report generation with default and custom titles.
//! - The report's severity threshold.
//!
//! These tests use a temporary directory so each test gets an isolated store.

use raven_report::store::FindingStore;
use raven_server::tools::findings::{
    FindingIdRequest, GenerateReportRequest, OverrideSeverityRequest, SaveFindingRequest,
    SetFindingStatusRequest,
};
use rmcp::model::{CallToolResult, ContentBlock};
use std::sync::RwLock;
use tempfile::TempDir;

// ── Helpers ──────────────────────────────────────────────────

/// Create an isolated FindingStore backed by a temp directory.
fn test_store() -> (RwLock<FindingStore>, TempDir) {
    let dir = TempDir::new().unwrap();
    // Root the store at <dir>/findings (matching production layout) so the
    // store's base_dir() - where reports are written - is <dir>.
    let store = FindingStore::new(dir.path().join("findings")).unwrap();
    (RwLock::new(store), dir)
}

/// Build a minimal SaveFindingRequest with only required fields.
fn save_req(title: &str, severity: &str) -> SaveFindingRequest {
    SaveFindingRequest {
        template: None,
        title: Some(title.into()),
        severity: Some(severity.into()),
        description: Some("test description".into()),
        target: "192.168.1.1".into(),
        tool: "nmap".into(),
        evidence: None,
        remediation: None,
        cvss: None,
        cve: None,
        owasp_category: None,
        scan_id: None,
        custom_fields: None,
    }
}

/// Extract the text content from an MCP CallToolResult.
fn extract_text(content: &[ContentBlock]) -> String {
    content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("expected text content")
}

/// Build and save a finding, as the server does for a `save_finding` call.
fn save(
    store: &RwLock<FindingStore>,
    req: SaveFindingRequest,
) -> Result<CallToolResult, rmcp::ErrorData> {
    use raven_server::tools::findings::{new_finding, save_finding};
    save_finding(store, new_finding(req, &[])?)
}

/// Save a finding and return its ID.
fn saved_id(store: &RwLock<FindingStore>, req: SaveFindingRequest) -> String {
    let result = save(store, req).unwrap();
    result.structured_content.unwrap()["finding_id"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// Build a SetFindingStatusRequest without evidence.
fn status_req(finding_id: &str, status: &str) -> SetFindingStatusRequest {
    SetFindingStatusRequest {
        finding_id: finding_id.into(),
        status: status.into(),
        evidence: None,
        scan_id: None,
    }
}

/// Build a GenerateReportRequest with only a severity threshold.
fn fail_on_req(fail_on: &str) -> GenerateReportRequest {
    GenerateReportRequest {
        title: None,
        format: None,
        fail_on: Some(fail_on.into()),
    }
}

// ── Tests ────────────────────────────────────────────────────

#[test]
fn save_and_retrieve_finding() {
    let (store, _dir) = test_store();
    let result = save(&store, save_req("XSS", "high"));
    let text = extract_text(&result.unwrap().content);
    assert!(text.starts_with("Finding saved. ID:"));

    let id = text.trim_start_matches("Finding saved. ID: ");
    let get_result = raven_server::tools::findings::get_finding(
        &store,
        FindingIdRequest {
            finding_id: id.into(),
        },
    )
    .unwrap();
    let get_text = extract_text(&get_result.content);
    assert!(get_text.contains("XSS"));
    assert!(get_text.contains("High"));
}

#[test]
fn save_finding_with_optional_fields() {
    let (store, _dir) = test_store();
    let mut req = save_req("SQLi", "critical");
    req.cvss = Some(9.8);
    req.cve = Some("CVE-2024-1234".into());
    req.evidence = Some("error in query".into());
    req.remediation = Some("parameterized queries".into());

    let result = save(&store, req);
    let text = extract_text(&result.unwrap().content);
    let id = text.trim_start_matches("Finding saved. ID: ");

    let get_result = raven_server::tools::findings::get_finding(
        &store,
        FindingIdRequest {
            finding_id: id.into(),
        },
    )
    .unwrap();
    let get_text = extract_text(&get_result.content);
    assert!(get_text.contains("CVE-2024-1234"));
    assert!(get_text.contains("9.8"));
    assert!(get_text.contains("error in query"));
}

#[test]
fn list_findings_empty() {
    let (store, _dir) = test_store();
    let result = raven_server::tools::findings::list_findings(&store).unwrap();
    let text = extract_text(&result.content);
    assert_eq!(text, "no findings");
}

#[test]
fn list_findings_returns_sorted() {
    let (store, _dir) = test_store();
    save(&store, save_req("Low one", "low")).unwrap();
    save(&store, save_req("Critical one", "critical")).unwrap();
    save(&store, save_req("High one", "high")).unwrap();

    let result = raven_server::tools::findings::list_findings(&store).unwrap();
    let text = extract_text(&result.content);
    let lines: Vec<&str> = text.lines().collect();

    assert_eq!(lines.len(), 3);
    assert!(lines[0].contains("Critical"));
    assert!(lines[1].contains("High"));
    assert!(lines[2].contains("Low"));
}

#[test]
fn override_severity_changes_the_listing_and_keeps_the_original() {
    let (store, _dir) = test_store();
    let id = saved_id(&store, save_req("XSS", "high"));

    let result = raven_server::tools::findings::override_severity(
        &store,
        OverrideSeverityRequest {
            finding_id: id.clone(),
            severity: "LOW".into(),
            reason: "needs the admin login".into(),
        },
    )
    .unwrap();
    assert_eq!(
        extract_text(&result.content),
        format!("Severity set to Low (original: High). ID: {id}")
    );
    let structured = result.structured_content.unwrap();
    assert_eq!(structured["severity"], "Low");
    assert_eq!(structured["original_severity"], "High");

    let listed = raven_server::tools::findings::list_findings(&store).unwrap();
    assert!(extract_text(&listed.content).contains("[Low] XSS"));
}

#[test]
fn override_severity_refuses_bad_input_naming_the_field() {
    let (store, _dir) = test_store();
    let id = saved_id(&store, save_req("XSS", "high"));
    let unknown = "00000000-0000-4000-8000-000000000000";

    for (finding_id, severity, reason, field) in [
        (id.as_str(), "urgent", "r", "severity"),
        (id.as_str(), "low", " \n", "reason"),
        (unknown, "low", "r", "finding_id"),
        ("not-a-uuid", "low", "r", "finding_id"),
    ] {
        let err = raven_server::tools::findings::override_severity(
            &store,
            OverrideSeverityRequest {
                finding_id: finding_id.into(),
                severity: severity.into(),
                reason: reason.into(),
            },
        )
        .unwrap_err();
        assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert!(
            err.message.contains(&format!("invalid {field}")),
            "{}",
            err.message
        );
    }
    let kept = store.read().unwrap().get(&id).unwrap();
    assert_eq!(kept.severity, raven_report::finding::Severity::High);
    assert!(kept.severity_override.is_none());
}

#[test]
fn a_remediated_finding_is_marked_and_not_reopened_by_a_duplicate() {
    use raven_server::tools::findings::{list_findings, set_finding_status};
    let (store, _dir) = test_store();
    let id = saved_id(&store, save_req("XSS", "high"));

    let mut req = status_req(&id, "remediated");
    req.evidence = Some("HTTP 403".into());
    let first = set_finding_status(&store, req).unwrap();
    assert_eq!(first.structured_content.unwrap()["changed"], true);
    let second = set_finding_status(&store, status_req(&id, "REMEDIATED")).unwrap();
    assert!(extract_text(&second.content).contains("nothing recorded"));
    assert_eq!(second.structured_content.unwrap()["changed"], false);

    let listed = list_findings(&store).unwrap();
    assert!(extract_text(&listed.content).ends_with("[High] XSS (remediated)"));
    assert_eq!(
        listed.structured_content.unwrap()["findings"][0]["status"],
        "Remediated"
    );

    let duplicate = save(&store, save_req("XSS", "high")).unwrap();
    let text = extract_text(&duplicate.content);
    assert!(text.contains("marked remediated"), "{text}");
    assert!(text.contains(&id), "{text}");
    let structured = duplicate.structured_content.unwrap();
    assert_eq!(structured["deduplicated"], true);
    assert_eq!(structured["status"], "Remediated");

    set_finding_status(&store, status_req(&id, "open")).unwrap();
    let kept = store.read().unwrap().get(&id).unwrap();
    assert_eq!(kept.status, raven_report::finding::FindingStatus::Open);
    assert_eq!(kept.status_history.len(), 2);
    assert_eq!(kept.status_history[0].evidence.as_deref(), Some("HTTP 403"));
}

#[test]
fn set_finding_status_refuses_bad_input_naming_the_field() {
    let (store, _dir) = test_store();
    let id = saved_id(&store, save_req("XSS", "high"));
    let mut bad_scan = status_req(&id, "remediated");
    bad_scan.scan_id = Some("scan-1".into());

    for (req, field) in [
        (status_req(&id, "fixed"), "status"),
        (bad_scan, "scan_id"),
        (status_req("not-a-uuid", "open"), "finding_id"),
    ] {
        let err = raven_server::tools::findings::set_finding_status(&store, req).unwrap_err();
        assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert!(
            err.message.contains(&format!("invalid {field}")),
            "{}",
            err.message
        );
    }
    let kept = store.read().unwrap().get(&id).unwrap();
    assert!(kept.status_history.is_empty());
}

#[test]
fn delete_existing_finding() {
    let (store, _dir) = test_store();
    let result = save(&store, save_req("To delete", "info")).unwrap();
    let text = extract_text(&result.content);
    let id = text.trim_start_matches("Finding saved. ID: ");

    let del_result = raven_server::tools::findings::delete_finding(
        &store,
        FindingIdRequest {
            finding_id: id.into(),
        },
    )
    .unwrap();
    assert_eq!(extract_text(&del_result.content), "finding deleted");
}

#[test]
fn delete_nonexistent_finding() {
    let (store, _dir) = test_store();
    let result = raven_server::tools::findings::delete_finding(
        &store,
        FindingIdRequest {
            finding_id: "nonexistent-id".into(),
        },
    )
    .unwrap();
    assert_eq!(extract_text(&result.content), "finding not found");
}

#[test]
fn generate_report_produces_markdown() {
    let (store, _dir) = test_store();
    save(&store, save_req("XSS", "high")).unwrap();

    let result = raven_server::tools::findings::generate_report(
        &store,
        GenerateReportRequest {
            title: Some("Test Report".into()),
            format: None,
            fail_on: None,
        },
    )
    .unwrap();
    let text = extract_text(&result.content);
    assert!(text.contains("Report saved to:"));
    assert!(text.contains("1 finding(s)"));
    assert!(text.contains("1 high"));
}

#[test]
fn generate_report_uses_default_title() {
    let (store, _dir) = test_store();

    let result = raven_server::tools::findings::generate_report(
        &store,
        GenerateReportRequest {
            title: None,
            format: None,
            fail_on: None,
        },
    )
    .unwrap();
    let text = extract_text(&result.content);
    assert!(text.contains("Report saved to:"));
    assert!(text.contains("0 finding(s)"));
}

#[test]
fn generate_report_writes_each_format_with_correct_extension() {
    for (fmt, ext) in [("json", "json"), ("sarif", "sarif"), ("html", "html")] {
        let (store, dir) = test_store();
        save(&store, save_req("XSS", "high")).unwrap();

        let result = raven_server::tools::findings::generate_report(
            &store,
            GenerateReportRequest {
                title: Some("Fmt".into()),
                format: Some(fmt.into()),
                fail_on: None,
            },
        )
        .unwrap();
        let text = extract_text(&result.content);
        assert!(text.contains("Report saved to:"), "format {fmt}");

        // A file with the expected extension must have been written.
        let written = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.path().extension().is_some_and(|x| x == ext));
        assert!(written, "expected a .{ext} report for format {fmt}");
    }
}

#[test]
fn generate_report_rejects_invalid_format() {
    let (store, _dir) = test_store();

    let err = raven_server::tools::findings::generate_report(
        &store,
        GenerateReportRequest {
            title: None,
            format: Some("pdf".into()),
            fail_on: None,
        },
    )
    .unwrap_err();
    assert!(err.message.contains("invalid format"));
}

#[test]
fn generate_report_threshold_counts_equal_or_worse_findings() {
    use raven_server::tools::findings::generate_report;
    let severities = ["critical", "high", "medium", "low", "info"];

    // One finding against every threshold.
    for (i, severity) in severities.iter().enumerate() {
        let (store, _dir) = test_store();
        save(&store, save_req("XSS", severity)).unwrap();
        for (j, fail_on) in severities.iter().enumerate() {
            let result = generate_report(&store, fail_on_req(fail_on)).unwrap();
            assert_ne!(result.is_error, Some(true));
            let reached = i <= j;
            let structured = result.structured_content.unwrap();
            assert_eq!(structured["fail_on"], *fail_on);
            assert_eq!(
                structured["threshold_exceeded"], reached,
                "{severity} against {fail_on}"
            );
            assert_eq!(structured["matching"], usize::from(reached));
            assert_eq!(structured["total"], 1);
            let verdict = if reached { "Reached" } else { "Not reached" };
            let line = format!("Threshold {fail_on}: {verdict}, ");
            assert!(extract_text(&result.content).contains(&line));
        }
    }

    // Every severity at once, with the threshold in another letter case.
    let (store, _dir) = test_store();
    for severity in severities {
        save(&store, save_req(severity, severity)).unwrap();
    }
    let result = generate_report(&store, fail_on_req("Medium")).unwrap();
    let structured = result.structured_content.unwrap();
    assert_eq!(structured["fail_on"], "medium");
    assert_eq!(structured["matching"], 3);
}

#[test]
fn generate_report_threshold_ignores_remediated_findings() {
    use raven_server::tools::findings::{generate_report, set_finding_status};
    let (store, _dir) = test_store();
    let threshold = || {
        let result = generate_report(&store, fail_on_req("info")).unwrap();
        let structured = result.structured_content.unwrap();
        (
            structured["threshold_exceeded"].as_bool().unwrap(),
            structured["matching"].as_u64().unwrap(),
        )
    };
    assert_eq!(threshold(), (false, 0), "no findings");

    let id = saved_id(&store, save_req("XSS", "critical"));
    assert_eq!(threshold(), (true, 1));
    set_finding_status(&store, status_req(&id, "remediated")).unwrap();
    assert_eq!(threshold(), (false, 0));
    set_finding_status(&store, status_req(&id, "open")).unwrap();
    assert_eq!(threshold(), (true, 1));
}

#[test]
fn generate_report_refuses_an_invalid_threshold_and_writes_nothing() {
    let (store, dir) = test_store();
    for bad in ["urgent", "", " high"] {
        let err =
            raven_server::tools::findings::generate_report(&store, fail_on_req(bad)).unwrap_err();
        assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert!(err.message.contains("invalid fail_on"), "{}", err.message);
    }
    let reports = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("report-"))
        .count();
    assert_eq!(reports, 0);
}

#[test]
fn generate_report_without_a_threshold_adds_no_keys() {
    let (store, _dir) = test_store();
    save(&store, save_req("XSS", "critical")).unwrap();
    let result = raven_server::tools::findings::generate_report(
        &store,
        GenerateReportRequest {
            title: None,
            format: None,
            fail_on: None,
        },
    )
    .unwrap();
    assert!(!extract_text(&result.content).contains("Threshold"));
    let structured = result.structured_content.unwrap();
    let mut keys: Vec<&String> = structured.as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(keys, ["counts", "path", "total"]);
}

#[test]
fn generate_report_keeps_the_threshold_when_the_write_fails() {
    use raven_server::tools::findings::generate_report;
    let (store, dir) = test_store();
    save(&store, save_req("XSS", "high")).unwrap();
    // Without its directory the report cannot be written, nor the finding read.
    std::fs::remove_dir_all(dir.path()).unwrap();

    let mut req = fail_on_req("high");
    let result = generate_report(&store, fail_on_req("high")).unwrap();
    assert!(!extract_text(&result.content).contains("Report saved to:"));
    assert_eq!(
        result.structured_content.unwrap(),
        serde_json::json!({ "fail_on": "high", "threshold_exceeded": true, "matching": 1 })
    );

    req.fail_on = None;
    let result = generate_report(&store, req).unwrap();
    assert!(result.structured_content.is_none());
}
