//! Core data types for vulnerability findings.
//!
//! [`Finding`] is the full record persisted to disk as individual JSON files.
//! [`FindingMeta`] is a lightweight projection kept in the
//! [`FindingStore`](crate::store::FindingStore) in-memory index, avoiding
//! disk I/O for listing and sorting operations.

use raven_core::time::Timestamp;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

/// Vulnerability severity level, ordered from most to least critical.
///
/// Derives `Ord` so findings can be sorted by severity (Critical first)
/// in [`FindingStore::list`](crate::store::FindingStore::list).
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Critical => write!(f, "Critical"),
            Self::High => write!(f, "High"),
            Self::Medium => write!(f, "Medium"),
            Self::Low => write!(f, "Low"),
            Self::Info => write!(f, "Info"),
        }
    }
}

/// How a finding entered the store.
///
/// `Manual` findings come from an operator (or LLM) calling `save_finding`;
/// `AutoExtracted` findings are the ones the server's `auto_save` takes from scan
/// output when `auto_save_findings` is on. Defaults to `Manual` so legacy
/// `{id}.json` files - which predate this field - deserialize as operator-saved.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum FindingSource {
    #[default]
    Manual,
    AutoExtracted,
}

/// Where a finding stands in its remediation. Defaults to `Open`, also for
/// `{id}.json` files that predate the field.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub enum FindingStatus {
    #[default]
    Open,
    Remediated,
}

impl std::fmt::Display for FindingStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Open => write!(f, "Open"),
            Self::Remediated => write!(f, "Remediated"),
        }
    }
}

/// One change of a finding's status, with what the retest showed.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct StatusChange {
    /// The status from this change on.
    pub status: FindingStatus,
    pub timestamp: Timestamp,
    /// Output of the retest behind the change.
    pub evidence: Option<String>,
    /// Background scan (UUID) the retest ran as.
    pub scan_id: Option<String>,
}

/// A file kept as evidence for a finding, stored by [`evidence`](crate::evidence).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Attachment {
    /// File name inside the finding's evidence directory.
    pub name: String,
    /// Size in bytes.
    pub size: u64,
    /// Taken from the file extension, e.g. `text/plain`.
    pub media_type: String,
    /// When the file was attached.
    pub timestamp: Timestamp,
}

impl Attachment {
    pub(crate) fn new(name: &str, size: u64) -> Self {
        Self {
            name: name.to_owned(),
            size,
            media_type: crate::evidence::media_type(name).to_owned(),
            timestamp: Timestamp::now(),
        }
    }
}

/// An analyst's change of a finding's severity.
///
/// [`Finding::severity`] holds the severity in force, so sorting, counts and
/// reports need no special case. This record keeps what it was before.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SeverityOverride {
    /// Severity the finding was saved with. A later override keeps it.
    pub original: Severity,
    /// Why the analyst changed it, shown in reports as the analyst note.
    pub reason: String,
    /// When the latest override was made.
    pub timestamp: Timestamp,
}

/// Complete vulnerability finding, persisted as `{id}.json` in the findings directory.
///
/// Created by [`save_finding`](raven_server::tools::findings::save_finding) through
/// the MCP interface. Required fields are set via [`Finding::new`]; optional fields
/// (evidence, remediation, CVSS, CVE) are populated after construction.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Finding {
    /// UUID v4 assigned at creation.
    pub id: String,
    /// Short title summarizing the vulnerability (e.g. "Reflected XSS in search").
    pub title: String,
    /// Severity in force, after any [`SeverityOverride`].
    pub severity: Severity,
    /// Detailed description of the vulnerability and its impact.
    pub description: String,
    /// Affected target (IP, URL, or hostname).
    pub target: String,
    /// Tool that discovered this finding (e.g. "nuclei", "sqlmap").
    pub tool: String,
    /// Raw output excerpt proving the vulnerability exists.
    pub evidence: Option<String>,
    /// Suggested fix or mitigation.
    pub remediation: Option<String>,
    /// CVSS 3.x base score (0.0-10.0).
    pub cvss: Option<f32>,
    /// CVE identifier (e.g. "CVE-2024-1234").
    pub cve: Option<String>,
    /// OWASP Top 10 category (e.g. "A03:2021 Injection").
    pub owasp_category: Option<String>,
    /// Originating scan ID (UUID) when this finding came from a launched scan.
    #[serde(default)]
    pub scan_id: Option<String>,
    /// How this finding entered the store (manual save vs. auto-extraction).
    #[serde(default)]
    pub source: FindingSource,
    /// Set once an analyst has overridden the severity.
    #[serde(default)]
    pub severity_override: Option<SeverityOverride>,
    #[serde(default)]
    pub status: FindingStatus,
    /// Every status change, oldest first. Rows are only ever added.
    #[serde(default)]
    pub status_history: Vec<StatusChange>,
    /// Fields the operator declared in the config, by name.
    #[serde(default)]
    pub custom_fields: BTreeMap<String, String>,
    /// Evidence files, oldest first.
    #[serde(default)]
    pub attachments: Vec<Attachment>,
    /// When this finding was recorded.
    pub timestamp: Timestamp,
}

impl Finding {
    /// Create a new finding with required fields. Optional fields default to `None`.
    pub fn new(
        title: String,
        severity: Severity,
        description: String,
        target: String,
        tool: String,
    ) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            title,
            severity,
            description,
            target,
            tool,
            evidence: None,
            remediation: None,
            cvss: None,
            cve: None,
            owasp_category: None,
            scan_id: None,
            source: FindingSource::Manual,
            severity_override: None,
            status: FindingStatus::Open,
            status_history: Vec::new(),
            custom_fields: BTreeMap::new(),
            attachments: Vec::new(),
            timestamp: Timestamp::now(),
        }
    }

    /// Replace the severity, keeping the one the finding was saved with.
    pub(crate) fn override_severity(&mut self, severity: Severity, reason: String) {
        let replaced = std::mem::replace(&mut self.severity, severity);
        let original = self
            .severity_override
            .take()
            .map_or(replaced, |previous| previous.original);
        self.severity_override = Some(SeverityOverride {
            original,
            reason,
            timestamp: Timestamp::now(),
        });
    }

    /// Move to `status` and add a history row. `false`, with nothing changed,
    /// when the finding already has that status.
    pub(crate) fn set_status(
        &mut self,
        status: FindingStatus,
        evidence: Option<String>,
        scan_id: Option<String>,
    ) -> bool {
        if self.status == status {
            return false;
        }
        self.status = status;
        self.status_history.push(StatusChange {
            status,
            timestamp: Timestamp::now(),
            evidence,
            scan_id,
        });
        true
    }
}

/// Lightweight metadata projection - keeps only index-worthy fields in memory.
///
/// Full finding data (description, evidence, remediation) lives on disk and is
/// loaded on demand by [`FindingStore::get`](crate::store::FindingStore::get).
/// This lets [`FindingStore::list`](crate::store::FindingStore::list) return
/// sorted results with zero disk I/O.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FindingMeta {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub target: String,
    pub tool: String,
    #[serde(default)]
    pub scan_id: Option<String>,
    #[serde(default)]
    pub source: FindingSource,
    #[serde(default)]
    pub status: FindingStatus,
    pub timestamp: Timestamp,
}

impl From<&Finding> for FindingMeta {
    fn from(f: &Finding) -> Self {
        Self {
            id: f.id.clone(),
            title: f.title.clone(),
            severity: f.severity.clone(),
            target: f.target.clone(),
            tool: f.tool.clone(),
            scan_id: f.scan_id.clone(),
            source: f.source,
            status: f.status,
            timestamp: f.timestamp,
        }
    }
}
