//! File-per-finding persistence layer.
//!
//! Each [`Finding`] is stored as `{id}.json` inside a dedicated directory.
//! An in-memory [`HashMap`] of [`FindingMeta`] entries serves as the index,
//! rebuilt from disk on startup.
//!
//! This design was chosen over a single JSON file because:
//! - Individual writes don't risk corrupting the entire dataset.
//! - The in-memory index avoids O(n) disk reads for listing.
//! - Deletes are a single `fs::remove_file` with no rewrite.
//!
//! Evidence files sit outside that directory, see [`evidence`](crate::evidence).
//!
//! On first run, any legacy `findings.json` in the parent directory is
//! automatically migrated to individual files and renamed to `.migrated`.
//!
//! Consumed by `raven-server::tools::findings` via `RwLock<FindingStore>`.

use crate::evidence::{self, EvidenceError};
use crate::finding::{Attachment, Finding, FindingMeta, FindingStatus, Severity};
use std::{
    collections::{HashMap, HashSet},
    fs,
    hash::{DefaultHasher, Hash, Hasher},
    path::PathBuf,
};

/// File-per-finding store with an in-memory severity-sorted index.
pub struct FindingStore {
    /// In-memory index: finding ID → lightweight metadata.
    index: HashMap<String, FindingMeta>,
    /// Reverse index: scan ID → finding IDs produced by that scan.
    by_scan: HashMap<String, Vec<String>>,
    /// Dedup index: content fingerprint → the finding IDs sharing it. A set
    /// (not a single ID) so duplicate manual saves don't orphan one another and
    /// eviction stays exact.
    seen: HashMap<u64, HashSet<String>>,
    /// Reverse map: finding ID → its fingerprint, so `delete` can evict from
    /// `seen` using only the in-memory index - never re-reading the (possibly
    /// already-gone) file from disk.
    id_to_fp: HashMap<String, u64>,
    /// Directory where `{id}.json` files are stored.
    findings_dir: PathBuf,
}

/// Compute a content fingerprint for dedup, insensitive to case and surrounding
/// whitespace so `"Nmap"` and `" nmap "` collapse to the same finding.
///
/// Hashes the normalised `(tool, target, title, cve)` tuple - the natural
/// identity of a finding regardless of which scan re-discovered it.
fn fingerprint(tool: &str, target: &str, title: &str, cve: Option<&str>) -> u64 {
    let mut hasher = DefaultHasher::new();
    tool.trim().to_lowercase().hash(&mut hasher);
    target.trim().to_lowercase().hash(&mut hasher);
    title.trim().to_lowercase().hash(&mut hasher);
    cve.map(|c| c.trim().to_lowercase()).hash(&mut hasher);
    hasher.finish()
}

impl FindingStore {
    /// Create or open a file-per-finding store at `findings_dir`.
    ///
    /// On first run, migrates any legacy `findings.json` found in the parent directory.
    /// Rebuilds the in-memory index by scanning all `.json` files in the directory.
    pub fn new(findings_dir: PathBuf) -> Result<Self, String> {
        raven_core::safety::ensure_dir_secure(&findings_dir).map_err(|e| {
            format!(
                "failed to create findings directory {}: {e}",
                findings_dir.display()
            )
        })?;

        // One-time migration from legacy single-file format
        if let Some(parent) = findings_dir.parent() {
            let legacy_path = parent.join("findings.json");
            if legacy_path.exists() {
                Self::migrate_legacy(&legacy_path, &findings_dir);
            }
        }

        // Rebuild index from individual files on disk
        let mut index = HashMap::new();
        let mut by_scan: HashMap<String, Vec<String>> = HashMap::new();
        let mut seen: HashMap<u64, HashSet<String>> = HashMap::new();
        let mut id_to_fp: HashMap<String, u64> = HashMap::new();
        if let Ok(entries) = fs::read_dir(&findings_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().is_some_and(|ext| ext == "json") {
                    match fs::read_to_string(&path) {
                        Ok(content) => match serde_json::from_str::<Finding>(&content) {
                            Ok(f) => {
                                let fp =
                                    fingerprint(&f.tool, &f.target, &f.title, f.cve.as_deref());
                                seen.entry(fp).or_default().insert(f.id.clone());
                                id_to_fp.insert(f.id.clone(), fp);
                                if let Some(scan_id) = &f.scan_id {
                                    by_scan
                                        .entry(scan_id.clone())
                                        .or_default()
                                        .push(f.id.clone());
                                }
                                index.insert(f.id.clone(), FindingMeta::from(&f));
                            }
                            Err(e) => {
                                tracing::warn!("skipping corrupt finding {}: {e}", path.display())
                            }
                        },
                        Err(e) => tracing::warn!("failed to read {}: {e}", path.display()),
                    }
                }
            }
        }

        Ok(Self {
            index,
            by_scan,
            seen,
            id_to_fp,
            findings_dir,
        })
    }

    /// Persist a new finding to disk and add it to the in-memory index.
    ///
    /// Always inserts - manual saves are never skipped. The fingerprint and
    /// scan reverse-index are updated so later [`insert_dedup`](Self::insert_dedup)
    /// and [`list_by_scan`](Self::list_by_scan) calls see this finding.
    pub fn insert(&mut self, finding: Finding) -> Result<String, String> {
        let id = finding.id.clone();
        self.write(&id, &finding)?;
        let fp = fingerprint(
            &finding.tool,
            &finding.target,
            &finding.title,
            finding.cve.as_deref(),
        );
        self.seen.entry(fp).or_default().insert(id.clone());
        self.id_to_fp.insert(id.clone(), fp);
        if let Some(scan_id) = &finding.scan_id {
            self.by_scan
                .entry(scan_id.clone())
                .or_default()
                .push(id.clone());
        }
        self.index.insert(id.clone(), FindingMeta::from(&finding));
        Ok(id)
    }

    /// Insert a finding unless an identical one (same fingerprint) already exists.
    ///
    /// Returns `(id, inserted)`: when a duplicate is found, the existing finding's
    /// ID is returned with `inserted = false` and nothing is written, so one marked
    /// remediated stays that way ([`meta`](Self::meta) has its status); otherwise the
    /// finding is inserted via [`insert`](Self::insert) and `(new_id, true)` returned.
    /// Intended for auto-extracted findings, where the same vuln may surface across
    /// multiple scans.
    pub fn insert_dedup(&mut self, finding: Finding) -> Result<(String, bool), String> {
        let fp = fingerprint(
            &finding.tool,
            &finding.target,
            &finding.title,
            finding.cve.as_deref(),
        );
        if let Some(existing) = self.seen.get(&fp).and_then(|ids| ids.iter().next()) {
            return Ok((existing.clone(), false));
        }
        let id = self.insert(finding)?;
        Ok((id, true))
    }

    /// Override a finding's severity, with the reason. `None` if not found.
    ///
    /// The severity it was saved with stays on record, also after a second
    /// override. See [`SeverityOverride`](crate::finding::SeverityOverride).
    pub fn override_severity(
        &mut self,
        id: &str,
        severity: Severity,
        reason: String,
    ) -> Result<Option<Finding>, String> {
        let updated = self.update(id, |f| {
            f.override_severity(severity, reason);
            true
        })?;
        Ok(updated.map(|(finding, _)| finding))
    }

    /// Move a finding to `status`, with the evidence of the retest and the scan
    /// it ran as. `None` if not found.
    ///
    /// The flag is `false`, and nothing is written, when the finding already has
    /// that status.
    pub fn set_status(
        &mut self,
        id: &str,
        status: FindingStatus,
        evidence: Option<String>,
        scan_id: Option<String>,
    ) -> Result<Option<(Finding, bool)>, String> {
        self.update(id, |f| f.set_status(status, evidence, scan_id))
    }

    /// Save `data` as the evidence file `name` of a finding and record it there.
    /// `None` if not found.
    ///
    /// When the finding cannot be updated, the file is removed again.
    pub fn attach_evidence(
        &mut self,
        id: &str,
        name: &str,
        data: &[u8],
    ) -> Result<Option<(Finding, Attachment)>, EvidenceError> {
        let Some(finding) = self.load(id).map_err(EvidenceError::Failed)? else {
            return Ok(None);
        };
        let attachment = Attachment::new(name, data.len() as u64);
        evidence::check(&attachment, &finding.attachments)?;
        let path = evidence::save(self.base_dir(), id, name, data)?;

        let added = attachment.clone();
        let updated = self.update(id, |f| {
            f.attachments.push(added);
            true
        });
        match updated {
            Ok(updated) => Ok(updated.map(|(finding, _)| (finding, attachment))),
            Err(e) => {
                if let Err(e) = fs::remove_file(&path) {
                    tracing::warn!("failed to remove {}: {e}", path.display());
                }
                Err(EvidenceError::Failed(e))
            }
        }
    }

    /// Load a finding that the index knows, or `None` if it does not.
    fn load(&self, id: &str) -> Result<Option<Finding>, String> {
        if !self.index.contains_key(id) {
            return Ok(None);
        }
        // get() also rejects a non-UUID ID, so none reaches a path.
        self.get(id)
            .map(Some)
            .ok_or_else(|| format!("finding {id} cannot be read from disk"))
    }

    /// Apply `edit` to a stored finding, on disk first and then in the index.
    /// `edit` says whether it changed anything, and only then is it stored.
    /// Returns the finding and that answer, or `None` if not found.
    ///
    /// Private because `edit` must leave the ID, scan ID and the fields behind
    /// [`fingerprint`] alone: `by_scan` and `seen` are not rebuilt here.
    fn update(
        &mut self,
        id: &str,
        edit: impl FnOnce(&mut Finding) -> bool,
    ) -> Result<Option<(Finding, bool)>, String> {
        let Some(mut finding) = self.load(id)? else {
            return Ok(None);
        };
        let changed = edit(&mut finding);
        if changed {
            self.write(id, &finding)?;
            self.index
                .insert(id.to_owned(), FindingMeta::from(&finding));
        }
        Ok(Some((finding, changed)))
    }

    /// Metadata of one finding, from the in-memory index.
    pub fn meta(&self, id: &str) -> Option<&FindingMeta> {
        self.index.get(id)
    }

    /// Load the full finding from disk by ID. Returns `None` if not found.
    pub fn get(&self, id: &str) -> Option<Finding> {
        // Reject non-UUID IDs to prevent path traversal via finding_path()
        if uuid::Uuid::parse_str(id).is_err() {
            return None;
        }
        if !self.index.contains_key(id) {
            return None;
        }
        let path = self.finding_path(id);
        let content = fs::read_to_string(&path).ok()?;
        serde_json::from_str(&content).ok()
    }

    /// Delete a finding from disk and the in-memory index, with its evidence
    /// files. Returns `true` if found.
    ///
    /// The evidence goes first. If that fails the finding stays as it is, so the
    /// deletion can be tried again and no evidence is left without its finding.
    ///
    /// Also evicts the finding's dedup fingerprint and its entry in the scan
    /// reverse-index, so a deleted finding can later be re-inserted as new.
    pub fn delete(&mut self, id: &str) -> bool {
        // Reject non-UUID IDs to prevent path traversal via finding_path()
        if uuid::Uuid::parse_str(id).is_err() {
            return false;
        }
        if !self.index.contains_key(id) {
            return false;
        }
        if let Err(e) = evidence::remove(self.base_dir(), id) {
            tracing::warn!("evidence of finding {id} not removed, finding kept: {e}");
            return false;
        }
        // Pull metadata from the in-memory index BEFORE removing, so eviction of
        // the dedup/scan indices never depends on the on-disk file still being
        // readable - an out-of-band deletion would otherwise leak stale entries
        // and permanently block re-adding an identical finding.
        let Some(meta) = self.index.remove(id) else {
            return false;
        };
        if let Some(fp) = self.id_to_fp.remove(id)
            && let Some(ids) = self.seen.get_mut(&fp)
        {
            ids.remove(id);
            if ids.is_empty() {
                self.seen.remove(&fp);
            }
        }
        if let Some(scan_id) = &meta.scan_id
            && let Some(ids) = self.by_scan.get_mut(scan_id)
        {
            ids.retain(|existing| existing != id);
            if ids.is_empty() {
                self.by_scan.remove(scan_id);
            }
        }
        let path = self.finding_path(id);
        match fs::remove_file(&path) {
            Ok(()) => true,
            // Already gone on disk (e.g. out-of-band deletion) - deletion succeeded.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            // A real FS error means the file survives, so the finding would
            // resurrect on the next restart. Report failure rather than a false
            // success (the in-memory indices are already evicted above).
            Err(e) => {
                tracing::warn!("finding {id} file removal failed, not durably deleted: {e}");
                false
            }
        }
    }

    /// List metadata for all findings, sorted by severity (critical first).
    ///
    /// Zero disk I/O - reads only the in-memory index.
    pub fn list(&self) -> Vec<&FindingMeta> {
        let mut metas: Vec<&FindingMeta> = self.index.values().collect();
        // Sort by severity, then timestamp, then id so the order is fully
        // deterministic - HashMap iteration order must never leak into reports
        // (it produced spurious diffs between otherwise-identical runs).
        metas.sort_by(|a, b| {
            a.severity
                .cmp(&b.severity)
                .then_with(|| a.timestamp.cmp(&b.timestamp))
                .then_with(|| a.id.cmp(&b.id))
        });
        metas
    }

    /// List metadata for findings produced by `scan_id`, sorted by severity.
    ///
    /// Mirrors [`list`](Self::list) but filters to the scan's findings via the
    /// `by_scan` reverse-index. Returns an empty vec for an unknown scan.
    pub fn list_by_scan(&self, scan_id: &str) -> Vec<&FindingMeta> {
        let mut metas: Vec<&FindingMeta> = self
            .by_scan
            .get(scan_id)
            .into_iter()
            .flatten()
            .filter_map(|id| self.index.get(id))
            .collect();
        // Sort by severity, then timestamp, then id so the order is fully
        // deterministic - HashMap iteration order must never leak into reports
        // (it produced spurious diffs between otherwise-identical runs).
        metas.sort_by(|a, b| {
            a.severity
                .cmp(&b.severity)
                .then_with(|| a.timestamp.cmp(&b.timestamp))
                .then_with(|| a.id.cmp(&b.id))
        });
        metas
    }

    /// Load full findings from disk in severity order.
    ///
    /// Used by [`markdown::generate_report`](crate::markdown::generate_report)
    /// - infrequent, so O(n) disk reads are acceptable.
    pub fn load_all(&self) -> Vec<Finding> {
        let sorted_ids: Vec<&str> = self.list().iter().map(|m| m.id.as_str()).collect();
        sorted_ids
            .into_iter()
            .filter_map(|id| self.get(id))
            .collect()
    }

    /// The engagement root - the parent of the findings directory. Per-engagement
    /// artifacts (e.g. generated reports) are written here so they scope with the
    /// store: the default store yields `{output_dir}`, an engagement store yields
    /// `{output_dir}/engagements/{name}`.
    pub fn base_dir(&self) -> &std::path::Path {
        self.findings_dir
            .parent()
            .unwrap_or(self.findings_dir.as_path())
    }

    /// Write a finding to `{id}.json`.
    fn write(&self, id: &str, finding: &Finding) -> Result<(), String> {
        let json = serde_json::to_string_pretty(finding).map_err(|e| e.to_string())?;
        // Write to a temp file then atomically rename, so a crash or full disk
        // mid-write can't leave a truncated JSON that the loader silently drops
        // (rename is atomic within the same directory). The loader only reads
        // `.json`, so a leftover `.json.tmp` from a crash is ignored.
        // NOTE: no fsync - rename prevents truncation; surviving power-loss of
        // the last write isn't worth the dir-sync cost for a findings store.
        raven_core::safety::write_file_atomic_secure(self.finding_path(id), json)
            .map_err(|e| format!("disk write failed: {e}"))
    }

    /// Build the filesystem path for a finding's JSON file.
    fn finding_path(&self, id: &str) -> PathBuf {
        self.findings_dir.join(format!("{id}.json"))
    }

    /// Migrate from the legacy single-file `findings.json` to individual files.
    ///
    /// Reads the array, writes each finding as `{id}.json`, then renames the
    /// legacy file to `findings.json.migrated` to prevent re-migration.
    fn migrate_legacy(legacy_path: &std::path::Path, findings_dir: &std::path::Path) {
        let content = match fs::read_to_string(legacy_path) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!("failed to read legacy findings file: {e}");
                return;
            }
        };
        let findings: Vec<Finding> = match serde_json::from_str(&content) {
            Ok(f) => f,
            Err(e) => {
                tracing::warn!("failed to parse legacy findings file: {e}");
                return;
            }
        };

        let count = findings.len();
        for finding in &findings {
            let path = findings_dir.join(format!("{}.json", finding.id));
            if let Ok(json) = serde_json::to_string_pretty(finding)
                && let Err(e) = raven_core::safety::write_file_secure(&path, json)
            {
                tracing::warn!("migration: failed to write {}: {e}", path.display());
            }
        }

        let migrated_path = legacy_path.with_extension("json.migrated");
        if let Err(e) = fs::rename(legacy_path, &migrated_path) {
            tracing::warn!("failed to rename legacy file: {e}");
        }
        tracing::info!("migrated {count} findings from legacy format");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_finding(title: &str, severity: Severity) -> Finding {
        Finding::new(
            title.into(),
            severity,
            "test description".into(),
            "10.0.0.1".into(),
            "nmap".into(),
        )
    }

    fn test_store() -> (FindingStore, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = FindingStore::new(dir.path().join("findings")).unwrap();
        (store, dir)
    }

    /// The findings directory is 0700 and each finding file 0600 (#35).
    #[test]
    fn findings_dir_and_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &std::path::Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let (mut store, dir) = test_store();
        let id = store.insert(make_finding("XSS", Severity::High)).unwrap();
        let findings_dir = dir.path().join("findings");
        assert_eq!(mode(&findings_dir), 0o700);
        assert_eq!(mode(&findings_dir.join(format!("{id}.json"))), 0o600);
    }

    #[test]
    fn insert_and_get() {
        let (mut store, _dir) = test_store();
        let f = make_finding("XSS", Severity::High);
        let id = store.insert(f.clone()).unwrap();
        let retrieved = store.get(&id).unwrap();
        assert_eq!(retrieved.title, "XSS");
        assert_eq!(retrieved.severity, Severity::High);
    }

    #[test]
    fn delete_existing() {
        let (mut store, _dir) = test_store();
        let f = make_finding("SQLi", Severity::Critical);
        let id = store.insert(f).unwrap();
        assert!(store.delete(&id));
        assert!(store.get(&id).is_none());
    }

    #[test]
    fn delete_nonexistent() {
        let (store, _dir) = test_store();
        // Mutable required for delete - shadow with mut
        let mut store = store;
        assert!(!store.delete("does-not-exist"));
    }

    #[test]
    fn list_sorted_by_severity() {
        let (mut store, _dir) = test_store();
        store.insert(make_finding("low", Severity::Low)).unwrap();
        store
            .insert(make_finding("critical", Severity::Critical))
            .unwrap();
        store.insert(make_finding("high", Severity::High)).unwrap();

        let list = store.list();
        let severities: Vec<&Severity> = list.iter().map(|m| &m.severity).collect();
        assert_eq!(
            severities,
            vec![&Severity::Critical, &Severity::High, &Severity::Low]
        );
    }

    #[test]
    fn list_order_is_deterministic_within_a_severity() {
        use raven_core::time::Timestamp;
        let (mut store, _dir) = test_store();
        // Same severity, controlled timestamps b < a < c.
        let mut a = make_finding("A", Severity::High);
        let mut b = make_finding("B", Severity::High);
        let mut c = make_finding("C", Severity::High);
        b.timestamp = Timestamp::from_second(1_000);
        a.timestamp = Timestamp::from_second(2_000);
        c.timestamp = Timestamp::from_second(3_000);
        // Insert scrambled; list() must be timestamp-ordered regardless of
        // insertion or HashMap-iteration order.
        store.insert(a.clone()).unwrap();
        store.insert(c.clone()).unwrap();
        store.insert(b.clone()).unwrap();
        let ids: Vec<String> = store.list().iter().map(|m| m.id.clone()).collect();
        assert_eq!(ids, vec![b.id.clone(), a.id.clone(), c.id.clone()]);
    }

    #[test]
    fn delete_reports_success_when_file_already_removed() {
        let (mut store, _dir) = test_store();
        let id = store.insert(make_finding("gone", Severity::Low)).unwrap();
        // Remove the backing file out-of-band; delete() must still succeed since
        // a NotFound on removal means the finding is already off disk.
        std::fs::remove_file(store.finding_path(&id)).unwrap();
        assert!(store.delete(&id));
        assert!(store.get(&id).is_none());
    }

    #[test]
    fn persistence_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let findings_dir = dir.path().join("findings");

        let id = {
            let mut store = FindingStore::new(findings_dir.clone()).unwrap();
            store
                .insert(make_finding("persisted", Severity::Medium))
                .unwrap()
        };

        // Reopen store from disk
        let store = FindingStore::new(findings_dir).unwrap();
        let f = store.get(&id).unwrap();
        assert_eq!(f.title, "persisted");
    }

    #[test]
    fn persistence_survives_delete() {
        let dir = tempfile::tempdir().unwrap();
        let findings_dir = dir.path().join("findings");

        let (id1, _id2) = {
            let mut store = FindingStore::new(findings_dir.clone()).unwrap();
            let id1 = store.insert(make_finding("keep", Severity::High)).unwrap();
            let id2 = store.insert(make_finding("remove", Severity::Low)).unwrap();
            store.delete(&id2);
            (id1, id2)
        };

        let store = FindingStore::new(findings_dir).unwrap();
        assert!(store.get(&id1).is_some());
        assert_eq!(store.list().len(), 1);
    }

    #[test]
    fn unlimited_findings() {
        let (mut store, _dir) = test_store();
        for i in 0..1500 {
            store
                .insert(make_finding(&format!("finding-{i}"), Severity::Info))
                .unwrap();
        }
        assert_eq!(store.list().len(), 1500);
    }

    #[test]
    fn corrupted_file_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let findings_dir = dir.path().join("findings");
        fs::create_dir_all(&findings_dir).unwrap();

        // Write a valid finding
        let f = make_finding("valid", Severity::High);
        let valid_json = serde_json::to_string_pretty(&f).unwrap();
        fs::write(findings_dir.join(format!("{}.json", f.id)), &valid_json).unwrap();

        // Write corrupt JSON
        fs::write(findings_dir.join("corrupt.json"), "not valid json{{{").unwrap();

        let store = FindingStore::new(findings_dir).unwrap();
        assert_eq!(store.list().len(), 1);
        assert_eq!(store.list()[0].title, "valid");
    }

    #[test]
    fn migration_from_legacy_format() {
        let dir = tempfile::tempdir().unwrap();
        let output_dir = dir.path();

        // Write old-style findings.json
        let f1 = make_finding("legacy-1", Severity::Critical);
        let f2 = make_finding("legacy-2", Severity::Low);
        let legacy_json = serde_json::to_string_pretty(&vec![&f1, &f2]).unwrap();
        fs::write(output_dir.join("findings.json"), &legacy_json).unwrap();

        // Open store - should auto-migrate
        let store = FindingStore::new(output_dir.join("findings")).unwrap();
        assert_eq!(store.list().len(), 2);

        // Legacy file should be renamed
        assert!(!output_dir.join("findings.json").exists());
        assert!(output_dir.join("findings.json.migrated").exists());

        // Individual files should exist
        assert!(store.get(&f1.id).is_some());
        assert!(store.get(&f2.id).is_some());
    }

    #[test]
    fn load_all_returns_sorted() {
        let (mut store, _dir) = test_store();
        store.insert(make_finding("info", Severity::Info)).unwrap();
        store
            .insert(make_finding("critical", Severity::Critical))
            .unwrap();
        store
            .insert(make_finding("medium", Severity::Medium))
            .unwrap();

        let all = store.load_all();
        let titles: Vec<&str> = all.iter().map(|f| f.title.as_str()).collect();
        assert_eq!(titles, vec!["critical", "medium", "info"]);
    }

    #[test]
    fn get_rejects_path_traversal_id() {
        let (store, _dir) = test_store();
        assert!(store.get("../../etc/passwd").is_none());
    }

    #[test]
    fn delete_rejects_path_traversal_id() {
        let (mut store, _dir) = test_store();
        assert!(!store.delete("../../etc/shadow"));
    }

    #[test]
    fn get_rejects_non_uuid_id() {
        let (store, _dir) = test_store();
        assert!(store.get("not-a-uuid-at-all").is_none());
    }

    #[test]
    fn new_returns_error_on_unwritable_path() {
        // /proc is not writable - FindingStore should return Err, not panic
        let result = FindingStore::new(std::path::PathBuf::from("/proc/nonexistent/findings"));
        assert!(result.is_err());
    }

    #[test]
    fn insert_dedup_skips_duplicate() {
        let (mut store, _dir) = test_store();
        let (id1, inserted1) = store
            .insert_dedup(make_finding("XSS", Severity::High))
            .unwrap();
        assert!(inserted1);

        // Same (tool, target, title, cve) fingerprint - should be skipped.
        let (id2, inserted2) = store
            .insert_dedup(make_finding("XSS", Severity::High))
            .unwrap();
        assert!(!inserted2);
        assert_eq!(id1, id2);
        assert_eq!(store.list().len(), 1);

        // A genuinely different finding inserts.
        let (_id3, inserted3) = store
            .insert_dedup(make_finding("SQLi", Severity::High))
            .unwrap();
        assert!(inserted3);
        assert_eq!(store.list().len(), 2);
    }

    #[test]
    fn fingerprint_is_case_and_whitespace_insensitive() {
        assert_eq!(
            fingerprint("Nmap", "10.0.0.1", "Open port", None),
            fingerprint(" nmap ", "10.0.0.1", "open PORT", None)
        );
        assert_eq!(
            fingerprint("nuclei", "host", "CVE hit", Some("CVE-2024-1")),
            fingerprint("nuclei", "host", "CVE hit", Some(" cve-2024-1 "))
        );
        // Different cve must differ.
        assert_ne!(
            fingerprint("nuclei", "host", "CVE hit", Some("CVE-2024-1")),
            fingerprint("nuclei", "host", "CVE hit", Some("CVE-2024-2"))
        );
    }

    #[test]
    fn list_by_scan_filters_to_scan() {
        let (mut store, _dir) = test_store();
        let scan_a = uuid::Uuid::new_v4().to_string();
        let scan_b = uuid::Uuid::new_v4().to_string();

        let mut f1 = make_finding("a1", Severity::High);
        f1.scan_id = Some(scan_a.clone());
        let mut f2 = make_finding("a2", Severity::Low);
        f2.scan_id = Some(scan_a.clone());
        let mut f3 = make_finding("b1", Severity::Critical);
        f3.scan_id = Some(scan_b.clone());
        let f4 = make_finding("orphan", Severity::Medium); // no scan_id

        store.insert(f1).unwrap();
        store.insert(f2).unwrap();
        store.insert(f3).unwrap();
        store.insert(f4).unwrap();

        let a = store.list_by_scan(&scan_a);
        let titles: Vec<&str> = a.iter().map(|m| m.title.as_str()).collect();
        // Scoped to scan_a only, sorted by severity (High before Low).
        assert_eq!(titles, vec!["a1", "a2"]);

        let b = store.list_by_scan(&scan_b);
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].title, "b1");

        // Unknown scan -> empty.
        assert!(
            store
                .list_by_scan(&uuid::Uuid::new_v4().to_string())
                .is_empty()
        );
    }

    #[test]
    fn legacy_finding_without_source_deserializes() {
        // A pre-existing {id}.json that lacks scan_id/source must still load,
        // defaulting source = Manual and scan_id = None (backward compat).
        let id = uuid::Uuid::new_v4().to_string();
        let legacy = serde_json::json!({
            "id": id,
            "title": "legacy",
            "severity": "High",
            "description": "old finding",
            "target": "10.0.0.1",
            "tool": "nmap",
            "evidence": null,
            "remediation": null,
            "cvss": null,
            "cve": null,
            "owasp_category": null,
            "timestamp": "2024-01-01T00:00:00Z"
        });
        let f: Finding = serde_json::from_value(legacy).unwrap();
        assert_eq!(f.source, crate::finding::FindingSource::Manual);
        assert_eq!(f.scan_id, None);
        assert_eq!(f.severity_override, None);
        assert_eq!(f.status, FindingStatus::Open);
        assert!(f.status_history.is_empty());
        assert!(f.custom_fields.is_empty());
        assert!(f.attachments.is_empty());
    }

    #[test]
    fn status_changes_are_kept_in_order_and_survive_reopening() {
        let (mut store, dir) = test_store();
        let id = store.insert(make_finding("x", Severity::High)).unwrap();
        let scan_id = uuid::Uuid::new_v4().to_string();

        let (_, changed) = store
            .set_status(
                &id,
                FindingStatus::Remediated,
                Some("port closed".into()),
                Some(scan_id.clone()),
            )
            .unwrap()
            .unwrap();
        assert!(changed);
        // The same status again adds no row.
        let (_, changed) = store
            .set_status(&id, FindingStatus::Remediated, Some("again".into()), None)
            .unwrap()
            .unwrap();
        assert!(!changed);
        assert_eq!(store.meta(&id).unwrap().status, FindingStatus::Remediated);
        store
            .set_status(&id, FindingStatus::Open, None, None)
            .unwrap();

        let reopened = FindingStore::new(dir.path().join("findings")).unwrap();
        assert_eq!(reopened.meta(&id).unwrap().status, FindingStatus::Open);
        let history = reopened.get(&id).unwrap().status_history;
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].status, FindingStatus::Remediated);
        assert_eq!(history[0].evidence.as_deref(), Some("port closed"));
        assert_eq!(history[0].scan_id, Some(scan_id));
        assert_eq!(history[1].status, FindingStatus::Open);
    }

    #[test]
    fn status_of_an_unknown_id_is_not_set() {
        let (mut store, _dir) = test_store();
        let unknown = uuid::Uuid::new_v4().to_string();
        for id in [unknown.as_str(), "../../etc/passwd"] {
            let result = store.set_status(id, FindingStatus::Remediated, None, None);
            assert!(result.unwrap().is_none());
        }
    }

    #[test]
    fn insert_dedup_does_not_reopen_a_remediated_finding() {
        let (mut store, _dir) = test_store();
        let id = store.insert(make_finding("x", Severity::High)).unwrap();
        store
            .set_status(&id, FindingStatus::Remediated, None, None)
            .unwrap();
        let again = store
            .insert_dedup(make_finding("x", Severity::High))
            .unwrap();
        assert_eq!(again, (id.clone(), false));
        assert_eq!(store.meta(&id).unwrap().status, FindingStatus::Remediated);
        assert_eq!(store.get(&id).unwrap().status_history.len(), 1);
    }

    #[test]
    fn override_changes_the_order_and_survives_reopening() {
        let (mut store, dir) = test_store();
        let scan_id = uuid::Uuid::new_v4().to_string();
        let mut low = make_finding("low", Severity::Low);
        low.scan_id = Some(scan_id.clone());
        let saved_at = low.timestamp;
        let id = store.insert(low).unwrap();
        store.insert(make_finding("high", Severity::High)).unwrap();
        assert_eq!(store.list()[0].title, "high");

        store
            .override_severity(&id, Severity::Critical, "reaches payroll".into())
            .unwrap()
            .expect("the finding exists");
        assert_eq!(store.list()[0].title, "low");

        let mut reopened = FindingStore::new(dir.path().join("findings")).unwrap();
        for store in [&mut store, &mut reopened] {
            assert_eq!(store.list()[0].severity, Severity::Critical);
            assert_eq!(store.list_by_scan(&scan_id).len(), 1);
            let f = store.get(&id).unwrap();
            assert_eq!(f.timestamp, saved_at);
            let note = f.severity_override.unwrap();
            assert_eq!(note.original, Severity::Low);
            assert_eq!(note.reason, "reaches payroll");
            // Still the same finding to the dedup index.
            let again = store
                .insert_dedup(make_finding("low", Severity::Low))
                .unwrap();
            assert_eq!(again, (id.clone(), false));
        }
    }

    #[test]
    fn a_second_override_keeps_the_first_original() {
        let (mut store, _dir) = test_store();
        let id = store.insert(make_finding("x", Severity::High)).unwrap();
        for (severity, reason) in [(Severity::Low, "first"), (Severity::Medium, "second")] {
            store
                .override_severity(&id, severity, reason.into())
                .unwrap();
        }
        let f = store.get(&id).unwrap();
        assert_eq!(f.severity, Severity::Medium);
        let note = f.severity_override.unwrap();
        assert_eq!(note.original, Severity::High);
        assert_eq!(note.reason, "second");
    }

    #[test]
    fn override_of_an_unknown_id_changes_nothing() {
        let (mut store, _dir) = test_store();
        let unknown = uuid::Uuid::new_v4().to_string();
        for id in [unknown.as_str(), "../../etc/passwd"] {
            let result = store.override_severity(id, Severity::Low, "r".into());
            assert!(result.unwrap().is_none());
        }
        assert!(store.list().is_empty());
    }

    #[test]
    fn a_failed_write_leaves_the_index_alone() {
        let (mut store, _dir) = test_store();
        let id = store.insert(make_finding("x", Severity::High)).unwrap();
        // A directory in the place of the temp file makes the write fail.
        fs::create_dir(store.findings_dir.join(format!("{id}.json.tmp"))).unwrap();
        assert!(
            store
                .override_severity(&id, Severity::Low, "r".into())
                .is_err()
        );
        assert_eq!(store.list()[0].severity, Severity::High);
        assert_eq!(store.get(&id).unwrap().severity, Severity::High);
    }

    #[test]
    fn evidence_is_owner_only_recorded_and_survives_reopening() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &std::path::Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let (mut store, dir) = test_store();
        let id = store.insert(make_finding("x", Severity::High)).unwrap();
        store
            .attach_evidence(&id, "response.txt", b"HTTP 200")
            .unwrap()
            .expect("the finding exists");

        let evidence_dir = evidence::finding_dir(dir.path(), &id);
        let file = evidence_dir.join("response.txt");
        assert_eq!(fs::read(&file).unwrap(), b"HTTP 200");
        assert_eq!(mode(&dir.path().join("evidence")), 0o700);
        assert_eq!(mode(&evidence_dir), 0o700);
        assert_eq!(mode(&file), 0o600);

        let reopened = FindingStore::new(dir.path().join("findings")).unwrap();
        let attached = reopened.get(&id).unwrap().attachments;
        assert_eq!(attached.len(), 1);
        assert_eq!(attached[0].name, "response.txt");
        assert_eq!(attached[0].size, 8);
        assert_eq!(attached[0].media_type, "text/plain");
    }

    #[test]
    fn evidence_never_replaces_a_file() {
        let (mut store, dir) = test_store();
        let id = store.insert(make_finding("x", Severity::High)).unwrap();
        store.attach_evidence(&id, "a.txt", b"first").unwrap();
        // A file the finding does not know about is left alone too.
        let evidence_dir = evidence::finding_dir(dir.path(), &id);
        fs::write(evidence_dir.join("b.txt"), "first").unwrap();
        for name in ["a.txt", "b.txt"] {
            let result = store.attach_evidence(&id, name, b"second");
            assert!(matches!(result, Err(EvidenceError::BadName(_))), "{name}");
            assert_eq!(fs::read(evidence_dir.join(name)).unwrap(), b"first");
        }
        assert_eq!(store.get(&id).unwrap().attachments.len(), 1);
    }

    #[test]
    fn evidence_of_an_unknown_id_is_not_saved() {
        let (mut store, dir) = test_store();
        let unknown = uuid::Uuid::new_v4().to_string();
        for id in [unknown.as_str(), "../findings"] {
            assert!(store.attach_evidence(id, "a", b"x").unwrap().is_none());
        }
        assert!(!dir.path().join("evidence").exists());
    }

    #[test]
    fn evidence_file_is_removed_when_the_finding_is_not_updated() {
        let (mut store, dir) = test_store();
        let id = store.insert(make_finding("x", Severity::High)).unwrap();
        // A directory in the place of the temp file makes the update fail.
        fs::create_dir(store.findings_dir.join(format!("{id}.json.tmp"))).unwrap();
        let result = store.attach_evidence(&id, "a.txt", b"x");
        assert!(matches!(result, Err(EvidenceError::Failed(_))));
        assert!(
            !evidence::finding_dir(dir.path(), &id)
                .join("a.txt")
                .exists()
        );
        assert!(store.get(&id).unwrap().attachments.is_empty());
    }

    #[test]
    fn delete_removes_only_the_evidence_of_that_finding() {
        let (mut store, dir) = test_store();
        let gone = store.insert(make_finding("gone", Severity::High)).unwrap();
        let kept = store.insert(make_finding("kept", Severity::High)).unwrap();
        for id in [&gone, &kept] {
            store.attach_evidence(id, "a.txt", b"x").unwrap();
        }
        assert!(store.delete(&gone));
        assert!(!evidence::finding_dir(dir.path(), &gone).exists());
        assert!(
            evidence::finding_dir(dir.path(), &kept)
                .join("a.txt")
                .exists()
        );
    }

    #[test]
    fn evidence_symlinks_are_not_followed() {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        let precious = outside.path().join("precious.txt");
        fs::write(&precious, "x").unwrap();
        let (mut store, dir) = test_store();

        // A link in the place of the finding's own directory.
        let id = store.insert(make_finding("one", Severity::High)).unwrap();
        fs::create_dir(dir.path().join("evidence")).unwrap();
        symlink(outside.path(), evidence::finding_dir(dir.path(), &id)).unwrap();
        assert!(store.attach_evidence(&id, "a.txt", b"x").is_err());
        assert!(store.delete(&id));
        assert!(precious.exists());

        // A link in the place of the whole evidence directory.
        let id = store.insert(make_finding("two", Severity::High)).unwrap();
        fs::remove_dir(dir.path().join("evidence")).unwrap();
        symlink(outside.path(), dir.path().join("evidence")).unwrap();
        fs::create_dir(outside.path().join(&id)).unwrap();
        assert!(store.attach_evidence(&id, "a.txt", b"x").is_err());
        assert!(!store.delete(&id));
        assert!(outside.path().join(&id).exists());
        // The finding stays, so the deletion can be tried again.
        assert!(store.get(&id).is_some());
    }

    #[test]
    fn delete_evicts_fingerprint() {
        let (mut store, _dir) = test_store();
        let (id, inserted) = store
            .insert_dedup(make_finding("XSS", Severity::High))
            .unwrap();
        assert!(inserted);

        assert!(store.delete(&id));

        // After delete, the same finding can be insert_dedup'd as new.
        let (_id2, inserted2) = store
            .insert_dedup(make_finding("XSS", Severity::High))
            .unwrap();
        assert!(inserted2);
        assert_eq!(store.list().len(), 1);
    }

    #[test]
    fn dedup_index_survives_duplicate_save_then_delete() {
        // Two manual saves of identical content both persist (manual always
        // inserts). Deleting the one the index happens to point at must NOT
        // orphan the fingerprint - the other copy still represents it, so a
        // later insert_dedup of that content is still skipped.
        let (mut store, _dir) = test_store();
        let _id_a = store.insert(make_finding("dup", Severity::High)).unwrap();
        let id_b = store.insert(make_finding("dup", Severity::High)).unwrap();
        assert_eq!(store.list().len(), 2);

        assert!(store.delete(&id_b));
        let (_id, inserted) = store
            .insert_dedup(make_finding("dup", Severity::High))
            .unwrap();
        assert!(
            !inserted,
            "fingerprint must remain live while a duplicate still exists"
        );
        assert_eq!(store.list().len(), 1);
    }

    #[test]
    fn base_dir_is_findings_parent() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("engagements").join("acme");
        let store = FindingStore::new(base.join("findings")).unwrap();
        assert_eq!(store.base_dir(), base);
    }
}
