//! Evidence files attached to findings.
//!
//! Each file lives at `{base_dir}/evidence/{finding_id}/{name}`, next to the
//! findings directory, so every engagement keeps its own. The finding records
//! what is attached. [`FindingStore`](crate::store::FindingStore) calls in here
//! to add files and to remove them with their finding.

use crate::finding::Attachment;
use raven_core::safety;
use std::path::{Path, PathBuf};
use std::{fs, io};

const MIB: u64 = 1024 * 1024;
/// Largest evidence file accepted.
pub const MAX_FILE_BYTES: u64 = 10 * MIB;
/// Most that the evidence files of one finding may add up to.
const MAX_FINDING_BYTES: u64 = 50 * MIB;
/// Longest file name accepted.
const MAX_NAME_LEN: usize = 100;

/// Name of the evidence directory under the store's base directory.
const EVIDENCE_DIR: &str = "evidence";

/// Why an evidence file was not attached.
#[derive(Debug)]
pub enum EvidenceError {
    /// The name is malformed or already in use.
    BadName(String),
    /// The file is over a size limit.
    TooLarge(String),
    /// The disk refused, or the finding could not be read or updated.
    Failed(String),
}

/// The directory that holds the evidence files of one finding.
pub fn finding_dir(base_dir: &Path, finding_id: &str) -> PathBuf {
    base_dir.join(EVIDENCE_DIR).join(finding_id)
}

/// Link to an attachment, relative to the base directory reports are written to.
pub(crate) fn link(finding_id: &str, attachment: &Attachment) -> String {
    format!(
        "{EVIDENCE_DIR}/{}/{}",
        url_segment(finding_id),
        url_segment(&attachment.name)
    )
}

/// Percent-encode everything but letters, digits, `.`, `_` and `-`. A checked
/// name passes unchanged, one edited into the JSON by hand cannot break out of
/// the link.
fn url_segment(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'.' | b'_' | b'-' => char::from(b).to_string(),
            b if b.is_ascii_alphanumeric() => char::from(b).to_string(),
            b => format!("%{b:02X}"),
        })
        .collect()
}

/// Media type by file extension, for the reader of a report. Nothing checks
/// that the content matches.
pub(crate) fn media_type(name: &str) -> &'static str {
    let extension = name
        .rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase());
    match extension.as_deref() {
        Some("txt" | "log") => "text/plain",
        Some("html" | "htm") => "text/html",
        Some("md") => "text/markdown",
        Some("csv") => "text/csv",
        Some("json") => "application/json",
        Some("xml") => "application/xml",
        Some("pdf") => "application/pdf",
        Some("pcap") => "application/vnd.tcpdump.pcap",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        _ => "application/octet-stream",
    }
}

/// Refuse a new attachment for its name or its size, given those the finding
/// already has.
pub(crate) fn check(new: &Attachment, existing: &[Attachment]) -> Result<(), EvidenceError> {
    let name = &new.name;
    let well_formed = (1..=MAX_NAME_LEN).contains(&name.len())
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    if !well_formed {
        return Err(EvidenceError::BadName(format!(
            "use 1 to {MAX_NAME_LEN} letters, digits, '.', '-' or '_', with no leading '.'"
        )));
    }
    if existing.iter().any(|a| a.name == *name) {
        return Err(name_taken(name));
    }
    if new.size > MAX_FILE_BYTES {
        return Err(EvidenceError::TooLarge(format!(
            "a file may hold at most {} MiB",
            MAX_FILE_BYTES / MIB
        )));
    }
    let total = existing
        .iter()
        .fold(new.size, |sum, a| sum.saturating_add(a.size));
    if total > MAX_FINDING_BYTES {
        return Err(EvidenceError::TooLarge(format!(
            "the files of one finding may add up to at most {} MiB",
            MAX_FINDING_BYTES / MIB
        )));
    }
    Ok(())
}

fn name_taken(name: &str) -> EvidenceError {
    EvidenceError::BadName(format!("the finding already has a file '{name}'"))
}

/// Refuse a path that holds something else than a directory, a symlink
/// included. One that does not exist passes.
fn refuse_non_dir(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_dir() => Err(io::Error::other(format!(
            "{} is not a directory",
            path.display()
        ))),
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Write an evidence file that passed [`check`] and return its path. Never
/// replaces a file.
pub(crate) fn save(
    base_dir: &Path,
    finding_id: &str,
    name: &str,
    data: &[u8],
) -> Result<PathBuf, EvidenceError> {
    let failed = |e: io::Error| EvidenceError::Failed(format!("evidence file not saved: {e}"));
    let dir = finding_dir(base_dir, finding_id);
    refuse_non_dir(&base_dir.join(EVIDENCE_DIR)).map_err(failed)?;
    refuse_non_dir(&dir).map_err(failed)?;
    safety::ensure_dir_secure(&dir).map_err(failed)?;

    let path = dir.join(name);
    if path.symlink_metadata().is_ok() {
        return Err(name_taken(name));
    }
    if let Err(e) = safety::write_file_secure(&path, data) {
        let _ = fs::remove_file(&path);
        return Err(failed(e));
    }
    Ok(path)
}

/// Remove the evidence directory of one finding, if it has one. A symlink is
/// never followed: `remove_dir_all` takes the link away, not what it points at.
pub(crate) fn remove(base_dir: &Path, finding_id: &str) -> io::Result<()> {
    refuse_non_dir(&base_dir.join(EVIDENCE_DIR))?;
    match fs::remove_dir_all(finding_dir(base_dir, finding_id)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_that_could_leave_the_directory_are_refused() {
        let long = "a".repeat(MAX_NAME_LEN + 1);
        for bad in [
            "",
            ".",
            "..",
            ".htaccess",
            "../x",
            "a/b",
            "a\\b",
            "a b",
            "å.txt",
            "a\n",
            long.as_str(),
        ] {
            let result = check(&Attachment::new(bad, 1), &[]);
            assert!(matches!(result, Err(EvidenceError::BadName(_))), "{bad:?}");
        }
        for good in ["a", "login_page-2.html", "a..b", &long[1..]] {
            assert!(check(&Attachment::new(good, 1), &[]).is_ok(), "{good:?}");
        }
    }

    #[test]
    fn size_is_capped_per_file_and_per_finding() {
        let file = |name: &str, size| Attachment::new(name, size);
        let too_large =
            |result: Result<(), EvidenceError>| matches!(result, Err(EvidenceError::TooLarge(_)));
        assert!(check(&file("a", MAX_FILE_BYTES), &[]).is_ok());
        assert!(too_large(check(&file("a", MAX_FILE_BYTES + 1), &[])));

        let existing = [file("big", MAX_FINDING_BYTES - 5)];
        assert!(check(&file("a", 5), &existing).is_ok());
        assert!(too_large(check(&file("a", 6), &existing)));
    }

    #[test]
    fn link_is_encoded() {
        let good = Attachment::new("page_1.html", 1);
        assert_eq!(link("5e2f", &good), "evidence/5e2f/page_1.html");
        let edited = Attachment::new("a) \"<b>/c", 1);
        assert_eq!(link("5e2f", &edited), "evidence/5e2f/a%29%20%22%3Cb%3E%2Fc");
    }

    #[test]
    fn media_type_comes_from_the_extension() {
        assert_eq!(media_type("Shot.PNG"), "image/png");
        assert_eq!(media_type("response.txt"), "text/plain");
        assert_eq!(media_type("png"), "application/octet-stream");
        assert_eq!(media_type("dump.bin"), "application/octet-stream");
    }
}
