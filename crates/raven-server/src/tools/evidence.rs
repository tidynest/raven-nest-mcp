//! Handler for `attach_evidence` - keep a file with a finding.
//!
//! The bytes come from the call itself or from a file under `output_dir`. The
//! store writes them and records them on the finding, see
//! [`raven_report::evidence`].

use crate::tools::findings::{success_with, unknown_finding};
use raven_core::config::RavenConfig;
use raven_report::evidence::{self, EvidenceError};
use raven_report::store::FindingStore;
use rmcp::{model::CallToolResult, schemars};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::RwLock;

/// Files that can hold cracked passwords, by their whole name. John writes them
/// to its log when `LogCrackedPasswords` is on.
const CRACKED_PASSWORD_NAMES: [&str; 1] = ["john.log"];

/// Endings of potfiles, where a cracker keeps each hash with its password:
/// `john.pot` of `run_john`, and `hashcat.pot` and `hashcat.potfile`.
const CRACKED_PASSWORD_ENDINGS: [&str; 2] = [".pot", ".potfile"];

/// MCP request schema for `attach_evidence`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AttachEvidenceRequest {
    #[schemars(description = "Finding ID")]
    pub finding_id: String,
    #[schemars(description = "File name to store it under (letters, digits, '.', '-', '_')")]
    pub name: String,
    #[schemars(description = "Text of the file. Give this or source_path, not both")]
    pub content: Option<String>,
    #[schemars(
        description = "Path of a file in the output directory to copy. A relative path starts from the server's working directory"
    )]
    pub source_path: Option<String>,
}

/// Attach text or a copy of a file to a finding.
pub fn attach_evidence(
    store: &RwLock<FindingStore>,
    config: &RavenConfig,
    req: AttachEvidenceRequest,
) -> Result<CallToolResult, rmcp::ErrorData> {
    let (field, data) = match (req.content, &req.source_path) {
        (Some(text), None) => ("content", text.into_bytes()),
        (None, Some(path)) => (
            "source_path",
            read_source(path, &config.execution.output_dir)?,
        ),
        _ => {
            return Err(rmcp::ErrorData::invalid_params(
                "invalid content and source_path - give exactly one of them",
                None,
            ));
        }
    };

    let mut store = store
        .write()
        .map_err(|_| rmcp::ErrorData::internal_error("store lock poisoned", None))?;
    let (finding, attachment) = store
        .attach_evidence(&req.finding_id, &req.name, &data)
        .map_err(|e| match e {
            EvidenceError::BadName(why) => {
                rmcp::ErrorData::invalid_params(format!("invalid name - {why}"), None)
            }
            EvidenceError::TooLarge(why) => {
                rmcp::ErrorData::invalid_params(format!("invalid {field} - {why}"), None)
            }
            EvidenceError::Failed(why) => rmcp::ErrorData::internal_error(why, None),
        })?
        .ok_or_else(|| unknown_finding(&req.finding_id))?;

    let path = evidence::finding_dir(store.base_dir(), &finding.id).join(&attachment.name);
    Ok(success_with(
        format!(
            "Evidence attached: {} ({} bytes)",
            path.display(),
            attachment.size
        ),
        serde_json::json!({
            "finding_id": finding.id,
            "target": finding.target,
            "path": path.display().to_string(),
            "attachment": attachment,
        }),
    ))
}

/// True if the name of `path` says that it can hold cracked passwords, in any
/// letter case. The content is not read, so a copy under another name passes.
fn can_hold_cracked_passwords(path: &Path) -> bool {
    let name = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    CRACKED_PASSWORD_NAMES.contains(&name.as_str())
        || CRACKED_PASSWORD_ENDINGS
            .iter()
            .any(|ending| name.ends_with(*ending))
}

/// Read a source file, which must be a regular file that really lies inside
/// `output_dir` once every symlink is resolved, and whose name is not one of a
/// file with cracked passwords.
///
/// The wordlist rule of `validate_file_path` is too wide here: A copy of a host
/// file would end up in a report. One message covers every path outside, so the
/// answer does not tell which files exist there. At most one byte over the size
/// limit is read, enough for the store to refuse the file.
fn read_source(source: &str, output_dir: &str) -> Result<Vec<u8>, rmcp::ErrorData> {
    let refused = || {
        rmcp::ErrorData::invalid_params(
            format!("invalid source_path - must be a readable, regular file inside {output_dir}"),
            None,
        )
    };
    let root = std::fs::canonicalize(output_dir).map_err(|e| {
        rmcp::ErrorData::internal_error(format!("output_dir cannot be resolved: {e}"), None)
    })?;
    let path = std::fs::canonicalize(source).map_err(|_| refused())?;
    if !path.starts_with(&root) {
        return Err(refused());
    }
    if super::is_private_file(&path, &root) {
        return Err(rmcp::ErrorData::invalid_params(
            "invalid source_path - the audit log and the cookie file cannot be attached",
            None,
        ));
    }
    // A symlink counts under its own name and under the name it leads to.
    if [Path::new(source), path.as_path()]
        .into_iter()
        .any(can_hold_cracked_passwords)
    {
        return Err(rmcp::ErrorData::invalid_params(
            "invalid source_path - this file can hold cracked passwords, which would end up next to a report, so it cannot be attached",
            None,
        ));
    }

    // The path is resolved, so a symlink here means it was swapped just now.
    // O_NONBLOCK keeps a named pipe from hanging the call.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
        .map_err(|_| refused())?;
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err(refused());
    }
    let mut data = Vec::new();
    file.take(evidence::MAX_FILE_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(|e| {
            rmcp::ErrorData::internal_error(format!("source_path cannot be read: {e}"), None)
        })?;
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use raven_report::finding::{Finding, Severity};
    use rmcp::model::ErrorCode;
    use std::fs;
    use std::os::unix::fs::symlink;

    /// A store and config on one temp directory, with the ID of a saved finding.
    fn setup() -> (RwLock<FindingStore>, RavenConfig, String, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let mut config = RavenConfig::default();
        config.execution.output_dir = dir.path().to_string_lossy().into_owned();
        let store = RwLock::new(FindingStore::new(dir.path().join("findings")).unwrap());
        let id = saved_finding(&store);
        (store, config, id, dir)
    }

    fn saved_finding(store: &RwLock<FindingStore>) -> String {
        let finding = Finding::new(
            "XSS".into(),
            Severity::High,
            "d".into(),
            "app.example.com".into(),
            "nuclei".into(),
        );
        store.write().unwrap().insert(finding).unwrap()
    }

    fn text_req(finding_id: &str, name: &str, content: &str) -> AttachEvidenceRequest {
        AttachEvidenceRequest {
            finding_id: finding_id.into(),
            name: name.into(),
            content: Some(content.into()),
            source_path: None,
        }
    }

    fn file_req(finding_id: &str, source: &Path) -> AttachEvidenceRequest {
        AttachEvidenceRequest {
            finding_id: finding_id.into(),
            name: "copy.bin".into(),
            content: None,
            source_path: Some(source.to_string_lossy().into_owned()),
        }
    }

    /// The call is refused as an invalid parameter and `part` is in the message.
    fn assert_refused(result: Result<CallToolResult, rmcp::ErrorData>, part: &str) {
        let err = result.unwrap_err();
        assert_eq!(err.code, ErrorCode::INVALID_PARAMS);
        assert!(err.message.contains(part), "{}", err.message);
    }

    #[test]
    fn text_and_files_are_attached() {
        let (store, config, id, dir) = setup();
        let result = attach_evidence(&store, &config, text_req(&id, "a.txt", "HTTP 200")).unwrap();
        let structured = result.structured_content.unwrap();
        assert_eq!(structured["attachment"]["media_type"], "text/plain");
        let path = structured["path"].as_str().unwrap();
        assert_eq!(fs::read(path).unwrap(), b"HTTP 200");

        // Bytes that are not text, through a symlink that stays inside.
        let bytes: [u8; 3] = [0xff, 0x00, 0x89];
        let source = dir.path().join("shot");
        fs::write(&source, bytes).unwrap();
        let link = dir.path().join("link");
        symlink(&source, &link).unwrap();
        attach_evidence(&store, &config, file_req(&id, &link)).unwrap();
        let copy = evidence::finding_dir(dir.path(), &id).join("copy.bin");
        assert_eq!(fs::read(copy).unwrap(), bytes);

        let finding = store.read().unwrap().get(&id).unwrap();
        let names: Vec<&str> = finding
            .attachments
            .iter()
            .map(|a| a.name.as_str())
            .collect();
        assert_eq!(names, ["a.txt", "copy.bin"]);
    }

    #[test]
    fn bad_requests_are_refused_naming_the_field() {
        let (store, config, id, _dir) = setup();
        let attach = |req| attach_evidence(&store, &config, req);
        attach(text_req(&id, "a.txt", "x")).unwrap();
        assert_refused(attach(text_req(&id, "a.txt", "y")), "invalid name");
        assert_refused(attach(text_req(&id, "../a.txt", "x")), "invalid name");
        assert_refused(
            attach(text_req("not-a-uuid", "b", "x")),
            "invalid finding_id",
        );

        let mut neither = text_req(&id, "b", "x");
        neither.content = None;
        assert_refused(attach(neither), "exactly one");
        let mut both = text_req(&id, "b", "x");
        both.source_path = Some("b".into());
        assert_refused(attach(both), "exactly one");
    }

    #[test]
    fn sources_outside_the_output_directory_are_refused() {
        let (store, config, id, dir) = setup();
        let outside = tempfile::tempdir().unwrap();
        let host_file = outside.path().join("host.txt");
        fs::write(&host_file, "x").unwrap();
        let link = dir.path().join("link");
        symlink(&host_file, &link).unwrap();
        let outside_name = outside.path().file_name().unwrap();
        let traversal = dir.path().join("..").join(outside_name).join("host.txt");

        for source in [
            host_file.as_path(),
            link.as_path(),
            traversal.as_path(),
            dir.path(),
            dir.path().join("missing").as_path(),
            Path::new("/dev/null"),
        ] {
            let result = attach_evidence(&store, &config, file_req(&id, source));
            assert_refused(result, "invalid source_path");
        }
        assert!(!dir.path().join("evidence").exists());
    }

    #[test]
    fn the_servers_own_private_files_are_refused() {
        let (store, config, id, dir) = setup();
        for name in super::super::PRIVATE_FILES {
            let file = dir.path().join(name);
            fs::write(&file, "x").unwrap();
            let link = dir.path().join("link");
            symlink(&file, &link).unwrap();
            for source in [&file, &link] {
                let result = attach_evidence(&store, &config, file_req(&id, source));
                assert_refused(result, "cannot be attached");
            }
            fs::remove_file(&link).unwrap();
        }
    }

    /// Under its own name, through a symlink with a harmless name, and through a
    /// symlink that is itself named like a potfile.
    #[test]
    fn files_with_cracked_passwords_are_refused() {
        let (store, config, id, dir) = setup();
        let attach = |source: &Path| attach_evidence(&store, &config, file_req(&id, source));
        let link = dir.path().join("link");
        for name in [
            "john.pot",
            "John.POT",
            "secure.pot",
            "hashcat.pot",
            "hashcat.potfile",
            "john.log",
        ] {
            let file = dir.path().join(name);
            fs::write(&file, "hash:password").unwrap();
            symlink(&file, &link).unwrap();
            for source in [&file, &link] {
                assert_refused(attach(source), "can hold cracked passwords");
            }
            fs::remove_file(&link).unwrap();
        }
        let plain = dir.path().join("plain");
        fs::write(&plain, "x").unwrap();
        let named = dir.path().join("link.pot");
        symlink(&plain, &named).unwrap();
        assert_refused(attach(&named), "can hold cracked passwords");
        assert!(!dir.path().join("evidence").exists());
    }

    /// Only the whole name or the ending counts.
    #[test]
    fn names_that_only_resemble_a_potfile_are_attached() {
        for name in ["depot", "pot", "john.pot.txt", "my-john.log"] {
            let (store, config, id, dir) = setup();
            let source = dir.path().join(name);
            fs::write(&source, "x").unwrap();
            let result = attach_evidence(&store, &config, file_req(&id, &source));
            assert!(result.is_ok(), "{name}: {result:?}");
        }
    }

    #[test]
    fn a_source_over_the_limit_is_refused() {
        let (store, config, id, dir) = setup();
        let source = dir.path().join("big");
        // Sparse, so the test writes next to nothing.
        let file = fs::File::create(&source).unwrap();
        file.set_len(evidence::MAX_FILE_BYTES + 1).unwrap();
        let result = attach_evidence(&store, &config, file_req(&id, &source));
        assert_refused(
            result,
            "invalid source_path - a file may hold at most 10 MiB",
        );
        assert!(!dir.path().join("evidence").exists());
    }

    #[test]
    fn evidence_follows_the_engagement() {
        let (default_store, config, default_id, dir) = setup();
        let base = dir.path().join("engagements").join("acme");
        let store = RwLock::new(FindingStore::new(base.join("findings")).unwrap());
        let id = saved_finding(&store);
        attach_evidence(&store, &config, text_req(&id, "a.txt", "x")).unwrap();
        assert!(evidence::finding_dir(&base, &id).join("a.txt").exists());
        assert!(!dir.path().join("evidence").exists());
        // A finding of one engagement is unknown in another.
        let result = attach_evidence(&store, &config, text_req(&default_id, "a.txt", "x"));
        assert_refused(result, "invalid finding_id");
        assert!(
            default_store
                .read()
                .unwrap()
                .get(&default_id)
                .unwrap()
                .attachments
                .is_empty()
        );
    }
}
