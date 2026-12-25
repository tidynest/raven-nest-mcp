//! Engagement scoping - switch the active findings store (and target store)
//! between per-engagement subdirectories so findings, discovery data, and
//! reports for different clients/targets stay separated.
//!
//! An engagement is just a namespace: `{output_dir}/engagements/{name}/`. Its
//! `findings/` subdirectory backs a [`FindingStore`] and its `targets/`
//! subdirectory backs a [`TargetStore`](raven_report::targets::TargetStore);
//! switching swaps the server's active stores to point there, and report
//! generation follows via [`FindingStore::base_dir`]. The filesystem is the
//! source of truth - there is no in-memory engagement registry, and the
//! "active" engagement is derived from the store's current path rather than
//! tracked separately.

use crate::tools::findings::success_with;
use raven_core::{config::RavenConfig, safety};
use raven_report::store::FindingStore;
use raven_report::targets::TargetStore;
use rmcp::{model::CallToolResult, schemars};
use std::path::{Path, PathBuf};
use std::sync::RwLock;

/// MCP request schema for `set_engagement`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetEngagementRequest {
    #[schemars(description = "Engagement name (letters, digits, '-', '_', '.')")]
    pub name: String,
}

/// `{output_dir}/engagements`.
fn engagements_root(config: &RavenConfig) -> PathBuf {
    PathBuf::from(&config.execution.output_dir).join("engagements")
}

/// Name of the engagement whose store is rooted at `base_dir`, or `None` for
/// the default unscoped store.
fn engagement_at<'a>(base_dir: &'a Path, config: &RavenConfig) -> Option<&'a str> {
    base_dir
        .strip_prefix(engagements_root(config))
        .ok()?
        .to_str()
}

/// The custom finding fields the config allows in the active engagement.
pub fn allowed_custom_fields<'a>(
    store: &RwLock<FindingStore>,
    config: &'a RavenConfig,
) -> Result<&'a [String], rmcp::ErrorData> {
    let store = store
        .read()
        .map_err(|_| rmcp::ErrorData::internal_error("store lock poisoned", None))?;
    Ok(config
        .findings
        .allowed_fields(engagement_at(store.base_dir(), config)))
}

/// Validate an engagement name so it maps to exactly one subdirectory and can't
/// escape the engagements root. Rejects empty, `.`/`..`, and any character
/// outside `[A-Za-z0-9._-]` (so path separators, spaces, NUL, etc. are refused).
fn sanitize(name: &str) -> Result<&str, rmcp::ErrorData> {
    let n = name.trim();
    let ok = !n.is_empty()
        && n != "."
        && n != ".."
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if ok {
        Ok(n)
    } else {
        Err(rmcp::ErrorData::invalid_params(
            "engagement name must be non-empty and use only letters, digits, '-', '_', '.'"
                .to_string(),
            None,
        ))
    }
}

/// Switch the active stores to `{output_dir}/engagements/{name}/{findings,
/// targets}`, creating them (0700) on first use. Subsequent saved/auto-extracted
/// findings, discovery data, and generated reports scope to this engagement.
pub fn set_engagement(
    store: &RwLock<FindingStore>,
    targets: &RwLock<TargetStore>,
    config: &RavenConfig,
    req: SetEngagementRequest,
) -> Result<CallToolResult, rmcp::ErrorData> {
    let name = sanitize(&req.name)?;
    let dir = engagements_root(config).join(name);
    safety::ensure_dir_secure(&dir).map_err(|e| {
        rmcp::ErrorData::internal_error(format!("failed to create engagement dir: {e}"), None)
    })?;
    let new_store = FindingStore::new(dir.join("findings"))
        .map_err(|e| rmcp::ErrorData::internal_error(e, None))?;
    let new_targets = TargetStore::new(dir.join("targets"))
        .map_err(|e| rmcp::ErrorData::internal_error(e, None))?;
    let count = new_store.list().len();
    let target_count = new_targets.list().len();
    *store
        .write()
        .map_err(|_| rmcp::ErrorData::internal_error("store lock poisoned", None))? = new_store;
    *targets
        .write()
        .map_err(|_| rmcp::ErrorData::internal_error("target store lock poisoned", None))? =
        new_targets;
    Ok(success_with(
        format!(
            "Switched to engagement '{name}' ({count} existing finding(s), {target_count} tracked host(s))."
        ),
        serde_json::json!({ "engagement": name, "findings": count, "targets": target_count }),
    ))
}

/// List engagement subdirectories under `{output_dir}/engagements`, marking the
/// active one. `active` is null when the server is on the default unscoped store.
pub fn list_engagements(
    store: &RwLock<FindingStore>,
    config: &RavenConfig,
) -> Result<CallToolResult, rmcp::ErrorData> {
    let active = store
        .read()
        .map_err(|_| rmcp::ErrorData::internal_error("store lock poisoned", None))?
        .base_dir()
        .to_path_buf();

    let root = engagements_root(config);
    let mut names: Vec<String> = match std::fs::read_dir(&root) {
        Ok(entries) => entries
            .flatten()
            .filter(|e| e.path().is_dir())
            .filter_map(|e| e.file_name().into_string().ok())
            .collect(),
        Err(_) => Vec::new(),
    };
    names.sort();

    let active_name = engagement_at(&active, config);
    let text = if names.is_empty() {
        "No engagements yet. Use set_engagement to create one.".to_string()
    } else {
        names
            .iter()
            .map(|n| {
                if Some(n.as_str()) == active_name {
                    format!("* {n} (active)")
                } else {
                    format!("  {n}")
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    Ok(success_with(
        text,
        serde_json::json!({ "engagements": names, "active": active_name }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn setup() -> (
        Arc<RwLock<FindingStore>>,
        Arc<RwLock<TargetStore>>,
        RavenConfig,
        tempfile::TempDir,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let mut config = RavenConfig::default();
        config.execution.output_dir = dir.path().to_string_lossy().into_owned();
        let store = Arc::new(RwLock::new(
            FindingStore::new(dir.path().join("findings")).unwrap(),
        ));
        let targets = Arc::new(RwLock::new(
            TargetStore::new(dir.path().join("targets")).unwrap(),
        ));
        (store, targets, config, dir)
    }

    #[test]
    fn sanitize_rejects_traversal_and_empty() {
        assert!(sanitize("../etc").is_err());
        assert!(sanitize("a/b").is_err());
        assert!(sanitize("").is_err());
        assert!(sanitize(".").is_err());
        assert!(sanitize("..").is_err());
        // valid names are trimmed and accepted
        assert_eq!(sanitize(" acme-corp_1.0 ").unwrap(), "acme-corp_1.0");
    }

    #[test]
    fn set_engagement_switches_store_base() {
        let (store, targets, config, dir) = setup();
        set_engagement(
            &store,
            &targets,
            &config,
            SetEngagementRequest {
                name: "acme".into(),
            },
        )
        .unwrap();
        let expected = dir.path().join("engagements").join("acme");
        assert_eq!(store.read().unwrap().base_dir(), expected);
        assert_eq!(targets.read().unwrap().base_dir(), expected.join("targets"));
    }

    #[test]
    fn custom_fields_follow_the_active_engagement() {
        let (store, targets, mut config, _dir) = setup();
        config.findings.custom_fields = vec!["business_impact".into()];
        config.findings.engagements.insert(
            "acme".into(),
            raven_core::config::EngagementFindingsConfig {
                custom_fields: vec!["affected_users".into()],
            },
        );
        let allowed = |config| allowed_custom_fields(&store, config).unwrap().to_vec();
        assert_eq!(allowed(&config), ["business_impact"]);
        for (name, field) in [("acme", "affected_users"), ("beta", "business_impact")] {
            let req = SetEngagementRequest { name: name.into() };
            set_engagement(&store, &targets, &config, req).unwrap();
            assert_eq!(allowed(&config), [field]);
        }
    }

    #[test]
    fn list_marks_active_engagement() {
        let (store, targets, config, _dir) = setup();
        for name in ["beta", "alpha"] {
            set_engagement(
                &store,
                &targets,
                &config,
                SetEngagementRequest { name: name.into() },
            )
            .unwrap();
        }
        // Active is the last switched-to engagement (alpha).
        let res = list_engagements(&store, &config).unwrap();
        let structured = res.structured_content.unwrap();
        assert_eq!(structured["active"].as_str(), Some("alpha"));
        assert_eq!(structured["engagements"].as_array().unwrap().len(), 2);
    }
}
