use std::fs;
use std::path::{Path, PathBuf};

use crate::config::AppConfig;
use crate::error::CleanError;
use crate::types::{CleanAction, CleanContext, CleanItem, CleanerModule, RiskTier, ScanSummary};

/// Removes disabled old Snap package revisions (`snap list --all` -> `Notes` contains `disabled`).
pub struct SnapCleaner {
    snaps_dir: PathBuf,
}

impl Default for SnapCleaner {
    fn default() -> Self {
        Self::new()
    }
}

impl SnapCleaner {
    pub fn new() -> Self {
        Self {
            snaps_dir: PathBuf::from("/var/lib/snapd/snaps"),
        }
    }

    /// Create a `SnapCleaner` with a custom `.snap` blob directory (for unit tests).
    pub fn with_snaps_dir(snaps_dir: PathBuf) -> Self {
        Self { snaps_dir }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisabledSnapRevision {
    pub name: String,
    pub version: String,
    pub revision: String,
}

impl CleanerModule for SnapCleaner {
    fn id(&self) -> &'static str {
        "snap"
    }

    fn display_name(&self) -> &'static str {
        "Disabled Snap Revisions"
    }

    fn default_tier(&self) -> RiskTier {
        RiskTier::Tier1Safe
    }

    fn is_enabled(&self, config: &AppConfig) -> bool {
        config.modules.snap
    }

    fn scan(&self, ctx: &CleanContext<'_>) -> Result<ScanSummary, CleanError> {
        let mut items = Vec::new();
        let mut warnings = Vec::new();

        if !ctx.runner.command_exists("snap") {
            return Ok(ScanSummary::new(
                self.id(),
                self.display_name(),
                self.default_tier(),
                items,
                warnings,
            ));
        }

        let output = ctx.runner.run("snap", &["list", "--all"])?;
        if !output.success {
            warnings.push(format!("snap list --all failed: {}", output.stderr.trim()));
            return Ok(ScanSummary::new(
                self.id(),
                self.display_name(),
                self.default_tier(),
                items,
                warnings,
            ));
        }

        for rev in parse_disabled_snaps(&output.stdout) {
            if ctx.safety.is_package_whitelisted(&rev.name) {
                continue;
            }
            let size_bytes = snap_blob_size(&self.snaps_dir, &rev.name, &rev.revision);
            items.push(CleanItem {
                id: format!("snap:{}:{}", rev.name, rev.revision),
                module: self.id().to_string(),
                description: format!(
                    "Remove disabled snap '{}' revision {} (v{})",
                    rev.name, rev.revision, rev.version
                ),
                path: None,
                size_bytes,
                tier: RiskTier::Tier1Safe,
                action: CleanAction::RunCommand {
                    program: "snap".to_string(),
                    args: vec![
                        "remove".to_string(),
                        rev.name,
                        format!("--revision={}", rev.revision),
                    ],
                    requires_root: !ctx.is_root,
                },
            });
        }

        Ok(ScanSummary::new(
            self.id(),
            self.display_name(),
            self.default_tier(),
            items,
            warnings,
        ))
    }
}

/// Parse `snap list --all` output and return entries marked as `disabled` in `Notes`.
pub fn parse_disabled_snaps(stdout: &str) -> Vec<DisabledSnapRevision> {
    let mut disabled = Vec::new();

    for (idx, line) in stdout.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Skip header row (`Name Version Rev Tracking Publisher Notes`)
        if idx == 0 && trimmed.starts_with("Name ") {
            continue;
        }

        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let name = cols[0];
        let version = cols[1];
        let revision = cols[2];
        let notes = cols[cols.len() - 1];

        let is_disabled = notes.split(',').any(|token| token.trim() == "disabled");
        if is_disabled && !revision.is_empty() {
            disabled.push(DisabledSnapRevision {
                name: name.to_string(),
                version: version.to_string(),
                revision: revision.to_string(),
            });
        }
    }

    disabled
}

fn snap_blob_size(snaps_dir: &Path, name: &str, rev: &str) -> u64 {
    let blob_path = snaps_dir.join(format!("{name}_{rev}.snap"));
    fs::metadata(blob_path).map(|m| m.len()).unwrap_or(0)
}
