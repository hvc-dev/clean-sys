use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime};

use chrono::{Local, NaiveDateTime, TimeZone};

use crate::config::AppConfig;
use crate::error::CleanError;
use crate::fs_utils::{is_older_than_mtime_and_ctime, path_size_bytes};
use crate::types::{CleanAction, CleanContext, CleanItem, CleanerModule, RiskTier, ScanSummary};

/// Cleans expired entries from FreeDesktop Trash (`~/.local/share/Trash`).
pub struct TrashCleaner {
    now: Option<SystemTime>,
}

impl Default for TrashCleaner {
    fn default() -> Self {
        Self::new()
    }
}

impl TrashCleaner {
    pub fn new() -> Self {
        Self { now: None }
    }

    /// Create a `TrashCleaner` with an explicit clock (useful for deterministic unit tests).
    pub fn with_clock(now: SystemTime) -> Self {
        Self { now: Some(now) }
    }
}

impl CleanerModule for TrashCleaner {
    fn id(&self) -> &'static str {
        "trash"
    }

    fn display_name(&self) -> &'static str {
        "Expired User Trash"
    }

    fn default_tier(&self) -> RiskTier {
        RiskTier::Tier1Safe
    }

    fn is_enabled(&self, config: &AppConfig) -> bool {
        config.modules.trash
    }

    fn scan(&self, ctx: &CleanContext<'_>) -> Result<ScanSummary, CleanError> {
        let mut items = Vec::new();
        let mut warnings = Vec::new();

        let trash_root = ctx.home_dir.join(".local").join("share").join("Trash");
        let files_dir = trash_root.join("files");
        let info_dir = trash_root.join("info");

        if !files_dir.is_dir() {
            return Ok(ScanSummary::new(
                self.id(),
                self.display_name(),
                self.default_tier(),
                items,
                warnings,
            ));
        }

        let now = self.now.unwrap_or_else(SystemTime::now);
        let max_age =
            Duration::from_secs(ctx.config.general.trash_max_age_days.saturating_mul(86_400));

        let entries = match fs::read_dir(&files_dir) {
            Ok(e) => e,
            Err(err) => {
                warnings.push(format!("Cannot read {}: {err}", files_dir.display()));
                return Ok(ScanSummary::new(
                    self.id(),
                    self.display_name(),
                    self.default_tier(),
                    items,
                    warnings,
                ));
            }
        };

        for entry in entries.flatten() {
            let file_path = entry.path();
            let file_name = entry.file_name();
            let name_str = file_name.to_string_lossy();
            let trashinfo_path = info_dir.join(format!("{name_str}.trashinfo"));

            let is_expired = if trashinfo_path.is_file() {
                is_trashinfo_expired(&trashinfo_path, max_age, now)
                    .unwrap_or_else(|| is_older_than_mtime_and_ctime(&file_path, max_age, now))
            } else {
                is_older_than_mtime_and_ctime(&file_path, max_age, now)
            };

            if !is_expired {
                continue;
            }

            let mut paths = vec![file_path.clone()];
            let mut total_size = path_size_bytes(&file_path);
            if trashinfo_path.is_file() {
                total_size = total_size.saturating_add(path_size_bytes(&trashinfo_path));
                paths.push(trashinfo_path);
            }

            items.push(CleanItem {
                id: format!("trash:{name_str}"),
                module: self.id().to_string(),
                description: format!("Expired trash item: {name_str}"),
                path: Some(file_path),
                size_bytes: total_size,
                tier: RiskTier::Tier1Safe,
                action: CleanAction::RemovePaths { paths },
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

/// Parse FreeDesktop `.trashinfo` `DeletionDate=YYYY-MM-DDTHH:MM:SS` and check expiration.
fn is_trashinfo_expired(info_path: &Path, max_age: Duration, now: SystemTime) -> Option<bool> {
    let content = fs::read_to_string(info_path).ok()?;
    for line in content.lines() {
        if let Some(date_str) = line.strip_prefix("DeletionDate=") {
            let trimmed = date_str.trim();
            let naive = NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S").ok()?;
            let local_dt = Local.from_local_datetime(&naive).single()?;
            let deleted_at = SystemTime::from(local_dt);
            return Some(
                now.duration_since(deleted_at)
                    .map(|elapsed| elapsed >= max_age)
                    .unwrap_or(false),
            );
        }
    }
    None
}
