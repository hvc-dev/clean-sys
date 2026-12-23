use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use crate::config::AppConfig;
use crate::error::CleanError;
use crate::executor::current_process_euid;
use crate::fs_utils::{is_tree_older_than, path_size_bytes};
use crate::types::{CleanAction, CleanContext, CleanItem, CleanerModule, RiskTier, ScanSummary};

/// Prefixes in `/tmp` belonging to active desktop/IPC/system sessions that must never be touched.
const SKIPPED_TEMP_PREFIXES: &[&str] = &[
    ".",
    "systemd-private-",
    "ssh-",
    "snap-",
    "snap.",
    "tmux-",
    "pulse-",
    "dbus-",
    "orbit-",
    "wayland-",
];

/// Cleans stale user-owned temporary files in `/tmp`.
pub struct TempCleaner {
    tmp_dir: PathBuf,
    current_uid: Option<u32>,
    now: Option<SystemTime>,
}

impl Default for TempCleaner {
    fn default() -> Self {
        Self::new()
    }
}

impl TempCleaner {
    pub fn new() -> Self {
        Self {
            tmp_dir: PathBuf::from("/tmp"),
            current_uid: effective_target_uid(),
            now: None,
        }
    }

    /// Create a `TempCleaner` targeting a custom directory and UID (for unit tests).
    pub fn with_overrides(
        tmp_dir: PathBuf,
        current_uid: Option<u32>,
        now: Option<SystemTime>,
    ) -> Self {
        Self {
            tmp_dir,
            current_uid,
            now,
        }
    }
}

impl CleanerModule for TempCleaner {
    fn id(&self) -> &'static str {
        "temp"
    }

    fn display_name(&self) -> &'static str {
        "Stale User Temp Files (/tmp)"
    }

    fn default_tier(&self) -> RiskTier {
        RiskTier::Tier1Safe
    }

    fn is_enabled(&self, config: &AppConfig) -> bool {
        config.modules.temp
    }

    fn scan(&self, ctx: &CleanContext<'_>) -> Result<ScanSummary, CleanError> {
        let mut items = Vec::new();
        let mut warnings = Vec::new();

        if !self.tmp_dir.is_dir() {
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
            Duration::from_secs(ctx.config.general.temp_max_age_days.saturating_mul(86_400));

        let entries = match fs::read_dir(&self.tmp_dir) {
            Ok(e) => e,
            Err(err) => {
                warnings.push(format!("Cannot read {}: {err}", self.tmp_dir.display()));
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
            let path = entry.path();
            let name = entry.file_name();
            let name_str = name.to_string_lossy();

            if should_skip_temp_name(&name_str) {
                continue;
            }

            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };

            // Never touch sockets, FIFOs, block/char devices, or symlinks in /tmp.
            let ft = meta.file_type();
            if !(ft.is_file() || ft.is_dir()) {
                continue;
            }

            // Only clean files owned by the target user, even when running elevated (e.g. via sudo).
            if let Some(uid) = self.current_uid
                && meta.uid() != uid
            {
                continue;
            }

            if !is_tree_older_than(&path, max_age, now) {
                continue;
            }

            let size = path_size_bytes(&path);

            items.push(CleanItem {
                id: format!("temp:{name_str}"),
                module: self.id().to_string(),
                description: format!("Stale temp entry: {}", path.display()),
                path: Some(path.clone()),
                size_bytes: size,
                tier: RiskTier::Tier1Safe,
                action: CleanAction::RemovePath { path },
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

fn should_skip_temp_name(name: &str) -> bool {
    SKIPPED_TEMP_PREFIXES
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

fn effective_target_uid() -> Option<u32> {
    let euid = current_process_euid()?;
    if euid == 0 {
        for var in ["SUDO_UID", "PKEXEC_UID"] {
            if let Ok(val) = std::env::var(var)
                && let Ok(uid) = val.trim().parse::<u32>()
            {
                return Some(uid);
            }
        }
    }
    Some(euid)
}
