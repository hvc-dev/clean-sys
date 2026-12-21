use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::CleanError;

/// Top-level application configuration stored in `~/.config/clean-sys/config.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub general: GeneralConfig,
    pub modules: ModuleToggleConfig,
    pub whitelist: WhitelistConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GeneralConfig {
    /// Minimum age (in days) before items inside Trash are eligible for deletion.
    pub trash_max_age_days: u64,
    /// Minimum age (in days) for `/tmp` user-owned files to be considered stale.
    pub temp_max_age_days: u64,
    /// Minimum age (in days) for installer/archive files in `~/Downloads` to be flagged.
    pub downloads_max_age_days: u64,
    /// Minimum size (in MiB) for large files reported by the file scanner.
    pub large_file_min_mb: u64,
    /// Minimum inactivity age (in days) before suggesting unused applications.
    pub unused_app_days: u64,
    /// Systemd journal retention period in days.
    pub journal_max_age_days: u64,
    /// Systemd journal maximum size in MiB.
    pub journal_max_size_mb: u64,
    /// Free disk percentage threshold that triggers background alerts/cleanup.
    pub disk_threshold_percent: u8,
    /// Prefer moving personal files to FreeDesktop Trash instead of permanent deletion.
    pub use_trash_for_user_files: bool,
    /// Additional user directories (outside protected paths) to scan for duplicates/large files.
    pub extra_scan_dirs: Vec<String>,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            trash_max_age_days: 30,
            temp_max_age_days: 7,
            downloads_max_age_days: 60,
            large_file_min_mb: 200,
            unused_app_days: 90,
            journal_max_age_days: 14,
            journal_max_size_mb: 200,
            disk_threshold_percent: 15,
            use_trash_for_user_files: true,
            extra_scan_dirs: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ModuleToggleConfig {
    pub cache: bool,
    pub browser_cache: bool,
    pub trash: bool,
    pub journal: bool,
    pub apt: bool,
    pub snap: bool,
    pub temp: bool,
    pub flatpak: bool,
    pub devtools: bool,
    pub files: bool,
    pub apps: bool,
}

impl Default for ModuleToggleConfig {
    fn default() -> Self {
        Self {
            cache: true,
            browser_cache: true,
            trash: true,
            journal: true,
            apt: true,
            snap: true,
            temp: true,
            flatpak: true,
            devtools: true,
            files: true,
            apps: true,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WhitelistConfig {
    /// Glob patterns or path prefixes that must never be touched.
    pub paths: Vec<String>,
    /// Package names that must never be suggested for removal.
    pub packages: Vec<String>,
}

impl AppConfig {
    /// Return default XDG config file path (`~/.config/clean-sys/config.toml`).
    pub fn default_config_path() -> Result<PathBuf, CleanError> {
        let base = dirs::config_dir().ok_or_else(|| {
            CleanError::Config("Unable to determine user config directory".to_string())
        })?;
        Ok(base.join("clean-sys").join("config.toml"))
    }

    /// Load configuration from `path`, returning `AppConfig::default()` if the file does not exist.
    pub fn load_from_path(path: &Path) -> Result<Self, CleanError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)?;
        let cfg: Self = toml::from_str(&raw).map_err(|err| {
            CleanError::Config(format!("Invalid TOML in {}: {err}", path.display()))
        })?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Load from default path, or return defaults if absent.
    pub fn load_or_default() -> Result<Self, CleanError> {
        let path = Self::default_config_path()?;
        Self::load_from_path(&path)
    }

    /// Persist configuration to `path`, creating parent directories as needed.
    pub fn save_to_path(&self, path: &Path) -> Result<(), CleanError> {
        self.validate()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let serialized = toml::to_string_pretty(self)
            .map_err(|err| CleanError::Config(format!("Failed to serialize config: {err}")))?;
        fs::write(path, serialized)?;
        Ok(())
    }

    /// Validate configuration bounds so misconfigured numbers do not cause unintended removals.
    pub fn validate(&self) -> Result<(), CleanError> {
        if self.general.disk_threshold_percent == 0 || self.general.disk_threshold_percent > 90 {
            return Err(CleanError::Config(
                "disk_threshold_percent must be between 1 and 90".to_string(),
            ));
        }
        if self.general.journal_max_size_mb < 10 {
            return Err(CleanError::Config(
                "journal_max_size_mb must be at least 10 MiB".to_string(),
            ));
        }
        if self.general.large_file_min_mb < 10 {
            return Err(CleanError::Config(
                "large_file_min_mb must be at least 10 MiB".to_string(),
            ));
        }
        Ok(())
    }
}
