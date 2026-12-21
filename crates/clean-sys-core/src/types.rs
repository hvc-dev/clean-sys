use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::config::AppConfig;
use crate::error::CleanError;
use crate::executor::CommandRunner;
use crate::safety::SafetyGuard;

/// Risk classification for cleanup items.
///
/// Determines whether an item can be cleaned automatically in background
/// mode or requires explicit user confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    /// Safe for unattended automated cleanup (caches, thumbnails, expired trash, disabled snaps).
    Tier1Safe = 1,
    /// Moderate risk; requires user confirmation or explicit configuration.
    Tier2Moderate = 2,
    /// Interactive only; never cleaned automatically in background.
    Tier3Interactive = 3,
}

impl RiskTier {
    /// Short human-readable label for CLI/TUI display.
    pub fn label(self) -> &'static str {
        match self {
            Self::Tier1Safe => "Tier 1 (Safe)",
            Self::Tier2Moderate => "Tier 2 (Moderate)",
            Self::Tier3Interactive => "Tier 3 (Interactive)",
        }
    }
}

impl fmt::Display for RiskTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Concrete cleanup operation to execute for a discovered item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CleanAction {
    /// Move file or directory to FreeDesktop Trash when possible, falling back to permanent delete only if specified.
    TrashPath { path: PathBuf },
    /// Permanently remove a file or directory (used for ephemeral caches like thumbnails or `/var/crash` items).
    RemovePath { path: PathBuf },
    /// Permanently remove an ordered sequence of paths (e.g., trash payload followed by `.trashinfo` metadata).
    RemovePaths { paths: Vec<PathBuf> },
    /// Execute a validated system maintenance command.
    RunCommand {
        program: String,
        args: Vec<String>,
        requires_root: bool,
    },
    /// Advisory report-only item (never deleted automatically; prompts user action).
    ReportOnly { advice: String },
}

/// A single cleanable unit discovered by a scanner module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanItem {
    pub id: String,
    pub module: String,
    pub description: String,
    pub path: Option<PathBuf>,
    pub size_bytes: u64,
    pub tier: RiskTier,
    pub action: CleanAction,
}

/// Output produced by scanning a single cleanup module.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub module: String,
    pub display_name: String,
    pub tier: RiskTier,
    pub items: Vec<CleanItem>,
    pub total_bytes: u64,
    pub warnings: Vec<String>,
}

impl ScanSummary {
    /// Build a `ScanSummary` computing `total_bytes` from `items`.
    pub fn new(
        module: impl Into<String>,
        display_name: impl Into<String>,
        tier: RiskTier,
        items: Vec<CleanItem>,
        warnings: Vec<String>,
    ) -> Self {
        let total_bytes = items.iter().map(|item| item.size_bytes).sum();
        Self {
            module: module.into(),
            display_name: display_name.into(),
            tier,
            items,
            total_bytes,
            warnings,
        }
    }
}

/// Failure details for a single item during cleanup execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanFailure {
    pub item_id: String,
    pub module: String,
    pub reason: String,
}

/// Aggregate result of a clean or dry-run execution.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CleanReport {
    pub dry_run: bool,
    pub cleaned_items: usize,
    pub skipped_items: usize,
    pub freed_bytes: u64,
    pub failed_items: Vec<CleanFailure>,
}

/// Shared execution context passed to all scanner modules.
pub struct CleanContext<'a> {
    pub config: &'a AppConfig,
    pub safety: &'a SafetyGuard,
    pub runner: &'a dyn CommandRunner,
    pub home_dir: PathBuf,
    pub is_root: bool,
}

impl<'a> CleanContext<'a> {
    /// Create a new context with explicit dependencies and home directory.
    pub fn new(
        config: &'a AppConfig,
        safety: &'a SafetyGuard,
        runner: &'a dyn CommandRunner,
        home_dir: PathBuf,
        is_root: bool,
    ) -> Self {
        Self {
            config,
            safety,
            runner,
            home_dir,
            is_root,
        }
    }
}

/// Interface implemented by every cleanup module.
pub trait CleanerModule: Send + Sync {
    /// Stable machine-readable identifier (e.g., `"cache"`, `"apt"`, `"snap"`).
    fn id(&self) -> &'static str;

    /// Human-friendly display name.
    fn display_name(&self) -> &'static str;

    /// Default risk tier of items discovered by this module.
    fn default_tier(&self) -> RiskTier;

    /// Whether this module is enabled in the given configuration.
    fn is_enabled(&self, config: &AppConfig) -> bool;

    /// Scan for cleanable items without modifying anything on disk.
    fn scan(&self, ctx: &CleanContext<'_>) -> Result<ScanSummary, CleanError>;
}

/// Format byte count into a readable SI/IEC string (e.g., `12.4 MiB`).
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;

    let b = bytes as f64;
    if b >= TIB {
        format!("{:.2} TiB", b / TIB)
    } else if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.2} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}
