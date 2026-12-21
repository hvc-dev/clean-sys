use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use crate::config::AppConfig;
use crate::error::CleanError;
use crate::fs_utils::path_size_bytes;
use crate::types::{CleanAction, CleanContext, CleanItem, CleanerModule, RiskTier, ScanSummary};

/// Cleans unused Flatpak runtimes and orphaned `~/.var/app` user data directories.
pub struct FlatpakCleaner {
    var_app_dir: Option<PathBuf>,
}

impl Default for FlatpakCleaner {
    fn default() -> Self {
        Self::new()
    }
}

impl FlatpakCleaner {
    pub fn new() -> Self {
        Self { var_app_dir: None }
    }

    /// Create a `FlatpakCleaner` overriding `~/.var/app` (for unit tests).
    pub fn with_var_app_dir(var_app_dir: PathBuf) -> Self {
        Self {
            var_app_dir: Some(var_app_dir),
        }
    }
}

impl CleanerModule for FlatpakCleaner {
    fn id(&self) -> &'static str {
        "flatpak"
    }

    fn display_name(&self) -> &'static str {
        "Flatpak Unused Runtimes & Orphan Data"
    }

    fn default_tier(&self) -> RiskTier {
        RiskTier::Tier2Moderate
    }

    fn is_enabled(&self, config: &AppConfig) -> bool {
        config.modules.flatpak
    }

    fn scan(&self, ctx: &CleanContext<'_>) -> Result<ScanSummary, CleanError> {
        let mut items = Vec::new();
        let mut warnings = Vec::new();

        if !ctx.runner.command_exists("flatpak") {
            return Ok(ScanSummary::new(
                self.id(),
                self.display_name(),
                self.default_tier(),
                items,
                warnings,
            ));
        }

        // 1. Discover installed Flatpak apps to detect orphan ~/.var/app/<app_id> directories.
        let installed_apps = match ctx
            .runner
            .run("flatpak", &["list", "--app", "--columns=application"])
        {
            Ok(out) if out.success => Some(parse_installed_flatpak_apps(&out.stdout)),
            Ok(out) => {
                warnings.push(format!("flatpak list --app failed: {}", out.stderr.trim()));
                None
            }
            Err(err) => {
                warnings.push(format!("flatpak list --app error: {err}"));
                None
            }
        };

        if let Some(apps) = installed_apps {
            let var_app = self
                .var_app_dir
                .clone()
                .unwrap_or_else(|| ctx.home_dir.join(".var").join("app"));
            if var_app.is_dir()
                && let Ok(entries) = fs::read_dir(&var_app)
            {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if !path.is_dir() {
                        continue;
                    }
                    let app_id = entry.file_name().to_string_lossy().into_owned();
                    if apps.contains(&app_id) || ctx.safety.is_package_whitelisted(&app_id) {
                        continue;
                    }
                    let size = path_size_bytes(&path);
                    if size == 0 {
                        continue;
                    }
                    items.push(CleanItem {
                        id: format!("flatpak:orphan:{app_id}"),
                        module: self.id().to_string(),
                        description: format!(
                            "Orphan Flatpak app data for uninstalled '{app_id}': {}",
                            path.display()
                        ),
                        path: Some(path.clone()),
                        size_bytes: size,
                        tier: RiskTier::Tier2Moderate,
                        action: CleanAction::TrashPath { path },
                    });
                }
            }
        }

        // 2. Check unused runtimes via `flatpak list --runtime` vs active runtimes, or `flatpak uninstall --unused` dry probe.
        // Running `flatpak uninstall --unused` with null stdin prints pending unused runtimes without removing anything.
        if let Ok(out) = ctx.runner.run("flatpak", &["uninstall", "--unused"]) {
            let unused_count = count_unused_runtime_lines(&out.stdout);
            if unused_count > 0 {
                items.push(CleanItem {
                    id: "flatpak:unused-runtimes".to_string(),
                    module: self.id().to_string(),
                    description: format!(
                        "Remove {unused_count} unused Flatpak runtime(s) via 'flatpak uninstall --unused -y'"
                    ),
                    path: None,
                    size_bytes: 0,
                    tier: RiskTier::Tier2Moderate,
                    action: CleanAction::RunCommand {
                        program: "flatpak".to_string(),
                        args: vec![
                            "uninstall".to_string(),
                            "--unused".to_string(),
                            "-y".to_string(),
                        ],
                        requires_root: false,
                    },
                });
            }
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

pub fn parse_installed_flatpak_apps(stdout: &str) -> HashSet<String> {
    stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && *line != "Application ID")
        .map(String::from)
        .collect()
}

/// Count candidate runtime entries printed by `flatpak uninstall --unused` preview.
pub fn count_unused_runtime_lines(stdout: &str) -> usize {
    stdout
        .lines()
        .map(str::trim)
        .filter(|line| {
            // Lines look like: "1.\torg.gnome.Platform\tx86_64\t46\tu\tsystem" or "1. org.freedesktop..."
            line.chars().next().is_some_and(|c| c.is_ascii_digit()) && line.contains('.')
        })
        .count()
}
