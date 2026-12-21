use std::fs;
use std::path::{Path, PathBuf};

use crate::config::AppConfig;
use crate::error::CleanError;
use crate::types::{CleanAction, CleanContext, CleanItem, CleanerModule, RiskTier, ScanSummary};

/// Cleans APT `.deb` archive cache (Tier 1) and discovers residual `rc` package configs (Tier 2).
pub struct AptCleaner {
    archives_dir: PathBuf,
}

impl Default for AptCleaner {
    fn default() -> Self {
        Self::new()
    }
}

impl AptCleaner {
    pub fn new() -> Self {
        Self {
            archives_dir: PathBuf::from("/var/cache/apt/archives"),
        }
    }

    /// Create an `AptCleaner` with a custom archives directory (for unit tests).
    pub fn with_archives_dir(archives_dir: PathBuf) -> Self {
        Self { archives_dir }
    }
}

impl CleanerModule for AptCleaner {
    fn id(&self) -> &'static str {
        "apt"
    }

    fn display_name(&self) -> &'static str {
        "APT Package Cache & Residual Configs"
    }

    fn default_tier(&self) -> RiskTier {
        RiskTier::Tier1Safe
    }

    fn is_enabled(&self, config: &AppConfig) -> bool {
        config.modules.apt
    }

    fn scan(&self, ctx: &CleanContext<'_>) -> Result<ScanSummary, CleanError> {
        let mut items = Vec::new();
        let mut warnings = Vec::new();

        if !ctx.runner.command_exists("apt-get") {
            return Ok(ScanSummary::new(
                self.id(),
                self.display_name(),
                self.default_tier(),
                items,
                warnings,
            ));
        }

        // 1. Tier 1: Clean downloaded APT .deb archive cache (`apt-get clean` matches full archive size).
        let deb_cache_bytes = sum_deb_archives(&self.archives_dir);
        if deb_cache_bytes > 0 {
            items.push(CleanItem {
                id: "apt:clean".to_string(),
                module: self.id().to_string(),
                description: format!(
                    "Clean cached APT .deb package installers ({})",
                    self.archives_dir.display()
                ),
                path: None,
                size_bytes: deb_cache_bytes,
                tier: RiskTier::Tier1Safe,
                action: CleanAction::RunCommand {
                    program: "apt-get".to_string(),
                    args: vec!["clean".to_string()],
                    requires_root: !ctx.is_root,
                },
            });
        }

        // 2. Tier 2: Discover removed packages that still leave residual config files (`rc` state).
        if ctx.runner.command_exists("dpkg-query") {
            match ctx
                .runner
                .run("dpkg-query", &["-W", "-f=${Package}\\t${Status}\\n"])
            {
                Ok(out) if out.success => {
                    for pkg in parse_residual_config_packages(&out.stdout) {
                        if ctx.safety.is_package_whitelisted(&pkg) {
                            continue;
                        }
                        items.push(CleanItem {
                            id: format!("apt:rc:{pkg}"),
                            module: self.id().to_string(),
                            description: format!(
                                "Purge residual config files for removed package '{pkg}'"
                            ),
                            path: None,
                            size_bytes: 0,
                            tier: RiskTier::Tier2Moderate,
                            action: CleanAction::RunCommand {
                                program: "dpkg".to_string(),
                                args: vec!["--purge".to_string(), pkg],
                                requires_root: !ctx.is_root,
                            },
                        });
                    }
                }
                Ok(out) => {
                    warnings.push(format!("dpkg-query failed: {}", out.stderr.trim()));
                }
                Err(err) => {
                    warnings.push(format!("dpkg-query error: {err}"));
                }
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

fn sum_deb_archives(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file()
            && path.extension().and_then(|e| e.to_str()) == Some("deb")
            && let Ok(meta) = fs::metadata(&path)
        {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

/// Extract package names whose dpkg status is `"deinstall ok config-files"`.
pub fn parse_residual_config_packages(stdout: &str) -> Vec<String> {
    let mut result = Vec::new();
    for line in stdout.lines() {
        let Some((pkg, status)) = line.split_once('\t') else {
            continue;
        };
        if status.trim() == "deinstall ok config-files" && !pkg.trim().is_empty() {
            result.push(pkg.trim().to_string());
        }
    }
    result
}
