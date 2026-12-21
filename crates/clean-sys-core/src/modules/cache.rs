use std::fs;
use std::path::Path;

use crate::config::AppConfig;
use crate::error::CleanError;
use crate::fs_utils::path_size_bytes;
use crate::types::{CleanAction, CleanContext, CleanItem, CleanerModule, RiskTier, ScanSummary};

/// Cleans user thumbnail cache (`~/.cache/thumbnails`) and safe generic cache artifacts.
pub struct CacheCleaner;

impl CleanerModule for CacheCleaner {
    fn id(&self) -> &'static str {
        "cache"
    }

    fn display_name(&self) -> &'static str {
        "User Cache & Thumbnails"
    }

    fn default_tier(&self) -> RiskTier {
        RiskTier::Tier1Safe
    }

    fn is_enabled(&self, config: &AppConfig) -> bool {
        config.modules.cache
    }

    fn scan(&self, ctx: &CleanContext<'_>) -> Result<ScanSummary, CleanError> {
        let mut items = Vec::new();
        let mut warnings = Vec::new();

        let thumbnails_dir = ctx.home_dir.join(".cache").join("thumbnails");
        if thumbnails_dir.is_dir() {
            collect_child_entries(
                &thumbnails_dir,
                self.id(),
                "Thumbnail cache",
                &mut items,
                &mut warnings,
            );
        }

        // Common ephemeral app cache directories that are always safe to regenerate.
        // Note: pip cache (`~/.cache/pip`) is handled by `devtools` to avoid overlapping paths.
        let safe_cache_subdirs: &[(&str, &str)] = &[
            ("mesa_shader_cache", "Mesa shader cache"),
            ("mesa_shader_cache_db", "Mesa shader cache DB"),
            ("fontconfig", "Fontconfig cache"),
        ];

        for (rel_path, label) in safe_cache_subdirs {
            let target = ctx.home_dir.join(".cache").join(rel_path);
            if target.exists() {
                let size = path_size_bytes(&target);
                if size > 0 {
                    items.push(CleanItem {
                        id: format!("cache:{}", rel_path.replace('/', "_")),
                        module: self.id().to_string(),
                        description: format!("{label}: {}", target.display()),
                        path: Some(target.clone()),
                        size_bytes: size,
                        tier: RiskTier::Tier1Safe,
                        action: CleanAction::RemovePath { path: target },
                    });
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

fn collect_child_entries(
    dir: &Path,
    module_id: &str,
    label_prefix: &str,
    items: &mut Vec<CleanItem>,
    warnings: &mut Vec<String>,
) {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(err) => {
            warnings.push(format!("Cannot read {}: {err}", dir.display()));
            return;
        }
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let size = path_size_bytes(&path);
        if size == 0 {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        items.push(CleanItem {
            id: format!("{module_id}:thumbnails:{name}"),
            module: module_id.to_string(),
            description: format!("{label_prefix} ({name}): {}", path.display()),
            path: Some(path.clone()),
            size_bytes: size,
            tier: RiskTier::Tier1Safe,
            action: CleanAction::RemovePath { path },
        });
    }
}
