use std::fs;
use std::path::Path;

use crate::config::AppConfig;
use crate::error::CleanError;
use crate::fs_utils::path_size_bytes;
use crate::types::{CleanAction, CleanContext, CleanItem, CleanerModule, RiskTier, ScanSummary};

/// Cleans ONLY ephemeral HTTP/code caches for installed browsers.
/// Never touches cookies, bookmarks, passwords, history, or user profiles.
pub struct BrowserCacheCleaner;

impl CleanerModule for BrowserCacheCleaner {
    fn id(&self) -> &'static str {
        "browser-cache"
    }

    fn display_name(&self) -> &'static str {
        "Browser Caches (No Cookies/History)"
    }

    fn default_tier(&self) -> RiskTier {
        RiskTier::Tier1Safe
    }

    fn is_enabled(&self, config: &AppConfig) -> bool {
        config.modules.browser_cache
    }

    fn scan(&self, ctx: &CleanContext<'_>) -> Result<ScanSummary, CleanError> {
        let mut items = Vec::new();
        let warnings = Vec::new();
        let cache_root = ctx.home_dir.join(".cache");

        // Chromium-based browsers: ~/.cache/<browser>/<profile>/{Cache,Code Cache}
        let chromium_roots: &[(&str, &str)] = &[
            ("google-chrome", "Google Chrome"),
            ("chromium", "Chromium"),
            ("BraveSoftware/Brave-Browser", "Brave"),
            ("microsoft-edge", "Microsoft Edge"),
        ];

        for (rel_root, browser_name) in chromium_roots {
            let root = cache_root.join(rel_root);
            if !root.is_dir() {
                continue;
            }
            scan_chromium_profiles(&root, browser_name, self.id(), &mut items);
        }

        // Firefox: ~/.cache/mozilla/firefox/<profile>/cache2
        let firefox_root = cache_root.join("mozilla").join("firefox");
        if firefox_root.is_dir() {
            scan_firefox_profiles(&firefox_root, self.id(), &mut items);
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

fn scan_chromium_profiles(
    root: &Path,
    browser_name: &str,
    module_id: &str,
    items: &mut Vec<CleanItem>,
) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };

    for entry in entries.flatten() {
        let profile_dir = entry.path();
        if !profile_dir.is_dir() {
            continue;
        }
        let profile_name = entry.file_name().to_string_lossy().into_owned();
        for cache_subdir in ["Cache", "Code Cache", "GPUCache"] {
            let target = profile_dir.join(cache_subdir);
            if target.is_dir() {
                push_cache_dir(
                    &target,
                    module_id,
                    format!("{browser_name} ({profile_name}) {cache_subdir}"),
                    items,
                );
            }
        }
    }
}

fn scan_firefox_profiles(root: &Path, module_id: &str, items: &mut Vec<CleanItem>) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };

    for entry in entries.flatten() {
        let profile_dir = entry.path();
        if !profile_dir.is_dir() {
            continue;
        }
        let profile_name = entry.file_name().to_string_lossy().into_owned();
        for cache_subdir in ["cache2", "startupCache"] {
            let target = profile_dir.join(cache_subdir);
            if target.is_dir() {
                push_cache_dir(
                    &target,
                    module_id,
                    format!("Firefox ({profile_name}) {cache_subdir}"),
                    items,
                );
            }
        }
    }
}

fn push_cache_dir(target: &Path, module_id: &str, label: String, items: &mut Vec<CleanItem>) {
    let size = path_size_bytes(target);
    if size == 0 {
        return;
    }
    items.push(CleanItem {
        id: format!("{module_id}:{}", target.display()),
        module: module_id.to_string(),
        description: format!("{label}: {}", target.display()),
        path: Some(target.to_path_buf()),
        size_bytes: size,
        tier: RiskTier::Tier1Safe,
        action: CleanAction::RemovePath {
            path: target.to_path_buf(),
        },
    });
}
