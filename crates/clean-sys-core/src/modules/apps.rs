use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::config::AppConfig;
use crate::error::CleanError;
use crate::types::{CleanAction, CleanContext, CleanItem, CleanerModule, RiskTier, ScanSummary};

/// Analyzes manually installed desktop applications (APT, Snap, Flatpak)
/// that appear unused for longer than `config.general.unused_app_days`.
///
/// Emits `Tier3Interactive` `ReportOnly` advisories — never auto-uninstalls apps.
pub struct UnusedAppAnalyzer {
    desktop_dirs: Vec<PathBuf>,
    now: Option<SystemTime>,
}

impl Default for UnusedAppAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl UnusedAppAnalyzer {
    pub fn new() -> Self {
        Self {
            desktop_dirs: vec![PathBuf::from("/usr/share/applications")],
            now: None,
        }
    }

    /// Create an analyzer with custom `.desktop` directories and clock (for unit tests).
    pub fn with_overrides(desktop_dirs: Vec<PathBuf>, now: Option<SystemTime>) -> Self {
        Self { desktop_dirs, now }
    }
}

#[derive(Debug, Clone)]
pub struct DesktopAppEntry {
    pub name: String,
    pub exec_bin: String,
    pub desktop_path: PathBuf,
}

impl CleanerModule for UnusedAppAnalyzer {
    fn id(&self) -> &'static str {
        "apps"
    }

    fn display_name(&self) -> &'static str {
        "Unused Applications Analyzer (Advisory)"
    }

    fn default_tier(&self) -> RiskTier {
        RiskTier::Tier3Interactive
    }

    fn is_enabled(&self, config: &AppConfig) -> bool {
        config.modules.apps
    }

    fn scan(&self, ctx: &CleanContext<'_>) -> Result<ScanSummary, CleanError> {
        let mut items = Vec::new();
        let mut warnings = Vec::new();

        let now = self.now.unwrap_or_else(SystemTime::now);
        let max_idle =
            Duration::from_secs(ctx.config.general.unused_app_days.saturating_mul(86_400));

        // 1. Analyze APT manual desktop applications
        if ctx.runner.command_exists("apt-mark") && ctx.runner.command_exists("dpkg-query") {
            analyze_apt_apps(
                ctx,
                &self.desktop_dirs,
                now,
                max_idle,
                self.id(),
                &mut items,
                &mut warnings,
            );
        }

        // 2. Analyze user-installed Snap applications (exclude core/base/snapd)
        if ctx.runner.command_exists("snap") {
            analyze_snap_apps(ctx, now, max_idle, self.id(), &mut items);
        }

        // 3. Analyze Flatpak applications
        if ctx.runner.command_exists("flatpak") {
            analyze_flatpak_apps(ctx, now, max_idle, self.id(), &mut items);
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

fn analyze_apt_apps(
    ctx: &CleanContext<'_>,
    desktop_dirs: &[PathBuf],
    now: SystemTime,
    max_idle: Duration,
    module_id: &str,
    items: &mut Vec<CleanItem>,
    warnings: &mut Vec<String>,
) {
    let manual_pkgs: HashSet<String> = match ctx.runner.run("apt-mark", &["showmanual"]) {
        Ok(out) if out.success => out
            .stdout
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(String::from)
            .collect(),
        Ok(out) => {
            warnings.push(format!("apt-mark showmanual failed: {}", out.stderr.trim()));
            return;
        }
        Err(err) => {
            warnings.push(format!("apt-mark error: {err}"));
            return;
        }
    };

    let pkg_sizes_kb: HashMap<String, u64> = match ctx.runner.run(
        "dpkg-query",
        &["-W", "-f=${Package}\\t${Priority}\\t${Installed-Size}\\n"],
    ) {
        Ok(out) if out.success => parse_dpkg_sizes(&out.stdout),
        _ => HashMap::new(),
    };

    // Collect desktop apps across system and user directories
    let mut dirs = desktop_dirs.to_vec();
    let user_apps = ctx.home_dir.join(".local/share/applications");
    if user_apps.is_dir() {
        dirs.push(user_apps);
    }

    let desktop_apps = collect_desktop_entries(&dirs);
    if desktop_apps.is_empty() {
        return;
    }

    // Batch-resolve `.desktop` file owners in chunks via `dpkg -S` (avoids N+1 subprocesses).
    let desktop_owners = resolve_desktop_owners(ctx, &desktop_apps);
    let mut seen_pkgs = HashSet::new();

    for app in desktop_apps {
        let Some(pkg_name) = desktop_owners.get(&app.desktop_path).cloned() else {
            continue;
        };
        if !manual_pkgs.contains(&pkg_name)
            || ctx.safety.is_package_whitelisted(&pkg_name)
            || !seen_pkgs.insert(pkg_name.clone())
        {
            continue;
        }

        // Skip packages with Priority=required/important/standard (excluded from pkg_sizes_kb).
        let Some(&size_kb) = pkg_sizes_kb.get(&pkg_name) else {
            continue;
        };

        // Check idle time first (fast stat) before spawning `apt-cache rdepends`.
        let Some(idle_days) = estimate_app_idle_days(ctx, &app.exec_bin, &pkg_name, now, max_idle)
        else {
            continue;
        };

        // Check reverse dependencies so meta-package components aren't suggested blindly.
        if has_installed_reverse_deps(ctx, &pkg_name) {
            continue;
        }

        let size_bytes = size_kb.saturating_mul(1024);
        items.push(CleanItem {
            id: format!("apps:apt:{pkg_name}"),
            module: module_id.to_string(),
            description: format!(
                "Unused APT app '{}' ({}) — no recent activity (~{} days)",
                app.name, pkg_name, idle_days
            ),
            path: None,
            size_bytes,
            tier: RiskTier::Tier3Interactive,
            action: CleanAction::ReportOnly {
                advice: format!(
                    "Review and uninstall manually if unused: sudo apt remove {pkg_name}"
                ),
            },
        });
    }
}

fn analyze_snap_apps(
    ctx: &CleanContext<'_>,
    now: SystemTime,
    max_idle: Duration,
    module_id: &str,
    items: &mut Vec<CleanItem>,
) {
    let Ok(out) = ctx.runner.run("snap", &["list"]) else {
        return;
    };
    if !out.success {
        return;
    }

    for (idx, line) in out.stdout.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || (idx == 0 && trimmed.starts_with("Name ")) {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let name = cols[0];
        let notes = cols[cols.len() - 1];
        if notes
            .split(',')
            .any(|t| matches!(t.trim(), "base" | "core" | "snapd" | "disabled"))
            || ctx.safety.is_package_whitelisted(name)
        {
            continue;
        }

        let snap_user_dir = ctx.home_dir.join("snap").join(name);
        if snap_user_dir.is_dir()
            && let Some(idle_days) = latest_activity_idle_days(&[snap_user_dir], now, max_idle)
        {
            items.push(CleanItem {
                id: format!("apps:snap:{name}"),
                module: module_id.to_string(),
                description: format!(
                    "Unused Snap app '{name}' — no user data activity (~{idle_days} days)"
                ),
                path: None,
                size_bytes: 0,
                tier: RiskTier::Tier3Interactive,
                action: CleanAction::ReportOnly {
                    advice: format!(
                        "Review and uninstall manually if unused: sudo snap remove {name}"
                    ),
                },
            });
        }
    }
}

fn analyze_flatpak_apps(
    ctx: &CleanContext<'_>,
    now: SystemTime,
    max_idle: Duration,
    module_id: &str,
    items: &mut Vec<CleanItem>,
) {
    let Ok(out) = ctx
        .runner
        .run("flatpak", &["list", "--app", "--columns=application,name"])
    else {
        return;
    };
    if !out.success {
        return;
    }

    for line in out.stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Application ID") {
            continue;
        }
        let mut parts = trimmed.split('\t');
        let app_id = parts.next().unwrap_or("").trim();
        let display_name = parts.next().unwrap_or(app_id).trim();
        if app_id.is_empty() || ctx.safety.is_package_whitelisted(app_id) {
            continue;
        }

        let app_data_dir = ctx.home_dir.join(".var/app").join(app_id);
        if app_data_dir.is_dir()
            && let Some(idle_days) = latest_activity_idle_days(&[app_data_dir], now, max_idle)
        {
            items.push(CleanItem {
                id: format!("apps:flatpak:{app_id}"),
                module: module_id.to_string(),
                description: format!(
                    "Unused Flatpak app '{display_name}' ({app_id}) — no data activity (~{idle_days} days)"
                ),
                path: None,
                size_bytes: 0,
                tier: RiskTier::Tier3Interactive,
                action: CleanAction::ReportOnly {
                    advice: format!(
                        "Review and uninstall manually if unused: flatpak uninstall {app_id}"
                    ),
                },
            });
        }
    }
}

/// Parse `dpkg-query` output keeping only optional/extra priority packages (never core OS packages).
pub fn parse_dpkg_sizes(stdout: &str) -> HashMap<String, u64> {
    let mut map = HashMap::new();
    for line in stdout.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 3 {
            continue;
        }
        let pkg = cols[0].trim();
        let priority = cols[1].trim();
        let size_kb: u64 = cols[2].trim().parse().unwrap_or(0);
        if matches!(priority, "required" | "important" | "standard") {
            continue;
        }
        if !pkg.is_empty() {
            map.insert(pkg.to_string(), size_kb);
        }
    }
    map
}

/// Parse `.desktop` files inside `dirs`, ignoring `NoDisplay=true` or `Hidden=true`.
pub fn collect_desktop_entries(dirs: &[PathBuf]) -> Vec<DesktopAppEntry> {
    let mut entries = Vec::new();
    for dir in dirs {
        let Ok(read) = fs::read_dir(dir) else {
            continue;
        };
        for item in read.flatten() {
            let path = item.path();
            if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                continue;
            }
            if let Ok(content) = fs::read_to_string(&path)
                && let Some(parsed) = parse_desktop_file(&content, &path)
            {
                entries.push(parsed);
            }
        }
    }
    entries
}

fn parse_desktop_file(content: &str, desktop_path: &Path) -> Option<DesktopAppEntry> {
    let mut in_desktop_entry = false;
    let mut name: Option<String> = None;
    let mut exec_bin: Option<String> = None;
    let mut hidden = false;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            in_desktop_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_desktop_entry {
            continue;
        }

        if let Some(val) = line.strip_prefix("NoDisplay=") {
            if val.trim().eq_ignore_ascii_case("true") {
                hidden = true;
            }
        } else if let Some(val) = line.strip_prefix("Hidden=") {
            if val.trim().eq_ignore_ascii_case("true") {
                hidden = true;
            }
        } else if let Some(val) = line.strip_prefix("Name=") {
            if name.is_none() {
                name = Some(val.trim().to_string());
            }
        } else if let Some(val) = line.strip_prefix("Exec=")
            && exec_bin.is_none()
        {
            let first_token = val
                .split_whitespace()
                .find(|tok| !tok.contains('='))
                .unwrap_or("")
                .trim_matches('"');
            if !first_token.is_empty() {
                exec_bin = Some(first_token.to_string());
            }
        }
    }

    if hidden {
        return None;
    }

    Some(DesktopAppEntry {
        name: name?,
        exec_bin: exec_bin?,
        desktop_path: desktop_path.to_path_buf(),
    })
}

fn resolve_desktop_owners(
    ctx: &CleanContext<'_>,
    desktop_apps: &[DesktopAppEntry],
) -> HashMap<PathBuf, String> {
    let mut owners = HashMap::new();
    if !ctx.runner.command_exists("dpkg") {
        return owners;
    }

    for chunk in desktop_apps.chunks(100) {
        let mut owned_strings: Vec<String> = Vec::with_capacity(chunk.len() + 1);
        owned_strings.push("-S".to_string());
        for app in chunk {
            owned_strings.push(app.desktop_path.to_string_lossy().into_owned());
        }
        let arg_refs: Vec<&str> = owned_strings.iter().map(String::as_str).collect();
        if let Ok(out) = ctx.runner.run("dpkg", &arg_refs) {
            for line in out.stdout.lines() {
                let Some((pkgs_part, path_part)) = line.split_once(": ") else {
                    continue;
                };
                let pkg = pkgs_part.split(',').next().unwrap_or("").trim();
                let path = path_part.trim();
                if !pkg.is_empty() && !path.is_empty() {
                    owners.insert(PathBuf::from(path), pkg.to_string());
                }
            }
        }
    }

    owners
}

fn has_installed_reverse_deps(ctx: &CleanContext<'_>, pkg: &str) -> bool {
    if !ctx.runner.command_exists("apt-cache") {
        return false;
    }
    let Ok(out) = ctx
        .runner
        .run("apt-cache", &["rdepends", "--installed", pkg])
    else {
        return false;
    };
    if !out.success {
        return false;
    }
    // Format:
    // <pkg>
    // Reverse Depends:
    //   other-pkg
    out.stdout
        .lines()
        .skip_while(|l| !l.trim().starts_with("Reverse Depends:"))
        .skip(1)
        .any(|l| !l.trim().is_empty())
}

fn estimate_app_idle_days(
    ctx: &CleanContext<'_>,
    exec_bin: &str,
    pkg_name: &str,
    now: SystemTime,
    max_idle: Duration,
) -> Option<u64> {
    let mut candidate_paths = Vec::new();
    candidate_paths.push(ctx.home_dir.join(".config").join(pkg_name));
    candidate_paths.push(ctx.home_dir.join(".local/share").join(pkg_name));
    candidate_paths.push(ctx.home_dir.join(".cache").join(pkg_name));

    let bin_path = PathBuf::from(exec_bin);
    if bin_path.is_absolute() && bin_path.exists() {
        candidate_paths.push(bin_path);
    } else if let Some(bin_name) = bin_path.file_name() {
        let usr_bin = Path::new("/usr/bin").join(bin_name);
        if usr_bin.exists() {
            candidate_paths.push(usr_bin);
        }
    }

    latest_activity_idle_days(&candidate_paths, now, max_idle)
}

fn latest_activity_idle_days(
    paths: &[PathBuf],
    now: SystemTime,
    max_idle: Duration,
) -> Option<u64> {
    let mut most_recent: Option<SystemTime> = None;

    for path in paths {
        let Ok(meta) = fs::metadata(path) else {
            continue;
        };
        for ts in [meta.modified().ok(), meta.accessed().ok()]
            .into_iter()
            .flatten()
        {
            most_recent = Some(match most_recent {
                Some(prev) => prev.max(ts),
                None => ts,
            });
        }
    }

    let last_active = most_recent?;
    let elapsed = now.duration_since(last_active).ok()?;
    if elapsed >= max_idle {
        Some(elapsed.as_secs() / 86_400)
    } else {
        None
    }
}
