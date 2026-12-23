use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use glob::Pattern;

use crate::config::WhitelistConfig;
use crate::error::CleanError;
use crate::types::{CleanAction, CleanItem, RiskTier};

/// System directories that must NEVER be deleted or wiped directly.
const PROTECTED_EXACT_PATHS: &[&str] = &[
    "/",
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/home",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/lost+found",
    "/media",
    "/mnt",
    "/opt",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/srv",
    "/sys",
    "/tmp",
    "/usr",
    "/var",
    "/var/lib",
    "/var/lib/apt",
    "/var/lib/dpkg",
    "/var/lib/snapd",
    "/var/log",
];

/// Directory subtrees whose contents are critical OS state and must never be modified directly.
const PROTECTED_SUBTREES: &[&str] = &[
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/proc",
    "/sbin",
    "/sys",
    "/usr",
    "/var/lib/apt",
    "/var/lib/dpkg",
];

/// Sensitive user-home subdirectories that must never be cleaned automatically.
const PROTECTED_HOME_SUBDIRS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".pki",
    ".local/share/keyrings",
    ".password-store",
    ".config",
    "Documents",
    "Pictures",
    "Videos",
    "Music",
    "Desktop",
];

/// Central guardrail enforcing protected paths, user whitelists, command allowlists, and risk tiers.
#[derive(Debug, Clone)]
pub struct SafetyGuard {
    whitelist_patterns: Vec<Pattern>,
    whitelist_raw: Vec<String>,
    whitelisted_packages: HashSet<String>,
}

impl SafetyGuard {
    /// Build a `SafetyGuard` from user whitelist configuration.
    pub fn from_whitelist(whitelist: &WhitelistConfig) -> Result<Self, CleanError> {
        let mut patterns = Vec::with_capacity(whitelist.paths.len());
        for raw in &whitelist.paths {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let pattern = Pattern::new(trimmed).map_err(|err| {
                CleanError::Config(format!("Invalid whitelist glob pattern '{trimmed}': {err}"))
            })?;
            patterns.push(pattern);
        }

        let whitelisted_packages = whitelist
            .packages
            .iter()
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect();

        Ok(Self {
            whitelist_patterns: patterns,
            whitelist_raw: whitelist.paths.clone(),
            whitelisted_packages,
        })
    }

    /// Check whether a package name is explicitly protected by the user's whitelist.
    pub fn is_package_whitelisted(&self, pkg: &str) -> bool {
        self.whitelisted_packages.contains(pkg)
    }

    /// Check whether a path matches any user whitelist pattern or prefix.
    pub fn is_path_whitelisted(&self, path: &Path) -> bool {
        let path_str = path.to_string_lossy();
        for pattern in &self.whitelist_patterns {
            if pattern.matches(&path_str) {
                return true;
            }
        }
        for raw in &self.whitelist_raw {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && path.starts_with(Path::new(trimmed)) {
                return true;
            }
        }
        false
    }

    /// Verify that `path` is safe to clean (not a protected system path, sensitive home dir, or whitelisted).
    pub fn validate_path(&self, path: &Path, home_dir: Option<&Path>) -> Result<(), CleanError> {
        if path.as_os_str().is_empty() {
            return Err(CleanError::SafetyViolation(
                "Empty path is not allowed".to_string(),
            ));
        }

        if !path.is_absolute() {
            return Err(CleanError::SafetyViolation(format!(
                "Relative path is not allowed: {}",
                path.display()
            )));
        }

        if has_parent_traversal(path) {
            return Err(CleanError::SafetyViolation(format!(
                "Path traversal ('..') is not allowed: {}",
                path.display()
            )));
        }

        let normalized = normalize_lexical(path);
        self.check_path_rules(&normalized, home_dir)?;

        let resolved = resolve_ancestors_preserving_leaf(&normalized)?;
        if resolved != normalized {
            self.check_path_rules(&resolved, home_dir)?;
        }

        Ok(())
    }

    fn check_path_rules(
        &self,
        candidate: &Path,
        home_dir: Option<&Path>,
    ) -> Result<(), CleanError> {
        let norm_str = candidate.to_string_lossy();

        for protected in PROTECTED_EXACT_PATHS {
            if norm_str == *protected {
                return Err(CleanError::SafetyViolation(format!(
                    "Protected system path cannot be removed: {}",
                    candidate.display()
                )));
            }
        }

        for subtree in PROTECTED_SUBTREES {
            if candidate.starts_with(Path::new(subtree)) {
                return Err(CleanError::SafetyViolation(format!(
                    "Path inside protected system subtree '{}': {}",
                    subtree,
                    candidate.display()
                )));
            }
        }

        if let Some(home) = home_dir {
            let norm_home = normalize_lexical(home);
            let mut home_variants = vec![norm_home.clone()];
            if let Ok(canon_home) = fs::canonicalize(&norm_home)
                && canon_home != norm_home
            {
                home_variants.push(canon_home);
            }

            for home_variant in &home_variants {
                if candidate == home_variant {
                    return Err(CleanError::SafetyViolation(format!(
                        "User home directory itself cannot be removed: {}",
                        candidate.display()
                    )));
                }
                for sensitive in PROTECTED_HOME_SUBDIRS {
                    let protected_path = home_variant.join(sensitive);
                    if candidate == protected_path || candidate.starts_with(&protected_path) {
                        return Err(CleanError::SafetyViolation(format!(
                            "Sensitive user directory cannot be cleaned: {}",
                            candidate.display()
                        )));
                    }
                }
            }
        }

        if self.is_path_whitelisted(candidate) {
            return Err(CleanError::SafetyViolation(format!(
                "Path is protected by user whitelist: {}",
                candidate.display()
            )));
        }

        Ok(())
    }

    /// Validate that an external maintenance command is within the explicit allowlist.
    pub fn validate_command(&self, program: &str, args: &[String]) -> Result<(), CleanError> {
        let base_prog = Path::new(program)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(program);

        match base_prog {
            "apt-get" => {
                let allowed = args.len() == 1 && matches!(args[0].as_str(), "autoclean" | "clean");
                if !allowed {
                    return Err(CleanError::SafetyViolation(format!(
                        "Disallowed apt-get arguments: {:?}",
                        args
                    )));
                }
            }
            "dpkg" => {
                let allowed =
                    args.len() == 2 && args[0] == "--purge" && is_valid_package_name(&args[1]);
                if !allowed {
                    return Err(CleanError::SafetyViolation(format!(
                        "Disallowed dpkg arguments: {:?}",
                        args
                    )));
                }
                if self.is_package_whitelisted(&args[1]) {
                    return Err(CleanError::SafetyViolation(format!(
                        "Package '{}' is whitelisted",
                        args[1]
                    )));
                }
            }
            "snap" => {
                let valid = args.len() == 3
                    && args[0] == "remove"
                    && is_valid_package_name(&args[1])
                    && args[2]
                        .strip_prefix("--revision=")
                        .is_some_and(|r| !r.is_empty() && r.chars().all(|c| c.is_ascii_digit()));
                if !valid {
                    return Err(CleanError::SafetyViolation(format!(
                        "Only 'snap remove <pkg> --revision=<digits>' is allowed, got: {:?}",
                        args
                    )));
                }
                if self.is_package_whitelisted(&args[1]) {
                    return Err(CleanError::SafetyViolation(format!(
                        "Snap package '{}' is whitelisted",
                        args[1]
                    )));
                }
            }
            "journalctl" => {
                let valid = !args.is_empty()
                    && args.len() <= 2
                    && args.iter().all(|a| is_valid_journal_vacuum_flag(a));
                if !valid {
                    return Err(CleanError::SafetyViolation(format!(
                        "Only validated journalctl vacuum flags are allowed, got: {:?}",
                        args
                    )));
                }
            }
            "flatpak" => {
                let valid = args == ["uninstall", "--unused", "-y"];
                if !valid {
                    return Err(CleanError::SafetyViolation(format!(
                        "Only 'flatpak uninstall --unused -y' is allowed, got: {:?}",
                        args
                    )));
                }
            }
            "docker" => {
                let valid = args == ["image", "prune", "-f"] || args == ["builder", "prune", "-f"];
                if !valid {
                    return Err(CleanError::SafetyViolation(format!(
                        "Only 'docker image prune -f' and 'docker builder prune -f' are allowed, got: {:?}",
                        args
                    )));
                }
            }
            other => {
                return Err(CleanError::SafetyViolation(format!(
                    "Command '{other}' is not in the safety allowlist"
                )));
            }
        }

        Ok(())
    }

    /// Validate a `CleanItem` against risk tier ceiling, path rules, and command allowlist.
    pub fn validate_item(
        &self,
        item: &CleanItem,
        max_allowed_tier: RiskTier,
        home_dir: Option<&Path>,
    ) -> Result<(), CleanError> {
        if item.tier > max_allowed_tier {
            return Err(CleanError::SafetyViolation(format!(
                "Item '{}' ({}) exceeds allowed risk tier ({})",
                item.id, item.tier, max_allowed_tier
            )));
        }

        match &item.action {
            CleanAction::TrashPath { path } | CleanAction::RemovePath { path } => {
                self.validate_path(path, home_dir)?;
            }
            CleanAction::RemovePaths { paths } => {
                if paths.is_empty() {
                    return Err(CleanError::SafetyViolation(
                        "Empty path list is not allowed".to_string(),
                    ));
                }
                for path in paths {
                    self.validate_path(path, home_dir)?;
                }
            }
            CleanAction::RunCommand {
                program,
                args,
                requires_root: _,
            } => {
                self.validate_command(program, args)?;
            }
            CleanAction::ReportOnly { .. } => {}
        }

        Ok(())
    }
}

fn is_valid_package_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-' | ':'))
}

fn is_valid_journal_vacuum_flag(arg: &str) -> bool {
    if let Some(val) = arg.strip_prefix("--vacuum-time=") {
        let digits_len = val.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits_len == 0 || digits_len == val.len() {
            return false;
        }
        let unit = &val[digits_len..];
        return matches!(unit, "s" | "m" | "h" | "d" | "w" | "months" | "y");
    }
    if let Some(val) = arg.strip_prefix("--vacuum-size=") {
        let digits_len = val.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits_len == 0 || digits_len == val.len() {
            return false;
        }
        let unit = &val[digits_len..];
        return matches!(unit, "B" | "K" | "M" | "G" | "T");
    }
    false
}

fn has_parent_traversal(path: &Path) -> bool {
    path.components().any(|c| matches!(c, Component::ParentDir))
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Resolve symlinks on all existing ancestor directories while preserving the final path
/// component if it is itself a symlink (so broken symlinks can still be removed safely).
fn resolve_ancestors_preserving_leaf(path: &Path) -> Result<PathBuf, CleanError> {
    let Some(parent) = path.parent() else {
        return Ok(path.to_path_buf());
    };
    let Some(leaf) = path.file_name() else {
        return Ok(path.to_path_buf());
    };

    let resolved_parent = resolve_deepest_existing_ancestor(parent)?;
    Ok(resolved_parent.join(leaf))
}

fn resolve_deepest_existing_ancestor(dir: &Path) -> Result<PathBuf, CleanError> {
    let mut missing_tail = Vec::new();
    let mut current = dir;

    loop {
        match fs::canonicalize(current) {
            Ok(canonical) => {
                let mut rebuilt = canonical;
                for component in missing_tail.into_iter().rev() {
                    rebuilt.push(component);
                }
                return Ok(rebuilt);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let Some(name) = current.file_name() else {
                    return Ok(dir.to_path_buf());
                };
                missing_tail.push(name.to_os_string());
                match current.parent() {
                    Some(parent) => current = parent,
                    None => return Ok(dir.to_path_buf()),
                }
            }
            Err(err) => {
                return Err(CleanError::SafetyViolation(format!(
                    "Unable to safely resolve ancestor path '{}': {err}",
                    current.display()
                )));
            }
        }
    }
}
