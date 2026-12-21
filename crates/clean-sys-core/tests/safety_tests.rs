#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::{Path, PathBuf};

use clean_sys_core::config::WhitelistConfig;
use clean_sys_core::{CleanAction, CleanItem, RiskTier, SafetyGuard};

fn default_guard() -> SafetyGuard {
    SafetyGuard::from_whitelist(&WhitelistConfig::default()).expect("default whitelist is valid")
}

#[test]
fn blocks_protected_system_paths_and_subtrees() {
    let guard = default_guard();
    let home = PathBuf::from("/home/alice");

    let forbidden = [
        "/",
        "/bin",
        "/boot",
        "/boot/vmlinuz-6.8.0",
        "/etc",
        "/etc/passwd",
        "/usr",
        "/usr/bin/bash",
        "/lib",
        "/lib64/ld-linux-x86-64.so.2",
        "/var/lib/dpkg",
        "/var/lib/dpkg/status",
        "/var/lib/apt/lists",
        "/tmp",
        "/home",
        "/home/alice",
        "/home/alice/.ssh",
        "/home/alice/.ssh/id_ed25519",
        "/home/alice/.gnupg",
        "/home/alice/.config/important",
        "/home/alice/Documents/tax.pdf",
        "/home/alice/.local/share/keyrings/login.keyring",
    ];

    for p in forbidden {
        let res = guard.validate_path(Path::new(p), Some(&home));
        assert!(
            res.is_err(),
            "Expected safety error for protected path '{p}'"
        );
    }
}

#[test]
fn blocks_path_traversal_and_relative_paths() {
    let guard = default_guard();
    let home = PathBuf::from("/home/alice");
    let traversal = Path::new("/home/alice/.cache/../../etc/passwd");
    assert!(guard.validate_path(traversal, Some(&home)).is_err());
    assert!(
        guard
            .validate_path(Path::new("etc/passwd"), Some(&home))
            .is_err()
    );
    assert!(
        guard
            .validate_path(Path::new("relative/cache"), Some(&home))
            .is_err()
    );
}

#[test]
fn allows_safe_cache_paths_unless_whitelisted() {
    let whitelist = WhitelistConfig {
        paths: vec!["/home/alice/.cache/keep-*".to_string()],
        packages: vec!["keep-pkg".to_string()],
    };
    let guard = SafetyGuard::from_whitelist(&whitelist).expect("valid whitelist");
    let home = PathBuf::from("/home/alice");

    assert!(
        guard
            .validate_path(
                Path::new("/home/alice/.cache/thumbnails/normal"),
                Some(&home)
            )
            .is_ok()
    );
    assert!(
        guard
            .validate_path(Path::new("/home/alice/.cache/keep-models"), Some(&home))
            .is_err()
    );
}

#[test]
fn validates_command_allowlist_and_package_whitelist() {
    let whitelist = WhitelistConfig {
        paths: vec![],
        packages: vec!["pinned-snap".to_string(), "kept-deb".to_string()],
    };
    let guard = SafetyGuard::from_whitelist(&whitelist).expect("valid whitelist");

    // Allowed commands
    assert!(
        guard
            .validate_command("apt-get", &["autoclean".to_string()])
            .is_ok()
    );
    assert!(
        guard
            .validate_command(
                "journalctl",
                &[
                    "--vacuum-time=14d".to_string(),
                    "--vacuum-size=200M".to_string()
                ]
            )
            .is_ok()
    );
    assert!(
        guard
            .validate_command(
                "snap",
                &[
                    "remove".to_string(),
                    "core22".to_string(),
                    "--revision=123".to_string()
                ]
            )
            .is_ok()
    );

    // Disallowed commands, flag injections, or malformed arguments
    assert!(
        guard
            .validate_command("rm", &["-rf".to_string(), "/".to_string()])
            .is_err()
    );
    assert!(
        guard
            .validate_command("apt-get", &["remove".to_string(), "vim".to_string()])
            .is_err()
    );
    assert!(
        guard
            .validate_command(
                "apt-get",
                &[
                    "-o".to_string(),
                    "APT::Update::Pre-Invoke::=sh".to_string(),
                    "clean".to_string()
                ]
            )
            .is_err()
    );
    assert!(
        guard
            .validate_command("dpkg", &["--purge".to_string(), "-badflag".to_string()])
            .is_err()
    );
    assert!(
        guard
            .validate_command(
                "dpkg",
                &[
                    "--purge".to_string(),
                    "pkg1".to_string(),
                    "pkg2".to_string()
                ]
            )
            .is_err()
    );
    assert!(
        guard
            .validate_command("snap", &["remove".to_string(), "core22".to_string()])
            .is_err()
    );
    assert!(
        guard
            .validate_command(
                "snap",
                &[
                    "remove".to_string(),
                    "core22".to_string(),
                    "--revision=abc".to_string()
                ]
            )
            .is_err()
    );
    assert!(
        guard
            .validate_command("journalctl", &["--rotate".to_string()])
            .is_err()
    );
    assert!(
        guard
            .validate_command("journalctl", &["--vacuum-time=bad".to_string()])
            .is_err()
    );

    // Whitelisted packages blocked
    assert!(
        guard
            .validate_command(
                "snap",
                &[
                    "remove".to_string(),
                    "pinned-snap".to_string(),
                    "--revision=42".to_string()
                ]
            )
            .is_err()
    );
    assert!(
        guard
            .validate_command("dpkg", &["--purge".to_string(), "kept-deb".to_string()])
            .is_err()
    );
}

#[test]
fn enforces_risk_tier_ceiling() {
    let guard = default_guard();
    let home = PathBuf::from("/home/alice");

    let tier2_item = CleanItem {
        id: "apt:rc:oldpkg".to_string(),
        module: "apt".to_string(),
        description: "Purge oldpkg".to_string(),
        path: None,
        size_bytes: 0,
        tier: RiskTier::Tier2Moderate,
        action: CleanAction::RunCommand {
            program: "dpkg".to_string(),
            args: vec!["--purge".to_string(), "oldpkg".to_string()],
            requires_root: true,
        },
    };

    assert!(
        guard
            .validate_item(&tier2_item, RiskTier::Tier1Safe, Some(&home))
            .is_err()
    );
    assert!(
        guard
            .validate_item(&tier2_item, RiskTier::Tier2Moderate, Some(&home))
            .is_ok()
    );
}
