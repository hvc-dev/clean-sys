#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime};

use clean_sys_core::modules::{
    apps::{UnusedAppAnalyzer, parse_dpkg_sizes},
    devtools::{DevToolsCleaner, parse_docker_reclaimable},
    files::{FileScanner, find_duplicate_groups},
    flatpak::{FlatpakCleaner, count_unused_runtime_lines, parse_installed_flatpak_apps},
};
use clean_sys_core::{
    AppConfig, CleanAction, CleanContext, CleanOrchestrator, CleanerModule, CommandOutput,
    MockCommandRunner, RiskTier, SafetyGuard,
};
use tempfile::TempDir;

fn write_pattern(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir");
    }
    fs::write(path, bytes).expect("write");
}

#[test]
fn flatpak_cleaner_detects_orphan_data_and_unused_runtimes() {
    let home = TempDir::new().expect("home");
    let var_app = home.path().join(".var/app");
    write_pattern(&var_app.join("org.installed.App/config.ini"), b"keep");
    write_pattern(&var_app.join("org.removed.OldApp/cache.bin"), &[7u8; 4096]);

    let cfg = AppConfig::default();
    let safety = SafetyGuard::from_whitelist(&cfg.whitelist).expect("safety");
    let runner = MockCommandRunner::new(vec!["flatpak"], |prog, args| {
        if prog == "flatpak" && args == ["list", "--app", "--columns=application"] {
            Ok(CommandOutput {
                status_code: 0,
                stdout: "org.installed.App\n".to_string(),
                stderr: String::new(),
                success: true,
            })
        } else if prog == "flatpak" && args == ["uninstall", "--unused"] {
            Ok(CommandOutput {
                status_code: 0,
                stdout: "1.\torg.gnome.Platform\tx86_64\t46\tu\tsystem\n2.\torg.freedesktop.Sdk\tx86_64\t23.08\tu\tsystem\n".to_string(),
                stderr: String::new(),
                success: true,
            })
        } else {
            Ok(CommandOutput {
                status_code: 0,
                stdout: String::new(),
                stderr: String::new(),
                success: true,
            })
        }
    });

    assert_eq!(
        parse_installed_flatpak_apps("Application ID\norg.a\n").len(),
        1
    );
    assert_eq!(count_unused_runtime_lines("1.\torg.foo\n"), 1);

    let ctx = CleanContext::new(&cfg, &safety, &runner, home.path().to_path_buf(), false);
    let summary = FlatpakCleaner::with_var_app_dir(var_app)
        .scan(&ctx)
        .expect("scan flatpak");

    assert_eq!(summary.items.len(), 2);
    assert_eq!(summary.items[0].id, "flatpak:orphan:org.removed.OldApp");
    assert_eq!(summary.items[1].id, "flatpak:unused-runtimes");
}

#[test]
fn devtools_cleaner_finds_language_caches_and_docker_reclaimable() {
    let home = TempDir::new().expect("home");
    write_pattern(&home.path().join(".npm/_cacache/index-v5/a"), &[1u8; 1024]);
    write_pattern(
        &home.path().join(".cargo/registry/cache/foo.crate"),
        &[2u8; 2048],
    );
    write_pattern(&home.path().join(".cargo/bin/my-tool"), &[3u8; 9999]); // must NOT be touched

    let df_out =
        "Images\t1.5GB (50%)\nContainers\t0B (0%)\nLocal Volumes\t2GB (100%)\nBuild Cache\t500MB\n";
    let parsed = parse_docker_reclaimable(df_out);
    assert_eq!(parsed.images_bytes, 1_500_000_000);
    assert_eq!(parsed.build_cache_bytes, 500_000_000);

    let cfg = AppConfig::default();
    let safety = SafetyGuard::from_whitelist(&cfg.whitelist).expect("safety");
    let runner = MockCommandRunner::new(vec!["docker"], move |prog, args| {
        if prog == "docker" && args.first().copied() == Some("images") {
            Ok(CommandOutput {
                status_code: 0,
                stdout: "1.5GB\n250MB\n".to_string(),
                stderr: String::new(),
                success: true,
            })
        } else if prog == "docker" && args.first().copied() == Some("system") {
            Ok(CommandOutput {
                status_code: 0,
                stdout: df_out.to_string(),
                stderr: String::new(),
                success: true,
            })
        } else {
            Ok(CommandOutput {
                status_code: 0,
                stdout: String::new(),
                stderr: String::new(),
                success: true,
            })
        }
    });

    let ctx = CleanContext::new(&cfg, &safety, &runner, home.path().to_path_buf(), false);
    let orchestrator = CleanOrchestrator::new(vec![Box::new(DevToolsCleaner)]);
    let scan = orchestrator.scan(&ctx, None, RiskTier::Tier2Moderate);

    assert_eq!(scan.summaries[0].items.len(), 4); // npm, cargo-registry, docker-images, docker-builder
    assert!(home.path().join(".cargo/bin/my-tool").exists());
}

#[test]
fn file_scanner_detects_duplicates_broken_links_large_and_stale_downloads() {
    let home = TempDir::new().expect("home");
    let downloads = home.path().join("Downloads");
    fs::create_dir_all(&downloads).expect("mkdir downloads");

    // Same size + same head/tail, different middle -> must NOT be marked duplicate!
    let mut middle_a = vec![b'A'; 12_000];
    let mut middle_b = vec![b'A'; 12_000];
    middle_a[6000] = b'X';
    middle_b[6000] = b'Y';
    write_pattern(&downloads.join("same_ends_a.bin"), &middle_a);
    write_pattern(&downloads.join("same_ends_b.bin"), &middle_b);

    // True duplicates
    let dup_payload = vec![b'Z'; 10_000];
    write_pattern(&downloads.join("orig.txt"), &dup_payload);
    write_pattern(&downloads.join("sub/orig_copy.txt"), &dup_payload);

    // Stale installer
    write_pattern(&downloads.join("old-installer.deb"), &[9u8; 2048]);

    // Broken symlink
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        downloads.join("missing-target.txt"),
        downloads.join("broken-link"),
    )
    .expect("symlink");

    // Check 3-stage duplicate detection directly
    let dup_groups = find_duplicate_groups(&[
        (downloads.join("same_ends_a.bin"), 12_000),
        (downloads.join("same_ends_b.bin"), 12_000),
        (downloads.join("orig.txt"), 10_000),
        (downloads.join("sub/orig_copy.txt"), 10_000),
    ]);
    assert_eq!(dup_groups.len(), 1);
    assert_eq!(dup_groups[0].len(), 2);
    assert_eq!(dup_groups[0][0].path, downloads.join("orig.txt"));

    let mut cfg = AppConfig::default();
    cfg.general.large_file_min_mb = 10; // test threshold
    let safety = SafetyGuard::from_whitelist(&cfg.whitelist).expect("safety");
    let runner = MockCommandRunner::new(vec![], |_, _| unreachable!());
    let ctx = CleanContext::new(&cfg, &safety, &runner, home.path().to_path_buf(), false);

    let future_now = SystemTime::now() + Duration::from_secs(70 * 86_400);
    let summary = FileScanner::with_clock(future_now)
        .scan(&ctx)
        .expect("scan files");

    let ids: Vec<&str> = summary.items.iter().map(|i| i.id.as_str()).collect();
    assert!(ids.iter().any(|id| id.contains("broken-link")));
    assert!(ids.iter().any(|id| id.contains("old-installer.deb")));
    assert!(ids.iter().any(|id| id.contains("orig_copy.txt")));
    assert!(!ids.iter().any(|id| id.contains("same_ends_")));
}

#[test]
fn unused_app_analyzer_respects_priority_reverse_deps_and_whitelist() {
    let home = TempDir::new().expect("home");
    let desktop_dir = TempDir::new().expect("desktop dir");

    let desktop_unused = desktop_dir.path().join("unused-app.desktop");
    let desktop_essential = desktop_dir.path().join("core-tool.desktop");
    let desktop_depended = desktop_dir.path().join("lib-app.desktop");

    fs::write(
        &desktop_unused,
        "[Desktop Entry]\nName=Unused App\nExec=unused-bin %U\n",
    )
    .expect("write desktop");
    fs::write(
        &desktop_essential,
        "[Desktop Entry]\nName=Core Tool\nExec=core-bin\n",
    )
    .expect("write desktop");
    fs::write(
        &desktop_depended,
        "[Desktop Entry]\nName=Lib App\nExec=lib-bin\n",
    )
    .expect("write desktop");

    // Create config folder so activity timestamp exists
    write_pattern(&home.path().join(".config/unused-app/prefs.json"), b"{}");
    write_pattern(&home.path().join(".config/lib-app/prefs.json"), b"{}");

    let dpkg_sizes = parse_dpkg_sizes(
        "unused-app\toptional\t50000\ncore-tool\trequired\t10000\nlib-app\toptional\t20000\n",
    );
    assert!(dpkg_sizes.contains_key("unused-app"));
    assert!(!dpkg_sizes.contains_key("core-tool"));

    let cfg = AppConfig::default(); // unused_app_days = 90
    let safety = SafetyGuard::from_whitelist(&cfg.whitelist).expect("safety");
    let desktop_unused_str = desktop_unused.to_string_lossy().into_owned();
    let desktop_essential_str = desktop_essential.to_string_lossy().into_owned();
    let desktop_depended_str = desktop_depended.to_string_lossy().into_owned();

    let runner = MockCommandRunner::new(
        vec!["apt-mark", "dpkg-query", "dpkg", "apt-cache"],
        move |prog, args| {
            match (prog, args) {
            ("apt-mark", ["showmanual"]) => Ok(CommandOutput {
                status_code: 0,
                stdout: "unused-app\ncore-tool\nlib-app\n".to_string(),
                stderr: String::new(),
                success: true,
            }),
            ("dpkg-query", _) => Ok(CommandOutput {
                status_code: 0,
                stdout: "unused-app\toptional\t50000\ncore-tool\trequired\t10000\nlib-app\toptional\t20000\n".to_string(),
                stderr: String::new(),
                success: true,
            }),
            ("dpkg", args) if args.first().copied() == Some("-S") => Ok(CommandOutput {
                status_code: 0,
                stdout: format!(
                    "unused-app: {desktop_unused_str}\ncore-tool: {desktop_essential_str}\nlib-app: {desktop_depended_str}\n"
                ),
                stderr: String::new(),
                success: true,
            }),
            ("apt-cache", ["rdepends", "--installed", "lib-app"]) => Ok(CommandOutput {
                status_code: 0,
                stdout: "lib-app\nReverse Depends:\n  some-other-pkg\n".to_string(),
                stderr: String::new(),
                success: true,
            }),
            ("apt-cache", ["rdepends", "--installed", "unused-app"]) => Ok(CommandOutput {
                status_code: 0,
                stdout: "unused-app\nReverse Depends:\n".to_string(),
                stderr: String::new(),
                success: true,
            }),
            _ => Ok(CommandOutput {
                status_code: 0,
                stdout: String::new(),
                stderr: String::new(),
                success: true,
            }),
        }
        },
    );

    let ctx = CleanContext::new(&cfg, &safety, &runner, home.path().to_path_buf(), false);
    let future_now = SystemTime::now() + Duration::from_secs(120 * 86_400);
    let summary =
        UnusedAppAnalyzer::with_overrides(vec![desktop_dir.path().to_path_buf()], Some(future_now))
            .scan(&ctx)
            .expect("scan apps");

    assert_eq!(summary.items.len(), 1);
    assert_eq!(summary.items[0].id, "apps:apt:unused-app");
    assert_eq!(summary.items[0].tier, RiskTier::Tier3Interactive);
    assert!(matches!(
        summary.items[0].action,
        CleanAction::ReportOnly { .. }
    ));
}
