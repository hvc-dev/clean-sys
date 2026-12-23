#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime};

use chrono::{Duration as ChronoDuration, Local};
use clean_sys_core::modules::{
    apt::AptCleaner,
    browser::BrowserCacheCleaner,
    cache::CacheCleaner,
    journal::{JournalCleaner, parse_journal_disk_usage},
    snap::{SnapCleaner, parse_disabled_snaps},
    temp::TempCleaner,
    trash::TrashCleaner,
};
use clean_sys_core::{
    AppConfig, CleanContext, CleanOrchestrator, CleanerModule, CommandOutput, MockCommandRunner,
    RiskTier, SafetyGuard,
};
use tempfile::TempDir;

fn write_bytes(path: &Path, len: usize) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, vec![b'x'; len]).expect("write test bytes");
}

#[test]
fn cache_and_browser_cleaners_only_remove_caches() {
    let home = TempDir::new().expect("temp home");
    let thumb = home.path().join(".cache/thumbnails/normal/img1.png");
    let important_cache = home.path().join(".cache/custom-app/state.db");
    let chrome_cache = home
        .path()
        .join(".cache/google-chrome/Default/Cache/data_0");
    let chrome_cookies = home.path().join(".config/google-chrome/Default/Cookies");
    let ff_cache = home
        .path()
        .join(".cache/mozilla/firefox/abc.default/cache2/entries/1");
    let ff_places = home
        .path()
        .join(".mozilla/firefox/abc.default/places.sqlite");

    write_bytes(&thumb, 1024);
    write_bytes(&important_cache, 2048);
    write_bytes(&chrome_cache, 4096);
    write_bytes(&chrome_cookies, 512);
    write_bytes(&ff_cache, 1500);
    write_bytes(&ff_places, 3000);

    let cfg = AppConfig::default();
    let safety = SafetyGuard::from_whitelist(&cfg.whitelist).expect("safety");
    let runner = MockCommandRunner::new(vec![], |_, _| unreachable!());
    let ctx = CleanContext::new(&cfg, &safety, &runner, home.path().to_path_buf(), false);

    let orchestrator =
        CleanOrchestrator::new(vec![Box::new(CacheCleaner), Box::new(BrowserCacheCleaner)]);

    let scan = orchestrator.scan(&ctx, None, RiskTier::Tier1Safe);
    assert_eq!(scan.total_bytes, 1024 + 4096 + 1500);

    let items: Vec<_> = scan.summaries.into_iter().flat_map(|s| s.items).collect();
    let dry = orchestrator.execute_clean(&ctx, &items, RiskTier::Tier1Safe, true);
    assert!(dry.dry_run);
    assert_eq!(dry.freed_bytes, 1024 + 4096 + 1500);
    assert!(thumb.exists(), "dry-run must not delete files");

    let real = orchestrator.execute_clean(&ctx, &items, RiskTier::Tier1Safe, false);
    assert!(!real.dry_run);
    assert_eq!(real.freed_bytes, 1024 + 4096 + 1500);
    assert!(!thumb.exists());
    assert!(!chrome_cache.exists());
    assert!(!ff_cache.exists());
    assert!(
        important_cache.exists(),
        "unrelated app cache must stay untouched"
    );
    assert!(chrome_cookies.exists(), "cookies must NEVER be deleted");
    assert!(
        ff_places.exists(),
        "firefox places.sqlite must NEVER be deleted"
    );
}

#[test]
fn trash_cleaner_respects_expiration_age() {
    let home = TempDir::new().expect("temp home");
    let files_dir = home.path().join(".local/share/Trash/files");
    let info_dir = home.path().join(".local/share/Trash/info");
    fs::create_dir_all(&files_dir).expect("files dir");
    fs::create_dir_all(&info_dir).expect("info dir");

    let now_local = Local::now();
    let old_dt = (now_local - ChronoDuration::days(45)).format("%Y-%m-%dT%H:%M:%S");
    let fresh_dt = (now_local - ChronoDuration::days(2)).format("%Y-%m-%dT%H:%M:%S");

    let old_file = files_dir.join("old.zip");
    let old_info = info_dir.join("old.zip.trashinfo");
    write_bytes(&old_file, 2000);
    fs::write(
        &old_info,
        format!("[Trash Info]\nPath=/home/user/old.zip\nDeletionDate={old_dt}\n"),
    )
    .expect("old info");

    let fresh_file = files_dir.join("fresh.zip");
    let fresh_info = info_dir.join("fresh.zip.trashinfo");
    write_bytes(&fresh_file, 3000);
    fs::write(
        &fresh_info,
        format!("[Trash Info]\nPath=/home/user/fresh.zip\nDeletionDate={fresh_dt}\n"),
    )
    .expect("fresh info");

    let cfg = AppConfig::default(); // 30 days default
    let safety = SafetyGuard::from_whitelist(&cfg.whitelist).expect("safety");
    let runner = MockCommandRunner::new(vec![], |_, _| unreachable!());
    let ctx = CleanContext::new(&cfg, &safety, &runner, home.path().to_path_buf(), false);

    let orchestrator = CleanOrchestrator::new(vec![Box::new(TrashCleaner::with_clock(
        SystemTime::from(now_local),
    ))]);

    let scan = orchestrator.scan(&ctx, None, RiskTier::Tier1Safe);
    let items: Vec<_> = scan.summaries.into_iter().flat_map(|s| s.items).collect();
    assert_eq!(items.len(), 1); // single item wrapping old.zip + old.zip.trashinfo

    let report = orchestrator.execute_clean(&ctx, &items, RiskTier::Tier1Safe, false);
    assert_eq!(report.cleaned_items, 1);
    assert!(!old_file.exists());
    assert!(!old_info.exists());
    assert!(fresh_file.exists());
    assert!(fresh_info.exists());
}

#[test]
fn temp_cleaner_skips_active_prefixes_and_recent_files() {
    let tmp_dir = TempDir::new().expect("temp dir");
    let old_file = tmp_dir.path().join("build-artifact.tmp");
    let x11_dir = tmp_dir.path().join(".X11-unix");
    let ssh_dir = tmp_dir.path().join("ssh-abcdef");
    write_bytes(&old_file, 500);
    write_bytes(&x11_dir.join("X0"), 10);
    write_bytes(&ssh_dir.join("agent.1"), 10);

    let cfg = AppConfig::default();
    let safety = SafetyGuard::from_whitelist(&cfg.whitelist).expect("safety");
    let runner = MockCommandRunner::new(vec![], |_, _| unreachable!());
    let home = TempDir::new().expect("home");
    let ctx = CleanContext::new(&cfg, &safety, &runner, home.path().to_path_buf(), false);

    // Advance simulated clock 10 days into the future (> 7 day threshold)
    let future_now = SystemTime::now() + Duration::from_secs(10 * 86_400);
    let cleaner = TempCleaner::with_overrides(tmp_dir.path().to_path_buf(), None, Some(future_now));
    let summary = cleaner.scan(&ctx).expect("scan temp");

    assert_eq!(summary.items.len(), 1);
    assert_eq!(summary.items[0].path.as_deref(), Some(old_file.as_path()));
}

#[test]
fn temp_cleaner_skips_dir_with_recent_child_and_enforces_uid_even_as_root() {
    let tmp_dir = TempDir::new().expect("temp dir");
    let now = SystemTime::now();
    let future_now = now + Duration::from_secs(10 * 86_400);

    // Directory itself is 10 days old relative to `future_now`, but contains a child modified 1 day ago.
    let active_dir = tmp_dir.path().join("app-work-dir");
    let recent_child = active_dir.join("active.lock");
    write_bytes(&recent_child, 128);
    let file = fs::OpenOptions::new()
        .write(true)
        .open(&recent_child)
        .expect("open child");
    file.set_modified(future_now - Duration::from_secs(86_400))
        .expect("set recent child mtime");

    // Fully stale directory (both dir and child are 10 days old relative to `future_now`).
    let stale_dir = tmp_dir.path().join("stale-work-dir");
    write_bytes(&stale_dir.join("old.tmp"), 256);

    let cfg = AppConfig::default();
    let safety = SafetyGuard::from_whitelist(&cfg.whitelist).expect("safety");
    let runner = MockCommandRunner::new(vec![], |_, _| unreachable!());
    let home = TempDir::new().expect("home");

    // 1. Even with uid=None, `active_dir` must be skipped because its child is recent.
    let ctx_non_root = CleanContext::new(&cfg, &safety, &runner, home.path().to_path_buf(), false);
    let cleaner = TempCleaner::with_overrides(tmp_dir.path().to_path_buf(), None, Some(future_now));
    let summary = cleaner.scan(&ctx_non_root).expect("scan temp");
    assert_eq!(summary.items.len(), 1);
    assert_eq!(summary.items[0].path.as_deref(), Some(stale_dir.as_path()));

    // 2. When `ctx.is_root == true` (e.g., via `sudo`), UID filtering still applies so other users' files are untouched.
    let ctx_root = CleanContext::new(&cfg, &safety, &runner, home.path().to_path_buf(), true);
    let cleaner_other_uid = TempCleaner::with_overrides(
        tmp_dir.path().to_path_buf(),
        Some(u32::MAX - 1),
        Some(future_now),
    );
    let summary_other = cleaner_other_uid
        .scan(&ctx_root)
        .expect("scan temp other uid");
    assert!(
        summary_other.items.is_empty(),
        "must not clean files belonging to other UIDs even when running as root"
    );
}

#[test]
fn trash_cleaner_does_not_delete_recently_trashed_file_without_trashinfo() {
    let home = TempDir::new().expect("temp home");
    let files_dir = home.path().join(".local/share/Trash/files");
    fs::create_dir_all(&files_dir).expect("files dir");

    let orphan_file = files_dir.join("old-mtime-just-trashed.tar");
    write_bytes(&orphan_file, 1024);

    // Backdate mtime to 60 days ago, while ctime remains "now".
    let now = SystemTime::now();
    let f = fs::OpenOptions::new()
        .write(true)
        .open(&orphan_file)
        .expect("open orphan");
    f.set_modified(now - Duration::from_secs(60 * 86_400))
        .expect("backdate mtime");

    let cfg = AppConfig::default();
    let safety = SafetyGuard::from_whitelist(&cfg.whitelist).expect("safety");
    let runner = MockCommandRunner::new(vec![], |_, _| unreachable!());
    let ctx = CleanContext::new(&cfg, &safety, &runner, home.path().to_path_buf(), false);

    // At `now`, ctime is 0 seconds old -> must NOT be deleted.
    let scan_now = TrashCleaner::with_clock(now).scan(&ctx).expect("scan now");
    assert!(scan_now.items.is_empty());

    // At `now + 40 days`, both mtime and ctime exceed 30 days -> safe to expire.
    let scan_later = TrashCleaner::with_clock(now + Duration::from_secs(40 * 86_400))
        .scan(&ctx)
        .expect("scan later");
    assert_eq!(scan_later.items.len(), 1);
}

#[test]
fn journal_parser_and_cleaner_work_with_mock_runner() {
    assert_eq!(
        parse_journal_disk_usage("Archived and active journals take up 256.0M in the file system."),
        Some(256 * 1024 * 1024)
    );
    assert_eq!(
        parse_journal_disk_usage("Archived and active journals take up 2.0G in the file system."),
        Some(2 * 1024 * 1024 * 1024)
    );

    let cfg = AppConfig::default(); // limit 200 MiB
    let safety = SafetyGuard::from_whitelist(&cfg.whitelist).expect("safety");
    let runner = MockCommandRunner::new(vec!["journalctl"], |prog, args| {
        if prog == "journalctl" && args == ["--disk-usage"] {
            Ok(CommandOutput {
                status_code: 0,
                stdout: "Archived and active journals take up 500.0M in the file system.\n"
                    .to_string(),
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

    let home = TempDir::new().expect("home");
    let ctx = CleanContext::new(&cfg, &safety, &runner, home.path().to_path_buf(), false);
    let orchestrator = CleanOrchestrator::new(vec![Box::new(JournalCleaner)]);

    let scan = orchestrator.scan(&ctx, None, RiskTier::Tier1Safe);
    assert_eq!(scan.total_bytes, 300 * 1024 * 1024);

    let items: Vec<_> = scan.summaries.into_iter().flat_map(|s| s.items).collect();
    let report = orchestrator.execute_clean(&ctx, &items, RiskTier::Tier1Safe, false);
    assert_eq!(report.cleaned_items, 1);

    let cmds = runner.recorded_commands();
    assert_eq!(cmds.len(), 2);
    assert_eq!(cmds[1].program, "pkexec");
    assert_eq!(
        cmds[1].args,
        vec!["journalctl", "--vacuum-time=14d", "--vacuum-size=200M"]
    );
}

#[test]
fn apt_cleaner_separates_tier1_autoclean_and_tier2_residual_configs() {
    let archives = TempDir::new().expect("apt archives");
    write_bytes(&archives.path().join("foo_1.0_amd64.deb"), 8192);
    write_bytes(&archives.path().join("lock"), 64); // non-.deb must be ignored

    let mut cfg = AppConfig::default();
    cfg.whitelist.packages.push("kept-rc-pkg".to_string());
    let safety = SafetyGuard::from_whitelist(&cfg.whitelist).expect("safety");

    let runner = MockCommandRunner::new(vec!["apt-get", "dpkg-query"], |prog, _args| {
        if prog == "dpkg-query" {
            Ok(CommandOutput {
                status_code: 0,
                stdout: concat!(
                    "installed-pkg\tinstall ok installed\n",
                    "old-removed-pkg\tdeinstall ok config-files\n",
                    "kept-rc-pkg\tdeinstall ok config-files\n",
                )
                .to_string(),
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

    let home = TempDir::new().expect("home");
    let ctx = CleanContext::new(&cfg, &safety, &runner, home.path().to_path_buf(), true);
    let orchestrator = CleanOrchestrator::new(vec![Box::new(AptCleaner::with_archives_dir(
        archives.path().to_path_buf(),
    ))]);

    // Scanning up to Tier 1 only includes apt-get clean
    let tier1_scan = orchestrator.scan(&ctx, None, RiskTier::Tier1Safe);
    assert_eq!(tier1_scan.summaries[0].items.len(), 1);
    assert_eq!(tier1_scan.summaries[0].items[0].id, "apt:clean");
    assert_eq!(tier1_scan.total_bytes, 8192);

    // Scanning up to Tier 2 also includes old-removed-pkg (and excludes kept-rc-pkg)
    let tier2_scan = orchestrator.scan(&ctx, None, RiskTier::Tier2Moderate);
    assert_eq!(tier2_scan.summaries[0].items.len(), 2);
    assert_eq!(
        tier2_scan.summaries[0].items[1].id,
        "apt:rc:old-removed-pkg"
    );
}

#[test]
fn snap_cleaner_parses_disabled_revisions_and_respects_whitelist() {
    let sample = "\
Name       Version   Rev   Tracking       Publisher     Notes
core22     20261106  3177  latest/stable  canonical**   base
core22     20261022  3129  latest/stable  canonical**   base,disabled
firefox    130.0     4800  latest/stable  mozilla**     -
firefox    129.0     4700  latest/stable  mozilla**     disabled
pinned     1.0       10    latest/stable  dev           disabled
";
    let parsed = parse_disabled_snaps(sample);
    assert_eq!(parsed.len(), 3);
    assert_eq!(parsed[0].name, "core22");
    assert_eq!(parsed[0].revision, "3129");
    assert_eq!(parsed[1].name, "firefox");
    assert_eq!(parsed[1].revision, "4700");

    let snaps_dir = TempDir::new().expect("snaps dir");
    write_bytes(&snaps_dir.path().join("core22_3129.snap"), 5000);
    write_bytes(&snaps_dir.path().join("firefox_4700.snap"), 9000);

    let mut cfg = AppConfig::default();
    cfg.whitelist.packages.push("pinned".to_string());
    let safety = SafetyGuard::from_whitelist(&cfg.whitelist).expect("safety");

    let runner = MockCommandRunner::new(vec!["snap"], move |prog, args| {
        if prog == "snap" && args == ["list", "--all"] {
            Ok(CommandOutput {
                status_code: 0,
                stdout: sample.to_string(),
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

    let home = TempDir::new().expect("home");
    let ctx = CleanContext::new(&cfg, &safety, &runner, home.path().to_path_buf(), true);
    let orchestrator = CleanOrchestrator::new(vec![Box::new(SnapCleaner::with_snaps_dir(
        snaps_dir.path().to_path_buf(),
    ))]);

    let scan = orchestrator.scan(&ctx, None, RiskTier::Tier1Safe);
    assert_eq!(scan.summaries[0].items.len(), 2);
    assert_eq!(scan.total_bytes, 14_000);

    let items: Vec<_> = scan.summaries.into_iter().flat_map(|s| s.items).collect();
    let report = orchestrator.execute_clean(&ctx, &items, RiskTier::Tier1Safe, false);
    assert_eq!(report.cleaned_items, 2);

    let cmds = runner.recorded_commands();
    assert_eq!(cmds[1].args, vec!["remove", "core22", "--revision=3129"]);
    assert_eq!(cmds[2].args, vec!["remove", "firefox", "--revision=4700"]);
}

#[test]
fn config_roundtrip_and_validation() {
    let dir = TempDir::new().expect("temp dir");
    let cfg_path = dir.path().join("clean-sys/config.toml");

    // Missing file yields defaults
    let loaded_default = AppConfig::load_from_path(&cfg_path).expect("default config");
    assert_eq!(loaded_default.general.trash_max_age_days, 30);

    // Save & reload
    let mut custom = loaded_default;
    custom.general.trash_max_age_days = 15;
    custom
        .whitelist
        .paths
        .push("/home/user/.cache/keep".to_string());
    custom.save_to_path(&cfg_path).expect("save config");

    let reloaded = AppConfig::load_from_path(&cfg_path).expect("reload config");
    assert_eq!(reloaded.general.trash_max_age_days, 15);
    assert_eq!(reloaded.whitelist.paths, vec!["/home/user/.cache/keep"]);

    // Invalid thresholds rejected
    reloaded.validate().expect("valid");
    let mut bad = reloaded;
    bad.general.disk_threshold_percent = 0;
    assert!(bad.validate().is_err());
}
