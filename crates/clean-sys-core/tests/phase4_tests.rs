#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::path::Path;

use chrono::Utc;
use clean_sys_core::{
    AppConfig, CleanAction, CleanContext, CleanItem, CleanOrchestrator, CommandOutput, DiskUsage,
    HistoryEntry, MockCommandRunner, NotificationUrgency, RiskTier, SafetyGuard, ScheduleInterval,
    append_entry, check_disk_thresholds, disable_schedule, enable_schedule, read_entries,
    render_service_unit, render_timer_unit, schedule_status, send_notification,
};
use tempfile::TempDir;

#[test]
fn history_append_and_read_newest_first() {
    let dir = TempDir::new().expect("temp dir");
    let log_path = dir.path().join("state/history.jsonl");

    assert!(read_entries(&log_path, 10).expect("empty").is_empty());

    for i in 1..=3 {
        append_entry(
            &log_path,
            &HistoryEntry {
                timestamp: Utc::now(),
                mode: format!("mode-{i}"),
                dry_run: false,
                cleaned_items: i,
                skipped_items: 0,
                failed_items: 0,
                freed_bytes: (i as u64) * 1000,
                modules: vec!["cache".to_string()],
            },
        )
        .expect("append");
    }

    let latest_two = read_entries(&log_path, 2).expect("read");
    assert_eq!(latest_two.len(), 2);
    assert_eq!(latest_two[0].mode, "mode-3");
    assert_eq!(latest_two[1].mode, "mode-2");
}

#[test]
fn disk_threshold_alerts_only_when_strictly_below_threshold() {
    let disks = vec![
        DiskUsage {
            mount_point: "/".to_string(),
            total_bytes: 1000,
            available_bytes: 100,
            free_percent: 10,
        },
        DiskUsage {
            mount_point: "/home".to_string(),
            total_bytes: 1000,
            available_bytes: 150,
            free_percent: 15,
        },
    ];

    let alerts = check_disk_thresholds(&disks, 15);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].mount_point, "/");
}

#[test]
fn notifier_invokes_notify_send_and_skips_when_absent() {
    let missing_runner = MockCommandRunner::new(vec![], |_, _| unreachable!());
    send_notification(&missing_runner, "sum", "body", NotificationUrgency::Low)
        .expect("graceful skip");

    let runner = MockCommandRunner::new(vec!["notify-send"], |_, _| {
        Ok(CommandOutput {
            status_code: 0,
            stdout: String::new(),
            stderr: String::new(),
            success: true,
        })
    });
    send_notification(&runner, "Alert", "Body text", NotificationUrgency::Critical)
        .expect("notify");

    let cmds = runner.recorded_commands();
    assert_eq!(cmds.len(), 1);
    assert_eq!(cmds[0].program, "notify-send");
    assert!(cmds[0].args.contains(&"--urgency=critical".to_string()));
}

#[test]
fn systemd_schedule_enable_status_and_disable_with_mock() {
    let dir = TempDir::new().expect("unit dir");
    let svc = render_service_unit(Path::new("/usr/bin/clean-sys"), None).expect("render svc");
    assert!(svc.contains("ExecStart=\"/usr/bin/clean-sys\" auto-run"));
    let tmr = render_timer_unit(ScheduleInterval::Every6Hours);
    assert!(tmr.contains("OnCalendar=*-*-* 00/6:00:00"));

    let runner = MockCommandRunner::new(vec!["systemctl"], |_prog, _args| {
        Ok(CommandOutput {
            status_code: 0,
            stdout: "enabled\n".to_string(),
            stderr: String::new(),
            success: true,
        })
    });

    enable_schedule(
        &runner,
        dir.path(),
        Path::new("/usr/bin/clean-sys"),
        None,
        ScheduleInterval::Weekly,
    )
    .expect("enable");

    let status = schedule_status(&runner, dir.path()).expect("status");
    assert!(status.service_installed);
    assert!(status.timer_installed);
    assert!(status.enabled);
    assert!(status.active);

    disable_schedule(&runner, dir.path()).expect("disable");
    assert!(!dir.path().join("clean-sys-auto.service").exists());
    assert!(!dir.path().join("clean-sys-auto.timer").exists());
}

#[test]
fn unattended_non_root_execution_skips_privileged_commands_without_pkexec() {
    let home = TempDir::new().expect("home");
    let user_file = home.path().join(".cache/thumbnails/normal/test.png");
    fs::create_dir_all(user_file.parent().expect("parent")).expect("mkdir");
    fs::write(&user_file, b"thumb").expect("write");

    let cfg = AppConfig::default();
    let safety = SafetyGuard::from_whitelist(&cfg.whitelist).expect("safety");
    let runner = MockCommandRunner::new(vec![], |_, _| {
        panic!("pkexec/privileged command must NOT be called when allow_elevation=false")
    });
    let ctx = CleanContext::new(&cfg, &safety, &runner, home.path().to_path_buf(), false);
    let orchestrator = CleanOrchestrator::new(vec![]);

    let items = vec![
        CleanItem {
            id: "cache:thumb".to_string(),
            module: "cache".to_string(),
            description: "thumb".to_string(),
            path: Some(user_file.clone()),
            size_bytes: 5,
            tier: RiskTier::Tier1Safe,
            action: CleanAction::RemovePath {
                path: user_file.clone(),
            },
        },
        CleanItem {
            id: "apt:clean".to_string(),
            module: "apt".to_string(),
            description: "apt".to_string(),
            path: None,
            size_bytes: 1000,
            tier: RiskTier::Tier1Safe,
            action: CleanAction::RunCommand {
                program: "apt-get".to_string(),
                args: vec!["clean".to_string()],
                requires_root: true,
            },
        },
    ];

    let report =
        orchestrator.execute_clean_with_options(&ctx, &items, RiskTier::Tier1Safe, false, false);
    assert_eq!(report.cleaned_items, 1);
    assert_eq!(report.skipped_items, 1);
    assert!(report.failed_items.is_empty());
    assert!(!user_file.exists());
}
