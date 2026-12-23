#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs;

use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::TempDir;

#[test]
fn cli_config_init_and_show() {
    let tmp = TempDir::new().expect("temp dir");
    let cfg_path = tmp.path().join("config.toml");

    Command::cargo_bin("clean-sys")
        .expect("binary")
        .args([
            "--config",
            cfg_path.to_str().expect("utf8"),
            "config",
            "init",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Created default configuration"));

    assert!(cfg_path.exists());

    Command::cargo_bin("clean-sys")
        .expect("binary")
        .args([
            "--config",
            cfg_path.to_str().expect("utf8"),
            "config",
            "show",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("trash_max_age_days = 30"));
}

#[test]
fn cli_scan_and_dry_run_clean_do_not_delete_in_isolated_home() {
    let tmp_home = TempDir::new().expect("temp home");
    let thumb = tmp_home.path().join(".cache/thumbnails/normal/sample.png");
    fs::create_dir_all(thumb.parent().expect("parent")).expect("mkdir");
    fs::write(&thumb, vec![1u8; 2048]).expect("write thumb");

    let cfg_path = tmp_home.path().join("config.toml");

    // Scan JSON restricted to `cache` module
    Command::cargo_bin("clean-sys")
        .expect("binary")
        .env("HOME", tmp_home.path())
        .args([
            "--config",
            cfg_path.to_str().expect("utf8"),
            "scan",
            "--module",
            "cache",
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"total_bytes\": 2048"));

    // Dry-run clean leaves thumbnail intact
    Command::cargo_bin("clean-sys")
        .expect("binary")
        .env("HOME", tmp_home.path())
        .args([
            "--config",
            cfg_path.to_str().expect("utf8"),
            "clean",
            "--module",
            "cache",
            "--dry-run",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("[DRY-RUN]"));
    assert!(thumb.exists());

    // Non-interactive clean without --yes or --auto-safe must refuse
    Command::cargo_bin("clean-sys")
        .expect("binary")
        .env("HOME", tmp_home.path())
        .args([
            "--config",
            cfg_path.to_str().expect("utf8"),
            "clean",
            "--module",
            "cache",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Refusing to run cleanup"));
    assert!(thumb.exists());

    // --auto-safe cleans the Tier 1 thumbnail in isolated temp HOME
    Command::cargo_bin("clean-sys")
        .expect("binary")
        .env("HOME", tmp_home.path())
        .args([
            "--config",
            cfg_path.to_str().expect("utf8"),
            "clean",
            "--module",
            "cache",
            "--auto-safe",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("[CLEANED]"));
    assert!(!thumb.exists());

    // Unknown module name must fail with a helpful error
    Command::cargo_bin("clean-sys")
        .expect("binary")
        .env("HOME", tmp_home.path())
        .args([
            "--config",
            cfg_path.to_str().expect("utf8"),
            "scan",
            "--module",
            "nonexistent-module",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Unknown module"));

    // TUI must fail cleanly when invoked without an interactive TTY
    Command::cargo_bin("clean-sys")
        .expect("binary")
        .env("HOME", tmp_home.path())
        .args(["--config", cfg_path.to_str().expect("utf8"), "tui"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("requires an interactive terminal"));

    // auto-run --dry-run and history --json in isolated HOME/XDG_STATE_HOME
    let state_dir = tmp_home.path().join("state");
    Command::cargo_bin("clean-sys")
        .expect("binary")
        .env("HOME", tmp_home.path())
        .env("XDG_STATE_HOME", &state_dir)
        .args([
            "--config",
            cfg_path.to_str().expect("utf8"),
            "auto-run",
            "--dry-run",
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"dry_run\": true"));

    Command::cargo_bin("clean-sys")
        .expect("binary")
        .env("HOME", tmp_home.path())
        .env("XDG_STATE_HOME", &state_dir)
        .args(["history", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("[]"));
}

#[test]
fn cli_exec_batch_enforces_safety_allowlist() {
    let disallowed = r#"{"program":"rm","args":["-rf","/"]}"#;
    let invalid_json = "not-json";

    Command::cargo_bin("clean-sys")
        .expect("binary")
        .args(["__exec-batch", "--cmd", disallowed, "--cmd", invalid_json])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("CLEAN_SYS_BATCH_RESULT:")
                .and(predicate::str::contains("\"ok\":false"))
                .and(predicate::str::contains("not in the safety allowlist"))
                .and(predicate::str::contains("Invalid batch command payload")),
        );
}
