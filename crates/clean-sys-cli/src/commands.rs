use std::collections::BTreeSet;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use chrono::{Local, Utc};
use clean_sys_core::{
    AppConfig, BATCH_RESULT_PREFIX, BatchCommandResult, CleanAction, CleanContext, CleanItem,
    CleanOrchestrator, CleanReport, CommandRunner, HistoryEntry, NotificationUrgency,
    PrivilegedCommand, RiskTier, SafetyGuard, SystemCommandRunner, append_entry,
    check_disk_thresholds, config::WhitelistConfig, current_process_is_root, default_history_path,
    default_home_dir, default_modules, default_systemd_user_dir, disable_schedule, enable_schedule,
    format_bytes, get_primary_disk_usage, read_entries, schedule_status, send_notification,
};
use tracing::warn;

use crate::cli::{ConfigAction, ScheduleAction, TierArg};

pub struct CliRuntime {
    pub config: AppConfig,
    pub safety: SafetyGuard,
    pub runner: SystemCommandRunner,
    pub home_dir: PathBuf,
    pub is_root: bool,
    pub orchestrator: CleanOrchestrator,
}

impl CliRuntime {
    pub fn load(config_path: Option<PathBuf>) -> Result<Self> {
        let (_path, config) = load_config(config_path)?;
        let safety = SafetyGuard::from_whitelist(&config.whitelist)?;
        let runner = match std::env::current_exe() {
            Ok(exe) => SystemCommandRunner::with_batch_helper(exe),
            Err(_) => SystemCommandRunner::default(),
        };
        let home_dir = default_home_dir()?;
        let is_root = current_process_is_root();
        let orchestrator = CleanOrchestrator::new(default_modules());
        Ok(Self {
            config,
            safety,
            runner,
            home_dir,
            is_root,
            orchestrator,
        })
    }

    pub fn context(&self) -> CleanContext<'_> {
        CleanContext::new(
            &self.config,
            &self.safety,
            &self.runner,
            self.home_dir.clone(),
            self.is_root,
        )
    }
}

fn validate_module_filter(modules: &[String]) -> Result<()> {
    if modules.is_empty() {
        return Ok(());
    }
    let available = default_modules();
    let known_ids: Vec<&str> = available.iter().map(|m| m.id()).collect();
    for requested in modules {
        if !known_ids.contains(&requested.as_str()) {
            bail!(
                "Unknown module '{}'. Available modules: {}",
                requested,
                known_ids.join(", ")
            );
        }
    }
    Ok(())
}

pub fn run_scan(
    config_path: Option<PathBuf>,
    tier: TierArg,
    modules: Vec<String>,
    json: bool,
) -> Result<()> {
    validate_module_filter(&modules)?;
    let rt = CliRuntime::load(config_path)?;
    let ctx = rt.context();
    let filter = (!modules.is_empty()).then_some(modules.as_slice());

    let result = rt.orchestrator.scan(&ctx, filter, tier.into());

    if json {
        let payload = serde_json::json!({
            "total_bytes": result.total_bytes,
            "total_human": format_bytes(result.total_bytes),
            "modules": result.summaries,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    println!("clean-sys scan report");
    println!("=====================");
    for summary in &result.summaries {
        println!(
            "[{:<13}] {:<36} {:>10} ({} items)",
            summary.module,
            summary.display_name,
            format_bytes(summary.total_bytes),
            summary.items.len()
        );
        for item in &summary.items {
            println!(
                "    - [{}] {:>10}  {}",
                item.tier,
                format_bytes(item.size_bytes),
                item.description
            );
        }
        for warning in &summary.warnings {
            println!("    ! warning: {warning}");
        }
    }
    println!("---------------------");
    println!("Total reclaimable: {}", format_bytes(result.total_bytes));

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn run_clean(
    config_path: Option<PathBuf>,
    dry_run: bool,
    auto_safe: bool,
    yes: bool,
    tier: TierArg,
    modules: Vec<String>,
    json: bool,
) -> Result<()> {
    validate_module_filter(&modules)?;
    let rt = CliRuntime::load(config_path)?;
    let ctx = rt.context();

    let max_tier = if auto_safe {
        RiskTier::Tier1Safe
    } else {
        tier.into()
    };

    let filter = (!modules.is_empty()).then_some(modules.as_slice());
    let scan_result = rt.orchestrator.scan(&ctx, filter, max_tier);
    let items: Vec<CleanItem> = scan_result
        .summaries
        .into_iter()
        .flat_map(|s| s.items)
        .collect();

    if items.is_empty() {
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&clean_sys_core::CleanReport {
                    dry_run,
                    ..Default::default()
                })?
            );
        } else {
            println!("Nothing to clean.");
        }
        return Ok(());
    }

    if !dry_run && !auto_safe && !yes {
        if !io::stdin().is_terminal() {
            bail!(
                "Refusing to run cleanup in non-interactive mode without --yes, --auto-safe, or --dry-run."
            );
        }
        print!(
            "About to clean {} items ({}) up to {}. Proceed? [y/N]: ",
            items.len(),
            format_bytes(scan_result.total_bytes),
            max_tier
        );
        io::stdout().flush()?;
        let mut answer = String::new();
        io::stdin().read_line(&mut answer)?;
        let confirmed = matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes");
        if !confirmed {
            println!("Cleanup cancelled.");
            return Ok(());
        }
    }

    let report = rt
        .orchestrator
        .execute_clean(&ctx, &items, max_tier, dry_run);

    if !dry_run && (report.cleaned_items > 0 || !report.failed_items.is_empty()) {
        let mode = if auto_safe { "auto-safe" } else { "manual" };
        record_cleanup_history(mode, &items, &report);
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let mode_label = if report.dry_run { "DRY-RUN" } else { "CLEANED" };
        println!("[{mode_label}] Items processed: {}", report.cleaned_items);
        println!(
            "[{mode_label}] Space reclaimed: {}",
            format_bytes(report.freed_bytes)
        );
        if report.skipped_items > 0 {
            println!("[{mode_label}] Skipped by safety: {}", report.skipped_items);
        }
        for failure in &report.failed_items {
            eprintln!(
                "Failed [{}] {}: {}",
                failure.module, failure.item_id, failure.reason
            );
        }
    }

    if !report.failed_items.is_empty() {
        bail!(
            "{} item(s) failed during cleanup",
            report.failed_items.len()
        );
    }

    Ok(())
}

pub fn run_config(config_path: Option<PathBuf>, action: ConfigAction) -> Result<()> {
    let target_path = match config_path {
        Some(p) => p,
        None => AppConfig::default_config_path()?,
    };

    match action {
        ConfigAction::Path => {
            println!("{}", target_path.display());
        }
        ConfigAction::Show => {
            let cfg = AppConfig::load_from_path(&target_path)?;
            let toml_text = toml::to_string_pretty(&cfg)?;
            println!("{toml_text}");
        }
        ConfigAction::Init { force } => {
            if target_path.exists() && !force {
                bail!(
                    "Configuration file already exists at {} (use --force to overwrite)",
                    target_path.display()
                );
            }
            let cfg = AppConfig::default();
            cfg.save_to_path(&target_path)?;
            println!("Created default configuration at {}", target_path.display());
        }
    }

    Ok(())
}

pub fn run_history(limit: usize, json: bool) -> Result<()> {
    let path = default_history_path()?;
    let entries = read_entries(&path, limit)?;

    if json {
        println!("{}", serde_json::to_string_pretty(&entries)?);
        return Ok(());
    }

    if entries.is_empty() {
        println!("No cleanup history recorded yet ({}).", path.display());
        return Ok(());
    }

    println!("clean-sys cleanup history (newest first)");
    println!("========================================");
    let mut total_freed = 0u64;
    for entry in &entries {
        total_freed = total_freed.saturating_add(entry.freed_bytes);
        let local_ts = entry
            .timestamp
            .with_timezone(&Local)
            .format("%Y-%m-%d %H:%M:%S");
        let modules = if entry.modules.is_empty() {
            "-".to_string()
        } else {
            entry.modules.join(",")
        };
        println!(
            "{local_ts}  [{:<9}]  {:>10}  ({} items, {} failed)  modules: {modules}",
            entry.mode,
            format_bytes(entry.freed_bytes),
            entry.cleaned_items,
            entry.failed_items
        );
    }
    println!("----------------------------------------");
    println!(
        "Total freed across shown {} run(s): {}",
        entries.len(),
        format_bytes(total_freed)
    );
    Ok(())
}

pub fn run_schedule(config_path: Option<PathBuf>, action: ScheduleAction) -> Result<()> {
    let unit_dir = default_systemd_user_dir()?;
    let runner = SystemCommandRunner::default();

    match action {
        ScheduleAction::Enable {
            interval,
            disk_threshold,
        } => {
            if let Some(threshold) = disk_threshold {
                let target_cfg_path = match &config_path {
                    Some(p) => p.clone(),
                    None => AppConfig::default_config_path()?,
                };
                let mut cfg = AppConfig::load_from_path(&target_cfg_path)?;
                cfg.general.disk_threshold_percent = threshold;
                cfg.save_to_path(&target_cfg_path)?;
            }

            let exe_path = std::env::current_exe()
                .context("Unable to determine current clean-sys executable path")?;
            let sched_interval = interval.into();
            enable_schedule(
                &runner,
                &unit_dir,
                &exe_path,
                config_path.as_deref(),
                sched_interval,
            )?;
            println!(
                "Enabled systemd --user timer ({}) in {}",
                sched_interval.label(),
                unit_dir.display()
            );
        }
        ScheduleAction::Disable => {
            disable_schedule(&runner, &unit_dir)?;
            println!("Disabled and removed clean-sys systemd --user timer.");
        }
        ScheduleAction::Status { json } => {
            let status = schedule_status(&runner, &unit_dir)?;
            let (_path, cfg) = load_config(config_path)?;
            let disks = get_primary_disk_usage();
            let alerts = check_disk_thresholds(&disks, cfg.general.disk_threshold_percent);

            if json {
                let payload = serde_json::json!({
                    "schedule": status,
                    "disk_threshold_percent": cfg.general.disk_threshold_percent,
                    "disks": disks,
                    "alerts": alerts,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
                return Ok(());
            }

            println!("Systemd user unit dir : {}", status.unit_dir.display());
            println!("Service installed     : {}", status.service_installed);
            println!("Timer installed       : {}", status.timer_installed);
            println!("Timer enabled         : {}", status.enabled);
            println!("Timer active          : {}", status.active);
            println!(
                "Disk alert threshold  : < {}% free",
                cfg.general.disk_threshold_percent
            );
            for alert in alerts {
                println!(
                    "ALERT: {} is at {}% free ({} available)",
                    alert.mount_point,
                    alert.free_percent,
                    format_bytes(alert.available_bytes)
                );
            }
        }
    }

    Ok(())
}

pub fn run_auto_run(config_path: Option<PathBuf>, dry_run: bool, json: bool) -> Result<()> {
    let rt = CliRuntime::load(config_path)?;
    let ctx = rt.context();

    let disks = get_primary_disk_usage();
    let alerts = check_disk_thresholds(&disks, rt.config.general.disk_threshold_percent);

    let scan_result = rt.orchestrator.scan(&ctx, None, RiskTier::Tier3Interactive);
    let all_items: Vec<CleanItem> = scan_result
        .summaries
        .into_iter()
        .flat_map(|s| s.items)
        .collect();

    let mut tier1_items = Vec::new();
    let mut advisory_bytes = 0u64;
    let mut skipped_root_bytes = 0u64;

    for item in all_items {
        if item.tier == RiskTier::Tier1Safe {
            if !ctx.is_root
                && matches!(
                    item.action,
                    CleanAction::RunCommand {
                        requires_root: true,
                        ..
                    }
                )
            {
                skipped_root_bytes = skipped_root_bytes.saturating_add(item.size_bytes);
            }
            tier1_items.push(item);
        } else {
            advisory_bytes = advisory_bytes.saturating_add(item.size_bytes);
        }
    }

    // Never invoke pkexec unexpectedly in background unattended execution.
    let report = rt.orchestrator.execute_clean_with_options(
        &ctx,
        &tier1_items,
        RiskTier::Tier1Safe,
        dry_run,
        ctx.is_root,
    );

    if !dry_run && (report.cleaned_items > 0 || !report.failed_items.is_empty()) {
        record_cleanup_history("scheduled", &tier1_items, &report);
    }

    let suggest_bytes = advisory_bytes.saturating_add(skipped_root_bytes);
    const SUGGESTION_NOTIFY_THRESHOLD: u64 = 500 * 1024 * 1024;

    if !dry_run
        && (!alerts.is_empty()
            || suggest_bytes >= SUGGESTION_NOTIFY_THRESHOLD
            || report.freed_bytes > 0)
    {
        let urgency = if alerts.iter().any(|a| a.free_percent < 10) {
            NotificationUrgency::Critical
        } else if !alerts.is_empty() || suggest_bytes >= SUGGESTION_NOTIFY_THRESHOLD {
            NotificationUrgency::Normal
        } else {
            NotificationUrgency::Low
        };

        let summary = if let Some(alert) = alerts.first() {
            format!(
                "clean-sys: {} chỉ còn {}% trống ({})",
                alert.mount_point,
                alert.free_percent,
                format_bytes(alert.available_bytes)
            )
        } else {
            format!(
                "clean-sys: Đã tự động dọn {}",
                format_bytes(report.freed_bytes)
            )
        };

        let body = if suggest_bytes > 0 {
            format!(
                "Đã dọn {} (Tier 1 an toàn). Còn {} đề xuất khác — chạy 'clean-sys tui' để xem xét.",
                format_bytes(report.freed_bytes),
                format_bytes(suggest_bytes)
            )
        } else {
            format!(
                "Đã dọn {} rác hệ thống an toàn.",
                format_bytes(report.freed_bytes)
            )
        };

        if let Err(err) = send_notification(&rt.runner, &summary, &body, urgency) {
            warn!(error = %err, "Failed to send desktop notification");
        }
    }

    if json {
        let payload = serde_json::json!({
            "report": report,
            "disk_alerts": alerts,
            "advisory_reclaimable_bytes": suggest_bytes,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        let tag = if dry_run { "AUTO-DRY-RUN" } else { "AUTO-RUN" };
        println!(
            "[{tag}] Cleaned {} items ({}), deferred {} advisory/root reclaimable.",
            report.cleaned_items,
            format_bytes(report.freed_bytes),
            format_bytes(suggest_bytes)
        );
        for alert in &alerts {
            println!(
                "[{tag}] DISK ALERT: {} at {}% free ({})",
                alert.mount_point,
                alert.free_percent,
                format_bytes(alert.available_bytes)
            );
        }
    }

    Ok(())
}

pub fn record_cleanup_history(mode: &str, items: &[CleanItem], report: &CleanReport) {
    let Ok(path) = default_history_path() else {
        return;
    };
    let modules: Vec<String> = items
        .iter()
        .map(|i| i.module.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let entry = HistoryEntry {
        timestamp: Utc::now(),
        mode: mode.to_string(),
        dry_run: report.dry_run,
        cleaned_items: report.cleaned_items,
        skipped_items: report.skipped_items,
        failed_items: report.failed_items.len(),
        freed_bytes: report.freed_bytes,
        modules,
    };

    if let Err(err) = append_entry(&path, &entry) {
        warn!(error = %err, "Failed to write audit history entry");
    }
}

pub fn load_config(config_path: Option<PathBuf>) -> Result<(PathBuf, AppConfig)> {
    let path = match config_path {
        Some(p) => p,
        None => AppConfig::default_config_path()?,
    };
    let cfg = AppConfig::load_from_path(&path)
        .with_context(|| format!("Failed to load configuration from {}", path.display()))?;
    Ok((path, cfg))
}

/// Execute a batch of `SafetyGuard`-validated privileged commands in a single elevated process.
pub fn run_exec_batch(cmds: Vec<String>) -> Result<()> {
    let safety = SafetyGuard::from_whitelist(&WhitelistConfig::default())?;
    let runner = SystemCommandRunner::default();
    let mut stdout = io::stdout().lock();

    for (index, raw_cmd) in cmds.into_iter().enumerate() {
        let result = match serde_json::from_str::<PrivilegedCommand>(&raw_cmd) {
            Ok(cmd) => match safety.validate_command(&cmd.program, &cmd.args) {
                Ok(()) => {
                    let arg_refs: Vec<&str> = cmd.args.iter().map(String::as_str).collect();
                    match runner.run(&cmd.program, &arg_refs) {
                        Ok(output) => BatchCommandResult {
                            index,
                            ok: output.success,
                            output: Some(output),
                            error: None,
                        },
                        Err(err) => BatchCommandResult {
                            index,
                            ok: false,
                            output: None,
                            error: Some(err.to_string()),
                        },
                    }
                }
                Err(err) => BatchCommandResult {
                    index,
                    ok: false,
                    output: None,
                    error: Some(err.to_string()),
                },
            },
            Err(err) => BatchCommandResult {
                index,
                ok: false,
                output: None,
                error: Some(format!("Invalid batch command payload: {err}")),
            },
        };

        writeln!(
            stdout,
            "{BATCH_RESULT_PREFIX}{}",
            serde_json::to_string(&result)?
        )?;
    }
    stdout.flush()?;
    Ok(())
}
