use std::fs;
use std::path::Path;

use tracing::{debug, warn};

use crate::error::CleanError;
use crate::executor::PrivilegedCommand;
use crate::fs_utils::path_size_bytes;
use crate::types::{
    CleanAction, CleanContext, CleanFailure, CleanItem, CleanReport, CleanerModule, RiskTier,
    ScanSummary,
};

/// Result of scanning all enabled cleanup modules.
#[derive(Debug, Clone)]
pub struct FullScanResult {
    pub summaries: Vec<ScanSummary>,
    pub total_bytes: u64,
}

/// Orchestrates scanning and guarded execution across registered `CleanerModule`s.
pub struct CleanOrchestrator {
    modules: Vec<Box<dyn CleanerModule>>,
}

impl CleanOrchestrator {
    /// Create an orchestrator from an explicit list of modules.
    pub fn new(modules: Vec<Box<dyn CleanerModule>>) -> Self {
        Self { modules }
    }

    /// Scan all enabled modules, optionally filtered by module IDs and maximum tier.
    pub fn scan(
        &self,
        ctx: &CleanContext<'_>,
        module_filter: Option<&[String]>,
        max_tier: RiskTier,
    ) -> FullScanResult {
        let mut summaries = Vec::new();
        let mut total_bytes = 0u64;

        for module in &self.modules {
            if !module.is_enabled(ctx.config) {
                continue;
            }
            if let Some(filter) = module_filter
                && !filter.iter().any(|id| id == module.id())
            {
                continue;
            }

            match module.scan(ctx) {
                Ok(mut summary) => {
                    summary
                        .items
                        .retain(|item| item.tier <= max_tier && is_item_safe(ctx, item, max_tier));
                    summary.total_bytes = summary.items.iter().map(|i| i.size_bytes).sum();
                    total_bytes = total_bytes.saturating_add(summary.total_bytes);
                    summaries.push(summary);
                }
                Err(err) => {
                    warn!(module = module.id(), error = %err, "Module scan failed");
                    summaries.push(ScanSummary {
                        module: module.id().to_string(),
                        display_name: module.display_name().to_string(),
                        tier: module.default_tier(),
                        items: Vec::new(),
                        total_bytes: 0,
                        warnings: vec![format!("Scan error: {err}")],
                    });
                }
            }
        }

        FullScanResult {
            summaries,
            total_bytes,
        }
    }

    /// Execute cleanup for the provided items, enforcing `SafetyGuard` on every item.
    pub fn execute_clean(
        &self,
        ctx: &CleanContext<'_>,
        items: &[CleanItem],
        max_allowed_tier: RiskTier,
        dry_run: bool,
    ) -> CleanReport {
        self.execute_clean_with_options(ctx, items, max_allowed_tier, dry_run, true)
    }

    /// Execute cleanup with explicit control over whether root elevation (`pkexec`) may be invoked.
    pub fn execute_clean_with_options(
        &self,
        ctx: &CleanContext<'_>,
        items: &[CleanItem],
        max_allowed_tier: RiskTier,
        dry_run: bool,
        allow_elevation: bool,
    ) -> CleanReport {
        let mut report = CleanReport {
            dry_run,
            ..Default::default()
        };
        let mut pending_privileged: Vec<(&CleanItem, PrivilegedCommand)> = Vec::new();

        for item in items {
            if let Err(err) = ctx
                .safety
                .validate_item(item, max_allowed_tier, Some(&ctx.home_dir))
            {
                debug!(item_id = %item.id, reason = %err, "Skipped item due to safety guard");
                report.skipped_items += 1;
                report.failed_items.push(CleanFailure {
                    item_id: item.id.clone(),
                    module: item.module.clone(),
                    reason: err.to_string(),
                });
                continue;
            }

            if matches!(item.action, CleanAction::ReportOnly { .. }) {
                report.skipped_items += 1;
                continue;
            }

            if !allow_elevation
                && !ctx.is_root
                && matches!(
                    item.action,
                    CleanAction::RunCommand {
                        requires_root: true,
                        ..
                    }
                )
            {
                debug!(item_id = %item.id, "Skipped privileged item in unattended non-root mode");
                report.skipped_items += 1;
                continue;
            }

            if dry_run {
                report.cleaned_items += 1;
                report.freed_bytes = report.freed_bytes.saturating_add(item.size_bytes);
                continue;
            }

            if !ctx.is_root
                && let CleanAction::RunCommand {
                    program,
                    args,
                    requires_root: true,
                } = &item.action
            {
                pending_privileged.push((
                    item,
                    PrivilegedCommand {
                        program: program.clone(),
                        args: args.clone(),
                    },
                ));
                continue;
            }

            match execute_action(ctx, item) {
                Ok(freed) => {
                    report.cleaned_items += 1;
                    report.freed_bytes = report.freed_bytes.saturating_add(freed);
                }
                Err(err) => {
                    report.failed_items.push(CleanFailure {
                        item_id: item.id.clone(),
                        module: item.module.clone(),
                        reason: err.to_string(),
                    });
                }
            }
        }

        if !pending_privileged.is_empty() {
            let commands: Vec<PrivilegedCommand> = pending_privileged
                .iter()
                .map(|(_, cmd)| cmd.clone())
                .collect();
            let batch_results = ctx.runner.run_privileged_batch(&commands, ctx.is_root);
            let mut results_iter = batch_results.into_iter();

            for (item, cmd) in pending_privileged {
                let outcome = results_iter.next().unwrap_or_else(|| {
                    Err(CleanError::Command {
                        program: cmd.program.clone(),
                        message: "Missing batch execution result".to_string(),
                    })
                });
                match outcome {
                    Ok(output) if output.success => {
                        report.cleaned_items += 1;
                        report.freed_bytes = report.freed_bytes.saturating_add(item.size_bytes);
                    }
                    Ok(output) => {
                        let reason = CleanError::Command {
                            program: cmd.program,
                            message: if output.stderr.trim().is_empty() {
                                format!("exit code {}", output.status_code)
                            } else {
                                output.stderr.trim().to_string()
                            },
                        }
                        .to_string();
                        report.failed_items.push(CleanFailure {
                            item_id: item.id.clone(),
                            module: item.module.clone(),
                            reason,
                        });
                    }
                    Err(err) => {
                        report.failed_items.push(CleanFailure {
                            item_id: item.id.clone(),
                            module: item.module.clone(),
                            reason: err.to_string(),
                        });
                    }
                }
            }
        }

        report
    }
}

fn is_item_safe(ctx: &CleanContext<'_>, item: &CleanItem, max_tier: RiskTier) -> bool {
    ctx.safety
        .validate_item(item, max_tier, Some(&ctx.home_dir))
        .is_ok()
}

fn execute_action(ctx: &CleanContext<'_>, item: &CleanItem) -> Result<u64, CleanError> {
    match &item.action {
        CleanAction::TrashPath { path } => {
            if !path.exists() && fs::symlink_metadata(path).is_err() {
                return Ok(0);
            }
            let size = item.size_bytes.max(path_size_bytes(path));
            if ctx.config.general.use_trash_for_user_files {
                trash::delete(path).map_err(|err| CleanError::Trash(err.to_string()))?;
            } else {
                remove_path_checked(path)?;
            }
            Ok(size)
        }
        CleanAction::RemovePath { path } => {
            if !path.exists() && fs::symlink_metadata(path).is_err() {
                return Ok(0);
            }
            let size = item.size_bytes.max(path_size_bytes(path));
            remove_path_checked(path)?;
            Ok(size)
        }
        CleanAction::RemovePaths { paths } => {
            let mut freed = 0u64;
            for path in paths {
                if !path.exists() && fs::symlink_metadata(path).is_err() {
                    continue;
                }
                let size = path_size_bytes(path);
                remove_path_checked(path)?;
                freed = freed.saturating_add(size);
            }
            Ok(freed.max(item.size_bytes))
        }
        CleanAction::RunCommand {
            program,
            args,
            requires_root,
        } => {
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let output = if *requires_root {
                ctx.runner.run_privileged(program, &arg_refs, ctx.is_root)?
            } else {
                ctx.runner.run(program, &arg_refs)?
            };

            if !output.success {
                return Err(CleanError::Command {
                    program: program.clone(),
                    message: if output.stderr.trim().is_empty() {
                        format!("exit code {}", output.status_code)
                    } else {
                        output.stderr.trim().to_string()
                    },
                });
            }
            Ok(item.size_bytes)
        }
        CleanAction::ReportOnly { .. } => Ok(0),
    }
}

fn remove_path_checked(path: &Path) -> Result<(), CleanError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || meta.is_file() {
        fs::remove_file(path)?;
    } else if meta.is_dir() {
        fs::remove_dir_all(path)?;
    }
    Ok(())
}
