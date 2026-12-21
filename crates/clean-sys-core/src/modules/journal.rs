use crate::config::AppConfig;
use crate::error::CleanError;
use crate::types::{CleanAction, CleanContext, CleanItem, CleanerModule, RiskTier, ScanSummary};

/// Vacuums old systemd journal logs according to configured retention limits.
pub struct JournalCleaner;

impl CleanerModule for JournalCleaner {
    fn id(&self) -> &'static str {
        "journal"
    }

    fn display_name(&self) -> &'static str {
        "Systemd Journal Logs"
    }

    fn default_tier(&self) -> RiskTier {
        RiskTier::Tier1Safe
    }

    fn is_enabled(&self, config: &AppConfig) -> bool {
        config.modules.journal
    }

    fn scan(&self, ctx: &CleanContext<'_>) -> Result<ScanSummary, CleanError> {
        let mut items = Vec::new();
        let mut warnings = Vec::new();

        if !ctx.runner.command_exists("journalctl") {
            return Ok(ScanSummary::new(
                self.id(),
                self.display_name(),
                self.default_tier(),
                items,
                warnings,
            ));
        }

        let output = ctx.runner.run("journalctl", &["--disk-usage"])?;
        if !output.success {
            warnings.push(format!(
                "journalctl --disk-usage failed: {}",
                output.stderr.trim()
            ));
            return Ok(ScanSummary::new(
                self.id(),
                self.display_name(),
                self.default_tier(),
                items,
                warnings,
            ));
        }

        let current_bytes = parse_journal_disk_usage(&output.stdout).unwrap_or(0);
        let max_size_mb = ctx.config.general.journal_max_size_mb;
        let max_age_days = ctx.config.general.journal_max_age_days;
        let limit_bytes = max_size_mb.saturating_mul(1024 * 1024);

        let reclaimable_bytes = current_bytes.saturating_sub(limit_bytes);
        if reclaimable_bytes > 0 {
            items.push(CleanItem {
                id: "journal:vacuum".to_string(),
                module: self.id().to_string(),
                description: format!(
                    "Vacuum systemd journal logs (keep <= {max_size_mb} MiB, <= {max_age_days} days)"
                ),
                path: None,
                size_bytes: reclaimable_bytes,
                tier: RiskTier::Tier1Safe,
                action: CleanAction::RunCommand {
                    program: "journalctl".to_string(),
                    args: vec![
                        format!("--vacuum-time={max_age_days}d"),
                        format!("--vacuum-size={max_size_mb}M"),
                    ],
                    requires_root: !ctx.is_root,
                },
            });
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

/// Parse stdout of `journalctl --disk-usage`, e.g.
/// `"Archived and active journals take up 3.9G in the file system."`
pub fn parse_journal_disk_usage(stdout: &str) -> Option<u64> {
    for token in stdout.split_whitespace() {
        let cleaned = token.trim_end_matches('.');
        if let Some(bytes) = parse_systemd_size(cleaned) {
            return Some(bytes);
        }
    }
    None
}

fn parse_systemd_size(token: &str) -> Option<u64> {
    if token.is_empty() {
        return None;
    }

    let (num_part, multiplier) = if let Some(n) = token
        .strip_suffix("TiB")
        .or_else(|| token.strip_suffix('T'))
    {
        (n, 1024_f64.powi(4))
    } else if let Some(n) = token
        .strip_suffix("GiB")
        .or_else(|| token.strip_suffix('G'))
    {
        (n, 1024_f64.powi(3))
    } else if let Some(n) = token
        .strip_suffix("MiB")
        .or_else(|| token.strip_suffix('M'))
    {
        (n, 1024_f64.powi(2))
    } else if let Some(n) = token
        .strip_suffix("KiB")
        .or_else(|| token.strip_suffix('K'))
    {
        (n, 1024_f64)
    } else {
        let n = token.strip_suffix('B')?;
        (n, 1.0)
    };

    let value: f64 = num_part.parse().ok()?;
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    Some((value * multiplier) as u64)
}
