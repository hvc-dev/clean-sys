use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

use clean_sys_core::{RiskTier, ScheduleInterval};

#[derive(Debug, Parser)]
#[command(
    name = "clean-sys",
    version,
    about = "Automated, safety-first system cleaner for Ubuntu"
)]
pub struct Cli {
    /// Override path to configuration file (defaults to ~/.config/clean-sys/config.toml)
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,

    /// Enable verbose diagnostic logging
    #[arg(short, long, global = true)]
    pub verbose: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Scan the system and report reclaimable space without deleting anything
    Scan {
        /// Maximum risk tier to include
        #[arg(long, value_enum, default_value_t = TierArg::All)]
        tier: TierArg,

        /// Restrict scan to specific module ID(s) (e.g., cache, browser-cache, trash, temp, journal, apt, snap, flatpak, devtools, files, apps)
        #[arg(short, long)]
        module: Vec<String>,

        /// Output scan report as JSON
        #[arg(long)]
        json: bool,
    },

    /// Clean discovered items (use --dry-run to preview safely)
    Clean {
        /// Preview what would be cleaned without modifying anything
        #[arg(long)]
        dry_run: bool,

        /// Restrict cleanup strictly to Tier 1 (Safe) items for unattended runs
        #[arg(long)]
        auto_safe: bool,

        /// Skip interactive confirmation prompt
        #[arg(short, long)]
        yes: bool,

        /// Maximum risk tier to clean when not using --auto-safe
        #[arg(long, value_enum, default_value_t = TierArg::Tier1)]
        tier: TierArg,

        /// Restrict cleanup to specific module ID(s)
        #[arg(short, long)]
        module: Vec<String>,

        /// Output cleanup report as JSON
        #[arg(long)]
        json: bool,
    },

    /// Launch interactive terminal UI (TUI) to inspect and clean items
    Tui,

    /// Execute unattended background cleanup (Tier 1 safe) + disk check + desktop alert
    AutoRun {
        /// Simulate background run without deleting files or sending notifications
        #[arg(long)]
        dry_run: bool,

        /// Output JSON summary
        #[arg(long)]
        json: bool,
    },

    /// Manage periodic systemd --user timer scheduling
    Schedule {
        #[command(subcommand)]
        action: ScheduleAction,
    },

    /// View cleanup audit history (~/.local/state/clean-sys/history.jsonl)
    History {
        /// Maximum number of recent entries to display
        #[arg(long, default_value_t = 20)]
        limit: usize,

        /// Output history entries as JSON
        #[arg(long)]
        json: bool,
    },

    /// Manage clean-sys configuration
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },

    /// Internal helper invoked via pkexec to execute multiple validated privileged commands under one prompt
    #[command(name = "__exec-batch", hide = true)]
    ExecBatch {
        /// JSON-encoded PrivilegedCommand entries
        #[arg(long = "cmd")]
        cmds: Vec<String>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum IntervalArg {
    #[value(name = "6h")]
    Every6Hours,
    Daily,
    Weekly,
}

impl From<IntervalArg> for ScheduleInterval {
    fn from(value: IntervalArg) -> Self {
        match value {
            IntervalArg::Every6Hours => ScheduleInterval::Every6Hours,
            IntervalArg::Daily => ScheduleInterval::Daily,
            IntervalArg::Weekly => ScheduleInterval::Weekly,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum ScheduleAction {
    /// Install and enable the systemd --user timer
    Enable {
        /// Timer interval (6h, daily, weekly)
        #[arg(long, value_enum, default_value_t = IntervalArg::Weekly)]
        interval: IntervalArg,

        /// Update disk_threshold_percent in config before enabling
        #[arg(long)]
        disk_threshold: Option<u8>,
    },
    /// Disable and remove the systemd --user timer
    Disable,
    /// Show timer status and disk threshold alerts
    Status {
        /// Output status as JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum TierArg {
    Tier1,
    Tier2,
    Tier3,
    All,
}

impl From<TierArg> for RiskTier {
    fn from(value: TierArg) -> Self {
        match value {
            TierArg::Tier1 => RiskTier::Tier1Safe,
            TierArg::Tier2 => RiskTier::Tier2Moderate,
            TierArg::Tier3 | TierArg::All => RiskTier::Tier3Interactive,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum ConfigAction {
    /// Create a default configuration file if missing
    Init {
        /// Overwrite existing configuration file
        #[arg(long)]
        force: bool,
    },
    /// Print effective configuration as TOML
    Show,
    /// Print the active configuration file path
    Path,
}
