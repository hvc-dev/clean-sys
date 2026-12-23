mod cli;
mod commands;
mod tui;

use anyhow::Result;
use clap::Parser;
use tracing_subscriber::EnvFilter;

use crate::cli::{Cli, Commands};

fn main() -> Result<()> {
    let cli = Cli::parse();

    let default_level = if cli.verbose { "debug" } else { "warn" };
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();

    match cli.command {
        Commands::Scan { tier, module, json } => commands::run_scan(cli.config, tier, module, json),
        Commands::Clean {
            dry_run,
            auto_safe,
            yes,
            tier,
            module,
            json,
        } => commands::run_clean(cli.config, dry_run, auto_safe, yes, tier, module, json),
        Commands::Tui => tui::run_tui(cli.config),
        Commands::AutoRun { dry_run, json } => commands::run_auto_run(cli.config, dry_run, json),
        Commands::Schedule { action } => commands::run_schedule(cli.config, action),
        Commands::History { limit, json } => commands::run_history(limit, json),
        Commands::Config { action } => commands::run_config(cli.config, action),
        Commands::ExecBatch { cmds } => commands::run_exec_batch(cmds),
    }
}
