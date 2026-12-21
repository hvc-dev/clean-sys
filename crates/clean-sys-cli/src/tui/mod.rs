pub mod app;
pub mod ui;

#[cfg(test)]
mod tests;

use std::io::{self, IsTerminal, Stdout};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Result, bail};
use clean_sys_core::{CleanAction, RiskTier, get_primary_disk_usage};
use crossterm::event::{self, Event, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;

use crate::commands::{CliRuntime, record_cleanup_history};
use crate::tui::app::{TuiAction, TuiApp};

/// RAII guard ensuring raw mode and alternate screen are always restored on exit or panic.
struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl TerminalGuard {
    fn enter() -> Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen)?;
        let backend = CrosstermBackend::new(stdout);
        let terminal = Terminal::new(backend)?;
        Ok(Self { terminal })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
        let _ = self.terminal.show_cursor();
    }
}

/// Launch interactive Ratatui dashboard (`clean-sys tui`).
pub fn run_tui(config_path: Option<PathBuf>) -> Result<()> {
    if !io::stdout().is_terminal() || !io::stdin().is_terminal() {
        bail!("'clean-sys tui' requires an interactive terminal (TTY).");
    }

    let rt = CliRuntime::load(config_path)?;
    let ctx = rt.context();
    let initial_scan = rt.orchestrator.scan(&ctx, None, RiskTier::Tier3Interactive);
    let disks = get_primary_disk_usage();

    let mut app = TuiApp::new(initial_scan, disks);
    let mut guard = TerminalGuard::enter()?;

    loop {
        guard.terminal.draw(|frame| ui::render(frame, &app))?;

        if !event::poll(Duration::from_millis(200))? {
            continue;
        }
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if key.kind != KeyEventKind::Press {
            continue;
        }

        match app.handle_key(key) {
            TuiAction::Continue => {}
            TuiAction::Quit => break,
            TuiAction::Rescan => {
                let ctx = rt.context();
                let scan = rt.orchestrator.scan(&ctx, None, RiskTier::Tier3Interactive);
                app.update_scan(scan, get_primary_disk_usage());
                app.status_message = "Rescan complete.".to_string();
            }
            TuiAction::ExecuteClean { dry_run } => {
                let selected = app.selected_items();
                let ctx = rt.context();

                // If running real privileged commands without GUI display, temporarily leave alt-screen
                // so pkexec can prompt cleanly on the TTY if needed.
                let has_privileged_items = selected.iter().any(|item| {
                    matches!(
                        item.action,
                        CleanAction::RunCommand {
                            requires_root: true,
                            ..
                        }
                    )
                });
                let needs_tty_elevation = !dry_run
                    && !ctx.is_root
                    && has_privileged_items
                    && std::env::var_os("DISPLAY").is_none()
                    && std::env::var_os("WAYLAND_DISPLAY").is_none();

                if needs_tty_elevation {
                    drop(guard);
                    let report = rt.orchestrator.execute_clean(
                        &ctx,
                        &selected,
                        RiskTier::Tier3Interactive,
                        false,
                    );
                    guard = TerminalGuard::enter()?;
                    if report.cleaned_items > 0 || !report.failed_items.is_empty() {
                        record_cleanup_history("tui", &selected, &report);
                    }
                    app.show_result(&report);
                    let rescan = rt.orchestrator.scan(&ctx, None, RiskTier::Tier3Interactive);
                    app.update_scan(rescan, get_primary_disk_usage());
                } else {
                    let report = rt.orchestrator.execute_clean(
                        &ctx,
                        &selected,
                        RiskTier::Tier3Interactive,
                        dry_run,
                    );
                    if !dry_run && (report.cleaned_items > 0 || !report.failed_items.is_empty()) {
                        record_cleanup_history("tui", &selected, &report);
                    }
                    app.show_result(&report);
                    if !dry_run {
                        let rescan = rt.orchestrator.scan(&ctx, None, RiskTier::Tier3Interactive);
                        app.update_scan(rescan, get_primary_disk_usage());
                    }
                }
            }
        }
    }

    Ok(())
}
