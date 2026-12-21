use clean_sys_core::{CleanAction, RiskTier, format_bytes};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};

use crate::tui::app::{ActivePane, ModalState, TuiApp, is_actionable};

/// Render the full interactive TUI layout onto `frame`.
pub fn render(frame: &mut Frame<'_>, app: &TuiApp) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4), // Header + disk usage + selection summary
            Constraint::Min(8),    // Split panes (modules | items)
            Constraint::Length(5), // Selected item detail + status + keybindings
        ])
        .split(frame.area());

    render_header(frame, chunks[0], app);
    render_body(frame, chunks[1], app);
    render_footer(frame, chunks[2], app);

    match &app.modal {
        ModalState::None => {}
        ModalState::ConfirmClean {
            item_count,
            total_bytes,
            has_elevated_risk,
        } => {
            render_confirm_modal(frame, *item_count, *total_bytes, *has_elevated_risk);
        }
        ModalState::Result(res) => {
            render_result_modal(frame, res);
        }
    }
}

fn render_header(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let (sel_count, sel_bytes) = app.selected_stats();
    let disk_summary = if app.disks.is_empty() {
        "Disk info unavailable".to_string()
    } else {
        app.disks
            .iter()
            .map(|d| {
                format!(
                    "{}: {} free ({}%)",
                    d.mount_point,
                    format_bytes(d.available_bytes),
                    d.free_percent
                )
            })
            .collect::<Vec<_>>()
            .join("  |  ")
    };

    let lines = vec![
        Line::from(vec![
            Span::styled(
                " clean-sys TUI ",
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("   "),
            Span::styled(disk_summary, Style::default().fg(Color::White)),
        ]),
        Line::from(vec![
            Span::raw(" Reclaimable: "),
            Span::styled(
                format_bytes(app.total_reclaimable_bytes),
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("   |   Selected: "),
            Span::styled(
                format!("{sel_count} items ({})", format_bytes(sel_bytes)),
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("   |   Legend: "),
            Span::styled("■ Tier1 ", Style::default().fg(Color::Green)),
            Span::styled("■ Tier2 ", Style::default().fg(Color::Yellow)),
            Span::styled("■ Tier3", Style::default().fg(Color::Red)),
        ]),
    ];

    let header = Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" System Overview "),
    );
    frame.render_widget(header, area);
}

fn render_body(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(40), Constraint::Percentage(60)])
        .split(area);

    render_modules_pane(frame, panes[0], app);
    render_items_pane(frame, panes[1], app);
}

fn render_modules_pane(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let border_style = pane_border_style(app.active_pane == ActivePane::Modules);
    let items: Vec<ListItem<'_>> = app
        .summaries
        .iter()
        .enumerate()
        .map(|(idx, summary)| {
            let (selected, actionable) = app.module_selection_counts(idx);
            let marker = if actionable == 0 {
                "[i]"
            } else if selected == 0 {
                "[ ]"
            } else if selected == actionable {
                "[x]"
            } else {
                "[~]"
            };
            let tier_color = tier_color(summary.tier);
            let line = Line::from(vec![
                Span::raw(format!("{marker} ")),
                Span::styled(
                    format!("[T{}] ", summary.tier as u8),
                    Style::default().fg(tier_color).add_modifier(Modifier::BOLD),
                ),
                Span::raw(format!(
                    "{:<13} {:>9} ({})",
                    summary.module,
                    format_bytes(summary.total_bytes),
                    summary.items.len()
                )),
            ]);
            ListItem::new(line)
        })
        .collect();

    let mut state = ListState::default();
    if !app.summaries.is_empty() {
        state.select(Some(app.module_idx));
    }

    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(border_style)
                .title(" Modules (Space: toggle, Enter: open) "),
        )
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");

    frame.render_stateful_widget(list, area, &mut state);
}

fn render_items_pane(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let border_style = pane_border_style(app.active_pane == ActivePane::Items);
    let Some(module) = app.current_module() else {
        let empty = Paragraph::new("No modules available.")
            .block(Block::default().borders(Borders::ALL).title(" Items "));
        frame.render_widget(empty, area);
        return;
    };

    let items: Vec<ListItem<'_>> = if module.items.is_empty() {
        vec![ListItem::new(Line::from(Span::styled(
            "  (No cleanable items found in this module)",
            Style::default().fg(Color::DarkGray),
        )))]
    } else {
        module
            .items
            .iter()
            .map(|item| {
                let marker = if !is_actionable(item) {
                    "[i]"
                } else if app.selected_ids.contains(&item.id) {
                    "[x]"
                } else {
                    "[ ]"
                };
                let color = tier_color(item.tier);
                ListItem::new(Line::from(vec![
                    Span::raw(format!("{marker} ")),
                    Span::styled(
                        format!("[T{}] ", item.tier as u8),
                        Style::default().fg(color).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("{:>9}  ", format_bytes(item.size_bytes)),
                        Style::default().fg(Color::Cyan),
                    ),
                    Span::raw(&item.description),
                ]))
            })
            .collect()
    };

    let mut state = ListState::default();
    if !module.items.is_empty() {
        state.select(Some(app.item_idx));
    }

    let title = format!(" {} ({} items) ", module.display_name, module.items.len());
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(border_style)
                .title(title),
        )
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");

    frame.render_stateful_widget(list, area, &mut state);
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let detail = if let Some(item) = app.current_item() {
        match &item.action {
            CleanAction::ReportOnly { advice } => format!("Advisory: {advice}"),
            CleanAction::RunCommand {
                program,
                args,
                requires_root,
            } => {
                let prefix = if *requires_root { "pkexec " } else { "" };
                format!("Command: {prefix}{program} {}", args.join(" "))
            }
            CleanAction::TrashPath { path } => format!("Trash: {}", path.display()),
            CleanAction::RemovePath { path } => format!("Delete: {}", path.display()),
            CleanAction::RemovePaths { paths } => {
                let first = paths
                    .first()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default();
                format!("Delete {} path(s): {first}", paths.len())
            }
        }
    } else {
        app.status_message.clone()
    };

    let lines = vec![
        Line::from(vec![
            Span::styled("Detail: ", Style::default().fg(Color::Yellow)),
            Span::raw(detail),
        ]),
        Line::from(vec![
            Span::styled("Status: ", Style::default().fg(Color::Cyan)),
            Span::raw(&app.status_message),
        ]),
        Line::from(Span::styled(
            "↑↓/jk: Move | Tab/←→: Switch Pane | Space: Toggle | 1: Tier1 | a/n: All/None | r: Rescan | d: Dry-run | c: Clean | q: Quit",
            Style::default().fg(Color::Gray),
        )),
    ];

    let footer = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL))
        .wrap(Wrap { trim: true });
    frame.render_widget(footer, area);
}

fn render_confirm_modal(
    frame: &mut Frame<'_>,
    item_count: usize,
    total_bytes: u64,
    has_elevated_risk: bool,
) {
    let popup = centered_rect(64, 40, frame.area());
    frame.render_widget(Clear, popup);

    let mut lines = vec![
        Line::from(""),
        Line::from(vec![
            Span::raw("  Clean "),
            Span::styled(
                format!("{item_count} selected item(s)"),
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" freeing "),
            Span::styled(
                format_bytes(total_bytes),
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("?"),
        ]),
        Line::from(""),
    ];

    if has_elevated_risk {
        lines.push(Line::from(Span::styled(
            "  WARNING: Selection includes Tier 2/3 items (dev caches / duplicates / packages).",
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(""));
    }

    lines.push(Line::from(vec![
        Span::styled(
            "  [Enter / y] Confirm Clean",
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("     "),
        Span::styled(
            "[Esc / n] Cancel",
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        ),
    ]));

    let modal = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Yellow))
                .title(" Confirm Cleanup "),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(modal, popup);
}

fn render_result_modal(frame: &mut Frame<'_>, res: &crate::tui::app::CleanResultSummary) {
    let popup = centered_rect(68, 50, frame.area());
    frame.render_widget(Clear, popup);

    let title = if res.dry_run {
        " Dry-Run Simulation Result "
    } else {
        " Cleanup Complete "
    };

    let mut lines = vec![
        Line::from(""),
        Line::from(format!("  Items processed : {}", res.cleaned_items)),
        Line::from(format!(
            "  Space reclaimed : {}",
            format_bytes(res.freed_bytes)
        )),
        Line::from(format!("  Skipped         : {}", res.skipped_items)),
        Line::from(format!("  Failed          : {}", res.errors.len())),
    ];

    if !res.errors.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "  Errors:",
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        )));
        for err in res.errors.iter().take(4) {
            lines.push(Line::from(Span::styled(
                format!("    - {err}"),
                Style::default().fg(Color::Red),
            )));
        }
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "  Press [Enter / Esc / Space] to continue",
        Style::default().fg(Color::Cyan),
    )));

    let modal = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan))
                .title(title),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(modal, popup);
}

fn tier_color(tier: RiskTier) -> Color {
    match tier {
        RiskTier::Tier1Safe => Color::Green,
        RiskTier::Tier2Moderate => Color::Yellow,
        RiskTier::Tier3Interactive => Color::Red,
    }
}

fn pane_border_style(active: bool) -> Style {
    if active {
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::DarkGray)
    }
}

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(area);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vertical[1])[1]
}
