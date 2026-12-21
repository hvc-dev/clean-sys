#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::PathBuf;

use clean_sys_core::{
    CleanAction, CleanItem, CleanReport, DiskUsage, FullScanResult, RiskTier, ScanSummary,
};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;

use crate::tui::app::{ActivePane, ModalState, TuiAction, TuiApp};
use crate::tui::ui;

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn sample_scan() -> FullScanResult {
    let cache_item = CleanItem {
        id: "cache:thumb".to_string(),
        module: "cache".to_string(),
        description: "Thumbnail cache".to_string(),
        path: Some(PathBuf::from("/home/user/.cache/thumbnails/normal")),
        size_bytes: 1024 * 1024,
        tier: RiskTier::Tier1Safe,
        action: CleanAction::RemovePath {
            path: PathBuf::from("/home/user/.cache/thumbnails/normal"),
        },
    };
    let dev_item = CleanItem {
        id: "devtools:npm".to_string(),
        module: "devtools".to_string(),
        description: "npm cache".to_string(),
        path: Some(PathBuf::from("/home/user/.npm/_cacache")),
        size_bytes: 5 * 1024 * 1024,
        tier: RiskTier::Tier2Moderate,
        action: CleanAction::RemovePath {
            path: PathBuf::from("/home/user/.npm/_cacache"),
        },
    };
    let app_item = CleanItem {
        id: "apps:unused".to_string(),
        module: "apps".to_string(),
        description: "Unused App".to_string(),
        path: None,
        size_bytes: 50 * 1024 * 1024,
        tier: RiskTier::Tier3Interactive,
        action: CleanAction::ReportOnly {
            advice: "sudo apt remove unused".to_string(),
        },
    };

    FullScanResult {
        summaries: vec![
            ScanSummary::new(
                "cache",
                "User Cache",
                RiskTier::Tier1Safe,
                vec![cache_item],
                vec![],
            ),
            ScanSummary::new(
                "devtools",
                "Developer Tool Caches",
                RiskTier::Tier2Moderate,
                vec![dev_item],
                vec![],
            ),
            ScanSummary::new(
                "apps",
                "Unused Applications",
                RiskTier::Tier3Interactive,
                vec![app_item],
                vec![],
            ),
        ],
        total_bytes: 0,
    }
}

fn sample_scan_with_total() -> FullScanResult {
    let mut scan = sample_scan();
    scan.total_bytes = scan.summaries.iter().map(|s| s.total_bytes).sum();
    scan
}

fn sample_disks() -> Vec<DiskUsage> {
    vec![DiskUsage {
        mount_point: "/".to_string(),
        total_bytes: 100 * 1024 * 1024 * 1024,
        available_bytes: 20 * 1024 * 1024 * 1024,
        free_percent: 20,
    }]
}

#[test]
fn tui_preselects_tier1_and_ignores_report_only_items() {
    let mut app = TuiApp::new(sample_scan_with_total(), sample_disks());
    assert_eq!(app.selected_stats(), (1, 1024 * 1024));

    // Selecting all actionable picks Tier 1 + Tier 2, skipping Tier 3 ReportOnly
    app.handle_key(key(KeyCode::Char('a')));
    assert_eq!(app.selected_stats(), (2, 6 * 1024 * 1024));

    // Switching to apps module and toggling item does not select ReportOnly
    app.handle_key(key(KeyCode::Down));
    app.handle_key(key(KeyCode::Down));
    assert_eq!(app.module_idx, 2);
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.active_pane, ActivePane::Items);
    app.handle_key(key(KeyCode::Char(' ')));
    assert_eq!(app.selected_stats(), (2, 6 * 1024 * 1024));
}

#[test]
fn tui_confirm_modal_and_dry_run_flow() {
    let mut app = TuiApp::new(sample_scan_with_total(), sample_disks());

    // Press 'd' -> immediate dry-run execution request
    assert_eq!(
        app.handle_key(key(KeyCode::Char('d'))),
        TuiAction::ExecuteClean { dry_run: true }
    );

    // Press 'c' -> opens ConfirmClean modal
    assert_eq!(app.handle_key(key(KeyCode::Char('c'))), TuiAction::Continue);
    assert!(matches!(
        app.modal,
        ModalState::ConfirmClean {
            item_count: 1,
            has_elevated_risk: false,
            ..
        }
    ));

    // Cancel with Esc -> returns to None
    app.handle_key(key(KeyCode::Esc));
    assert_eq!(app.modal, ModalState::None);

    // Select Tier 2 too, press 'c' -> has_elevated_risk is true
    app.handle_key(key(KeyCode::Char('a')));
    app.handle_key(key(KeyCode::Char('c')));
    assert!(matches!(
        app.modal,
        ModalState::ConfirmClean {
            item_count: 2,
            has_elevated_risk: true,
            ..
        }
    ));

    // Confirm with 'y' -> returns ExecuteClean { dry_run: false }
    assert_eq!(
        app.handle_key(key(KeyCode::Char('y'))),
        TuiAction::ExecuteClean { dry_run: false }
    );
    assert_eq!(app.modal, ModalState::None);
}

#[test]
fn tui_renders_cleanly_on_test_backend_including_modals() {
    let mut app = TuiApp::new(sample_scan_with_total(), sample_disks());
    let backend = TestBackend::new(100, 30);
    let mut terminal = Terminal::new(backend).expect("test terminal");

    // Main screen
    terminal.draw(|f| ui::render(f, &app)).expect("draw main");

    // Confirm modal
    app.handle_key(key(KeyCode::Char('c')));
    terminal
        .draw(|f| ui::render(f, &app))
        .expect("draw confirm modal");
    app.handle_key(key(KeyCode::Esc));

    // Result modal
    app.show_result(&CleanReport {
        dry_run: true,
        cleaned_items: 1,
        skipped_items: 0,
        freed_bytes: 1024 * 1024,
        failed_items: vec![],
    });
    terminal
        .draw(|f| ui::render(f, &app))
        .expect("draw result modal");

    // Small terminal edge case (no panic)
    let small_backend = TestBackend::new(40, 14);
    let mut small_term = Terminal::new(small_backend).expect("small term");
    small_term
        .draw(|f| ui::render(f, &app))
        .expect("draw small");
}
