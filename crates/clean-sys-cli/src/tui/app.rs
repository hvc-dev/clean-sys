use std::collections::HashSet;

use clean_sys_core::{
    CleanAction, CleanItem, CleanReport, DiskUsage, FullScanResult, RiskTier, ScanSummary,
};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivePane {
    Modules,
    Items,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModalState {
    None,
    ConfirmClean {
        item_count: usize,
        total_bytes: u64,
        has_elevated_risk: bool,
    },
    Result(CleanResultSummary),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanResultSummary {
    pub dry_run: bool,
    pub cleaned_items: usize,
    pub skipped_items: usize,
    pub freed_bytes: u64,
    pub errors: Vec<String>,
}

impl From<&CleanReport> for CleanResultSummary {
    fn from(report: &CleanReport) -> Self {
        Self {
            dry_run: report.dry_run,
            cleaned_items: report.cleaned_items,
            skipped_items: report.skipped_items,
            freed_bytes: report.freed_bytes,
            errors: report
                .failed_items
                .iter()
                .map(|f| format!("[{}] {}: {}", f.module, f.item_id, f.reason))
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiAction {
    Continue,
    Quit,
    ExecuteClean { dry_run: bool },
    Rescan,
}

/// Interactive state machine for `clean-sys tui`.
pub struct TuiApp {
    pub disks: Vec<DiskUsage>,
    pub summaries: Vec<ScanSummary>,
    pub total_reclaimable_bytes: u64,
    pub selected_ids: HashSet<String>,
    pub active_pane: ActivePane,
    pub module_idx: usize,
    pub item_idx: usize,
    pub modal: ModalState,
    pub status_message: String,
}

impl TuiApp {
    /// Construct a new `TuiApp` from scan output and disk metrics, pre-selecting Tier 1 safe items.
    pub fn new(scan: FullScanResult, disks: Vec<DiskUsage>) -> Self {
        let mut app = Self {
            disks,
            summaries: scan.summaries,
            total_reclaimable_bytes: scan.total_bytes,
            selected_ids: HashSet::new(),
            active_pane: ActivePane::Modules,
            module_idx: 0,
            item_idx: 0,
            modal: ModalState::None,
            status_message:
                "Tier 1 (Safe) items pre-selected. Press 'd' for dry-run or 'c' to clean."
                    .to_string(),
        };
        app.select_tier1_only();
        app
    }

    /// Replace scan data after a rescan or cleanup, preserving selection where items still exist.
    pub fn update_scan(&mut self, scan: FullScanResult, disks: Vec<DiskUsage>) {
        self.disks = disks;
        self.summaries = scan.summaries;
        self.total_reclaimable_bytes = scan.total_bytes;

        let valid_ids: HashSet<String> = self
            .summaries
            .iter()
            .flat_map(|s| s.items.iter())
            .filter(|item| is_actionable(item))
            .map(|item| item.id.clone())
            .collect();
        self.selected_ids.retain(|id| valid_ids.contains(id));

        if self.module_idx >= self.summaries.len() {
            self.module_idx = self.summaries.len().saturating_sub(1);
        }
        self.clamp_item_idx();
    }

    pub fn current_module(&self) -> Option<&ScanSummary> {
        self.summaries.get(self.module_idx)
    }

    pub fn current_item(&self) -> Option<&CleanItem> {
        self.current_module()
            .and_then(|m| m.items.get(self.item_idx))
    }

    /// Return all currently selected actionable items in scan order.
    pub fn selected_items(&self) -> Vec<CleanItem> {
        self.summaries
            .iter()
            .flat_map(|s| s.items.iter())
            .filter(|item| is_actionable(item) && self.selected_ids.contains(&item.id))
            .cloned()
            .collect()
    }

    pub fn selected_stats(&self) -> (usize, u64) {
        let mut count = 0usize;
        let mut bytes = 0u64;
        for summary in &self.summaries {
            for item in &summary.items {
                if is_actionable(item) && self.selected_ids.contains(&item.id) {
                    count += 1;
                    bytes = bytes.saturating_add(item.size_bytes);
                }
            }
        }
        (count, bytes)
    }

    pub fn module_selection_counts(&self, module_index: usize) -> (usize, usize) {
        let Some(summary) = self.summaries.get(module_index) else {
            return (0, 0);
        };
        let mut actionable = 0usize;
        let mut selected = 0usize;
        for item in &summary.items {
            if is_actionable(item) {
                actionable += 1;
                if self.selected_ids.contains(&item.id) {
                    selected += 1;
                }
            }
        }
        (selected, actionable)
    }

    pub fn select_tier1_only(&mut self) {
        self.selected_ids.clear();
        for summary in &self.summaries {
            for item in &summary.items {
                if is_actionable(item) && item.tier == RiskTier::Tier1Safe {
                    self.selected_ids.insert(item.id.clone());
                }
            }
        }
        self.status_message = "Selected Tier 1 (Safe) items only.".to_string();
    }

    pub fn select_all_actionable(&mut self) {
        self.selected_ids.clear();
        for summary in &self.summaries {
            for item in &summary.items {
                if is_actionable(item) {
                    self.selected_ids.insert(item.id.clone());
                }
            }
        }
        self.status_message = "Selected all actionable items.".to_string();
    }

    pub fn clear_selection(&mut self) {
        self.selected_ids.clear();
        self.status_message = "Cleared all selections.".to_string();
    }

    pub fn show_result(&mut self, report: &CleanReport) {
        self.modal = ModalState::Result(CleanResultSummary::from(report));
    }

    /// Process a keyboard event and return the requested high-level action.
    pub fn handle_key(&mut self, key: KeyEvent) -> TuiAction {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return TuiAction::Quit;
        }

        match &self.modal {
            ModalState::ConfirmClean { .. } => match key.code {
                KeyCode::Enter | KeyCode::Char('y') | KeyCode::Char('Y') => {
                    self.modal = ModalState::None;
                    TuiAction::ExecuteClean { dry_run: false }
                }
                KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Char('q') => {
                    self.modal = ModalState::None;
                    self.status_message = "Cleanup cancelled.".to_string();
                    TuiAction::Continue
                }
                _ => TuiAction::Continue,
            },
            ModalState::Result(_) => match key.code {
                KeyCode::Enter | KeyCode::Esc | KeyCode::Char(' ') | KeyCode::Char('q') => {
                    self.modal = ModalState::None;
                    TuiAction::Continue
                }
                _ => TuiAction::Continue,
            },
            ModalState::None => self.handle_main_key(key.code),
        }
    }

    fn handle_main_key(&mut self, code: KeyCode) -> TuiAction {
        match code {
            KeyCode::Char('q') | KeyCode::Esc => TuiAction::Quit,
            KeyCode::Tab => {
                self.active_pane = match self.active_pane {
                    ActivePane::Modules => ActivePane::Items,
                    ActivePane::Items => ActivePane::Modules,
                };
                TuiAction::Continue
            }
            KeyCode::Right | KeyCode::Char('l') | KeyCode::Enter => {
                self.active_pane = ActivePane::Items;
                TuiAction::Continue
            }
            KeyCode::Left | KeyCode::Char('h') => {
                self.active_pane = ActivePane::Modules;
                TuiAction::Continue
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.move_down();
                TuiAction::Continue
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.move_up();
                TuiAction::Continue
            }
            KeyCode::Char(' ') => {
                self.toggle_current();
                TuiAction::Continue
            }
            KeyCode::Char('1') => {
                self.select_tier1_only();
                TuiAction::Continue
            }
            KeyCode::Char('a') => {
                self.select_all_actionable();
                TuiAction::Continue
            }
            KeyCode::Char('n') => {
                self.clear_selection();
                TuiAction::Continue
            }
            KeyCode::Char('r') => {
                self.status_message = "Rescanning system...".to_string();
                TuiAction::Rescan
            }
            KeyCode::Char('d') => {
                let (count, _) = self.selected_stats();
                if count == 0 {
                    self.status_message = "No actionable items selected for dry-run.".to_string();
                    TuiAction::Continue
                } else {
                    TuiAction::ExecuteClean { dry_run: true }
                }
            }
            KeyCode::Char('c') => {
                let selected = self.selected_items();
                if selected.is_empty() {
                    self.status_message = "No actionable items selected to clean.".to_string();
                } else {
                    let total_bytes = selected.iter().map(|i| i.size_bytes).sum();
                    let has_elevated_risk = selected.iter().any(|i| i.tier > RiskTier::Tier1Safe);
                    self.modal = ModalState::ConfirmClean {
                        item_count: selected.len(),
                        total_bytes,
                        has_elevated_risk,
                    };
                }
                TuiAction::Continue
            }
            _ => TuiAction::Continue,
        }
    }

    fn move_down(&mut self) {
        match self.active_pane {
            ActivePane::Modules => {
                if !self.summaries.is_empty() && self.module_idx + 1 < self.summaries.len() {
                    self.module_idx += 1;
                    self.item_idx = 0;
                }
            }
            ActivePane::Items => {
                if let Some(m) = self.current_module()
                    && !m.items.is_empty()
                    && self.item_idx + 1 < m.items.len()
                {
                    self.item_idx += 1;
                }
            }
        }
    }

    fn move_up(&mut self) {
        match self.active_pane {
            ActivePane::Modules => {
                if self.module_idx > 0 {
                    self.module_idx -= 1;
                    self.item_idx = 0;
                }
            }
            ActivePane::Items => {
                if self.item_idx > 0 {
                    self.item_idx -= 1;
                }
            }
        }
    }

    fn toggle_current(&mut self) {
        match self.active_pane {
            ActivePane::Modules => {
                let (selected, actionable) = self.module_selection_counts(self.module_idx);
                if actionable == 0 {
                    self.status_message =
                        "This module has no auto-cleanable items (advisory or empty).".to_string();
                    return;
                }
                let Some(summary) = self.summaries.get(self.module_idx) else {
                    return;
                };
                let ids: Vec<String> = summary
                    .items
                    .iter()
                    .filter(|i| is_actionable(i))
                    .map(|i| i.id.clone())
                    .collect();

                if selected > 0 {
                    for id in ids {
                        self.selected_ids.remove(&id);
                    }
                } else {
                    for id in ids {
                        self.selected_ids.insert(id);
                    }
                }
            }
            ActivePane::Items => {
                let Some(item) = self.current_item().cloned() else {
                    return;
                };
                if !is_actionable(&item) {
                    self.status_message =
                        "Advisory-only item cannot be auto-cleaned; see details below.".to_string();
                    return;
                }
                if !self.selected_ids.remove(&item.id) {
                    self.selected_ids.insert(item.id);
                }
            }
        }
    }

    fn clamp_item_idx(&mut self) {
        let len = self.current_module().map(|m| m.items.len()).unwrap_or(0);
        if len == 0 {
            self.item_idx = 0;
        } else if self.item_idx >= len {
            self.item_idx = len - 1;
        }
    }
}

pub fn is_actionable(item: &CleanItem) -> bool {
    !matches!(item.action, CleanAction::ReportOnly { .. })
}
