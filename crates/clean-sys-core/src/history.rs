use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::CleanError;

/// Single persisted audit entry recording a cleanup or dry-run execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub timestamp: DateTime<Utc>,
    pub mode: String,
    pub dry_run: bool,
    pub cleaned_items: usize,
    pub skipped_items: usize,
    pub failed_items: usize,
    pub freed_bytes: u64,
    pub modules: Vec<String>,
}

/// Return default audit log path (`~/.local/state/clean-sys/history.jsonl`).
pub fn default_history_path() -> Result<PathBuf, CleanError> {
    let base = dirs::state_dir()
        .or_else(dirs::data_local_dir)
        .ok_or_else(|| {
            CleanError::Config("Unable to determine user state/data directory".to_string())
        })?;
    Ok(base.join("clean-sys").join("history.jsonl"))
}

/// Append a single `HistoryEntry` line to `path` (creating parent directories if needed).
pub fn append_entry(path: &Path, entry: &HistoryEntry) -> Result<(), CleanError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    let line = serde_json::to_string(entry)
        .map_err(|err| CleanError::Config(format!("Failed to serialize history entry: {err}")))?;
    writeln!(file, "{line}")?;
    Ok(())
}

/// Read up to `limit` most recent `HistoryEntry` records (newest first).
pub fn read_entries(path: &Path, limit: usize) -> Result<Vec<HistoryEntry>, CleanError> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let file = fs::File::open(path)?;
    let reader = BufReader::new(file);
    let mut entries = Vec::new();

    for line in reader.lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(parsed) = serde_json::from_str::<HistoryEntry>(trimmed) {
            entries.push(parsed);
        }
    }

    entries.reverse();
    if limit > 0 && entries.len() > limit {
        entries.truncate(limit);
    }
    Ok(entries)
}
