pub mod config;
pub mod disk;
pub mod error;
pub mod executor;
pub mod fs_utils;
pub mod history;
pub mod modules;
pub mod notify;
pub mod orchestrator;
pub mod safety;
pub mod systemd;
pub mod types;

pub use config::AppConfig;
pub use disk::{
    DiskAlert, DiskUsage, check_disk_thresholds, extract_primary_disk_usage, get_primary_disk_usage,
};
pub use error::CleanError;
pub use executor::{
    BATCH_RESULT_PREFIX, BatchCommandResult, CommandOutput, CommandRunner, MockCommandRunner,
    PrivilegedCommand, SystemCommandRunner, current_process_euid, current_process_is_root,
    parse_batch_results,
};
pub use history::{HistoryEntry, append_entry, default_history_path, read_entries};
pub use modules::default_modules;
pub use notify::{NotificationUrgency, send_notification};
pub use orchestrator::{CleanOrchestrator, FullScanResult};
pub use safety::SafetyGuard;
pub use systemd::{
    ScheduleInterval, ScheduleStatus, default_systemd_user_dir, disable_schedule, enable_schedule,
    render_service_unit, render_timer_unit, schedule_status,
};
pub use types::{
    CleanAction, CleanContext, CleanFailure, CleanItem, CleanReport, CleanerModule, RiskTier,
    ScanSummary, format_bytes,
};

/// Return the current user's home directory.
pub fn default_home_dir() -> Result<std::path::PathBuf, CleanError> {
    dirs::home_dir()
        .ok_or_else(|| CleanError::Config("Unable to determine user home directory".to_string()))
}
