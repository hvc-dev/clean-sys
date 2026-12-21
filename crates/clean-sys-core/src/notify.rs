use tracing::debug;

use crate::error::CleanError;
use crate::executor::CommandRunner;

/// Desktop notification urgency levels mapped to `notify-send`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationUrgency {
    Low,
    Normal,
    Critical,
}

impl NotificationUrgency {
    fn as_flag(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Normal => "normal",
            Self::Critical => "critical",
        }
    }
}

/// Send a desktop notification via `notify-send` if available on the host.
///
/// On headless servers without `notify-send` or without a D-Bus session, this fails gracefully
/// without breaking background cleanup.
pub fn send_notification(
    runner: &dyn CommandRunner,
    summary: &str,
    body: &str,
    urgency: NotificationUrgency,
) -> Result<(), CleanError> {
    if !runner.command_exists("notify-send") {
        debug!("notify-send not found; skipping desktop notification");
        return Ok(());
    }

    let urgency_arg = format!("--urgency={}", urgency.as_flag());
    let output = runner.run(
        "notify-send",
        &[
            "--app-name=clean-sys",
            "--icon=user-trash",
            &urgency_arg,
            summary,
            body,
        ],
    )?;

    if !output.success {
        debug!(stderr = %output.stderr, "notify-send returned non-zero status");
    }

    Ok(())
}
