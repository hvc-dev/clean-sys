use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::CleanError;
use crate::executor::CommandRunner;

pub const SERVICE_UNIT_NAME: &str = "clean-sys-auto.service";
pub const TIMER_UNIT_NAME: &str = "clean-sys-auto.timer";

/// Supported scheduling cadences for the `systemd --user` timer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleInterval {
    Every6Hours,
    Daily,
    Weekly,
}

impl ScheduleInterval {
    pub fn on_calendar(self) -> &'static str {
        match self {
            Self::Every6Hours => "*-*-* 00/6:00:00",
            Self::Daily => "daily",
            Self::Weekly => "weekly",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Every6Hours => "every 6 hours",
            Self::Daily => "daily",
            Self::Weekly => "weekly",
        }
    }
}

/// Current systemd timer installation and runtime status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleStatus {
    pub unit_dir: PathBuf,
    pub service_installed: bool,
    pub timer_installed: bool,
    pub enabled: bool,
    pub active: bool,
}

/// Return the default user systemd directory (`~/.config/systemd/user`).
pub fn default_systemd_user_dir() -> Result<PathBuf, CleanError> {
    let base = dirs::config_dir().ok_or_else(|| {
        CleanError::Config("Unable to determine user config directory".to_string())
    })?;
    Ok(base.join("systemd").join("user"))
}

/// Render the systemd oneshot service unit invoking `clean-sys auto-run`.
pub fn render_service_unit(
    binary_path: &Path,
    config_path: Option<&Path>,
) -> Result<String, CleanError> {
    let bin_str = binary_path.to_string_lossy();
    if bin_str.contains('\n') || bin_str.contains('\r') || bin_str.contains('"') {
        return Err(CleanError::Config(
            "Binary path contains invalid characters".to_string(),
        ));
    }

    let exec_start = if let Some(cfg) = config_path {
        let cfg_str = cfg.to_string_lossy();
        if cfg_str.contains('\n') || cfg_str.contains('\r') || cfg_str.contains('"') {
            return Err(CleanError::Config(
                "Config path contains invalid characters".to_string(),
            ));
        }
        format!("\"{bin_str}\" --config \"{cfg_str}\" auto-run")
    } else {
        format!("\"{bin_str}\" auto-run")
    };

    Ok(format!(
        "[Unit]\n\
Description=clean-sys Automated Tier-1 Safe Cleanup & Disk Monitor\n\
After=graphical-session.target\n\
\n\
[Service]\n\
Type=oneshot\n\
ExecStart={exec_start}\n\
Nice=10\n\
IOSchedulingClass=idle\n"
    ))
}

/// Render the systemd timer unit for `interval`.
pub fn render_timer_unit(interval: ScheduleInterval) -> String {
    format!(
        "[Unit]\n\
Description=Periodic clean-sys safe cleanup & disk threshold check ({})\n\
\n\
[Timer]\n\
OnCalendar={}\n\
RandomizedDelaySec=15m\n\
Persistent=true\n\
\n\
[Install]\n\
WantedBy=timers.target\n",
        interval.label(),
        interval.on_calendar()
    )
}

/// Install and enable the `systemd --user` service and timer.
pub fn enable_schedule(
    runner: &dyn CommandRunner,
    unit_dir: &Path,
    binary_path: &Path,
    config_path: Option<&Path>,
    interval: ScheduleInterval,
) -> Result<(), CleanError> {
    ensure_systemctl(runner)?;
    fs::create_dir_all(unit_dir)?;

    let service_content = render_service_unit(binary_path, config_path)?;
    let timer_content = render_timer_unit(interval);

    fs::write(unit_dir.join(SERVICE_UNIT_NAME), service_content)?;
    fs::write(unit_dir.join(TIMER_UNIT_NAME), timer_content)?;

    let reload = runner.run("systemctl", &["--user", "daemon-reload"])?;
    if !reload.success {
        return Err(CleanError::Command {
            program: "systemctl".to_string(),
            message: reload.stderr.trim().to_string(),
        });
    }

    let enable = runner.run("systemctl", &["--user", "enable", "--now", TIMER_UNIT_NAME])?;
    if !enable.success {
        return Err(CleanError::Command {
            program: "systemctl".to_string(),
            message: enable.stderr.trim().to_string(),
        });
    }

    Ok(())
}

/// Disable the `systemd --user` timer and remove generated unit files.
pub fn disable_schedule(runner: &dyn CommandRunner, unit_dir: &Path) -> Result<(), CleanError> {
    ensure_systemctl(runner)?;

    let _ = runner.run(
        "systemctl",
        &["--user", "disable", "--now", TIMER_UNIT_NAME],
    );

    let service_path = unit_dir.join(SERVICE_UNIT_NAME);
    if service_path.exists() {
        fs::remove_file(service_path)?;
    }
    let timer_path = unit_dir.join(TIMER_UNIT_NAME);
    if timer_path.exists() {
        fs::remove_file(timer_path)?;
    }

    let reload = runner.run("systemctl", &["--user", "daemon-reload"])?;
    if !reload.success {
        return Err(CleanError::Command {
            program: "systemctl".to_string(),
            message: reload.stderr.trim().to_string(),
        });
    }

    Ok(())
}

/// Query unit installation and timer state from `systemctl --user`.
pub fn schedule_status(
    runner: &dyn CommandRunner,
    unit_dir: &Path,
) -> Result<ScheduleStatus, CleanError> {
    let service_installed = unit_dir.join(SERVICE_UNIT_NAME).is_file();
    let timer_installed = unit_dir.join(TIMER_UNIT_NAME).is_file();

    let (enabled, active) = if runner.command_exists("systemctl") {
        let is_enabled = runner
            .run("systemctl", &["--user", "is-enabled", TIMER_UNIT_NAME])
            .map(|o| o.success)
            .unwrap_or(false);
        let is_active = runner
            .run("systemctl", &["--user", "is-active", TIMER_UNIT_NAME])
            .map(|o| o.success)
            .unwrap_or(false);
        (is_enabled, is_active)
    } else {
        (false, false)
    };

    Ok(ScheduleStatus {
        unit_dir: unit_dir.to_path_buf(),
        service_installed,
        timer_installed,
        enabled,
        active,
    })
}

fn ensure_systemctl(runner: &dyn CommandRunner) -> Result<(), CleanError> {
    if !runner.command_exists("systemctl") {
        return Err(CleanError::Command {
            program: "systemctl".to_string(),
            message: "systemctl not found in PATH".to_string(),
        });
    }
    Ok(())
}
