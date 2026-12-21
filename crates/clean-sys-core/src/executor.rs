use std::process::Command;
use std::sync::{Arc, Mutex};

use crate::error::CleanError;

/// Captured result from executing a system command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub status_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub success: bool,
}

/// Abstraction over process execution so scanner and cleaner logic can be unit-tested safely.
pub trait CommandRunner: Send + Sync {
    /// Run `program` with `args`.
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, CleanError>;

    /// Run `program` with elevated privileges (via `pkexec` if not already root).
    fn run_privileged(
        &self,
        program: &str,
        args: &[&str],
        is_root: bool,
    ) -> Result<CommandOutput, CleanError> {
        if is_root {
            self.run(program, args)
        } else {
            let mut full_args = Vec::with_capacity(args.len() + 1);
            full_args.push(program);
            full_args.extend_from_slice(args);
            self.run("pkexec", &full_args)
        }
    }

    /// Check whether `program` exists on `PATH`.
    fn command_exists(&self, program: &str) -> bool;
}

/// Production command runner backed by `std::process::Command`.
#[derive(Debug, Default, Clone)]
pub struct SystemCommandRunner;

impl CommandRunner for SystemCommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, CleanError> {
        let output = Command::new(program)
            .args(args)
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .output()
            .map_err(|err| CleanError::Command {
                program: program.to_string(),
                message: err.to_string(),
            })?;

        Ok(CommandOutput {
            status_code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            success: output.status.success(),
        })
    }

    fn command_exists(&self, program: &str) -> bool {
        if let Ok(path_var) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let candidate = dir.join(program);
                if candidate.is_file() {
                    return true;
                }
            }
        }
        false
    }
}

/// Return the effective UID (EUID) of the current process without unsafe code.
pub fn current_process_euid() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:")
            && let Some(euid) = rest.split_whitespace().nth(1)
        {
            return euid.parse::<u32>().ok();
        }
    }
    None
}

/// Detect whether the current process is running as UID 0 (root) without unsafe code.
pub fn current_process_is_root() -> bool {
    current_process_euid() == Some(0)
}

/// Recorded command invocation for tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedCommand {
    pub program: String,
    pub args: Vec<String>,
}

type MockHandler = Box<dyn Fn(&str, &[&str]) -> Result<CommandOutput, CleanError> + Send + Sync>;

/// In-memory mock command runner for unit and integration tests.
pub struct MockCommandRunner {
    available_commands: Mutex<Vec<String>>,
    recorded: Arc<Mutex<Vec<RecordedCommand>>>,
    handler: MockHandler,
}

impl MockCommandRunner {
    /// Create a mock runner with a custom response closure.
    pub fn new<F>(available: Vec<&str>, handler: F) -> Self
    where
        F: Fn(&str, &[&str]) -> Result<CommandOutput, CleanError> + Send + Sync + 'static,
    {
        Self {
            available_commands: Mutex::new(available.into_iter().map(String::from).collect()),
            recorded: Arc::new(Mutex::new(Vec::new())),
            handler: Box::new(handler),
        }
    }

    /// Return a snapshot of all commands invoked so far.
    pub fn recorded_commands(&self) -> Vec<RecordedCommand> {
        self.recorded
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

impl CommandRunner for MockCommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, CleanError> {
        if let Ok(mut guard) = self.recorded.lock() {
            guard.push(RecordedCommand {
                program: program.to_string(),
                args: args.iter().map(|s| (*s).to_string()).collect(),
            });
        }
        (self.handler)(program, args)
    }

    fn command_exists(&self, program: &str) -> bool {
        self.available_commands
            .lock()
            .map(|guard| guard.iter().any(|p| p == program))
            .unwrap_or(false)
    }
}
