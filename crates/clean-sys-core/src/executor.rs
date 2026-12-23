use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::error::CleanError;

/// Prefix marking per-command JSON result lines emitted by `clean-sys __exec-batch`.
pub const BATCH_RESULT_PREFIX: &str = "CLEAN_SYS_BATCH_RESULT:";

/// Captured result from executing a system command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandOutput {
    pub status_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub success: bool,
}

/// A validated privileged command queued for batched root execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivilegedCommand {
    pub program: String,
    pub args: Vec<String>,
}

/// Structured result emitted per command by the privileged batch helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchCommandResult {
    pub index: usize,
    pub ok: bool,
    pub output: Option<CommandOutput>,
    pub error: Option<String>,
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

    /// Execute multiple privileged commands, batching elevation into a single prompt when supported.
    fn run_privileged_batch(
        &self,
        commands: &[PrivilegedCommand],
        is_root: bool,
    ) -> Vec<Result<CommandOutput, CleanError>> {
        commands
            .iter()
            .map(|cmd| {
                let arg_refs: Vec<&str> = cmd.args.iter().map(String::as_str).collect();
                self.run_privileged(&cmd.program, &arg_refs, is_root)
            })
            .collect()
    }

    /// Check whether `program` exists on `PATH`.
    fn command_exists(&self, program: &str) -> bool;
}

/// Production command runner backed by `std::process::Command`.
#[derive(Debug, Default, Clone)]
pub struct SystemCommandRunner {
    batch_helper: Option<PathBuf>,
}

impl SystemCommandRunner {
    /// Create a runner that batches privileged commands through `helper __exec-batch`
    /// so PolicyKit only prompts once per cleanup run.
    pub fn with_batch_helper(helper: PathBuf) -> Self {
        Self {
            batch_helper: Some(helper),
        }
    }
}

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

    fn run_privileged_batch(
        &self,
        commands: &[PrivilegedCommand],
        is_root: bool,
    ) -> Vec<Result<CommandOutput, CleanError>> {
        if commands.is_empty() {
            return Vec::new();
        }
        if is_root || self.batch_helper.is_none() {
            return commands
                .iter()
                .map(|cmd| {
                    let arg_refs: Vec<&str> = cmd.args.iter().map(String::as_str).collect();
                    self.run_privileged(&cmd.program, &arg_refs, is_root)
                })
                .collect();
        }

        let Some(helper) = &self.batch_helper else {
            return Vec::new();
        };
        let helper_str = helper.to_string_lossy();

        // Keep total argv payload safely under Linux ARG_MAX (typically 2 MiB).
        const MAX_CHUNK_BYTES: usize = 512 * 1024;
        let mut results: Vec<Result<CommandOutput, CleanError>> =
            Vec::with_capacity(commands.len());
        let mut start = 0usize;

        while start < commands.len() {
            let mut encoded_cmds = Vec::new();
            let mut chunk_bytes = 0usize;
            let mut end = start;

            while end < commands.len() {
                let encoded = match serde_json::to_string(&commands[end]) {
                    Ok(s) => s,
                    Err(err) => {
                        results.push(Err(CleanError::Command {
                            program: "clean-sys".to_string(),
                            message: format!("Failed to serialize command: {err}"),
                        }));
                        end += 1;
                        start = end;
                        continue;
                    }
                };
                if !encoded_cmds.is_empty() && chunk_bytes + encoded.len() > MAX_CHUNK_BYTES {
                    break;
                }
                chunk_bytes += encoded.len() + 6;
                encoded_cmds.push(encoded);
                end += 1;
            }

            if encoded_cmds.is_empty() {
                continue;
            }

            let mut args = Vec::with_capacity(1 + encoded_cmds.len() * 2);
            args.push("__exec-batch".to_string());
            for encoded in encoded_cmds {
                args.push("--cmd".to_string());
                args.push(encoded);
            }
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let chunk_len = end - start;

            match self.run_privileged(helper_str.as_ref(), &arg_refs, false) {
                Ok(output) => {
                    let (chunk_results, parsed_any) = parse_batch_results(&output, chunk_len);
                    results.extend(chunk_results);
                    // If pkexec itself was dismissed/failed before starting helper, do not re-prompt remaining chunks.
                    if !parsed_any && !output.success && end < commands.len() {
                        let msg = format_command_failure_message(&output);
                        for _ in end..commands.len() {
                            results.push(Err(CleanError::Command {
                                program: "pkexec".to_string(),
                                message: msg.clone(),
                            }));
                        }
                        break;
                    }
                }
                Err(err) => {
                    let msg = err.to_string();
                    for _ in start..commands.len() {
                        results.push(Err(CleanError::Command {
                            program: "pkexec".to_string(),
                            message: msg.clone(),
                        }));
                    }
                    break;
                }
            }

            start = end;
        }

        results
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

/// Parse structured per-command results from `clean-sys __exec-batch` stdout.
/// Returns the ordered result vector (length `expected_count`) and whether any structured line was parsed.
pub fn parse_batch_results(
    output: &CommandOutput,
    expected_count: usize,
) -> (Vec<Result<CommandOutput, CleanError>>, bool) {
    let mut parsed: Vec<Option<Result<CommandOutput, CleanError>>> =
        (0..expected_count).map(|_| None).collect();
    let mut parsed_any = false;

    for line in output.stdout.lines() {
        let Some(json_part) = line.strip_prefix(BATCH_RESULT_PREFIX) else {
            continue;
        };
        let Ok(entry) = serde_json::from_str::<BatchCommandResult>(json_part) else {
            continue;
        };
        if entry.index >= expected_count {
            continue;
        }
        parsed_any = true;
        let res = if let Some(cmd_out) = entry.output {
            Ok(cmd_out)
        } else {
            Err(CleanError::Command {
                program: "pkexec".to_string(),
                message: entry
                    .error
                    .unwrap_or_else(|| "Batch command failed".to_string()),
            })
        };
        parsed[entry.index] = Some(res);
    }

    let fallback_msg = format_command_failure_message(output);
    let results = parsed
        .into_iter()
        .map(|slot| {
            slot.unwrap_or_else(|| {
                Err(CleanError::Command {
                    program: "pkexec".to_string(),
                    message: fallback_msg.clone(),
                })
            })
        })
        .collect();

    (results, parsed_any)
}

fn format_command_failure_message(output: &CommandOutput) -> String {
    let stderr = output.stderr.trim();
    if !stderr.is_empty() {
        stderr.to_string()
    } else if !output.success {
        format!("exit code {}", output.status_code)
    } else {
        "Missing batch execution result".to_string()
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
