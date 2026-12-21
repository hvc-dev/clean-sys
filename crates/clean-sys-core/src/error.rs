use thiserror::Error;

/// Unified error type for `clean-sys-core`.
#[derive(Debug, Error)]
pub enum CleanError {
    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Safety check blocked operation: {0}")]
    SafetyViolation(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Command execution failed ({program}): {message}")]
    Command { program: String, message: String },

    #[error("Trash operation failed: {0}")]
    Trash(String),

    #[error("Module '{module}' failed: {message}")]
    Module { module: String, message: String },
}
