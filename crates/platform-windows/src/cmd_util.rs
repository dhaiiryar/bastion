//! Shared command execution and Windows path normalization helpers.

use std::io::ErrorKind;
use std::process::{Command, Output};

use bastion_platform::PlatformError;

pub(crate) fn run_command_output(program: &str, args: &[&str]) -> Result<Output, PlatformError> {
    match Command::new(program).args(args).output() {
        Ok(output) => Ok(output),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            Err(PlatformError::Unavailable(format!("`{program}` binary not found")))
        }
        Err(err) => Err(PlatformError::Io(err)),
    }
}

pub(crate) fn run_command_stdout(program: &str, args: &[&str]) -> Result<String, PlatformError> {
    let output = run_command_output(program, args)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let command = if args.is_empty() { program.to_owned() } else { format!("{program} {}", args.join(" ")) };
        return Err(PlatformError::CommandFailed { command, stderr });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

pub(crate) fn run_powershell(script: &str) -> Result<String, PlatformError> {
    match run_command_stdout("powershell.exe", &["-NoProfile", "-NonInteractive", "-Command", script]) {
        Err(PlatformError::Unavailable(_)) => {
            run_command_stdout("pwsh", &["-NoProfile", "-NonInteractive", "-Command", script])
        }
        other => other,
    }
}

pub(crate) fn windows_basename(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed.rsplit(['\\', '/']).find(|seg| !seg.is_empty()).unwrap_or(trimmed)
}

pub(crate) fn normalize_windows_exe_name(raw: &str) -> String {
    let base = windows_basename(raw).to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_owned()
}
