//! "Start with Windows" (`tray_windows.go`): a per-user scheduled task named
//! `MagicV2Ray` running `<exe> -tray` at logon with highest privileges.
//! A scheduled task is used because a Run registry key cannot start an
//! elevated program without a prompt.

use std::path::Path;

pub const TASK_NAME: &str = "MagicV2Ray";

/// A program + arguments pair, kept pure so tests can check the exact commands
/// without running them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    pub program: &'static str,
    pub args: Vec<String>,
}

impl CommandSpec {
    fn new(program: &'static str, args: &[&str]) -> Self {
        Self {
            program,
            args: args.iter().map(|s| s.to_string()).collect(),
        }
    }
}

/// `autostartOn`: `schtasks /query /tn MagicV2Ray` succeeds when the task exists.
pub fn query_command() -> CommandSpec {
    CommandSpec::new("schtasks", &["/query", "/tn", TASK_NAME])
}

/// `setAutostart(false)`: `schtasks /delete /tn MagicV2Ray /f`.
pub fn disable_command() -> CommandSpec {
    CommandSpec::new("schtasks", &["/delete", "/tn", TASK_NAME, "/f"])
}

/// PowerShell single-quoted string escaping (Go: `strings.ReplaceAll(exe, "'", "''")`).
pub fn ps_quote(s: &str) -> String {
    s.replace('\'', "''")
}

/// The PowerShell script run by `setAutostart(true)`, matching Go's
/// `tray_windows.go` string byte for byte.
pub fn enable_script(exe: &Path) -> String {
    let exe = ps_quote(&exe.to_string_lossy());
    format!(
        r#"$ErrorActionPreference='Stop'; $u="$env:USERDOMAIN\$env:USERNAME"; Register-ScheduledTask -Force -TaskName '{TASK_NAME}' -Action (New-ScheduledTaskAction -Execute '{exe}' -Argument '-tray') -Trigger (New-ScheduledTaskTrigger -AtLogOn -User $u) -Principal (New-ScheduledTaskPrincipal -UserId $u -LogonType Interactive -RunLevel Highest) -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit 0)"#
    )
}

/// `setAutostart(true)`: `powershell -NoProfile -NonInteractive -Command <script>`.
pub fn enable_command(exe: &Path) -> CommandSpec {
    CommandSpec {
        program: "powershell",
        args: vec![
            "-NoProfile".to_string(),
            "-NonInteractive".to_string(),
            "-Command".to_string(),
            enable_script(exe),
        ],
    }
}

/// Go's message in `setAutostart` when the command fails.
pub fn startup_task_error(err: &str) -> String {
    format!("Could not change the startup task: {err}")
}

/// `autostartOn()`: true when the `MagicV2Ray` scheduled task exists.
#[cfg(windows)]
pub fn is_on() -> bool {
    run_hidden(&query_command()).is_ok()
}

/// `setAutostart(on)`: register or delete the scheduled task.
#[cfg(windows)]
pub fn set_autostart(on: bool) -> Result<(), String> {
    if on {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        run_hidden(&enable_command(&exe))
    } else {
        run_hidden(&disable_command())
    }
}

/// Go's `command()`: run with no console window and no inherited stdio.
#[cfg(windows)]
fn run_hidden(spec: &CommandSpec) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let status = Command::new(spec.program)
        .args(&spec.args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| e.to_string())?;
    if status.success() {
        Ok(())
    } else {
        // exec.ExitError.Error() in Go is "exit status N".
        match status.code() {
            Some(code) => Err(format!("exit status {code}")),
            None => Err("exit status unknown".to_string()),
        }
    }
}

#[cfg(not(windows))]
pub fn is_on() -> bool {
    false
}

#[cfg(not(windows))]
pub fn set_autostart(_on: bool) -> Result<(), String> {
    Err("autostart is only available on Windows".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn query_and_disable_commands_match_tray_windows_go() {
        let q = query_command();
        assert_eq!(q.program, "schtasks");
        assert_eq!(q.args, vec!["/query", "/tn", "MagicV2Ray"]);
        let d = disable_command();
        assert_eq!(d.program, "schtasks");
        assert_eq!(d.args, vec!["/delete", "/tn", "MagicV2Ray", "/f"]);
        assert_eq!(TASK_NAME, "MagicV2Ray");
    }

    #[test]
    fn enable_script_matches_go_byte_for_byte() {
        let exe = PathBuf::from(r"C:\Program Files\Magic V2Ray\mv2r-desktop.exe");
        let got = enable_script(&exe);
        let want = r#"$ErrorActionPreference='Stop'; $u="$env:USERDOMAIN\$env:USERNAME"; Register-ScheduledTask -Force -TaskName 'MagicV2Ray' -Action (New-ScheduledTaskAction -Execute 'C:\Program Files\Magic V2Ray\mv2r-desktop.exe' -Argument '-tray') -Trigger (New-ScheduledTaskTrigger -AtLogOn -User $u) -Principal (New-ScheduledTaskPrincipal -UserId $u -LogonType Interactive -RunLevel Highest) -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit 0)"#;
        assert_eq!(got, want);
    }

    #[test]
    fn enable_command_uses_powershell_with_single_quotes_doubled() {
        let exe = PathBuf::from(r"C:\Users\O'Brien\Magic V2Ray\mv2r-desktop.exe");
        let cmd = enable_command(&exe);
        assert_eq!(cmd.program, "powershell");
        assert_eq!(cmd.args.len(), 4);
        assert_eq!(
            &cmd.args[..3],
            ["-NoProfile", "-NonInteractive", "-Command"]
        );
        let script = &cmd.args[3];
        assert!(
            script.contains(r"New-ScheduledTaskAction -Execute 'C:\Users\O''Brien\Magic V2Ray\mv2r-desktop.exe' -Argument '-tray'"),
            "{script}"
        );
        assert!(script.contains("Register-ScheduledTask -Force -TaskName 'MagicV2Ray'"));
        assert!(script.contains("New-ScheduledTaskTrigger -AtLogOn -User $u"));
        assert!(script.contains(
            "New-ScheduledTaskPrincipal -UserId $u -LogonType Interactive -RunLevel Highest"
        ));
        assert!(script.contains(
            "New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit 0"
        ));
    }

    #[test]
    fn ps_quote_doubles_only_single_quotes() {
        assert_eq!(ps_quote("plain"), "plain");
        assert_eq!(ps_quote("a'b'c"), "a''b''c");
        assert_eq!(ps_quote("it's"), "it''s");
    }

    #[test]
    fn startup_task_error_message_matches_go() {
        assert_eq!(
            startup_task_error("exit status 1"),
            "Could not change the startup task: exit status 1"
        );
    }
}
