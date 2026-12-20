use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use crate::fields;
use crate::{TsharkError, TsharkInfo, TsharkStatus, TsharkVersion};

pub(crate) const DEFAULT_PROBE_VERSION_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const DEFAULT_PROBE_FIELDS_TIMEOUT: Duration = Duration::from_secs(15);

pub(crate) struct CommandOutput {
    pub(crate) status: ExitStatus,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
}

/// Build a `Command` for tshark, suppressing the console window on Windows.
pub(crate) fn new_command(program: &Path) -> Command {
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut command = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
}

/// Spawn `command` with piped stdout/stderr, null stdin, and an optional timeout.
/// Kills and reaps the child process if the timeout expires (R-07).
pub(crate) fn run_command_with_timeout(
    command: &mut Command,
    timeout: Option<Duration>,
    label: &str,
) -> Result<CommandOutput, TsharkError> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let mut stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| TsharkError::ExecutionFailed(format!("无法捕获 {label} 的 stdout 管道")))?;
    let mut stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| TsharkError::ExecutionFailed(format!("无法捕获 {label} 的 stderr 管道")))?;

    let stdout_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut buf);
        buf
    });
    let stderr_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buf);
        buf
    });

    let start = Instant::now();
    let exit_status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(Some(status)),
            Ok(None) => {
                if let Some(limit) = timeout
                    && start.elapsed() >= limit
                {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Ok(None);
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => {
                // Ensure child is terminated and reaped even if try_wait fails (L4-04).
                let _ = child.kill();
                let _ = child.wait();
                break Err(err);
            }
        }
    };

    let status = match exit_status {
        Ok(Some(status)) => status,
        Ok(None) => {
            // Do not block on reader joins on timeout: an orphaned grandchild
            // process (e.g. from a wrapper script) may still hold stdout/stderr open.
            drop(stdout_reader);
            drop(stderr_reader);
            let secs = timeout.map_or(0, |d| d.as_secs());
            return Err(TsharkError::ExecutionFailed(format!(
                "{label} 执行超时（{secs} 秒；可增大超时或设为 0 不限）"
            )));
        }
        Err(err) => {
            drop(stdout_reader);
            drop(stderr_reader);
            return Err(err.into());
        }
    };

    let stdout = stdout_reader.join().unwrap_or_default();
    let stderr = stderr_reader.join().unwrap_or_default();

    Ok(CommandOutput {
        status,
        stdout,
        stderr,
    })
}

fn candidate_paths(custom: Option<&Path>) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    let mut push = |path: PathBuf| {
        if !candidates.contains(&path) {
            candidates.push(path);
        }
    };

    if let Some(path) = custom {
        push(path.to_path_buf());
    }

    #[cfg(windows)]
    let executable_name = "tshark.exe";
    #[cfg(not(windows))]
    let executable_name = "tshark";

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            push(dir.join(executable_name));
        }
    }

    #[cfg(windows)]
    {
        for env_key in ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"] {
            if let Some(base) = std::env::var_os(env_key) {
                push(PathBuf::from(base).join("Wireshark").join("tshark.exe"));
            }
        }
        push(PathBuf::from(r"C:\Program Files\Wireshark\tshark.exe"));
        push(PathBuf::from(
            r"C:\Program Files (x86)\Wireshark\tshark.exe",
        ));
    }
    #[cfg(not(windows))]
    {
        push(PathBuf::from("/usr/bin/tshark"));
        push(PathBuf::from("/usr/local/bin/tshark"));
    }

    candidates
}

fn probe_version(path: &Path, timeout: Option<Duration>) -> Result<TsharkVersion, TsharkError> {
    let mut cmd = new_command(path);
    cmd.arg("--version");
    let output = run_command_with_timeout(&mut cmd, timeout, "tshark --version")?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let text = if stdout.trim().is_empty() {
        stderr.clone()
    } else {
        stdout
    };

    if let Some(version) = TsharkVersion::parse(&text) {
        return Ok(version);
    }

    if !output.status.success() {
        return Err(TsharkError::ExecutionFailed(format!(
            "{} 执行 --version 失败（{}）：{}",
            path.display(),
            output.status,
            stderr.trim()
        )));
    }

    Err(TsharkError::ParseError(format!(
        "无法从 {} 的输出版本信息中解析版本号：{}",
        path.display(),
        text.trim()
    )))
}

/// Probe tshark in priority order: explicit custom path (no silent fallback),
/// otherwise `PATH` and OS default install directories.
pub(crate) fn detect_tshark(
    custom_path: Option<&Path>,
    timeout_override: Option<Option<Duration>>,
) -> TsharkStatus {
    let ver_timeout = timeout_override.unwrap_or(Some(DEFAULT_PROBE_VERSION_TIMEOUT));
    let fields_timeout = timeout_override.unwrap_or(Some(DEFAULT_PROBE_FIELDS_TIMEOUT));

    // Explicit custom path must fail loudly instead of silently falling back to PATH (N-17).
    if let Some(path) = custom_path {
        if !path.is_file() {
            return TsharkStatus::Error(format!("指定的 tshark 路径不存在：{}", path.display()));
        }
        return match probe_version(path, ver_timeout) {
            Ok(version) => {
                if !version.is_supported() {
                    TsharkStatus::TooOld {
                        path: path.to_path_buf(),
                        version,
                    }
                } else {
                    let field_map = fields::load_field_map(path, &version, fields_timeout);
                    TsharkStatus::Available(TsharkInfo {
                        path: path.to_path_buf(),
                        version,
                        field_count: field_map.len(),
                    })
                }
            }
            Err(err) => TsharkStatus::Error(format!("指定路径探测失败 {}：{err}", path.display())),
        };
    }

    let mut last_error: Option<String> = None;
    let mut first_too_old: Option<TsharkStatus> = None;

    for path in candidate_paths(None) {
        if !path.is_file() {
            continue;
        }

        match probe_version(&path, ver_timeout) {
            Ok(version) => {
                if !version.is_supported() {
                    if first_too_old.is_none() {
                        first_too_old = Some(TsharkStatus::TooOld { path, version });
                    }
                    continue;
                }
                let field_map = fields::load_field_map(&path, &version, fields_timeout);
                return TsharkStatus::Available(TsharkInfo {
                    path,
                    version,
                    field_count: field_map.len(),
                });
            }
            Err(err) => {
                last_error = Some(format!("{}：{err}", path.display()));
            }
        }
    }

    if let Some(too_old) = first_too_old {
        return too_old;
    }

    match last_error {
        Some(err) => TsharkStatus::Error(err),
        None => TsharkStatus::NotFound,
    }
}
