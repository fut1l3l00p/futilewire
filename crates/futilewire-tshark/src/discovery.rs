use std::path::{Path, PathBuf};
use std::process::Command;

use crate::fields;
use crate::{TsharkError, TsharkInfo, TsharkStatus, TsharkVersion};

/// Build a `Command` for tshark, suppressing the console window on Windows.
pub(crate) fn new_command(program: &Path) -> Command {
    let mut command = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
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

fn probe_version(path: &Path) -> Result<TsharkVersion, TsharkError> {
    let output = new_command(path).arg("--version").output()?;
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
pub(crate) fn detect_tshark(custom_path: Option<&Path>) -> TsharkStatus {
    // Explicit custom path must fail loudly instead of silently falling back to PATH (N-17).
    if let Some(path) = custom_path {
        if !path.is_file() {
            return TsharkStatus::Error(format!("指定的 tshark 路径不存在：{}", path.display()));
        }
        return match probe_version(path) {
            Ok(version) => {
                if !version.is_supported() {
                    TsharkStatus::TooOld {
                        path: path.to_path_buf(),
                        version,
                    }
                } else {
                    let field_map = fields::load_field_map(path, &version);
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

        match probe_version(&path) {
            Ok(version) => {
                if !version.is_supported() {
                    if first_too_old.is_none() {
                        first_too_old = Some(TsharkStatus::TooOld { path, version });
                    }
                    continue;
                }
                let field_map = fields::load_field_map(&path, &version);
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
