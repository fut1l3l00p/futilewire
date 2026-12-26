use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::fields;
use crate::{TsharkError, TsharkInfo, TsharkStatus, TsharkVersion};

pub(crate) const DEFAULT_PROBE_VERSION_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const DEFAULT_PROBE_FIELDS_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const MAX_STDOUT_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_STDERR_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const MAX_FIELDS_STDOUT_BYTES: usize = 64 * 1024 * 1024;

const STREAM_READ_CHUNK_BYTES: usize = 8 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(20);

pub(crate) struct CommandOutput {
    pub(crate) status: ExitStatus,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
}

/// Build a `Command` for tshark, suppressing the console window on Windows
/// and placing the child in its own process group on Unix so timeouts can
/// terminate the entire descendant tree.
pub(crate) fn new_command(program: &Path) -> Command {
    let mut command = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    command
}

fn wait_helper_bounded(mut helper: std::process::Child, limit: Duration) {
    let deadline = Instant::now() + limit;
    loop {
        match helper.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = helper.kill();
                let _ = helper.wait();
                return;
            }
        }
    }
}

/// Terminate `child` together with any descendant processes it spawned, then reap `child`.
/// Uses absolute system executable paths with a bounded wait to prevent PATH hijacking
/// and indefinite hangs (HM2-01 / R2-03).
fn kill_process_tree(child: &mut std::process::Child) {
    let pid = child.id();
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let taskkill = std::env::var_os("SystemRoot")
            .or_else(|| std::env::var_os("WINDIR"))
            .map(PathBuf::from)
            .map(|root| root.join("System32").join("taskkill.exe"))
            .filter(|p| p.is_file());
        if let Some(exe) = taskkill
            && let Ok(helper) = Command::new(exe)
                .args(["/T", "/F", "/PID", &pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
        {
            wait_helper_bounded(helper, Duration::from_secs(2));
        }
    }
    #[cfg(unix)]
    {
        let kill_bin = [Path::new("/bin/kill"), Path::new("/usr/bin/kill")]
            .into_iter()
            .find(|p| p.is_file());
        if let Some(exe) = kill_bin
            && let Ok(helper) = Command::new(exe)
                .args(["-KILL", "--", &format!("-{pid}")])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
        {
            wait_helper_bounded(helper, Duration::from_secs(2));
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn join_reader_bounded(
    handle: std::thread::JoinHandle<Vec<u8>>,
    deadline: Instant,
    stream_name: &str,
    label: &str,
) -> Result<Vec<u8>, TsharkError> {
    while !handle.is_finished() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    if handle.is_finished() {
        handle.join().map_err(|_| {
            TsharkError::ExecutionFailed(format!("{label} 的 {stream_name} 读取线程异常终止"))
        })
    } else {
        Err(TsharkError::ExecutionFailed(format!(
            "{label} 退出后 {stream_name} 管道未在 2 秒内关闭（疑似孙进程持有句柄）"
        )))
    }
}

fn spawn_bounded_reader<R: Read + Send + 'static>(
    mut pipe: R,
    limit: usize,
    stop: Arc<AtomicBool>,
    exceeded: Arc<AtomicBool>,
    max_lines: Option<usize>,
    line_limit_hit: Arc<AtomicBool>,
) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; STREAM_READ_CHUNK_BYTES];
        let mut non_empty_lines = 0usize;
        let mut cur_line_non_empty = false;
        loop {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            match pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if let Some(target_lines) = max_lines {
                        let mut cut = None;
                        for (idx, &b) in chunk[..n].iter().enumerate() {
                            if b == b'\n' {
                                if cur_line_non_empty {
                                    non_empty_lines += 1;
                                    cur_line_non_empty = false;
                                    if non_empty_lines >= target_lines {
                                        cut = Some(idx + 1);
                                        break;
                                    }
                                }
                            } else if !matches!(b, b'\r' | b' ' | b'\t') {
                                cur_line_non_empty = true;
                            }
                        }
                        if let Some(end) = cut {
                            let keep = end.min(limit.saturating_sub(buf.len()));
                            buf.extend_from_slice(&chunk[..keep]);
                            line_limit_hit.store(true, Ordering::Relaxed);
                            stop.store(true, Ordering::Relaxed);
                            break;
                        }
                    }
                    if buf.len().saturating_add(n) > limit {
                        exceeded.store(true, Ordering::Relaxed);
                        stop.store(true, Ordering::Relaxed);
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        buf
    })
}

/// Spawn `command` with piped stdout/stderr, null stdin, and an optional timeout.
/// Kills and reaps the child process if the timeout expires (R-07).
pub(crate) fn run_command_with_timeout(
    command: &mut Command,
    timeout: Option<Duration>,
    label: &str,
) -> Result<CommandOutput, TsharkError> {
    run_command_with_limits(command, timeout, label, MAX_STDOUT_BYTES, MAX_STDERR_BYTES)
}

/// Bounded variant of [`run_command_with_timeout`]: streams stdout/stderr and
/// aborts the child as soon as either stream exceeds its byte limit (K-11).
pub(crate) fn run_command_with_limits(
    command: &mut Command,
    timeout: Option<Duration>,
    label: &str,
    stdout_limit: usize,
    stderr_limit: usize,
) -> Result<CommandOutput, TsharkError> {
    run_command_with_line_limit(command, timeout, label, None, stdout_limit, stderr_limit)
        .map(|(out, _)| out)
}

/// Streaming variant that stops reading and terminates the child tree as soon as
/// `max_lines` non-empty stdout lines are collected (preventing 16 MB overrun on large captures).
pub(crate) fn run_command_with_line_limit(
    command: &mut Command,
    timeout: Option<Duration>,
    label: &str,
    max_lines: Option<usize>,
    stdout_limit: usize,
    stderr_limit: usize,
) -> Result<(CommandOutput, bool), TsharkError> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| TsharkError::ExecutionFailed(format!("无法捕获 {label} 的 stdout 管道")))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| TsharkError::ExecutionFailed(format!("无法捕获 {label} 的 stderr 管道")))?;

    let stop = Arc::new(AtomicBool::new(false));
    let exceeded = Arc::new(AtomicBool::new(false));
    let line_limit_hit = Arc::new(AtomicBool::new(false));
    let stdout_reader = spawn_bounded_reader(
        stdout_pipe,
        stdout_limit,
        Arc::clone(&stop),
        Arc::clone(&exceeded),
        max_lines,
        Arc::clone(&line_limit_hit),
    );
    let stderr_reader = spawn_bounded_reader(
        stderr_pipe,
        stderr_limit,
        Arc::clone(&stop),
        Arc::clone(&exceeded),
        None,
        Arc::new(AtomicBool::new(false)),
    );

    let start = Instant::now();
    let mut timed_out = false;
    let exit_status = loop {
        if exceeded.load(Ordering::Relaxed) || line_limit_hit.load(Ordering::Relaxed) {
            stop.store(true, Ordering::Relaxed);
            kill_process_tree(&mut child);
            break Ok(None);
        }
        match child.try_wait() {
            Ok(Some(status)) => break Ok(Some(status)),
            Ok(None) => {
                if let Some(limit) = timeout
                    && start.elapsed() >= limit
                {
                    timed_out = true;
                    stop.store(true, Ordering::Relaxed);
                    kill_process_tree(&mut child);
                    break Ok(None);
                }
                std::thread::sleep(POLL_INTERVAL);
            }
            Err(err) => {
                stop.store(true, Ordering::Relaxed);
                kill_process_tree(&mut child);
                break Err(err);
            }
        }
    };

    stop.store(true, Ordering::Relaxed);
    let join_deadline = Instant::now() + Duration::from_secs(2);

    if line_limit_hit.load(Ordering::Relaxed) && !exceeded.load(Ordering::Relaxed) && !timed_out {
        let stdout = join_reader_bounded(stdout_reader, join_deadline, "stdout", label)?;
        let _ = join_reader_bounded(stderr_reader, join_deadline, "stderr", label);
        let status = match exit_status {
            Ok(Some(st)) => st,
            _ => std::process::ExitStatus::default(),
        };
        return Ok((
            CommandOutput {
                status,
                stdout,
                stderr: Vec::new(),
            },
            true,
        ));
    }

    if exceeded.load(Ordering::Relaxed) {
        let _ = join_reader_bounded(stdout_reader, join_deadline, "stdout", label);
        let _ = join_reader_bounded(stderr_reader, join_deadline, "stderr", label);
        return Err(TsharkError::ExecutionFailed(format!(
            "{label} 输出超过上限（stdout 上限 {stdout_limit} 字节，stderr 上限 {stderr_limit} 字节）"
        )));
    }

    let status = match exit_status {
        Ok(Some(status)) => status,
        Ok(None) => {
            let _ = join_reader_bounded(stdout_reader, join_deadline, "stdout", label);
            let _ = join_reader_bounded(stderr_reader, join_deadline, "stderr", label);
            let secs = timeout.map_or(0, |d| d.as_secs());
            return Err(TsharkError::ExecutionFailed(format!(
                "{label} 执行超时（{secs} 秒；可通过 FUTILEWIRE_TSHARK_TIMEOUT_SECS 调整，范围 1..=600 秒）"
            )));
        }
        Err(err) => {
            let _ = join_reader_bounded(stdout_reader, join_deadline, "stdout", label);
            let _ = join_reader_bounded(stderr_reader, join_deadline, "stderr", label);
            return Err(err.into());
        }
    };

    let stdout = join_reader_bounded(stdout_reader, join_deadline, "stdout", label)?;
    let stderr = join_reader_bounded(stderr_reader, join_deadline, "stderr", label)?;

    if exceeded.load(Ordering::Relaxed) {
        return Err(TsharkError::ExecutionFailed(format!(
            "{label} 输出超过上限（stdout 上限 {stdout_limit} 字节，stderr 上限 {stderr_limit} 字节）"
        )));
    }

    Ok((
        CommandOutput {
            status,
            stdout,
            stderr,
        },
        false,
    ))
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

/// Locate a local `tshark` executable on disk without spawning any subprocess.
pub fn discover_tshark(custom_path: Option<&Path>) -> Option<PathBuf> {
    if let Some(custom) = custom_path {
        return custom.is_file().then(|| custom.to_path_buf());
    }
    candidate_paths(None).into_iter().find(|p| p.is_file())
}

fn probe_version(path: &Path, timeout: Option<Duration>) -> Result<TsharkVersion, TsharkError> {
    let mut cmd = new_command(path);
    cmd.arg("--version");
    let output = run_command_with_timeout(&mut cmd, timeout, "tshark --version")?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if !output.status.success() {
        return Err(TsharkError::ExecutionFailed(format!(
            "{} 执行 --version 失败（{}）：{}",
            path.display(),
            output.status,
            stderr.trim()
        )));
    }
    let text = if stdout.trim().is_empty() {
        stderr
    } else {
        stdout
    };

    if let Some(version) = TsharkVersion::parse(&text) {
        return Ok(version);
    }

    Err(TsharkError::ParseError(format!(
        "无法从 {} 的输出版本信息中解析版本号：{}",
        path.display(),
        text.trim()
    )))
}

/// Probe tshark once and return both status and loaded field map so callers
/// never trigger a duplicate `-G fields` invocation.
pub(crate) fn detect_tshark_with_fields(
    custom_path: Option<&Path>,
    timeout_override: Option<Option<Duration>>,
) -> (TsharkStatus, fields::FieldMap) {
    let ver_timeout = timeout_override.unwrap_or(Some(DEFAULT_PROBE_VERSION_TIMEOUT));
    let fields_timeout = timeout_override.unwrap_or(Some(DEFAULT_PROBE_FIELDS_TIMEOUT));

    // Explicit custom path must fail loudly instead of silently falling back to PATH (N-17).
    if let Some(path) = custom_path {
        if !path.is_file() {
            return (
                TsharkStatus::Error(format!("指定的 tshark 路径不存在：{}", path.display())),
                fields::FieldMap::default(),
            );
        }
        return match probe_version(path, ver_timeout) {
            Ok(version) => {
                if !version.is_supported() {
                    (
                        TsharkStatus::TooOld {
                            path: path.to_path_buf(),
                            version,
                        },
                        fields::FieldMap::default(),
                    )
                } else {
                    match fields::load_field_map(path, &version, fields_timeout) {
                        Ok(field_map) => {
                            let field_count = field_map.len();
                            (
                                TsharkStatus::Available(TsharkInfo {
                                    path: path.to_path_buf(),
                                    version,
                                    field_count,
                                }),
                                field_map,
                            )
                        }
                        Err(reason) => (
                            TsharkStatus::Error(format!(
                                "{} 加载字段表（-G fields）失败：{reason}",
                                path.display()
                            )),
                            fields::FieldMap::default(),
                        ),
                    }
                }
            }
            Err(err) => (
                TsharkStatus::Error(format!("指定路径探测失败 {}：{err}", path.display())),
                fields::FieldMap::default(),
            ),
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
                match fields::load_field_map(&path, &version, fields_timeout) {
                    Ok(field_map) => {
                        let field_count = field_map.len();
                        return (
                            TsharkStatus::Available(TsharkInfo {
                                path,
                                version,
                                field_count,
                            }),
                            field_map,
                        );
                    }
                    Err(reason) => {
                        last_error = Some(format!(
                            "{} 加载字段表（-G fields）失败：{reason}",
                            path.display()
                        ));
                    }
                }
            }
            Err(err) => {
                last_error = Some(format!("{}：{err}", path.display()));
            }
        }
    }

    if let Some(too_old) = first_too_old {
        return (too_old, fields::FieldMap::default());
    }

    match last_error {
        Some(err) => (TsharkStatus::Error(err), fields::FieldMap::default()),
        None => (TsharkStatus::NotFound, fields::FieldMap::default()),
    }
}
