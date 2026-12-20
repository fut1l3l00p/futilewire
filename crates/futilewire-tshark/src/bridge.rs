use std::io::Read;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use crate::discovery;
use crate::fields::{self, FieldMap};
use crate::{TsharkError, TsharkInfo, TsharkStatus};

const DEFAULT_FILTER_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_DETAIL_TIMEOUT: Duration = Duration::from_secs(15);

fn env_timeout_secs() -> Option<u64> {
    std::env::var("FUTILEWIRE_TSHARK_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
}

/// High-level tshark discovery and capture interrogation bridge.
#[derive(Clone, Debug)]
pub struct TsharkBridge {
    status: TsharkStatus,
    fields: FieldMap,
    timeout_secs: Option<u64>,
}

impl TsharkBridge {
    /// Construct an empty placeholder bridge before background detection finishes.
    pub fn undetected() -> Self {
        Self {
            status: TsharkStatus::NotFound,
            fields: FieldMap::default(),
            timeout_secs: env_timeout_secs(),
        }
    }

    /// Probe the system for tshark without panicking when it is missing.
    pub fn detect(custom_path: Option<&Path>) -> Self {
        let status = discovery::detect_tshark(custom_path);
        let fields = match &status {
            TsharkStatus::Available(info) => fields::load_field_map(&info.path, &info.version),
            _ => FieldMap::default(),
        };
        Self {
            status,
            fields,
            timeout_secs: env_timeout_secs(),
        }
    }

    /// Override per-command timeout in seconds (`Some(0)` disables timeout; `None` uses defaults).
    pub fn with_timeout_secs(mut self, secs: Option<u64>) -> Self {
        self.timeout_secs = secs;
        self
    }

    fn effective_timeout(&self, default: Duration) -> Option<Duration> {
        match self.timeout_secs {
            Some(0) => None,
            Some(secs) => Some(Duration::from_secs(secs)),
            None => Some(default),
        }
    }

    pub fn status(&self) -> &TsharkStatus {
        &self.status
    }

    pub fn is_available(&self) -> bool {
        matches!(self.status, TsharkStatus::Available(_))
    }

    /// Concise Chinese summary suitable for a UI status bar.
    pub fn summary_line(&self) -> String {
        match &self.status {
            TsharkStatus::Available(info) => format!(
                "tshark 可用：{} (v{}.{}.{})，字段 {} 个",
                info.path.display(),
                info.version.major,
                info.version.minor,
                info.version.patch,
                info.field_count
            ),
            TsharkStatus::NotFound => "未检测到 tshark（可选组件）".to_string(),
            TsharkStatus::TooOld { path, version } => format!(
                "tshark 版本过旧：{} (v{}.{}.{})，需要 3.4 及以上",
                path.display(),
                version.major,
                version.minor,
                version.patch
            ),
            TsharkStatus::Error(message) => format!("tshark 检测异常：{message}"),
        }
    }

    pub fn resolve_field(&self, key: &str) -> Option<&str> {
        self.fields.resolve(key)
    }

    pub fn has_field(&self, field: &str) -> bool {
        self.fields.has_field(field)
    }

    pub fn resolved_mappings(&self) -> Vec<(&'static str, Option<String>)> {
        self.fields.resolved_mappings()
    }

    fn available_info(&self) -> Result<&TsharkInfo, TsharkError> {
        match &self.status {
            TsharkStatus::Available(info) => Ok(info),
            _ => Err(TsharkError::NotAvailable(self.summary_line())),
        }
    }

    fn run_on_capture(
        &self,
        capture: &Path,
        extra_args: &[&str],
        timeout: Option<Duration>,
    ) -> Result<String, TsharkError> {
        let info = self.available_info()?;
        let mut child = discovery::new_command(&info.path)
            .arg("-n")
            .arg("-r")
            .arg(capture)
            .args(extra_args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        let mut stdout_pipe = child.stdout.take().ok_or_else(|| {
            TsharkError::ExecutionFailed("无法捕获 tshark 的 stdout 管道".to_string())
        })?;
        let mut stderr_pipe = child.stderr.take().ok_or_else(|| {
            TsharkError::ExecutionFailed("无法捕获 tshark 的 stderr 管道".to_string())
        })?;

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
            match child.try_wait()? {
                Some(status) => break Some(status),
                None => {
                    if let Some(limit) = timeout
                        && start.elapsed() >= limit
                    {
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        };

        let stdout_bytes = stdout_reader.join().unwrap_or_default();
        let stderr_bytes = stderr_reader.join().unwrap_or_default();

        let Some(status) = exit_status else {
            let secs = timeout.map_or(0, |d| d.as_secs());
            return Err(TsharkError::ExecutionFailed(format!(
                "tshark 执行超时（{secs} 秒；可增大超时或设为 0 不限）"
            )));
        };

        if !status.success() {
            let stderr = String::from_utf8_lossy(&stderr_bytes);
            let detail = if stderr.trim().is_empty() {
                format!("tshark 退出状态：{}", status)
            } else {
                format!("tshark 退出状态：{}：{}", status, stderr.trim())
            };
            return Err(TsharkError::ExecutionFailed(detail));
        }

        Ok(String::from_utf8_lossy(&stdout_bytes).into_owned())
    }

    /// Run a display filter and return the matching 1-based frame numbers.
    pub fn filter_frame_numbers(
        &self,
        capture: &Path,
        expr: &str,
    ) -> Result<Vec<u32>, TsharkError> {
        let stdout = self.run_on_capture(
            capture,
            &["-Y", expr, "-T", "fields", "-e", "frame.number"],
            self.effective_timeout(DEFAULT_FILTER_TIMEOUT),
        )?;

        let mut frames = Vec::new();
        for token in stdout.split(|ch: char| ch.is_whitespace() || ch == ',') {
            if token.is_empty() {
                continue;
            }
            let frame = token
                .parse::<u32>()
                .map_err(|err| TsharkError::ParseError(format!("无法解析帧号 {token:?}：{err}")))?;
            frames.push(frame);
        }
        Ok(frames)
    }

    /// Return the verbose protocol tree (`-V`) for a single packet.
    pub fn packet_detail_tree(
        &self,
        capture: &Path,
        frame_number: u32,
    ) -> Result<String, TsharkError> {
        let filter = format!("frame.number == {frame_number}");
        self.run_on_capture(
            capture,
            &["-Y", &filter, "-V"],
            self.effective_timeout(DEFAULT_DETAIL_TIMEOUT),
        )
    }
}
