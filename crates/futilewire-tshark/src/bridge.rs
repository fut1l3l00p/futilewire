use std::path::Path;

use crate::discovery;
use crate::fields::{self, FieldMap};
use crate::{TsharkError, TsharkInfo, TsharkStatus};

/// High-level tshark discovery and capture interrogation bridge.
#[derive(Clone, Debug)]
pub struct TsharkBridge {
    status: TsharkStatus,
    fields: FieldMap,
}

impl TsharkBridge {
    /// Construct an empty placeholder bridge before background detection finishes.
    pub fn undetected() -> Self {
        Self {
            status: TsharkStatus::NotFound,
            fields: FieldMap::default(),
        }
    }

    /// Probe the system for tshark without panicking when it is missing.
    pub fn detect(custom_path: Option<&Path>) -> Self {
        let status = discovery::detect_tshark(custom_path);
        let fields = match &status {
            TsharkStatus::Available(info) => fields::load_field_map(&info.path, &info.version),
            _ => FieldMap::default(),
        };
        Self { status, fields }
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

    fn run_on_capture(&self, capture: &Path, extra_args: &[&str]) -> Result<String, TsharkError> {
        let info = self.available_info()?;
        let output = discovery::new_command(&info.path)
            .arg("-r")
            .arg(capture)
            .args(extra_args)
            .output()?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = if stderr.trim().is_empty() {
                format!("tshark 退出状态：{}", output.status)
            } else {
                format!("tshark 退出状态：{}：{}", output.status, stderr.trim())
            };
            return Err(TsharkError::ExecutionFailed(detail));
        }

        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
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
        )?;

        let mut frames = Vec::new();
        for token in stdout.split(|ch: char| ch.is_whitespace() || ch == ',') {
            if token.is_empty() {
                continue;
            }
            let frame = token.parse::<u32>().map_err(|err| {
                TsharkError::ParseError(format!("无法解析帧号 {token:?}：{err}"))
            })?;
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
        self.run_on_capture(capture, &["-Y", &filter, "-V"])
    }
}
