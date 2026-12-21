//! Error types for `futilewire-core`.

use std::fmt;

/// Errors produced by the display filter parser/evaluator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FilterError {
    /// The filter expression has invalid syntax.
    Syntax(String),
    /// The field name is not known to the built-in evaluator (and has no dot).
    UnknownField(String),
    /// The field requires the optional `tshark` backend.
    NeedsTshark(String),
    /// Reading raw packet bytes from disk failed.
    Io(String),
}

impl fmt::Display for FilterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax(msg) => write!(f, "过滤表达式语法错误：{msg}"),
            Self::UnknownField(field) => write!(f, "未知过滤字段：{field}"),
            Self::NeedsTshark(field) => write!(f, "字段需要 tshark 支持：{field}"),
            Self::Io(msg) => write!(f, "过滤读取抓包文件失败：{msg}"),
        }
    }
}

impl std::error::Error for FilterError {}

/// Top-level errors returned by capture indexing and packet access APIs.
#[derive(Debug)]
pub enum CoreError {
    /// An underlying filesystem / I/O error occurred.
    Io(std::io::Error),
    /// The capture file format is not supported.
    UnsupportedFormat(String),
    /// The capture file or a packet is malformed.
    Malformed(String),
    /// A packet index (or stream id) is out of bounds.
    OutOfBounds(usize),
    /// A filter operation failed.
    Filter(FilterError),
    /// An invalid CLI or API argument was provided.
    InvalidArgument(String),
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O 错误：{err}"),
            Self::UnsupportedFormat(msg) => write!(f, "不支持的抓包格式：{msg}"),
            Self::Malformed(msg) => write!(f, "抓包数据损坏：{msg}"),
            Self::OutOfBounds(idx) => write!(f, "索引越界：{idx}"),
            Self::Filter(err) => write!(f, "过滤错误：{err}"),
            Self::InvalidArgument(msg) => write!(f, "参数错误：{msg}"),
        }
    }
}

impl std::error::Error for CoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Filter(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for CoreError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<FilterError> for CoreError {
    fn from(err: FilterError) -> Self {
        Self::Filter(err)
    }
}
