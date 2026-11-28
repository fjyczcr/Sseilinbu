use serde::{Deserialize, Serialize};
use thiserror::Error;

/// 跨模块稳定的错误码。
///
/// 这些字符串会出现在 CLI 的 JSON 输出中，GUI 依赖它们做分支处理。
/// 只允许追加新值，禁止修改既有值的含义或拼写。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    /// 功能尚未实现（骨架阶段占位）。
    NotImplemented,
    /// 命令行参数或调用方式错误。
    Usage,
    /// 文件系统读写失败。
    Io,
    /// 版本配置缺失、格式错误或与游戏版本不匹配。
    Config,
    /// 找不到目标游戏进程或安装目录。
    GameNotFound,
    /// 目标游戏进程未运行。
    GameNotRunning,
    /// DLL 注入失败。
    InjectionFailed,
    /// dump / 解析 / 生成阶段失败。
    AnalysisFailed,
    /// 未归类的内部错误。
    Internal,
}

impl ErrorCode {
    /// 稳定的字符串形式，与 serde 输出保持一致。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotImplemented => "NOT_IMPLEMENTED",
            Self::Usage => "USAGE",
            Self::Io => "IO",
            Self::Config => "CONFIG",
            Self::GameNotFound => "GAME_NOT_FOUND",
            Self::GameNotRunning => "GAME_NOT_RUNNING",
            Self::InjectionFailed => "INJECTION_FAILED",
            Self::AnalysisFailed => "ANALYSIS_FAILED",
            Self::Internal => "INTERNAL",
        }
    }
}

/// 可序列化的 CLI 错误。
#[derive(Debug, Clone, Serialize, Deserialize, Error)]
#[error("{code:?}: {message}")]
pub struct CliError {
    pub code: ErrorCode,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

impl CliError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            details: None,
        }
    }

    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }

    pub fn not_implemented(what: impl Into<String>) -> Self {
        let what = what.into();
        Self::new(ErrorCode::NotImplemented, format!("{what} is not implemented yet"))
    }

    pub fn io(context: impl Into<String>, source: &std::io::Error) -> Self {
        Self::new(ErrorCode::Io, format!("{}: {source}", context.into()))
    }
}
