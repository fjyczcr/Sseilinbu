use std::io::{self, Write};

use serde::{Deserialize, Serialize};

use crate::error::{CliError, ErrorCode};
use crate::version::ToolInfo;

/// 响应信封的 schema 版本；发生破坏性变更时递增。
pub const ENVELOPE_SCHEMA_VERSION: u32 = 1;

/// 所有 Sseilinbu CLI 写入 stdout 的唯一结构。
///
/// 一次调用只输出一个 JSON 文档，后跟一个换行符。日志与进度信息走 stderr。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope<T> {
    pub schema_version: u32,
    pub ok: bool,
    pub command: String,
    pub tool: ToolInfo,
    pub data: Option<T>,
    pub error: Option<CliError>,
    pub warnings: Vec<String>,
}

impl<T> Envelope<T> {
    pub fn success(command: impl Into<String>, tool: ToolInfo, data: T) -> Self {
        Self {
            schema_version: ENVELOPE_SCHEMA_VERSION,
            ok: true,
            command: command.into(),
            tool,
            data: Some(data),
            error: None,
            warnings: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_warnings(mut self, warnings: Vec<String>) -> Self {
        self.warnings = warnings;
        self
    }
}

impl Envelope<()> {
    pub fn failure(command: impl Into<String>, tool: ToolInfo, error: CliError) -> Self {
        Self {
            schema_version: ENVELOPE_SCHEMA_VERSION,
            ok: false,
            command: command.into(),
            tool,
            data: None,
            error: Some(error),
            warnings: Vec::new(),
        }
    }
}

/// 把信封写到 stdout。
pub fn emit<T: Serialize>(envelope: &Envelope<T>, pretty: bool) -> io::Result<()> {
    let stdout = io::stdout();
    let mut out = stdout.lock();
    if pretty {
        serde_json::to_writer_pretty(&mut out, envelope).map_err(io::Error::other)?;
    } else {
        serde_json::to_writer(&mut out, envelope).map_err(io::Error::other)?;
    }
    out.write_all(b"\n")?;
    out.flush()
}

/// 进程退出码。
///
/// 与 [`ErrorCode`] 的映射见 [`From<ErrorCode>`]；GUI 同时依赖退出码与 JSON 里的 `error.code`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ExitCode {
    Success = 0,
    /// 参数或调用方式错误。
    Usage = 2,
    /// 配置缺失、版本不匹配或目标不存在。
    NotFound = 3,
    /// 环境问题：游戏未运行、注入失败等。
    Environment = 4,
    /// 执行失败或内部错误。
    Failure = 5,
    /// 被用户中断。
    Interrupted = 130,
}

impl ExitCode {
    pub const fn code(self) -> u8 {
        self as u8
    }
}

impl From<ErrorCode> for ExitCode {
    fn from(code: ErrorCode) -> Self {
        match code {
            ErrorCode::Usage => Self::Usage,
            ErrorCode::Config | ErrorCode::GameNotFound => Self::NotFound,
            ErrorCode::GameNotRunning | ErrorCode::InjectionFailed => Self::Environment,
            ErrorCode::NotImplemented | ErrorCode::Io | ErrorCode::AnalysisFailed | ErrorCode::Internal => {
                Self::Failure
            }
        }
    }
}

impl From<ExitCode> for std::process::ExitCode {
    fn from(value: ExitCode) -> Self {
        Self::from(value.code())
    }
}

/// 输出结果信封并返回进程退出码。
///
/// 这是各 CLI `main` 的统一收尾逻辑：成功时 `data` 为业务负载，失败时 `error` 为稳定错误对象。
pub fn finish<T: Serialize>(command: &str, tool: ToolInfo, result: Result<T, CliError>, pretty: bool) -> ExitCode {
    match result {
        Ok(data) => {
            let envelope = Envelope::success(command, tool, data);
            if let Err(err) = emit(&envelope, pretty) {
                eprintln!("failed to write response: {err}");
                return ExitCode::Failure;
            }
            ExitCode::Success
        }
        Err(error) => {
            let exit = ExitCode::from(error.code);
            let envelope = Envelope::failure(command, tool, error);
            if let Err(err) = emit(&envelope, pretty) {
                eprintln!("failed to write error response: {err}");
                return ExitCode::Failure;
            }
            exit
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tool() -> ToolInfo {
        ToolInfo::new("sseilinbu-test", "0.1.0")
    }

    #[test]
    fn success_envelope_matches_contract_shape() {
        let envelope = Envelope::success("info", tool(), serde_json::json!({"status": "scaffolding"}));
        let value = serde_json::to_value(&envelope).expect("serialize envelope");

        assert_eq!(value["schema_version"], serde_json::json!(ENVELOPE_SCHEMA_VERSION));
        assert_eq!(value["ok"], serde_json::json!(true));
        assert_eq!(value["command"], serde_json::json!("info"));
        assert_eq!(value["tool"]["name"], serde_json::json!("sseilinbu-test"));
        assert_eq!(value["data"]["status"], serde_json::json!("scaffolding"));
        assert!(value["error"].is_null());
        assert_eq!(value["warnings"], serde_json::json!([]));
    }

    #[test]
    fn failure_envelope_carries_stable_error_code() {
        let envelope = Envelope::failure("demo", tool(), CliError::not_implemented("demo"));
        let value = serde_json::to_value(&envelope).expect("serialize envelope");

        assert_eq!(value["ok"], serde_json::json!(false));
        assert_eq!(value["error"]["code"], serde_json::json!("NOT_IMPLEMENTED"));
        assert!(value["data"].is_null());
    }

    #[test]
    fn error_codes_map_to_documented_exit_codes() {
        assert_eq!(ExitCode::from(ErrorCode::Usage), ExitCode::Usage);
        assert_eq!(ExitCode::from(ErrorCode::Config), ExitCode::NotFound);
        assert_eq!(ExitCode::from(ErrorCode::GameNotFound), ExitCode::NotFound);
        assert_eq!(ExitCode::from(ErrorCode::GameNotRunning), ExitCode::Environment);
        assert_eq!(ExitCode::from(ErrorCode::InjectionFailed), ExitCode::Environment);
        assert_eq!(ExitCode::from(ErrorCode::NotImplemented), ExitCode::Failure);
    }
}
