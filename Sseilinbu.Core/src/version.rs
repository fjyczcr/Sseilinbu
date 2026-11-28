use serde::{Deserialize, Serialize};

/// 工具身份，写入每个 CLI 响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolInfo {
    pub name: String,
    pub version: String,
}

impl ToolInfo {
    pub fn new(name: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            version: version.into(),
        }
    }

    /// 使用本 crate 的版本号（与 workspace 版本一致）。
    pub fn current(name: impl Into<String>) -> Self {
        Self::new(name, env!("CARGO_PKG_VERSION"))
    }
}
