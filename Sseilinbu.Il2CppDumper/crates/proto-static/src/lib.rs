//! 静态 proto 提取的占位实现。
//!
//! 该模块最终负责从 dump.cs 与元数据中还原 proto 描述，并把结果写入工作区
//! `proto/raw/`。算法与输入格式在迁移上游参考实现后确定。

use std::path::Path;

use sseilinbu_core::error::CliError;

/// 从 `dump_cs` 提取 proto 到 `output_dir`。
pub fn extract_from_dump(_dump_cs: &Path, _output_dir: &Path) -> Result<(), CliError> {
    Err(CliError::not_implemented("proto-static extract_from_dump"))
}
