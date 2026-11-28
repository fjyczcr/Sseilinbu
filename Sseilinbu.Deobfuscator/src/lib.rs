//! proto 反混淆模块的占位实现。
//!
//! 总体思路是比对各版本 dump 结果推断混淆名到真实名的映射，最终产出
//! `nameTranslation.txt`。具体算法尚在研究，见 `docs/10-modules/deobfuscator.md`。

use std::path::Path;

use sseilinbu_core::error::CliError;

/// 基于工作区内的输入生成 `deobf/nameTranslation.txt`。
pub fn build_mapping(_workspace: &Path) -> Result<(), CliError> {
    Err(CliError::not_implemented("deobfuscator build_mapping"))
}
