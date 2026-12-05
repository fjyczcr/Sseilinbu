//! Sseilinbu 共享基础库。
//!
//! 这里只放跨模块共享的契约类型：CLI 响应信封、错误码、工作区布局与产物清单。
//! 任何具体 dump 逻辑都应放在对应模块的 crate 中。

pub mod cli;
pub mod error;
pub mod hash;
pub mod manifest;
pub mod paths;
pub mod version;

pub use error::{CliError, ErrorCode};
