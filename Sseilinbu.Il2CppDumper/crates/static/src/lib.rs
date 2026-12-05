//! 静态分析：从 exe + 元数据文件离线还原 IL2CPP schema。
//!
//! 这是把原 Python 原型工具的能力逐步移植到 Rust 的产物；当前包含
//! PE 读取、解码链、keys、元数据表解码与 capstone 反汇编封装。

pub mod binary;
pub mod chain;
pub mod derive;
pub mod disasm;
pub mod exprs;
pub mod game;
pub mod json;
pub mod keys;
pub mod metadata;
pub mod opstr;
pub mod pe;
pub mod runtime_proto;
pub mod schema;
pub mod serializers;
pub mod x86sym;
