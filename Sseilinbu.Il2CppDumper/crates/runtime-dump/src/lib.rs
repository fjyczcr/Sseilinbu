//! 注入到目标进程内的运行时 dump 模块。
//!
//! 当前只提供可编译骨架与一个探针导出符号。真正的调用约定、与启动器的 IPC
//! 以及 dump 实现在后续轮次设计，见 `docs/10-modules/il2cppdumper.md`。

// MSVC 链接 cdylib 时会向 stdout 打印「正在创建库 ...」，Rust 1.9x 将其作为
// `linker_messages` 警告；这里显式允许，避免 `-D warnings` 误报。
#![allow(linker_messages)]
#![allow(unsafe_code)]

/// 探针版本号。启动器加载 DLL 后可用它确认模块已就位。
#[unsafe(no_mangle)]
pub extern "system" fn sseilinbu_runtime_probe() -> u32 {
    1
}
