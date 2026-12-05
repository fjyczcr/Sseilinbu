//! 运行时开关：崩溃二分用，全部走环境变量，默认不改变正常行为。

/// 只跑到第 N 个 stage 就停（默认 6 = 全跑）。
pub fn stage_limit() -> u32 {
    number("SSEILINBU_PROTO_STAGE")
        .map(|value| (value as u32).clamp(1, 6))
        .unwrap_or(6)
}

/// stage 4/5 只处理前 N 条消息（默认为 None = 全部），用于把崩溃范围从 9861 条收窄到个位数。
pub fn message_limit() -> Option<usize> {
    number("SSEILINBU_PROTO_LIMIT").filter(|value| *value > 0)
}

/// 逐字段打印探针前的一行日志（默认关；开了才知道死在哪个字段）。
pub fn trace() -> bool {
    flag("SSEILINBU_PROTO_TRACE")
}

/// 诊断用：进 stage 4 之前关掉 IL2CPP GC（验证"崩溃是不是 GC 引起的"）。
pub fn no_gc() -> bool {
    flag("SSEILINBU_PROTO_NOGC")
}

/// 跳过序列化探针，只用 MergeFrom 探针恢复字段号。
pub fn skip_serialize() -> bool {
    flag("SSEILINBU_PROTO_NOSER")
}

/// stage 4/5 跳过前 N 条消息（崩溃二分 / 断点续跑）。
pub fn skip_messages() -> usize {
    number("SSEILINBU_PROTO_SKIP").unwrap_or(0)
}

/// 完全不跑探针（不执行任何游戏代码），只产出 schema 骨架。
pub fn no_probe() -> bool {
    flag("SSEILINBU_PROTO_NOPROBE")
}

/// 清空探针进度日志（重新开始累积）。
pub fn reset_journal() -> bool {
    flag("SSEILINBU_PROTO_RESET")
}

/// 保留已拿到的 tag，但忽略"已试过"记录：让序列化探针对仍有缺口的消息重跑一遍。
pub fn retry() -> bool {
    flag("SSEILINBU_PROTO_RETRY")
}

/// 只探针名单里的消息（静态阶段的未解析消息清单，一行一个 message 名）。
pub fn only_messages() -> Option<std::path::PathBuf> {
    std::env::var_os("SSEILINBU_PROTO_ONLY").map(std::path::PathBuf::from)
}

fn flag(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|value| value != "0")
}

fn number(name: &str) -> Option<usize> {
    std::env::var(name)
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
}
