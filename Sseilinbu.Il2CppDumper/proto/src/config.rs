//! proto dump 的运行期常数，全部来自 `sseilinbu-config`。
//!
//! 版本配置由启动器通过 `--config` 显式传入，并写入 `SSEILINBU_CONFIG`。
//! 字段含义与取证见仓库根目录 `configs/<版本>.json` 的 `proto` 段。
//!
//! 注意：这些值决定探针是否会把游戏进程打崩（尤其 GC / nested / collection 开关），
//! 换版本时优先用配置覆盖，不要改这里。

use sseilinbu_il2cpp_config::proto;

/// protobuf 消息基类（混淆名）。
pub fn message_base_class() -> &'static str {
    proto().message_base_class.as_str()
}
/// 静态序列化辅助类：serialize(message) -> byte[]。
pub fn serializer_class() -> &'static str {
    proto().serializer_class.as_str()
}
pub fn serialize_method() -> &'static str {
    proto().serialize_method.as_str()
}
/// () -> UInt16 的 CmdID getter（不读 this，可直接调原生代码）。
pub fn cmd_id_method() -> &'static str {
    proto().cmd_id_method.as_str()
}
pub fn merge_from_method() -> &'static str {
    proto().merge_from_method.as_str()
}
pub fn input_stream_class() -> &'static str {
    proto().input_stream_class.as_str()
}
pub fn constructor() -> &'static str {
    proto().constructor.as_str()
}
pub fn static_constructor() -> &'static str {
    proto().static_constructor.as_str()
}

/// 消息基类虚方法的 vtable 槽位（CN 7.2 实测角色表：write_to=17 / merge_from=19 / cmd_id=22）。
pub fn slot_cmd_id() -> u16 {
    proto().slot_cmd_id
}
pub fn slot_write_to() -> u16 {
    proto().slot_write_to
}
pub fn slot_merge_from() -> u16 {
    proto().slot_merge_from
}

/// 能力开关（防崩基本盘）：注入即崩时第一个要关的。
pub fn runtime_class_init_available() -> bool {
    sseilinbu_il2cpp_config::switches().runtime_class_init
}

/// 序列化探针是否为"嵌套消息字段"造实例（最不可控的一步）。
pub fn probe_nested_messages() -> bool {
    sseilinbu_il2cpp_config::switches().probe_nested_messages
}

/// 每次探针期间关掉 GC（成对调用，结束后恢复）。
pub fn gc_guard_passes() -> bool {
    sseilinbu_il2cpp_config::switches().gc_guard_passes
}

/// GC 禁用计数器（RVA）。
pub fn gc_counter() -> usize {
    proto().gc_counter
}

/// 序列化探针是否为"集合字段"造带元素的实例。
pub fn probe_collections() -> bool {
    sseilinbu_il2cpp_config::switches().probe_collections
}

/// 探针阶段跳过的消息类（实测会让游戏进程 AV 的类）。
pub fn skip_messages() -> &'static [String] {
    &proto().skip_messages
}

/// 实例字段偏移上限；静态字段（parser/descriptor）落在静态数据区，偏移远大于此。
pub fn static_field_min_offset() -> u32 {
    proto().static_field_min_offset
}

/// MergeFrom 探测的 tag 扫描区间：常用区间 + 兜底宽区间。
pub fn tag_sweep_end() -> u32 {
    proto().tag_sweep_end
}
pub fn wide_tag_sweep_end() -> u32 {
    proto().wide_tag_sweep_end
}

/// 父类链遍历上限（防垃圾指针成环）。
pub fn max_parent_depth() -> usize {
    proto().max_parent_depth
}
