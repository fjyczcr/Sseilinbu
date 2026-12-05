use sseilinbu_il2cpp_vm::vm::{Il2cppClass, Il2cppType};
use std::collections::BTreeMap;

pub struct ProtoField {
    pub name: String,
    pub offset: u32,
    pub proto_type: String,
    pub type_enum: u8,
    pub ty: Option<Il2cppType>,
    pub field_class: Option<Il2cppClass>,
    /// 写宽度（1/2/4/8）；0 = 未知结构体，探针不碰它。
    pub width: u8,
    /// 集合字段（List/Dictionary）：变化信号是元素个数而不是指针。
    pub collection: bool,
    pub tag: u32,
    pub wire_type: u8,
    pub traced: bool,
    pub is_discriminator: bool,
    pub is_oneof_storage: bool,
    /// 运行时给过非空样本值、但序列化器没有写出这个字段：它不是协议字段，
    /// 例如事件委托 `System.Action` 或仅供本地逻辑使用的缓存字段。
    pub not_serialized: bool,
}

pub struct OneofInfo {
    pub name: String,
    pub case_enum: Il2cppClass,
    pub discriminator: String,
    pub variants: BTreeMap<u32, String>,
}

/// oneof 的“可持久化快照”：只含渲染需要的文本，不持有运行期类指针。
///
/// `--proto-only` 会跳过部分消息的 merge 探针，此时 `OneofInfo.case_enum`
/// 无法重建（它指向本次进程里的 Il2CppClass）；journal 用这份快照把 oneof
/// 原样带过下一轮，避免整块退化成 `// !! no tag`。
#[derive(Clone, Default)]
pub struct OneofSnapshot {
    pub name: String,
    pub discriminator: String,
    /// case 枚举的类名，只用于 `// case enum:` 注释。
    pub case_enum_name: String,
    /// (tag, case 名, case 类型短名)，顺序即枚举声明顺序。
    pub cases: Vec<(u32, String, String)>,
}

pub struct ProtoMessage {
    pub class: Il2cppClass,
    pub name: String,
    pub cmd_id: u16,
    pub fields: Vec<ProtoField>,
    pub oneofs: Vec<OneofInfo>,
    /// journal 恢复出来的 oneof（进程内重建不了 case_enum 时使用）。
    pub oneofs_restored: Vec<OneofSnapshot>,
}

impl ProtoMessage {
    /// 还没拿到字段号、又不是 oneof 内部字段、也不是“确认不参与序列化”的字段的个数。
    pub fn unresolved(&self) -> usize {
        self.fields
            .iter()
            .filter(|field| {
                field.tag == 0 && !field.is_discriminator && !field.is_oneof_storage && !field.not_serialized
            })
            .count()
    }
}
