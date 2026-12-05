use crate::config;
use crate::model::{ProtoField, ProtoMessage};
use crate::probe;
use sseilinbu_il2cpp_vm::vm::{Il2cppClass, Il2cppDomain, Il2cppType};
use sseilinbu_il2cpp_vm::{diag, diag_progress};

const TYPE_ATTRIBUTE_ABSTRACT: u32 = 0x80;

/// 与 dump.cs 同一条枚举路径：domain -> assembly -> image -> class。
/// 不走 "typeDef 索引 0..N 直到取不到类" 的裸扫：那条路径会给 class_from_type_definition_index
/// 喂越界索引（它本体是 jmp .upx0 的运行时蹦床，越界会直接 AV），CN 7.1 实测两轮都在这里崩。
pub fn collect_messages() -> Vec<ProtoMessage> {
    let domain = Il2cppDomain::get();
    let mut messages = Vec::new();
    let mut scanned = 0usize;
    let mut unreadable = 0usize;

    for assembly in domain.assemblies() {
        let image = assembly.image();
        let name = image.name().escape_debug().to_string();
        let count = image.get_class_count();
        diag!("[proto] {name}: {count} classes");

        for index in 0..count {
            let class = image.get_class(index);
            if index % 1000 == 0 || index + 1 == count {
                diag_progress!("[proto] {name}: class {index}/{count} token=0x{:X}", class.token());
            }

            scanned += 1;
            if !probe::is_readable(&class) {
                unreadable += 1;
                continue;
            }
            if is_message_class(&class) {
                messages.push(read_message(class));
            }
        }
        diag!("[proto] {name}: done");
    }

    diag!(
        "[proto] scanned {scanned} classes ({unreadable} unreadable), {} messages",
        messages.len()
    );
    messages
}

fn is_message_class(class: &Il2cppClass) -> bool {
    if class.name() == config::message_base_class() {
        return false;
    }
    if class.flags() & TYPE_ATTRIBUTE_ABSTRACT != 0 {
        return false;
    }

    let mut parent = class.parent_class();
    for _ in 0..config::max_parent_depth() {
        let Some(current) = parent else {
            return false;
        };
        if !probe::is_readable(&current) {
            return false;
        }
        if current.name() == config::message_base_class() {
            return true;
        }
        parent = current.parent_class();
    }

    false
}

fn read_message(class: Il2cppClass) -> ProtoMessage {
    let name = class.name().into_owned();
    let mut fields = Vec::new();

    for field in class.fields() {
        let offset = field.offset();
        if offset >= config::static_field_min_offset() {
            continue;
        }
        let ty = field.il2cpp_type();
        // 只有类/枚举/泛型实参这几类需要解析 class；原始类型不解析，少一次 class_from_il2cpp_type。
        let field_class = matches!(
            ty.type_enum(),
            probe::TYPE_VALUETYPE | probe::TYPE_CLASS | probe::TYPE_GENERICINST
        )
        .then(|| ty.to_class_checked())
        .flatten();
        // 一次算好写宽度/是否集合，探针阶段就不用反复查 IL2CPP 类型 API（那是 merge 探针的主要耗时）。
        let width = probe::write_width_for(&ty, field_class.as_ref());
        fields.push(ProtoField {
            name: field.name().into_owned(),
            offset,
            width,
            collection: ty.type_enum() == probe::TYPE_GENERICINST
                || (ty.type_enum() == probe::TYPE_CLASS
                    && field_class
                        .map(|class| probe::is_collection_class(&class))
                        .unwrap_or(false)),
            proto_type: proto_type(&ty, field_class.as_ref()),
            type_enum: ty.type_enum(),
            ty: Some(ty),
            field_class,
            tag: 0,
            wire_type: 0,
            traced: false,
            is_discriminator: false,
            is_oneof_storage: false,
            not_serialized: false,
        });
    }

    ProtoMessage {
        class,
        name,
        cmd_id: 0,
        fields,
        oneofs: Vec::new(),
        oneofs_restored: Vec::new(),
    }
}

pub fn proto_type(ty: &Il2cppType, class: Option<&Il2cppClass>) -> String {
    match ty.type_enum() {
        probe::TYPE_BOOLEAN => "bool".to_string(),
        probe::TYPE_I4 => "int32".to_string(),
        probe::TYPE_I8 => "int64".to_string(),
        probe::TYPE_U4 => "uint32".to_string(),
        probe::TYPE_U8 => "uint64".to_string(),
        probe::TYPE_R4 => "float".to_string(),
        probe::TYPE_R8 => "double".to_string(),
        probe::TYPE_STRING => "string".to_string(),
        probe::TYPE_SZARRAY => "bytes".to_string(),
        probe::TYPE_VALUETYPE | probe::TYPE_CLASS => class_name(class),
        probe::TYPE_GENERICINST => generic_type(class),
        _ => full_class_name(class),
    }
}

fn generic_type(class: Option<&Il2cppClass>) -> String {
    let Some(class) = class else {
        return "repeated object".to_string();
    };
    let Some(elements) = probe::collection_element_types(class) else {
        return "repeated object".to_string();
    };

    match elements.as_slice() {
        [element] => format!("repeated {}", element_type(element)),
        [key, value] => {
            let key = element_type(key);
            let key = if is_map_key(&key) { key } else { "int32".to_string() };
            format!("map<{key}, {}>", element_type(value))
        }
        _ => "repeated object".to_string(),
    }
}

fn element_type(ty: &Il2cppType) -> String {
    let class = ty.to_class_checked();
    proto_type(ty, class.as_ref())
}

fn class_name(class: Option<&Il2cppClass>) -> String {
    class
        .map(|class| class.name().into_owned())
        .unwrap_or_else(|| "object".to_string())
}

fn full_class_name(class: Option<&Il2cppClass>) -> String {
    match class {
        Some(class) => {
            let namespace = class.namespace().into_owned();
            let name = class.name().into_owned();
            if namespace.is_empty() {
                name
            } else {
                format!("{namespace}.{name}")
            }
        }
        None => "object".to_string(),
    }
}

/// CLR 类型名（namespace.name），用于未解析字段的审计注释 `// !! no tag for X (System.UInt32)`。
pub fn clr_name(ty: &Il2cppType) -> String {
    let class = ty.to_class_checked();
    let name = full_class_name(class.as_ref());
    if name == "object" {
        proto_type(ty, class.as_ref())
    } else {
        name
    }
}

fn is_map_key(name: &str) -> bool {
    matches!(
        name,
        "int32"
            | "int64"
            | "uint32"
            | "uint64"
            | "sint32"
            | "sint64"
            | "fixed32"
            | "fixed64"
            | "sfixed32"
            | "sfixed64"
            | "bool"
            | "string"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_only_proto_map_key_shapes() {
        assert!(is_map_key("int32"));
        assert!(is_map_key("string"));
        assert!(!is_map_key("float"));
        assert!(!is_map_key("ABC"));
    }
}
