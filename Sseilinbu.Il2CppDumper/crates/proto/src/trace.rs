use crate::config;
use crate::journal::Journal;
use crate::model::{OneofInfo, ProtoField, ProtoMessage};
use crate::probe;
use sseilinbu_il2cpp_vm::vm::{Il2cppArray, Il2cppClass, Il2cppMethod, Il2cppObject};
use sseilinbu_il2cpp_vm::{diag, diag_progress};

const DIAGNOSTIC_MESSAGES: usize = 15;

/// 探针阶段的开关集合（命令行/环境变量 -> 这里）。
pub struct ProbeOptions<'a> {
    pub limit: Option<usize>,
    pub skip: usize,
    pub trace: bool,
    /// 上次运行崩在的那条消息：本次自动跳过（避免同一处反复崩）。
    pub crashed: Option<&'a str>,
    /// 序列化探针已经试过的消息（续跑时跳过）。
    pub attempted: &'a std::collections::HashSet<String>,
    /// 只探针名单里的消息（None = 全部）。
    pub only: Option<&'a std::collections::HashSet<String>>,
}

impl ProbeOptions<'_> {
    fn skips(&self, index: usize, name: &str) -> bool {
        index < self.skip
            || config::skip_messages().iter().any(|item| item == name)
            || self.crashed == Some(name)
            || self.only.is_some_and(|only| !only.contains(name))
    }
}

pub fn trace_cmd_ids(messages: &mut [ProtoMessage]) -> usize {
    let mut resolved = 0usize;
    for message in messages.iter_mut() {
        message.cmd_id = cmd_id(&message.class);
        if message.cmd_id != 0 {
            resolved += 1;
        }
    }

    resolved
}

/// 消息自己覆写的 MergeFrom（不往基类回退）：先按名字，再按槽位 20。
pub fn merge_from_method(class: &Il2cppClass) -> Option<Il2cppMethod> {
    probe::find_own_method(class, config::merge_from_method(), 1)
        .or_else(|| probe::find_own_method_by_slot(class, config::slot_merge_from()))
}

/// 消息自己覆写的 WriteTo（没有已知方法名，只能按槽位 12）。
pub fn write_to_method(class: &Il2cppClass) -> Option<Il2cppMethod> {
    probe::find_own_method_by_slot(class, config::slot_write_to())
}

/// CmdID getter 是 `() -> UInt16` 且不读 this，直接调原生代码。
fn cmd_id(class: &Il2cppClass) -> u16 {
    let Some(getter) = probe::find_own_method(class, config::cmd_id_method(), 0)
        .or_else(|| probe::find_own_method_by_slot(class, config::slot_cmd_id()))
    else {
        return 0;
    };
    let address = getter.address();
    if address == 0 {
        return 0;
    }

    let call: unsafe extern "system" fn() -> u16 = unsafe { std::mem::transmute(address) };
    unsafe { call() }
}

/// 槽位角色自检：名字查到的方法，其 slot 应当等于 config 里记的槽位；
/// 对不上就说明这份构建的 vtable 槽位表变了，WriteTo 的槽位（唯一只能靠槽位识别的）也就不可信。
pub fn slot_check(messages: &[ProtoMessage]) {
    let mut merge_seen = 0usize;
    let mut merge_ok = 0usize;
    let mut cmd_seen = 0usize;
    let mut cmd_ok = 0usize;
    let mut write_seen = 0usize;

    for message in messages.iter().take(500) {
        if let Some(method) = probe::find_own_method(&message.class, config::merge_from_method(), 1) {
            merge_seen += 1;
            merge_ok += usize::from(method.slot() == Some(config::slot_merge_from()));
        }
        if let Some(method) = probe::find_own_method(&message.class, config::cmd_id_method(), 0) {
            cmd_seen += 1;
            cmd_ok += usize::from(method.slot() == Some(config::slot_cmd_id()));
        }
        write_seen += usize::from(write_to_method(&message.class).is_some());
    }

    diag!(
        "[proto] slot check (first 500): merge-name→slot{} {merge_ok}/{merge_seen}, cmd-name→slot{} {cmd_ok}/{cmd_seen}, write-slot{} {write_seen}/500",
        config::slot_merge_from(),
        config::slot_cmd_id(),
        config::slot_write_to()
    );
}

pub fn serialize_helper() -> Option<Il2cppMethod> {
    let Some(class) = probe::find_class_by_name(config::serializer_class()) else {
        diag!("[proto] class {} not found", config::serializer_class());
        return None;
    };
    let method = probe::find_method(&class, config::serialize_method(), 1);
    match &method {
        Some(method) => diag!(
            "[proto] serializer {}.{} at rva 0x{:X}",
            config::serializer_class(),
            config::serialize_method(),
            method.address().saturating_sub(sseilinbu_il2cpp_vm::ffi::base())
        ),
        None => diag!(
            "[proto] method {}.{} not found",
            config::serializer_class(),
            config::serialize_method()
        ),
    }

    method
}

/// 第一遍：逐字段置探针值，交给游戏自己的序列化器，读回来的第一个 varint 就是字段号。
/// 每条消息都会打一行进度（崩了最后一行就是崩溃的消息），trace=true 时逐字段再打一行。
pub fn serialize_pass(
    helper: &Il2cppMethod,
    messages: &mut [ProtoMessage],
    options: &ProbeOptions,
    mut journal: Option<&mut Journal>,
) {
    let limit = options.limit;
    let trace = options.trace;
    let none = Il2cppObject::from(0usize);
    let mut traced = 0usize;
    let mut failed = 0usize;
    let mut silent = 0usize;
    let total = messages.len();

    for (index, message) in messages.iter_mut().enumerate() {
        if limit.is_some_and(|limit| index >= limit) {
            sseilinbu_il2cpp_vm::diag!("[proto] serialize pass: stopped at message limit {index}/{total}");
            break;
        }
        if options.skips(index, &message.name) {
            continue;
        }
        // 已拿全 tag，或者上一轮已经试过这条（探针结果是确定的，重试没意义）
        if message.unresolved() == 0 || options.attempted.contains(&message.name) {
            continue;
        }
        if let Some(journal) = journal.as_deref_mut() {
            journal.started(&message.name);
        }
        diag_progress!("[proto] serialize {index}/{total} {}", message.name);

        let class = message.class;
        probe::class_init(&class);
        let Some(constructor) = probe::find_method(&class, config::constructor(), 0) else {
            continue;
        };

        for index in 0..message.fields.len() {
            // 委托类型（System.Action / Action`1 / Delegate）不是协议字段，
            // 直接标记掉，既省一次探针也避免它们在产物里留无号噪声。
            // 这一步要放在 ty.is_none() 之前：Action 字段常常没有解析出 Il2CppType。
            if is_delegate_type(&message.fields[index].proto_type) {
                message.fields[index].not_serialized = true;
                continue;
            }
            if message.fields[index].ty.is_none() {
                continue;
            }
            let field_name = message.fields[index].name.clone();
            let field_offset = message.fields[index].offset;
            let field_type = message.fields[index].type_enum;
            // 单次探针期间关 GC：分配 -> 触发 GC -> 扫描我们这条原生线程的栈，就是 2026-10-18 的崩点。
            let _gc = probe::GcGuard::new(config::gc_guard_passes());
            if trace {
                diag!(
                    "[proto]   probe {}::{} type={} offset=0x{:X}",
                    message.name,
                    field_name,
                    field_type,
                    field_offset
                );
            }
            if trace {
                diag!("[proto]     step 1/5: object_new");
            }
            let Some(object) = probe::new_object(&class) else {
                failed += 1;
                continue;
            };
            if trace {
                diag!("[proto]     step 2/5: .ctor");
            }
            let _ = constructor.invoke::<usize>(&object, &[]);
            let address = object.0 as usize;
            if trace {
                diag!("[proto]     step 3/5: clear_fields");
            }
            probe::clear_fields(&message.fields, address, false);
            if trace {
                diag!("[proto]     step 4/5: set_field_probe");
            }
            probe::set_field_probe(&message.fields[index], address.wrapping_add(field_offset as usize));

            if trace {
                diag!("[proto]     step 5/5: serialize invoke");
            }
            let delegate_field = message.fields[index]
                .field_class
                .map(|class| probe::is_delegate(&class))
                .unwrap_or(false);
            let Ok(returned) = helper.invoke::<usize>(&none, &[&object]) else {
                failed += 1;
                continue;
            };
            if trace {
                diag!("[proto]     step 5/5: ok");
            }
            if returned == 0 {
                failed += 1;
                continue;
            }

            let array = Il2cppArray::from(returned);
            let length = array.length();
            let mut assigned = false;
            if length > 0 {
                if let Some((tag, wire_type)) = decode_tag(array.as_slice::<u8>()) {
                    let field = &mut message.fields[index];
                    field.tag = tag;
                    field.wire_type = wire_type;
                    field.traced = true;
                    traced += 1;
                    assigned = true;
                }
            } else {
                silent += 1;
            }

            if !assigned {
                // 只有委托可以确定不是协议字段。普通类字段即使样本序列化为空，
                // 也可能只是这次样本没填到位（例如 ByteString 包装类），留给
                // merge 阶段的 tag 扫描去判定，避免把真实协议字段悄悄丢掉。
                let field = &mut message.fields[index];
                if delegate_field {
                    field.not_serialized = true;
                }
            }
        }

        if let Some(journal) = journal.as_deref_mut() {
            journal.finished(message);
        }
    }

    diag!("[proto] serialize pass: {traced} fields tagged ({failed} probe failures, {silent} empty)");
}

struct ProbeResult {
    first: Option<usize>,
    second: Option<usize>,
    variant: Option<Il2cppClass>,
}

impl ProbeResult {
    fn empty() -> Self {
        Self {
            first: None,
            second: None,
            variant: None,
        }
    }
}

struct MergeContext {
    merge_from: Il2cppMethod,
    constructor: Il2cppMethod,
    input_class: Il2cppClass,
    input_constructor: Il2cppMethod,
    byte_array_class: Il2cppClass,
}

impl MergeContext {
    /// 喂一段构造好的线上字节给 MergeFrom，看哪个字段的内存状态变了。
    fn run(&self, message: &ProtoMessage, bytes: &[u8]) -> ProbeResult {
        let _gc = probe::GcGuard::new(config::gc_guard_passes());
        let array = Il2cppArray::new_specific(&self.byte_array_class, bytes.len());
        if array.is_null() {
            return ProbeResult::empty();
        }
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), array.data_ptr_raw() as *mut u8, bytes.len()) };

        let Some(input) = probe::new_object(&self.input_class) else {
            return ProbeResult::empty();
        };
        let argument = probe::Argument::Reference(array.0 as usize);
        if !probe::invoke_ok(&self.input_constructor, &input, &[&argument]) {
            return ProbeResult::empty();
        }

        let Some(object) = probe::new_object(&message.class) else {
            return ProbeResult::empty();
        };
        let _ = self.constructor.invoke::<usize>(&object, &[]);
        let address = object.0 as usize;
        probe::clear_fields(&message.fields, address, false);

        let before = signatures(message, address);
        if !probe::invoke_ok(&self.merge_from, &object, &[&input]) {
            return ProbeResult::empty();
        }

        let mut changed = Vec::with_capacity(3);
        for (index, field) in message.fields.iter().enumerate() {
            if signature(field, address) != before[index] {
                changed.push(index);
                if changed.len() > 2 {
                    return ProbeResult::empty();
                }
            }
        }

        match changed.as_slice() {
            [first] => ProbeResult {
                first: Some(*first),
                second: None,
                variant: None,
            },
            [first, second] => {
                let variant = variant_class(message, address, [*first, *second]);
                ProbeResult {
                    first: Some(*first),
                    second: Some(*second),
                    variant,
                }
            }
            _ => ProbeResult::empty(),
        }
    }
}

fn signatures(message: &ProtoMessage, address: usize) -> Vec<u64> {
    message.fields.iter().map(|field| signature(field, address)).collect()
}

fn signature(field: &ProtoField, message_address: usize) -> u64 {
    let address = message_address.wrapping_add(field.offset as usize);
    if field.collection {
        return match &field.field_class {
            Some(class) => probe::collection_count(probe::read_pointer(address), class)
                .map(|count| count as u64)
                .unwrap_or(0),
            None => 0,
        };
    }
    if field.type_enum == probe::TYPE_CLASS {
        return probe::object_signature(probe::read_pointer(address));
    }
    let width = field.width as usize;
    probe::read_scalar(address, if width == 0 { 8 } else { width })
}

/// oneof：两个字段同时变，一个是 System.Object 存储、一个是 case 枚举。
fn variant_class(message: &ProtoMessage, address: usize, changed: [usize; 2]) -> Option<Il2cppClass> {
    let object_index = changed.into_iter().find(|index| {
        !message.fields[*index]
            .field_class
            .map(|class| probe::is_enum(&class))
            .unwrap_or(false)
    })?;
    let pointer = probe::read_pointer(address.wrapping_add(message.fields[object_index].offset as usize));
    if pointer == 0 {
        return None;
    }

    let class = sseilinbu_il2cpp_vm::read_process_memory::<usize>(pointer)?;
    (class != 0).then_some(Il2cppClass(class as *const u8))
}

pub fn merge_from_pass(messages: &mut [ProtoMessage], options: &ProbeOptions, mut journal: Option<&mut Journal>) {
    let limit = options.limit;
    let trace = options.trace;
    let Some(input_class) = probe::find_class_by_name(config::input_stream_class()) else {
        diag!(
            "[proto] input stream class {} not found; merge_from pass skipped",
            config::input_stream_class()
        );
        return;
    };
    let Some(input_constructor) = probe::find_method(&input_class, config::constructor(), 1) else {
        return;
    };
    let Some(byte_array_class) = input_constructor.arg_type(0).to_class_checked() else {
        return;
    };

    let mut tagged = 0usize;
    let mut pending = 0usize;
    let total = messages.len();
    for (index, message) in messages.iter_mut().enumerate() {
        if limit.is_some_and(|limit| index >= limit) {
            sseilinbu_il2cpp_vm::diag!("[proto] merge_from pass: stopped at message limit {index}/{total}");
            break;
        }
        if options.skips(index, &message.name) || message.unresolved() == 0 {
            continue;
        }
        if let Some(journal) = journal.as_deref_mut() {
            journal.started(&message.name);
        }
        diag_progress!("[proto] merge {index}/{total} {}", message.name);
        tagged += merge_from_message(message, &input_class, &input_constructor, &byte_array_class, trace);
        pending += message.unresolved();
        if let Some(journal) = journal.as_deref_mut() {
            journal.finished(message);
        }
    }

    diag!("[proto] merge_from pass: {tagged} fields tagged, {pending} still unresolved");
}

fn merge_from_message(
    message: &mut ProtoMessage,
    input_class: &Il2cppClass,
    input_constructor: &Il2cppMethod,
    byte_array_class: &Il2cppClass,
    trace: bool,
) -> usize {
    let class = message.class;
    probe::class_init(&class);
    let Some(merge_from) = merge_from_method(&class) else {
        return 0;
    };
    let Some(constructor) = probe::find_method(&class, config::constructor(), 0) else {
        return 0;
    };
    let context = MergeContext {
        merge_from,
        constructor,
        input_class: *input_class,
        input_constructor: *input_constructor,
        byte_array_class: *byte_array_class,
    };

    let unresolved_before = message.unresolved();
    let mut touched = vec![false; message.fields.len()];

    let mut tag = 1u32;
    while tag <= config::tag_sweep_end() && message.unresolved() > 0 {
        for (wire_type, bytes) in candidates(tag, true) {
            if trace {
                diag!("[proto]   probe {} tag={tag} wire={wire_type}", message.name);
            }
            let result = context.run(message, &bytes);
            if assign(message, &mut touched, tag, wire_type, &result) {
                break;
            }
        }
        tag += 1;
    }

    let mut tag = config::tag_sweep_end() + 1;
    while tag <= config::wide_tag_sweep_end() && message.unresolved() > 0 {
        for (wire_type, bytes) in candidates(tag, false) {
            if trace {
                diag!("[proto]   probe {} tag={tag} wire={wire_type}", message.name);
            }
            let result = context.run(message, &bytes);
            if assign(message, &mut touched, tag, wire_type, &result) {
                break;
            }
        }
        tag += 1;
    }

    recover_oneof_variants(message, &context);
    mark_non_protocol_classes(message);
    report_unresolved(message, &touched);

    unresolved_before.saturating_sub(message.unresolved())
}

fn assign(message: &mut ProtoMessage, touched: &mut [bool], tag: u32, wire_type: u8, result: &ProbeResult) -> bool {
    let Some(first) = result.first else {
        return false;
    };
    touched[first] = true;

    let Some(second) = result.second else {
        if message.fields[first].tag == 0 {
            message.fields[first].tag = tag;
            message.fields[first].wire_type = wire_type;
            message.fields[first].traced = true;
        }
        return true;
    };
    touched[second] = true;

    let (object_index, case_index) = classify_oneof(first, second, &message.fields);
    message.fields[case_index].is_discriminator = true;
    message.fields[object_index].is_oneof_storage = true;

    let Some(case_enum) = message.fields[case_index].field_class else {
        return true;
    };
    let position = message.oneofs.iter().position(|oneof| oneof.case_enum.0 == case_enum.0);
    let discriminator = message.fields[case_index].name.clone();
    let index = match position {
        Some(index) => index,
        None => {
            message.oneofs.push(OneofInfo {
                name: message.fields[object_index].name.clone(),
                case_enum,
                discriminator: discriminator.clone(),
                variants: Default::default(),
            });
            message.oneofs.len() - 1
        }
    };
    if message.oneofs[index].discriminator.is_empty() {
        message.oneofs[index].discriminator = discriminator;
    }
    if let Some(variant) = &result.variant {
        message.oneofs[index].variants.insert(tag, variant.name().into_owned());
    }

    true
}

fn classify_oneof(first: usize, second: usize, fields: &[ProtoField]) -> (usize, usize) {
    let first_is_enum = fields[first]
        .field_class
        .map(|class| probe::is_enum(&class))
        .unwrap_or(false);
    let second_is_enum = fields[second]
        .field_class
        .map(|class| probe::is_enum(&class))
        .unwrap_or(false);

    match (first_is_enum, second_is_enum) {
        (true, false) => (second, first),
        (false, true) => (first, second),
        _ => (first, second),
    }
}

fn recover_oneof_variants(message: &mut ProtoMessage, context: &MergeContext) {
    // 空 payload 在部分消息上不会创建 case 对象（字段仍为 null，拿不到类型）。
    // 换几种最普通的线上形状再试：空消息、含一个 varint 字段的消息、含一个
    // length-delimited 字段的消息、单字节字符串、varint=1 的消息。
    const PAYLOADS: [&[u8]; 5] = [&[], &[0x08, 0x00], &[0x0a, 0x00], b"a", &[0x08, 0x01]];

    for index in 0..message.oneofs.len() {
        let case_enum = message.oneofs[index].case_enum;
        let missing: Vec<u32> = probe::enum_variants(&case_enum)
            .into_iter()
            .map(|(_, value)| value as u32)
            .filter(|tag| *tag != 0 && !message.oneofs[index].variants.contains_key(tag))
            .collect();
        for tag in missing {
            for payload in PAYLOADS {
                let mut bytes = Vec::new();
                encode_varint(&mut bytes, ((tag as u64) << 3) | 2);
                encode_varint(&mut bytes, payload.len() as u64);
                bytes.extend_from_slice(payload);
                let result = context.run(message, &bytes);
                if let Some(variant) = result.variant {
                    message.oneofs[index].variants.insert(tag, variant.name().into_owned());
                    break;
                }
            }
        }
    }
}

/// 整段 tag 扫描（到 `wide_tag_sweep_end`）都没喂进去、类本身又没有
/// MergeFrom / 命令号 getter 的引用字段，判为非协议字段（本地缓存、包装对象）。
fn mark_non_protocol_classes(message: &mut ProtoMessage) {
    for field in &mut message.fields {
        if field.tag != 0
            || field.not_serialized
            || field.is_discriminator
            || field.is_oneof_storage
            || field.type_enum != probe::TYPE_CLASS
        {
            continue;
        }
        let Some(class) = field.field_class.as_ref() else {
            continue;
        };
        if !probe::has_serializer(class) {
            field.not_serialized = true;
        }
    }
}
fn report_unresolved(message: &ProtoMessage, touched: &[bool]) {
    let unresolved = message.unresolved();
    if unresolved == 0 {
        return;
    }

    static REPORTED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let reported = REPORTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if reported >= DIAGNOSTIC_MESSAGES {
        return;
    }

    diag!("[proto] {} leaves {unresolved} unresolved field(s)", message.name);
    for (index, field) in message.fields.iter().enumerate() {
        if field.tag != 0 || field.is_discriminator || field.is_oneof_storage {
            continue;
        }
        diag!(
            "[proto]   {} (0x{:X}) type={} touched={}",
            field.name,
            field.offset,
            field.type_enum,
            touched[index]
        );
    }
}

fn is_delegate_type(name: &str) -> bool {
    matches!(name, "System.Action" | "System.Delegate" | "System.MulticastDelegate")
        || name.starts_with("System.Action`")
        || name.starts_with("System.Delegate`")
}
fn candidates(tag: u32, full: bool) -> Vec<(u8, Vec<u8>)> {
    let key = (tag as u64) << 3;
    let mut candidates = Vec::with_capacity(5);

    let mut bytes = Vec::new();
    encode_varint(&mut bytes, key);
    encode_varint(&mut bytes, 1);
    candidates.push((0, bytes));

    let mut bytes = Vec::new();
    encode_varint(&mut bytes, key | 2);
    encode_varint(&mut bytes, 1);
    bytes.push(b'a');
    candidates.push((2, bytes));

    let mut bytes = Vec::new();
    encode_varint(&mut bytes, key | 2);
    encode_varint(&mut bytes, 0);
    candidates.push((2, bytes));

    if !full {
        return candidates;
    }

    let mut bytes = Vec::new();
    encode_varint(&mut bytes, key | 5);
    bytes.extend_from_slice(&1.0f32.to_bits().to_le_bytes());
    candidates.push((5, bytes));

    let mut bytes = Vec::new();
    encode_varint(&mut bytes, key | 1);
    bytes.extend_from_slice(&1.0f64.to_bits().to_le_bytes());
    candidates.push((1, bytes));

    candidates
}

pub fn encode_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

pub fn decode_tag(data: &[u8]) -> Option<(u32, u8)> {
    let mut key = 0u64;
    let mut shift = 0u32;
    for byte in data {
        key |= ((byte & 0x7F) as u64) << shift;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }

    let tag = (key >> 3) as u32;
    let wire_type = (key & 7) as u8;
    (tag > 0).then_some((tag, wire_type))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(name: &str, offset: u32, type_enum: u8) -> ProtoField {
        ProtoField {
            name: name.to_string(),
            offset,
            proto_type: "object".to_string(),
            type_enum,
            ty: None,
            field_class: None,
            width: 8,
            collection: false,
            tag: 0,
            wire_type: 0,
            traced: false,
            is_discriminator: false,
            is_oneof_storage: false,
            not_serialized: false,
        }
    }

    #[test]
    fn round_trips_varints() {
        for value in [0u64, 1, 127, 128, 300, 1 << 35, u64::MAX] {
            let mut bytes = Vec::new();
            encode_varint(&mut bytes, value);
            let mut decoded = 0u64;
            let mut shift = 0;
            for byte in &bytes {
                decoded |= ((byte & 0x7F) as u64) << shift;
                shift += 7;
            }
            assert_eq!(decoded, value);
        }
    }

    #[test]
    fn decodes_first_tag_of_serialized_output() {
        let mut bytes = Vec::new();
        encode_varint(&mut bytes, (21u64 << 3) | 2);
        encode_varint(&mut bytes, 3);
        bytes.extend_from_slice(b"abc");
        assert_eq!(decode_tag(&bytes), Some((21, 2)));
    }

    #[test]
    fn classifies_oneof_pairs_without_enum_metadata() {
        let fields = [
            field("case", 8, probe::TYPE_VALUETYPE),
            field("storage", 16, probe::TYPE_CLASS),
        ];
        assert_eq!(classify_oneof(0, 1, &fields), (0, 1));
        assert_eq!(classify_oneof(1, 0, &fields), (1, 0));
    }
}
