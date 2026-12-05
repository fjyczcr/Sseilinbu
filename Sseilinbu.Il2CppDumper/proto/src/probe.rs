use crate::config;
use sseilinbu_il2cpp_vm::vm::{
    Il2cppArray, Il2cppClass, Il2cppMethod, Il2cppObject, Il2cppString, Il2cppType, Il2cppValue,
};
use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};

pub const TYPE_BOOLEAN: u8 = 2;
pub const TYPE_I4: u8 = 8;
pub const TYPE_U4: u8 = 9;
pub const TYPE_I8: u8 = 10;
pub const TYPE_U8: u8 = 11;
pub const TYPE_R4: u8 = 12;
pub const TYPE_R8: u8 = 13;
pub const TYPE_STRING: u8 = 14;
pub const TYPE_VALUETYPE: u8 = 17;
pub const TYPE_CLASS: u8 = 18;
pub const TYPE_GENERICINST: u8 = 21;
pub const TYPE_SZARRAY: u8 = 29;

/// 同样按 image 枚举来找类（不去喂越界的 typeDef 索引）。
pub fn find_class_by_name(name: &str) -> Option<Il2cppClass> {
    let domain = sseilinbu_il2cpp_vm::vm::Il2cppDomain::get();
    for assembly in domain.assemblies() {
        let image = assembly.image();
        let count = image.get_class_count();
        for index in 0..count {
            let class = image.get_class(index);
            if !is_readable(&class) {
                continue;
            }
            if class.name() == name {
                return Some(class);
            }
        }
    }

    None
}

/// 类指针是否落在可读内存里（游戏会给出一部分被抹掉的垃圾条目）。
pub fn is_readable(class: &Il2cppClass) -> bool {
    let definition = (class.0 as usize).wrapping_add(sseilinbu_il2cpp_vm::ffi::class_type_definition());
    sseilinbu_il2cpp_vm::read_process_memory::<usize>(definition).is_some()
}

/// **只看本类声明/覆写的方法**（不往父类找）。
/// 消息基类把 MergeFrom/WriteTo 都声明成了虚方法，沿父类链回退会让每个消息"两个都有"，
/// 而真实语义是：有 CmdId 的协议消息是单向的（Req 只写 / Rsp·Notify 只读），没有 CmdId 的内嵌消息才读写都有。
pub fn find_own_method_by_slot(class: &Il2cppClass, slot: u16) -> Option<Il2cppMethod> {
    if (class.0 as usize) == 0 {
        return None;
    }

    class.methods().find(|method| method.slot() == Some(slot))
}

pub fn find_own_method(class: &Il2cppClass, name: &str, argc: usize) -> Option<Il2cppMethod> {
    if (class.0 as usize) == 0 {
        return None;
    }

    class
        .methods()
        .find(|method| method.name() == name && method.arg_count() == argc)
}

pub fn find_method(class: &Il2cppClass, name: &str, argc: usize) -> Option<Il2cppMethod> {
    if (class.0 as usize) == 0 {
        return None;
    }

    if let Some(method) = class.get_method(name, argc as i32) {
        return Some(method);
    }

    class
        .methods()
        .find(|method| method.name() == name && method.arg_count() == argc)
}

/// 逐个验证"会执行游戏代码"的入口。每步先打日志再执行 —— 崩了最后一行就是凶手。
pub fn selftest() {
    use sseilinbu_il2cpp_vm::diag;

    let Some(corlib) = corlib_object_class() else {
        diag!("[proto] selftest: corlib System.Object not found, skipped");
        return;
    };
    diag!(
        "[proto] selftest 1/7: class {:?} at 0x{:X}",
        corlib.name(),
        corlib.0 as usize
    );

    diag!("[proto] selftest 2/7: runtime class init");
    if config::runtime_class_init_available() {
        corlib.init_runtime();
    }
    diag!("[proto] selftest 2/7: ok");

    diag!("[proto] selftest 3/7: object_new");
    let object = new_object(&corlib);
    match &object {
        Some(object) => diag!("[proto] selftest 3/7: ok 0x{:X}", object.0 as usize),
        None => diag!("[proto] selftest 3/7: null"),
    }

    diag!("[proto] selftest 4/7: string_new");
    let text = Il2cppString::new("S");
    diag!("[proto] selftest 4/7: ok 0x{:X}", text.0 as usize);

    diag!("[proto] selftest 5/7: runtime_invoke Object.ToString()");
    if let (Some(object), Some(method)) = (&object, find_method(&corlib, "ToString", 0)) {
        match method.invoke::<usize>(object, &[]) {
            Ok(value) => diag!("[proto] selftest 5/7: ok 0x{value:X}"),
            Err(_) => diag!("[proto] selftest 5/7: managed exception"),
        }
    } else {
        diag!("[proto] selftest 5/7: skipped");
    }

    diag!("[proto] selftest 6/7: array_new(System.Byte, 4)");
    if let Some(byte_class) = find_class_by_name("Byte") {
        let array = Il2cppArray::new(&byte_class, 4);
        diag!("[proto] selftest 6/7: ok 0x{:X}", array.0 as usize);
    } else {
        diag!("[proto] selftest 6/7: skipped");
    }

    diag!("[proto] selftest 7/7: gc counter polarity");
    let counter = sseilinbu_il2cpp_vm::ffi::base() + config::gc_counter();
    let before = sseilinbu_il2cpp_vm::read_process_memory::<i64>(counter).unwrap_or_default();
    unsafe { sseilinbu_il2cpp_vm::ffi::il2cpp_gc_disable() };
    let disabled = sseilinbu_il2cpp_vm::read_process_memory::<i64>(counter).unwrap_or_default();
    unsafe { sseilinbu_il2cpp_vm::ffi::il2cpp_gc_enable() };
    let restored = sseilinbu_il2cpp_vm::read_process_memory::<i64>(counter).unwrap_or_default();
    diag!("[proto] selftest 7/7: counter {before} -> {disabled} -> {restored}");

    diag!("[proto] selftest: done");
}

fn corlib_object_class() -> Option<Il2cppClass> {
    for assembly in sseilinbu_il2cpp_vm::vm::Il2cppDomain::get().assemblies() {
        let image = assembly.image();
        if image.name() != "mscorlib" {
            continue;
        }
        return image.get_class_by_name("System", "Object");
    }

    None
}

static INITIALIZED: OnceLock<Mutex<HashSet<usize>>> = OnceLock::new();

/// Class::Init + .cctor。类没初始化就地实例化会崩（instance_size/vtable 还没算）。
pub fn class_init(class: &Il2cppClass) {
    let initialized = INITIALIZED.get_or_init(|| Mutex::new(HashSet::new()));
    if let Ok(mut guard) = initialized.lock() {
        if !guard.insert(class.0 as usize) {
            return;
        }
    }

    if config::runtime_class_init_available() {
        class.init_runtime();
    }
    if let Some(constructor) = find_method(class, config::static_constructor(), 0) {
        let none = Il2cppObject::from(0usize);
        let _ = constructor.invoke::<usize>(&none, &[]);
    }
}

pub fn new_object(class: &Il2cppClass) -> Option<Il2cppObject> {
    class_init(class);
    let object = Il2cppObject::new(class);
    ((object.0 as usize) != 0).then_some(object)
}

pub fn construct(class: &Il2cppClass, object: &Il2cppObject) -> bool {
    match find_method(class, config::constructor(), 0) {
        Some(constructor) => invoke_ok(&constructor, object, &[]),
        None => true,
    }
}

pub fn invoke_ok(method: &Il2cppMethod, instance: &Il2cppObject, arguments: &[&dyn Il2cppValue]) -> bool {
    method.invoke::<usize>(instance, arguments).is_ok()
}

/// 探针期间关掉 GC：分配会触发 GC，而 GC 扫描我们这条原生线程的栈时崩过
/// （2026-10-18 实测：第 176 条消息的 il2cpp_object_new 内部 AV）。
/// disable/enable 是同一计数器的 lock dec/inc，成对调用净效果为 0。
pub struct GcGuard {
    active: bool,
}

impl GcGuard {
    pub fn new(enabled: bool) -> Self {
        if enabled {
            unsafe { sseilinbu_il2cpp_vm::ffi::il2cpp_gc_disable() };
        }
        Self { active: enabled }
    }
}

impl Drop for GcGuard {
    fn drop(&mut self) {
        if self.active {
            unsafe { sseilinbu_il2cpp_vm::ffi::il2cpp_gc_enable() };
        }
    }
}

/// 字符串探针只分配一次，之后复用（少一大批分配，也就少一大批 GC 候选）。
fn shared_probe_string() -> Option<usize> {
    static SHARED: OnceLock<usize> = OnceLock::new();
    let pointer = *SHARED.get_or_init(|| Il2cppString::new("S").0 as usize);
    (pointer != 0).then_some(pointer)
}

pub struct ValueArgument(u64);

impl Il2cppValue for ValueArgument {
    fn as_raw(&self) -> usize {
        &self.0 as *const u64 as usize
    }
}

pub enum Argument {
    Value(ValueArgument),
    Reference(usize),
}

impl Il2cppValue for Argument {
    fn as_raw(&self) -> usize {
        match self {
            Self::Value(value) => value.as_raw(),
            Self::Reference(pointer) => *pointer,
        }
    }
}

fn sample_argument(ty: &Il2cppType) -> Option<Argument> {
    Some(match ty.type_enum() {
        TYPE_BOOLEAN | TYPE_I4 | TYPE_U4 | TYPE_I8 | TYPE_U8 | TYPE_VALUETYPE => Argument::Value(ValueArgument(1)),
        TYPE_R4 => Argument::Value(ValueArgument(10.0f32.to_bits() as u64)),
        TYPE_R8 => Argument::Value(ValueArgument(10.0f64.to_bits())),
        TYPE_STRING => Argument::Reference(shared_probe_string()?),
        TYPE_CLASS => {
            if !config::probe_nested_messages() {
                return None;
            }
            let object = sample_object(ty)?;
            Argument::Reference(object.0 as usize)
        }
        _ => return None,
    })
}

const TYPE_ATTRIBUTE_ABSTRACT: u32 = 0x80;

fn sample_object(ty: &Il2cppType) -> Option<Il2cppObject> {
    let class = ty.to_class_checked()?;
    // 抽象类 / 没有无参构造的类不实例化：造出来的对象字段全零，序列化器解引用会炸。
    if class.flags() & TYPE_ATTRIBUTE_ABSTRACT != 0 || find_method(&class, config::constructor(), 0).is_none() {
        return None;
    }

    let object = new_object(&class)?;
    construct(&class, &object);
    Some(object)
}

/// 发现阶段判定：这个类是不是"集合"（List/Dictionary，含游戏自定义分段集合）。
/// 判据：同时有 get_Count 与 Add；泛型形参形态另由 type_enum == 21 覆盖。
pub fn is_collection_class(class: &Il2cppClass) -> bool {
    if (class.0 as usize) == 0 {
        return false;
    }

    let mut has_count = false;
    let mut has_add = false;
    for method in class.methods() {
        let name = method.name();
        if name == "get_Count" && method.arg_count() == 0 {
            has_count = true;
        } else if name == "Add" && (method.arg_count() == 1 || method.arg_count() == 2) {
            has_add = true;
        }
        if has_count && has_add {
            return true;
        }
    }

    false
}

pub fn collection_element_types(class: &Il2cppClass) -> Option<Vec<Il2cppType>> {
    let getter = find_method(class, "get_Item", 1)?;
    let key = getter.arg_type(0);
    let value = getter.return_type();

    if find_method(class, "Add", 2).is_some() {
        Some(vec![key, value])
    } else {
        Some(vec![value])
    }
}

fn find_add_method(class: &Il2cppClass, element: &Il2cppType) -> Option<Il2cppMethod> {
    class.methods().find(|method| {
        method.name() == "Add" && method.arg_count() == 1 && method.arg_type(0).type_enum() == element.type_enum()
    })
}

fn find_add_method2(class: &Il2cppClass, key: &Il2cppType, value: &Il2cppType) -> Option<Il2cppMethod> {
    class.methods().find(|method| {
        method.name() == "Add"
            && method.arg_count() == 2
            && method.arg_type(0).type_enum() == key.type_enum()
            && method.arg_type(1).type_enum() == value.type_enum()
    })
}

pub fn make_empty_collection(class: &Il2cppClass) -> Option<Il2cppObject> {
    // 没有无参构造就别造：construct 找不到 ctor 时是"什么都不做"，
    // 这样得到的对象内部全是 null，序列化器一解引用就 AV。
    find_method(class, config::constructor(), 0)?;
    let object = new_object(class)?;
    construct(class, &object);
    Some(object)
}

/// 造一个带单个样本元素的 List<T> / Dictionary<K,V>，让字段序列化后非空（否则 tag 不会出现）。
pub fn make_collection_for(class: &Il2cppClass) -> Option<Il2cppObject> {
    let elements = collection_element_types(class);
    let object = make_empty_collection(class)?;
    add_sample_element(class, &object, elements.as_deref());
    Some(object)
}

fn add_sample_element(class: &Il2cppClass, object: &Il2cppObject, elements: Option<&[Il2cppType]>) {
    match elements {
        Some([element]) => {
            if let (Some(add), Some(argument)) = (find_add_method(class, element), sample_argument(element)) {
                invoke_ok(&add, object, &[&argument]);
            }
        }
        Some([key, value]) => {
            if let (Some(add), Some(key_argument), Some(value_argument)) = (
                find_add_method2(class, key, value),
                sample_argument(key),
                sample_argument(value),
            ) {
                invoke_ok(&add, object, &[&key_argument, &value_argument]);
            }
        }
        _ => {}
    }
}

pub fn make_collection(ty: &Il2cppType) -> Option<Il2cppObject> {
    let class = ty.to_class_checked()?;
    let elements = collection_element_types(&class);
    let object = make_empty_collection(&class)?;

    match elements.as_deref() {
        Some([element]) => {
            if let (Some(add), Some(argument)) = (find_add_method(&class, element), sample_argument(element)) {
                invoke_ok(&add, &object, &[&argument]);
            }
        }
        Some([key, value]) => {
            if let (Some(add), Some(key_argument), Some(value_argument)) = (
                find_add_method2(&class, key, value),
                sample_argument(key),
                sample_argument(value),
            ) {
                invoke_ok(&add, &object, &[&key_argument, &value_argument]);
            }
        }
        _ => {}
    }

    Some(object)
}

pub fn collection_count(pointer: usize, class: &Il2cppClass) -> Option<i32> {
    if pointer == 0 {
        return None;
    }

    let getter = find_method(class, "get_Count", 0)?;
    let object = Il2cppObject::from(pointer);
    let boxed = getter.invoke::<usize>(&object, &[]).ok()?;
    if boxed == 0 {
        return None;
    }

    sseilinbu_il2cpp_vm::read_process_memory::<i32>(boxed + 16)
}

/// 堆对象内容哈希：包装器指针不变、内部值变时也能检测到差异。
pub fn object_signature(pointer: usize) -> u64 {
    if pointer == 0 {
        return 0;
    }

    let mut hash = 0u64;
    for index in 0..6 {
        let Some(word) = sseilinbu_il2cpp_vm::read_process_memory::<u64>(pointer + index * 8) else {
            return 0;
        };
        hash = hash.wrapping_mul(31).wrapping_add(word);
    }

    hash
}

/// 注意：`Il2cppClass::name()` 是**简单名**（"Enum"），不是 "System.Enum"。
/// 早期版本这里写成 "System.Enum" 导致 is_enum 恒为 false（枚举全丢、oneof 判型也受影响）。
pub fn is_enum(class: &Il2cppClass) -> bool {
    class
        .parent_class()
        .map(|parent| parent.name() == "Enum" && parent.namespace() == "System")
        .unwrap_or(false)
}

pub fn enum_variants(class: &Il2cppClass) -> Vec<(String, i64)> {
    let mut variants = Vec::new();
    for field in class.fields() {
        let name = field.name().into_owned();
        if name.is_empty() || name == "value__" {
            continue;
        }
        variants.push((name, field.static_get_value() as i64));
    }

    variants
}

/// 字段实际写宽度：写多了会越过对象尾部，把堆上相邻对象的头写坏（下次分配才炸）。
fn write_width(type_enum: u8) -> Option<usize> {
    Some(match type_enum {
        TYPE_BOOLEAN | 4 | 5 => 1,
        3 | 6 | 7 => 2,
        TYPE_I4 | TYPE_U4 | TYPE_R4 => 4,
        TYPE_I8 | TYPE_U8 | TYPE_R8 => 8,
        TYPE_STRING | TYPE_CLASS | TYPE_GENERICINST | TYPE_SZARRAY | 20 | 22 | 24 | 25 => 8,
        _ => return None,
    })
}

fn write_zero(address: usize, width: usize) {
    match width {
        1 => {
            let _ = sseilinbu_il2cpp_vm::write_process_memory(address as *mut u8, 0u8);
        }
        2 => {
            let _ = sseilinbu_il2cpp_vm::write_process_memory(address as *mut u16, 0u16);
        }
        4 => {
            let _ = sseilinbu_il2cpp_vm::write_process_memory(address as *mut u32, 0u32);
        }
        _ => {
            let _ = sseilinbu_il2cpp_vm::write_process_memory(address as *mut u64, 0u64);
        }
    }
}

/// 给发现阶段用：一次算好某个字段的写宽度（0 = 不碰）。
pub fn write_width_for(ty: &Il2cppType, class: Option<&Il2cppClass>) -> u8 {
    match ty.type_enum() {
        TYPE_VALUETYPE => class.and_then(enum_width).map(|width| width as u8).unwrap_or(0),
        other => write_width(other).map(|width| width as u8).unwrap_or(0),
    }
}

fn enum_width(class: &Il2cppClass) -> Option<usize> {
    class
        .fields()
        .find(|field| field.name() == "value__")
        .map(|field| field.il2cpp_type().type_enum())
        .and_then(write_width)
}

/// 把字段清零，只留被探测的那个字段非默认值。
/// null_references：MergeFrom 路径（null -> 新集合指针是变化信号）；
/// 序列化路径传 false（ctor 已建好空集合，置 null 会让序列化器空指针）。
/// 用发现阶段缓存的 width 直接写，不再查任何 IL2CPP 类型 API（merge 探针的热路径）。
pub fn clear_fields(fields: &[crate::model::ProtoField], address: usize, null_references: bool) {
    for field in fields {
        let width = match field.type_enum {
            // 引用类型：只有 MergeFrom 路径才置 null
            TYPE_STRING | TYPE_CLASS | TYPE_GENERICINST | TYPE_SZARRAY => {
                if !null_references {
                    continue;
                }
                8usize
            }
            _ => field.width as usize,
        };
        if width == 0 {
            continue;
        }
        write_zero(address.wrapping_add(field.offset as usize), width);
    }
}

/// 样本对象建好后，把它内部为 null 的 byte[] 成员补成空数组。
/// ByteString / NativeCByteArray 这类包装类，内部数组为 null 时序列化器通常直接跳过字段。
fn fill_byte_arrays(object: &Il2cppObject, class: &Il2cppClass) {
    let base = object.0 as usize;
    for field in class.fields() {
        if !field.is_instance() {
            continue;
        }
        let ty = field.il2cpp_type();
        if ty.type_enum() != TYPE_SZARRAY {
            continue;
        }
        let Some(array_class) = ty.to_class_checked() else {
            continue;
        };
        let address = base.wrapping_add(field.offset() as usize);
        if read_pointer(address) != 0 {
            continue;
        }
        // 用 1 字节的非空样本：空 byte[] 会被 proto3 当作默认值、序列化后长度为 0，
        // 无法据此判断字段是否真的被序列化（会和“非协议字段”混淆）。
        let mut array = Il2cppArray::new_specific(&array_class, 1);
        if !array.is_null() {
            let bytes = array.as_mut_slice::<u8>();
            if let Some(first) = bytes.first_mut() {
                *first = 1;
            }
            let _ = sseilinbu_il2cpp_vm::write_process_memory(address as *mut u64, array.0 as u64);
        }
    }
}

/// 类自身是否带 proto 序列化入口（MergeFrom 或命令号 getter）。
/// 两者都没有的类，通常是运行时缓存/包装类型，不参与线上读写。
pub fn has_serializer(class: &Il2cppClass) -> bool {
    for method in class.methods() {
        let name = method.name();
        if name == config::merge_from_method() || name == config::cmd_id_method() {
            return true;
        }
    }
    false
}
/// 委托类型（System.Action / System.Delegate）不是协议字段，序列化器永远不会写它们。
pub fn is_delegate(class: &Il2cppClass) -> bool {
    let mut current = *class;
    for _ in 0..8 {
        let name = current.name();
        if name == "System.Delegate" || name == "System.MulticastDelegate" {
            return true;
        }
        match current.parent_class() {
            Some(parent) => current = parent,
            None => break,
        }
    }
    false
}

/// 引用型字段在 set_field_probe 之后是否真的拿到了非空样本。
pub fn set_field_probe(field: &crate::model::ProtoField, address: usize) {
    if field.collection {
        if !config::probe_collections() {
            return;
        }
        if let Some(class) = field.field_class {
            if let Some(object) = make_collection_for(&class) {
                let _ = sseilinbu_il2cpp_vm::write_process_memory(address as *mut u64, object.0 as u64);
            }
        }
        return;
    }

    let Some(ty) = field.ty else {
        return;
    };
    match ty.type_enum() {
        TYPE_BOOLEAN => {
            let _ = sseilinbu_il2cpp_vm::write_process_memory(address as *mut u8, 1u8);
        }
        TYPE_I4 => {
            let _ = sseilinbu_il2cpp_vm::write_process_memory(address as *mut i32, 1000i32);
        }
        TYPE_I8 => {
            let _ = sseilinbu_il2cpp_vm::write_process_memory(address as *mut i64, 2_147_483_648i64);
        }
        TYPE_U4 => {
            let _ = sseilinbu_il2cpp_vm::write_process_memory(address as *mut u32, 1000u32);
        }
        TYPE_U8 => {
            let _ = sseilinbu_il2cpp_vm::write_process_memory(address as *mut u64, 4_294_967_296u64);
        }
        TYPE_R4 => {
            let _ = sseilinbu_il2cpp_vm::write_process_memory(address as *mut f32, 100.0f32);
        }
        TYPE_R8 => {
            let _ = sseilinbu_il2cpp_vm::write_process_memory(address as *mut f64, 100.0f64);
        }
        TYPE_STRING => {
            if let Some(text) = shared_probe_string() {
                let _ = sseilinbu_il2cpp_vm::write_process_memory(address as *mut u64, text as u64);
            }
        }
        TYPE_VALUETYPE => {
            let _ = sseilinbu_il2cpp_vm::write_process_memory(address as *mut u32, 1u32);
        }
        TYPE_CLASS => {
            if !config::probe_nested_messages() {
                return;
            }
            if let Some(object) = sample_object(&ty) {
                if let Some(class) = ty.to_class_checked() {
                    fill_byte_arrays(&object, &class);
                }
                let _ = sseilinbu_il2cpp_vm::write_process_memory(address as *mut u64, object.0 as u64);
            }
        }
        TYPE_GENERICINST => {
            if !config::probe_collections() {
                return;
            }
            if let Some(object) = make_collection(&ty) {
                let _ = sseilinbu_il2cpp_vm::write_process_memory(address as *mut u64, object.0 as u64);
            }
        }
        TYPE_SZARRAY => {
            if let Some(array_class) = ty.to_class_checked() {
                let array = Il2cppArray::new_specific(&array_class, 0);
                if !array.is_null() {
                    let _ = sseilinbu_il2cpp_vm::write_process_memory(address as *mut u64, array.0 as u64);
                }
            }
        }
        _ => {}
    }
}

pub fn read_scalar(address: usize, width: usize) -> u64 {
    match width {
        1 => sseilinbu_il2cpp_vm::read_process_memory::<u8>(address).unwrap_or_default() as u64,
        4 => sseilinbu_il2cpp_vm::read_process_memory::<u32>(address).unwrap_or_default() as u64,
        _ => sseilinbu_il2cpp_vm::read_process_memory::<u64>(address).unwrap_or_default(),
    }
}

pub fn read_pointer(address: usize) -> usize {
    sseilinbu_il2cpp_vm::read_process_memory::<usize>(address).unwrap_or_default()
}
