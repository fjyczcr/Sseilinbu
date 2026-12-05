#![allow(clippy::missing_safety_doc)]

pub use crate::util::base;
use crate::util::{self, import};

// ---------------------------------------------------------------------------
// 运行时导出地址表（按客户端版本维护）。
// SHA256 8b014f64b5dc12fbc476e0c362b053abfdd7a1378cd282e4ad81057621dbd6b5
// image base 0x140000000, image size 0x1B65F000
//
// Evidence: static IDA 9.4 analysis of the 7.2 client (2026-11-13) plus
//   offline capstone/PE tooling in tools/adapt (xver/fp_match/scan_pat/dis_rva).
//   - the API shell block moved to 0x4BB070..0x4BC0A0 (+0x8F70/+0x8F80 per function)
//   - the globals block kept its 7.1 relative layout around ROOT_DOMAIN
//   - every layout constant below was re-read from the game's own accessors;
//     do NOT reuse 7.1 structure offsets wholesale
// ---------------------------------------------------------------------------

// 版本常数（il2cpp 导出 RVA、全局 RVA、结构偏移、混淆盐）全部来自
// sseilinbu-config：优先读 SSEILINBU_CONFIG / sseilinbu.json，
// 配置必须由 SSEILINBU_CONFIG 显式提供。这里只保留取值函数。
//
// 注意：所有值都是 RVA，使用时由 util::base() 加到主模块基址上。
pub fn metadata_arena() -> usize {
    sseilinbu_il2cpp_config::globals().metadata_arena
}
pub fn metadata_header() -> usize {
    sseilinbu_il2cpp_config::globals().metadata_header
}
pub fn global_metadata() -> usize {
    sseilinbu_il2cpp_config::globals().global_metadata
}
pub fn assemblies() -> usize {
    sseilinbu_il2cpp_config::globals().assemblies
}
pub fn root_domain() -> usize {
    sseilinbu_il2cpp_config::globals().root_domain
}

fn assembly_name() -> usize {
    sseilinbu_il2cpp_config::assembly_layout().name_offset
}
fn assembly_name_salt() -> u64 {
    sseilinbu_il2cpp_config::assembly_layout().name_salt
}
pub fn type_attribute_interface() -> u32 {
    sseilinbu_il2cpp_config::class_layout().type_attribute_interface
}

pub fn class_type_definition() -> usize {
    sseilinbu_il2cpp_config::class_layout().type_definition
}
fn class_arena_index() -> usize {
    sseilinbu_il2cpp_config::class_layout().arena_index
}
fn class_generic_flag() -> usize {
    sseilinbu_il2cpp_config::class_layout().generic_flag
}
fn class_flags() -> usize {
    sseilinbu_il2cpp_config::class_layout().flags
}
fn class_type_attributes() -> usize {
    sseilinbu_il2cpp_config::class_layout().type_attributes
}
pub fn class_generic_class() -> usize {
    sseilinbu_il2cpp_config::class_layout().generic_class
}
fn class_interfaces() -> usize {
    sseilinbu_il2cpp_config::class_layout().interfaces
}

fn type_definition_namespace() -> usize {
    sseilinbu_il2cpp_config::type_definition_layout().namespace_offset
}
fn type_definition_namespace_key() -> u32 {
    sseilinbu_il2cpp_config::type_definition_layout().namespace_key
}
fn type_definition_name() -> usize {
    sseilinbu_il2cpp_config::type_definition_layout().name_offset
}
fn type_definition_name_salt() -> u32 {
    sseilinbu_il2cpp_config::type_definition_layout().name_salt
}
fn type_definition_name_sentinel() -> u32 {
    sseilinbu_il2cpp_config::type_definition_layout().name_sentinel
}
pub fn type_definition_stride() -> usize {
    sseilinbu_il2cpp_config::type_definition_layout().stride
}
fn type_definition_interface_count() -> usize {
    sseilinbu_il2cpp_config::type_definition_layout().interface_count_offset
}
fn type_definition_interface_count_key() -> u8 {
    sseilinbu_il2cpp_config::type_definition_layout().interface_count_key
}

fn header_type_definition_table() -> usize {
    sseilinbu_il2cpp_config::header_layout().type_definition_table
}
fn header_type_definition_table_key() -> u32 {
    sseilinbu_il2cpp_config::header_layout().type_definition_table_key
}

fn image_class_count() -> usize {
    sseilinbu_il2cpp_config::image_layout().class_count
}
fn image_class_count_key() -> u32 {
    sseilinbu_il2cpp_config::image_layout().class_count_key
}
fn image_first_type_definition() -> usize {
    sseilinbu_il2cpp_config::image_layout().first_type_definition
}
fn image_first_type_definition_key() -> u32 {
    sseilinbu_il2cpp_config::image_layout().first_type_definition_key
}

fn class_from_name_probe() -> usize {
    sseilinbu_il2cpp_config::import("il2cpp_class_from_name")
}

fn method_class() -> usize {
    sseilinbu_il2cpp_config::method_layout().class
}
fn method_pointer() -> usize {
    sseilinbu_il2cpp_config::method_layout().pointer
}
fn method_slot() -> usize {
    sseilinbu_il2cpp_config::method_layout().slot
}
fn method_flags() -> usize {
    sseilinbu_il2cpp_config::method_layout().flags
}
pub fn method_arg_count() -> usize {
    sseilinbu_il2cpp_config::method_layout().arg_count
}
pub fn method_def() -> usize {
    sseilinbu_il2cpp_config::method_layout().method_def
}
fn type_attrs_offset() -> usize {
    sseilinbu_il2cpp_config::type_layout().attrs_offset
}
fn generic_class_container_offset() -> usize {
    sseilinbu_il2cpp_config::generic_layout().class_container_offset
}
fn generic_container_argv_offset() -> usize {
    sseilinbu_il2cpp_config::generic_layout().container_argv_offset
}
fn generic_arg_stride() -> usize {
    sseilinbu_il2cpp_config::generic_layout().arg_stride
}

pub fn class_from_name_available() -> bool {
    sseilinbu_il2cpp_config::switches().class_from_name
}
pub fn reflection_available() -> bool {
    sseilinbu_il2cpp_config::switches().reflection
}
pub fn events_available() -> bool {
    sseilinbu_il2cpp_config::switches().events
}
pub fn interfaces_available() -> bool {
    sseilinbu_il2cpp_config::switches().interfaces
}

import!(il2cpp_domain_get() -> usize);
import!(il2cpp_get_corlib() -> *const u8);
import!(il2cpp_domain_assembly_open(domain: usize, name: *const u8) -> usize);
import!(il2cpp_assembly_get_image(assembly: *const u8) -> *const u8);
// (image, namespace, name) + djb2 哈希 + 临界区名字索引缓存
import!(il2cpp_class_from_name(image: *const u8, namespace: *const u8, name: *const u8) -> *const u8);
import!(il2cpp_class_from_il2cpp_type(il2cpp_type: *const u8, throw_on_error: bool) -> *const u8);
// 7.2 该导出读 td+0x14，按运行时探针判定实际是 namespace getter（不是 name）。
import!(il2cpp_class_get_namespace_native(class: *const u8) -> *const i8);
import!(il2cpp_class_get_parent_native(class: *const u8) -> *const u8);
import!(il2cpp_class_get_type(class: *const u8) -> *const u128);
import!(il2cpp_class_get_image(class: *const u8) -> *const u8);
import!(il2cpp_class_get_field_iter(class: *const u8, iter: &mut usize) -> *const u8);
import!(il2cpp_class_get_method_iter(class: *const u8, iter: &mut usize) -> *const u8);
import!(il2cpp_class_get_method_from_name(class: *const u8, name: *const i8, args_count: i32) -> *const u8);
import!(il2cpp_field_get_name(field: *const u8) -> *const i8);
import!(il2cpp_field_get_flags(field: *const u8) -> u32);
import!(il2cpp_field_get_parent(field: *const u8) -> *const u8);
import!(il2cpp_field_get_offset(field: *const u8) -> u32);
import!(il2cpp_field_get_type(field: *const u8) -> *const u128);
import!(il2cpp_field_static_get_value(field: *const u8, out: *mut usize) -> ());
// 7.2: mono_event_get_info 0x4D0840 = 2 参 (event, out)，按 out+0/+8/... 写 declaring/reflected/name/add/remove/raise
import!(mono_event_get_info(event: *const u8, info: *mut u8) -> ());
import!(mono_property_get_info(property: *const u8, info: *mut u8, flags: u8) -> ());
import!(il2cpp_method_get_return_type(method: *const u8) -> *const u8);
import!(il2cpp_method_get_name(method: *const u8) -> *const i8);
import!(il2cpp_method_get_arg_count(method: *const u8) -> usize);
import!(il2cpp_method_get_arg_type(method: *const u8, index: usize) -> *const u128);
import!(il2cpp_method_get_arg_name(method: *const u8, index: usize) -> *const i8);
import!(il2cpp_type_get_name(il2cpp_type: *const u128) -> *const i8);
import!(il2cpp_type_get_object(il2cpp_type: *const u128) -> *const u8);
import!(il2cpp_array_new(ty: *const u8, size: u32) -> *const u8);
// proto 追踪器专用
import!(il2cpp_string_new(text: *const i8) -> *const u8);
import!(il2cpp_array_new_specific(array_class: *const u8, size: u32) -> *const u8);
import!(il2cpp_runtime_class_init(class: *const u8) -> ());
// gc 开关：0x4BB800 = lock DEC [0x145699650]，0x4BB810 = lock INC [同一计数器]
import!(il2cpp_gc_enable() -> ());
// object_new 两层：0x4BBD30 = API 壳，0x5336C0 = Object::New 真身（proto 探针用真身）
import!(il2cpp_object_new(class: *const u8) -> *const u8);
import!(il2cpp_object_new_shell(class: *const u8) -> *const u8);
import!(il2cpp_runtime_invoke(method: *const u8, obj: *const u8, params: *const usize, exception: &mut usize) -> usize);
import!(il2cpp_thread_attach(domain: *const u8) -> ());
import!(il2cpp_gc_disable() -> ());
import!(metadata_string(index: u32) -> *const i8);
import!(class_from_type_definition_index(index: u32) -> *const u8);

// 7.2 no longer exports class_get_flags: the TypeAttributes dword lives in the
// class itself (see CLASS_TYPE_ATTRIBUTES). Same semantics as `flags & 0x20`.
pub unsafe fn il2cpp_class_get_flags(class: *const u8) -> u32 {
    *class.wrapping_add(class_type_attributes()).cast::<u32>()
}

// 7.2 class_init_interfaces: builds the interface class array lazily and caches
// it at [class+0x88] (0x51F370..0x51F560, right before class_from_name).
import!(il2cpp_class_init_interfaces(class: *const u8) -> ());

pub unsafe fn il2cpp_is_fully_initialized() -> bool {
    let assemblies = util::base() + assemblies();
    *(util::base().wrapping_add(root_domain()) as *const usize) != 0
        && *(util::base().wrapping_add(global_metadata()) as *const usize) != 0
        && *(assemblies as *const usize) != 0
        && *(assemblies as *const usize) != *((assemblies + 8) as *const usize)
}

pub unsafe fn il2cpp_class_get_token(class: *const u8) -> u32 {
    let type_definition = *(class.wrapping_add(class_type_definition()) as *const usize);
    let metadata = *(util::base().wrapping_add(global_metadata()) as *const usize);
    let header = *(util::base().wrapping_add(metadata_header()) as *const usize);
    let relative = (*(header.wrapping_add(header_type_definition_table()) as *const u32))
        .wrapping_add(header_type_definition_table_key());
    let type_definitions = metadata + relative as usize;
    0x02000001 + (type_definition.wrapping_sub(type_definitions) / type_definition_stride()) as u32
}

pub unsafe fn il2cpp_method_get_attrs(method: *const u8) -> u32 {
    // flags(u16) 的偏移来自配置：7.2 是 +0x2C（7.1 是 +0x28）。
    *method.wrapping_add(method_flags()).cast::<u16>() as u32
}

pub unsafe fn il2cpp_method_get_slot(method: *const u8) -> u16 {
    // vtable/interface-offset 索引字段，7.2 在 +0x28（7.1 是 +0x2A）。
    *method.wrapping_add(method_slot()).cast::<u16>()
}

pub unsafe fn il2cpp_method_get_class(method: *const u8) -> *const u8 {
    *method.wrapping_add(method_class()).cast::<*const u8>()
}

pub unsafe fn il2cpp_field_get_token(_field: *const u8) -> u32 {
    // ponytail: this build has no safe field-token API; restore after decoding its metadata indirection.
    0
}

pub unsafe fn il2cpp_method_get_address(method: *const u8) -> usize {
    *method.wrapping_add(method_pointer()).cast::<usize>()
}

pub unsafe fn il2cpp_type_get_attrs(ty: *const u128) -> u32 {
    *(ty.wrapping_byte_add(type_attrs_offset()) as *const u32)
}

unsafe fn resolve_class(class: *const u8) -> *const u8 {
    if *class.wrapping_add(class_flags()) & 0xE != 0
        || (*class.wrapping_add(class_generic_flag()) as usize) << 16
            == sseilinbu_il2cpp_config::class_layout().generic_flag_value as usize
    {
        let arena = **(util::base().wrapping_add(metadata_arena()) as *const *const usize);
        (arena + *class.wrapping_add(class_arena_index()).cast::<u32>() as usize) as *const u8
    } else {
        class
    }
}

// 7.2: namespace = metadata_string(*(u32*)(td+0x14) ^ 0x149E96F1)
pub unsafe fn il2cpp_class_get_namespace(class: *const u8) -> *const i8 {
    let class = resolve_class(class);
    let type_definition = *class.wrapping_add(class_type_definition()).cast::<*const u8>();
    let raw = *type_definition.wrapping_add(type_definition_namespace()).cast::<u32>();
    metadata_string(raw ^ type_definition_namespace_key())
}

// 7.2: name = metadata_string(*(u32*)(td+0x18) + 0xA285A06D); u32::MAX means empty
pub unsafe fn il2cpp_class_get_type_definition_name(class: *const u8) -> *const i8 {
    let class = resolve_class(class);
    let type_definition = *class.wrapping_add(class_type_definition()).cast::<*const u8>();
    let raw = *type_definition.wrapping_add(type_definition_name()).cast::<u32>();
    let index = raw.wrapping_add(type_definition_name_salt());
    if raw == type_definition_name_sentinel() || index == u32::MAX {
        return c"".as_ptr();
    }
    metadata_string(index)
}

// 探针版：验证配置里的 il2cpp_class_from_name（image, namespace, name）。
// 只读校验：调用前不改变任何开关；返回值先做可读性检查再解名字，异常只记日志。
pub unsafe fn probe_class_from_name() {
    let image = il2cpp_get_corlib();
    if image.is_null() {
        crate::debug_log("[reflect] class_from_name probe: corlib 为空，放弃");
        return;
    }
    type Fn = unsafe extern "system" fn(*const u8, *const i8, *const i8) -> *const u8;
    let call: Fn = std::mem::transmute(crate::util::base() + class_from_name_probe());
    let class = call(image, c"System".as_ptr(), c"Object".as_ptr());
    if class.is_null() {
        crate::debug_log("[reflect] class_from_name probe: 返回 NULL（地址很可能不对）");
        return;
    }
    let readable =
        crate::util::read_memory::<usize>(class.wrapping_add(class_type_definition()) as *const usize).is_some();
    if !readable {
        crate::debug_log(&format!(
            "[reflect] class_from_name probe: class=0x{:X} 不可读，地址很可能不对",
            class as usize
        ));
        return;
    }
    let name = crate::util::cstr(il2cpp_class_get_type_definition_name(class));
    let namespace = crate::util::cstr(il2cpp_class_get_namespace(class));
    crate::debug_log(&format!(
        "[reflect] class_from_name probe: class=0x{:X} name={:?} ns={:?} verified={}",
        class as usize,
        name,
        namespace,
        name == "Object" && namespace == "System"
    ));
}

pub unsafe fn il2cpp_domain_get_assemblies(_: usize, size: &mut usize) -> *const usize {
    let vector = util::base() + assemblies();
    let begin = *(vector as *const usize);
    let end = *((vector + 8) as *const usize);
    *size = (end - begin) / std::mem::size_of::<usize>();
    begin as *const usize
}

pub unsafe fn il2cpp_image_get_name(image: *const u8) -> *const i8 {
    // 7.2: image+0x40 now holds the class count, so the 7.1 name-record layout is
    // gone. Fall back to the owning assembly's name: the loader keeps every
    // Il2CppAssembly* in [ASSEMBLIES, ASSEMBLIES+8) and domain_assembly_open
    // (0x1405163A0) decodes the name as *(u64*)(asm+0x18) + salt.
    let vector = util::base() + assemblies();
    let begin = *(vector as *const usize);
    let end = *((vector + 8) as *const usize);
    if begin != 0 && begin < end {
        let mut slot = begin;
        while slot < end {
            let assembly = *(slot as *const usize) as *const u8;
            if !assembly.is_null() && il2cpp_assembly_get_image(assembly) == image {
                let name = (*(assembly.wrapping_add(assembly_name()) as *const u64)).wrapping_add(assembly_name_salt());
                if looks_like_cstr(name as usize) {
                    return name as *const i8;
                }
                break;
            }
            slot += std::mem::size_of::<usize>();
        }
    }
    c"".as_ptr()
}

fn looks_like_cstr(ptr: usize) -> bool {
    if ptr < 0x10000 {
        return false;
    }
    let p = ptr as *const u8;
    let mut printable = 0usize;
    for i in 0..64usize {
        match crate::util::read_memory(p.wrapping_add(i)) {
            Some(0) => return printable >= 1,
            Some(b) if (0x20..0x7F).contains(&b) => printable += 1,
            _ => return false,
        }
    }
    false
}

pub unsafe fn il2cpp_image_get_class_count(image: *const u8) -> usize {
    (*image.wrapping_add(image_class_count()).cast::<u32>()).wrapping_add(image_class_count_key()) as usize
}

pub unsafe fn il2cpp_image_get_class(image: *const u8, index: usize) -> *const u8 {
    let first = (*image.wrapping_add(image_first_type_definition()).cast::<u32>()) ^ image_first_type_definition_key();
    class_from_type_definition_index(first.wrapping_add(index as u32))
}

pub unsafe fn il2cpp_class_get_generic_class(class: *const u8) -> *const u8 {
    (*class.wrapping_add(class_generic_class()).cast::<usize>()) as *const u8
}

pub unsafe fn il2cpp_class_get_parent(class: *const u8) -> *const u8 {
    il2cpp_class_get_parent_native(class)
}

pub unsafe fn il2cpp_class_is_interface(class: *const u8) -> bool {
    il2cpp_class_get_flags(class) & type_attribute_interface() != 0
}

pub unsafe fn il2cpp_class_get_interfaces(class: *const u8, iter: &mut usize) -> *const u8 {
    if !interfaces_available() || class.is_null() {
        return std::ptr::null();
    }

    il2cpp_class_init_interfaces(class);

    let generic_class = il2cpp_class_get_generic_class(class);
    let definition_class = if generic_class.is_null() {
        class
    } else {
        class_from_type_definition_index(*(generic_class as *const u32))
    };
    if definition_class.is_null() {
        return std::ptr::null();
    }

    let type_definition = *(definition_class.wrapping_add(class_type_definition()).cast::<usize>()) as *const u8;
    if type_definition.is_null() {
        return std::ptr::null();
    }

    let count = (*(type_definition.wrapping_add(type_definition_interface_count()))
        ^ type_definition_interface_count_key()) as usize;
    if count > 256 {
        return std::ptr::null();
    }

    let interfaces = *(class.wrapping_add(class_interfaces()).cast::<usize>()) as *const *const u8;
    if interfaces.is_null() {
        return std::ptr::null();
    }

    while *iter < count {
        let interface = *interfaces.add(*iter);
        *iter += 1;
        if !interface.is_null() {
            return interface;
        }
    }

    std::ptr::null()
}

pub unsafe fn il2cpp_generic_class_get_generic_container(generic_class: *const u8) -> *const u8 {
    (*generic_class
        .wrapping_add(generic_class_container_offset())
        .cast::<usize>()) as *const u8
}

pub unsafe fn il2cpp_class_get_generic_arg_count(class: *const u8) -> usize {
    let generic_class = il2cpp_class_get_generic_class(class);
    if (generic_class as usize) != 0 {
        let generic_container = il2cpp_generic_class_get_generic_container(generic_class);
        if (generic_container as usize) != 0 {
            return *generic_container.cast::<u32>() as usize;
        }
    }

    0
}

pub unsafe fn il2cpp_class_get_generic_arg_type(class: *const u8, index: usize) -> *const u8 {
    let generic_class = il2cpp_class_get_generic_class(class);
    let generic_container = il2cpp_generic_class_get_generic_container(generic_class);

    let argv = *generic_container
        .wrapping_add(generic_container_argv_offset())
        .cast::<usize>() as *const usize;
    *(argv.wrapping_byte_add(index * generic_arg_stride())) as *const u8
}

pub unsafe fn il2cpp_class_is_generic(class: *const u8) -> bool {
    let generic_class = il2cpp_class_get_generic_class(class);
    (generic_class as usize) != 0 && (il2cpp_generic_class_get_generic_container(generic_class) as usize) != 0
}

#[cfg(test)]
mod constant_sanity {
    /// 配置里的地址都必须是 RVA（相对 image base），而不是绝对 VA；绝对 VA
    /// 会被 `base() + 值` 再加一次基址，注入后立刻 AV（7.2 首跑踩过）。
    #[test]
    fn config_addresses_are_plausible_rvas() {
        let config = sseilinbu_il2cpp_config::get();
        let globals = &config.globals;
        let mut values = vec![
            ("globals.root_domain", globals.root_domain),
            ("globals.metadata_arena", globals.metadata_arena),
            ("globals.metadata_header", globals.metadata_header),
            ("globals.global_metadata", globals.global_metadata),
            ("globals.assemblies", globals.assemblies),
            ("imports.il2cpp_domain_get", config.import("il2cpp_domain_get")),
            (
                "imports.il2cpp_class_from_name",
                config.import("il2cpp_class_from_name"),
            ),
            ("imports.il2cpp_object_new", config.import("il2cpp_object_new")),
        ];
        values.sort_by_key(|(_, value)| *value);
        for (name, value) in values {
            assert!(value >= 0x1000, "{name} 像绝对 VA: {value:#x}");
            assert!(value < config.image_size, "{name} 超出 image: {value:#x}");
        }
        assert_eq!(config.imports.len(), 41, "imports 数量应与 7.2 配置一致");
    }
}
