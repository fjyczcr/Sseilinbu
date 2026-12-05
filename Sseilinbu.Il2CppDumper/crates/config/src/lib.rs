//! 动态注入链路的版本常数。
//!
//! 这些值（il2cpp 导出 RVA、全局 RVA、结构偏移、混淆盐、proto 侧的类名/槽位）
//! 每个游戏版本都可能变，因此不写死在代码里：统一从显式 JSON 配置读取。
//!
//! 配置必须由调用方通过 `--config` 指定，启动器会把它写入环境变量
//! `SSEILINBU_CONFIG`；DLL 只接受这一个来源，不读取 exe 同目录或当前目录的
//! 隐式文件，也不内置任何版本默认值。

#[allow(dead_code)]
mod json;

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub const ENV_CONFIG: &str = "SSEILINBU_CONFIG";
pub const CONFIG_FILE: &str = "sseilinbu.json";

#[derive(Debug, Clone)]
pub struct Globals {
    pub metadata_arena: usize,
    pub metadata_header: usize,
    pub global_metadata: usize,
    pub assemblies: usize,
    pub root_domain: usize,
    pub generic_class_segment_offset: usize,
}

#[derive(Debug, Clone)]
pub struct AssemblyLayout {
    pub name_offset: usize,
    pub name_salt: u64,
    pub image_offset: usize,
    pub image_salt: u64,
}

#[derive(Debug, Clone)]
pub struct ClassLayout {
    pub type_definition: usize,
    pub arena_index: usize,
    pub generic_flag: usize,
    pub flags: usize,
    pub type_attributes: usize,
    pub generic_class: usize,
    pub interfaces: usize,
    pub generic_flag_value: u64,
    pub type_attribute_interface: u32,
}

#[derive(Debug, Clone)]
pub struct TypeDefinitionLayout {
    pub namespace_offset: usize,
    pub namespace_key: u32,
    pub name_offset: usize,
    pub name_salt: u32,
    pub name_sentinel: u32,
    pub stride: usize,
    pub interface_count_offset: usize,
    pub interface_count_key: u8,
}

#[derive(Debug, Clone)]
pub struct HeaderLayout {
    pub type_definition_table: usize,
    pub type_definition_table_key: u32,
}

#[derive(Debug, Clone)]
pub struct ImageLayout {
    pub class_count: usize,
    pub class_count_key: u32,
    pub first_type_definition: usize,
    pub first_type_definition_key: u32,
}

#[derive(Debug, Clone)]
pub struct MethodLayout {
    pub class: usize,
    pub pointer: usize,
    pub slot: usize,
    pub flags: usize,
    pub arg_count: usize,
    pub method_def: usize,
}

#[derive(Debug, Clone)]
pub struct TypeLayout {
    pub attrs_offset: usize,
}

#[derive(Debug, Clone)]
pub struct GenericLayout {
    pub max_arguments: usize,
    pub class_container_offset: usize,
    pub container_argv_offset: usize,
    pub arg_stride: usize,
}

#[derive(Debug, Clone)]
pub struct Switches {
    pub class_from_name: bool,
    pub reflection: bool,
    pub events: bool,
    pub interfaces: bool,
    pub runtime_class_init: bool,
    pub probe_nested_messages: bool,
    pub probe_collections: bool,
    pub gc_guard_passes: bool,
    pub generic_tables_verified: bool,
}

#[derive(Debug, Clone)]
pub struct ProtoConfig {
    pub message_base_class: String,
    pub serializer_class: String,
    pub serialize_method: String,
    pub cmd_id_method: String,
    pub merge_from_method: String,
    pub input_stream_class: String,
    pub constructor: String,
    pub static_constructor: String,
    pub slot_cmd_id: u16,
    pub slot_write_to: u16,
    pub slot_merge_from: u16,
    pub gc_counter: usize,
    pub static_field_min_offset: u32,
    pub tag_sweep_end: u32,
    pub wide_tag_sweep_end: u32,
    pub max_parent_depth: usize,
    pub skip_messages: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub version: String,
    pub sha256: String,
    pub image_base: u64,
    pub image_size: usize,
    pub globals: Globals,
    pub assembly: AssemblyLayout,
    pub class: ClassLayout,
    pub type_definition: TypeDefinitionLayout,
    pub header: HeaderLayout,
    pub image: ImageLayout,
    pub method: MethodLayout,
    pub ty: TypeLayout,
    pub generic: GenericLayout,
    pub switches: Switches,
    pub proto: ProtoConfig,
    pub imports: HashMap<String, usize>,
    pub source: String,
}

static CONFIG: OnceLock<Config> = OnceLock::new();

pub fn get() -> &'static Config {
    CONFIG.get_or_init(|| {
        if let Some(path) = std::env::var_os(ENV_CONFIG) {
            let path = PathBuf::from(path);
            return load_from(&path)
                .unwrap_or_else(|error| panic!("sseilinbu-config: 加载 {} 失败: {error}", path.display()));
        }

        // 调试构建允许直接跑 crate 测试；发布构建必须由启动器显式传入配置。
        #[cfg(debug_assertions)]
        {
            let sample = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../configs/CNRELWin7.2.0.json");
            if sample.is_file() {
                return load_from(&sample)
                    .unwrap_or_else(|error| panic!("sseilinbu-config: 加载 {} 失败: {error}", sample.display()));
            }
        }

        panic!("sseilinbu-config: 未设置 {ENV_CONFIG}；启动器必须通过 --config 指定版本配置")
    })
}

pub fn globals() -> &'static Globals {
    &get().globals
}
pub fn assembly_layout() -> &'static AssemblyLayout {
    &get().assembly
}
pub fn class_layout() -> &'static ClassLayout {
    &get().class
}
pub fn type_definition_layout() -> &'static TypeDefinitionLayout {
    &get().type_definition
}
pub fn header_layout() -> &'static HeaderLayout {
    &get().header
}
pub fn image_layout() -> &'static ImageLayout {
    &get().image
}
pub fn method_layout() -> &'static MethodLayout {
    &get().method
}
pub fn type_layout() -> &'static TypeLayout {
    &get().ty
}
pub fn generic_layout() -> &'static GenericLayout {
    &get().generic
}
pub fn switches() -> &'static Switches {
    &get().switches
}
pub fn proto() -> &'static ProtoConfig {
    &get().proto
}
pub fn version() -> &'static str {
    &get().version
}
pub fn source() -> &'static str {
    &get().source
}

/// 取一个 il2cpp 导出的 RVA（相对主模块基址）。缺失时 panic，并指出配置段。
pub fn import(name: &str) -> usize {
    match get().imports.get(name) {
        Some(value) => *value,
        None => panic!("sseilinbu-config: 配置缺少 imports.{name}（来源: {}）", get().source),
    }
}

pub fn import_opt(name: &str) -> Option<usize> {
    get().imports.get(name).copied()
}

impl Config {
    pub fn import(&self, name: &str) -> usize {
        match self.imports.get(name) {
            Some(value) => *value,
            None => panic!("sseilinbu-config: 配置缺少 imports.{name}（来源: {}）", self.source),
        }
    }
}

// ---------------------------------------------------------------------------
// 加载
// ---------------------------------------------------------------------------

/// 显式加载 `SSEILINBU_CONFIG` 指向的配置，并写入进程级缓存。
///
/// 注入 DLL 在 DllMain 里调用；失败时返回错误而不是回退到任何内置配置。
pub fn init_from_env() -> Result<&'static Config, String> {
    if let Some(config) = CONFIG.get() {
        return Ok(config);
    }
    let path = std::env::var_os(ENV_CONFIG)
        .map(PathBuf::from)
        .ok_or_else(|| format!("未设置 {ENV_CONFIG}，无法加载版本配置"))?;
    let config = load_from(&path)?;
    let _ = CONFIG.set(config);
    CONFIG.get().ok_or_else(|| "配置缓存初始化失败".to_string())
}

// ---------------------------------------------------------------------------
// 解码
// ---------------------------------------------------------------------------

fn decode(root: &json::Json) -> Result<Config, String> {
    let imports_json = obj(root, "imports")?;
    let mut imports = HashMap::new();
    for (name, value) in imports_json {
        imports.insert(name.clone(), uint(value, &format!("imports.{name}"))? as usize);
    }
    if imports.is_empty() {
        return Err("imports 段为空".to_string());
    }

    Ok(Config {
        version: string(root, "version")?,
        sha256: string_or(root, "sha256", ""),
        image_base: uint_at(root, "image_base")?,
        image_size: uint_at(root, "image_size")? as usize,
        globals: decode_globals(obj(root, "globals")?)?,
        assembly: decode_assembly(obj(root, "assembly")?)?,
        class: decode_class(obj(root, "class")?)?,
        type_definition: decode_typedef(obj(root, "type_definition")?)?,
        header: decode_header(obj(root, "header")?)?,
        image: decode_image(obj(root, "image")?)?,
        method: decode_method(obj(root, "method")?)?,
        ty: decode_type_layout(obj(root, "type")?)?,
        generic: decode_generic(obj(root, "generic")?)?,
        switches: decode_switches(obj(root, "switches")?)?,
        proto: decode_proto(obj(root, "proto")?)?,
        imports,
        source: String::new(),
    })
}

fn decode_globals(map: &BTreeMap<String, json::Json>) -> Result<Globals, String> {
    Ok(Globals {
        metadata_arena: uint_field(map, "globals", "metadata_arena")? as usize,
        metadata_header: uint_field(map, "globals", "metadata_header")? as usize,
        global_metadata: uint_field(map, "globals", "global_metadata")? as usize,
        assemblies: uint_field(map, "globals", "assemblies")? as usize,
        root_domain: uint_field(map, "globals", "root_domain")? as usize,
        generic_class_segment_offset: uint_field(map, "globals", "generic_class_segment_offset")? as usize,
    })
}

fn decode_assembly(map: &BTreeMap<String, json::Json>) -> Result<AssemblyLayout, String> {
    Ok(AssemblyLayout {
        name_offset: uint_field(map, "assembly", "name_offset")? as usize,
        name_salt: uint_field(map, "assembly", "name_salt")?,
        image_offset: uint_field(map, "assembly", "image_offset")? as usize,
        image_salt: uint_field(map, "assembly", "image_salt")?,
    })
}

fn decode_class(map: &BTreeMap<String, json::Json>) -> Result<ClassLayout, String> {
    Ok(ClassLayout {
        type_definition: uint_field(map, "class", "type_definition")? as usize,
        arena_index: uint_field(map, "class", "arena_index")? as usize,
        generic_flag: uint_field(map, "class", "generic_flag")? as usize,
        flags: uint_field(map, "class", "flags")? as usize,
        type_attributes: uint_field(map, "class", "type_attributes")? as usize,
        generic_class: uint_field(map, "class", "generic_class")? as usize,
        interfaces: uint_field(map, "class", "interfaces")? as usize,
        generic_flag_value: uint_field(map, "class", "generic_flag_value")?,
        type_attribute_interface: uint_field(map, "class", "type_attribute_interface")? as u32,
    })
}

fn decode_typedef(map: &BTreeMap<String, json::Json>) -> Result<TypeDefinitionLayout, String> {
    Ok(TypeDefinitionLayout {
        namespace_offset: uint_field(map, "type_definition", "namespace_offset")? as usize,
        namespace_key: uint_field(map, "type_definition", "namespace_key")? as u32,
        name_offset: uint_field(map, "type_definition", "name_offset")? as usize,
        name_salt: uint_field(map, "type_definition", "name_salt")? as u32,
        name_sentinel: uint_field(map, "type_definition", "name_sentinel")? as u32,
        stride: uint_field(map, "type_definition", "stride")? as usize,
        interface_count_offset: uint_field(map, "type_definition", "interface_count_offset")? as usize,
        interface_count_key: uint_field(map, "type_definition", "interface_count_key")? as u8,
    })
}

fn decode_header(map: &BTreeMap<String, json::Json>) -> Result<HeaderLayout, String> {
    Ok(HeaderLayout {
        type_definition_table: uint_field(map, "header", "type_definition_table")? as usize,
        type_definition_table_key: uint_field(map, "header", "type_definition_table_key")? as u32,
    })
}

fn decode_image(map: &BTreeMap<String, json::Json>) -> Result<ImageLayout, String> {
    Ok(ImageLayout {
        class_count: uint_field(map, "image", "class_count")? as usize,
        class_count_key: uint_field(map, "image", "class_count_key")? as u32,
        first_type_definition: uint_field(map, "image", "first_type_definition")? as usize,
        first_type_definition_key: uint_field(map, "image", "first_type_definition_key")? as u32,
    })
}

fn decode_method(map: &BTreeMap<String, json::Json>) -> Result<MethodLayout, String> {
    Ok(MethodLayout {
        class: uint_field(map, "method", "class")? as usize,
        pointer: uint_field(map, "method", "pointer")? as usize,
        slot: uint_field(map, "method", "slot")? as usize,
        flags: uint_field(map, "method", "flags")? as usize,
        arg_count: uint_field(map, "method", "arg_count")? as usize,
        method_def: uint_field(map, "method", "method_def")? as usize,
    })
}

fn decode_type_layout(map: &BTreeMap<String, json::Json>) -> Result<TypeLayout, String> {
    Ok(TypeLayout {
        attrs_offset: uint_field(map, "type", "attrs_offset")? as usize,
    })
}

fn decode_generic(map: &BTreeMap<String, json::Json>) -> Result<GenericLayout, String> {
    Ok(GenericLayout {
        max_arguments: uint_field(map, "generic", "max_arguments")? as usize,
        class_container_offset: uint_field(map, "generic", "class_container_offset")? as usize,
        container_argv_offset: uint_field(map, "generic", "container_argv_offset")? as usize,
        arg_stride: uint_field(map, "generic", "arg_stride")? as usize,
    })
}

fn decode_switches(map: &BTreeMap<String, json::Json>) -> Result<Switches, String> {
    Ok(Switches {
        class_from_name: bool_field(map, "switches", "class_from_name")?,
        reflection: bool_field(map, "switches", "reflection")?,
        events: bool_field(map, "switches", "events")?,
        interfaces: bool_field(map, "switches", "interfaces")?,
        runtime_class_init: bool_field(map, "switches", "runtime_class_init")?,
        probe_nested_messages: bool_field(map, "switches", "probe_nested_messages")?,
        probe_collections: bool_field(map, "switches", "probe_collections")?,
        gc_guard_passes: bool_field(map, "switches", "gc_guard_passes")?,
        generic_tables_verified: bool_field(map, "switches", "generic_tables_verified")?,
    })
}

fn decode_proto(map: &BTreeMap<String, json::Json>) -> Result<ProtoConfig, String> {
    let skip_messages = match map.get("skip_messages") {
        Some(json::Json::Arr(items)) => {
            let mut out = Vec::new();
            for (index, item) in items.iter().enumerate() {
                match item.as_str() {
                    Some(text) => out.push(text.to_string()),
                    None => {
                        return Err(format!("proto.skip_messages[{index}] 不是字符串"));
                    }
                }
            }
            out
        }
        Some(_) => return Err("proto.skip_messages 不是数组".to_string()),
        None => Vec::new(),
    };
    Ok(ProtoConfig {
        message_base_class: string_field(map, "proto", "message_base_class")?,
        serializer_class: string_field(map, "proto", "serializer_class")?,
        serialize_method: string_field(map, "proto", "serialize_method")?,
        cmd_id_method: string_field(map, "proto", "cmd_id_method")?,
        merge_from_method: string_field(map, "proto", "merge_from_method")?,
        input_stream_class: string_field(map, "proto", "input_stream_class")?,
        constructor: string_field(map, "proto", "constructor")?,
        static_constructor: string_field(map, "proto", "static_constructor")?,
        slot_cmd_id: uint_field(map, "proto", "slot_cmd_id")? as u16,
        slot_write_to: uint_field(map, "proto", "slot_write_to")? as u16,
        slot_merge_from: uint_field(map, "proto", "slot_merge_from")? as u16,
        gc_counter: uint_field(map, "proto", "gc_counter")? as usize,
        static_field_min_offset: uint_field(map, "proto", "static_field_min_offset")? as u32,
        tag_sweep_end: uint_field(map, "proto", "tag_sweep_end")? as u32,
        wide_tag_sweep_end: uint_field(map, "proto", "wide_tag_sweep_end")? as u32,
        max_parent_depth: uint_field(map, "proto", "max_parent_depth")? as usize,
        skip_messages,
    })
}

// ---------------------------------------------------------------------------
// 取值辅助
// ---------------------------------------------------------------------------

fn obj<'a>(value: &'a json::Json, path: &str) -> Result<&'a BTreeMap<String, json::Json>, String> {
    let mut current = value;
    for part in path.split('.') {
        current = current.get(part).ok_or_else(|| format!("缺少 {path}"))?;
    }
    current.as_obj().ok_or_else(|| format!("{path}: 期望对象"))
}

fn uint(value: &json::Json, path: &str) -> Result<u64, String> {
    match value {
        json::Json::Int(v) if *v >= 0 => Ok(*v as u64),
        json::Json::Str(text) => parse_uint(text).ok_or_else(|| format!("{path}: 非法整数 {text:?}")),
        _ => Err(format!("{path}: 期望非负整数或十六进制字符串")),
    }
}

fn parse_uint(text: &str) -> Option<u64> {
    let text = text.trim();
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        text.parse::<u64>().ok()
    }
}

fn uint_at(root: &json::Json, path: &str) -> Result<u64, String> {
    let mut current = root;
    for part in path.split('.') {
        current = current.get(part).ok_or_else(|| format!("缺少 {path}"))?;
    }
    uint(current, path)
}

fn string(root: &json::Json, path: &str) -> Result<String, String> {
    let mut current = root;
    for part in path.split('.') {
        current = current.get(part).ok_or_else(|| format!("缺少 {path}"))?;
    }
    current
        .as_str()
        .map(|text| text.to_string())
        .ok_or_else(|| format!("{path}: 期望字符串"))
}

fn string_or(root: &json::Json, path: &str, fallback: &str) -> String {
    string(root, path).unwrap_or_else(|_| fallback.to_string())
}

fn uint_field(map: &BTreeMap<String, json::Json>, section: &str, key: &str) -> Result<u64, String> {
    let value = map.get(key).ok_or_else(|| format!("缺少 {section}.{key}"))?;
    uint(value, &format!("{section}.{key}"))
}

fn bool_field(map: &BTreeMap<String, json::Json>, section: &str, key: &str) -> Result<bool, String> {
    map.get(key)
        .and_then(|value| value.as_bool_simple())
        .ok_or_else(|| format!("缺少或非布尔的 {section}.{key}"))
}

fn string_field(map: &BTreeMap<String, json::Json>, section: &str, key: &str) -> Result<String, String> {
    map.get(key)
        .and_then(|value| value.as_str())
        .map(|text| text.to_string())
        .ok_or_else(|| format!("缺少或非字符串的 {section}.{key}"))
}

/// 供测试/诊断：读取指定路径的配置但不写入全局缓存。
pub fn load_from(path: &Path) -> Result<Config, String> {
    let text = std::fs::read_to_string(path).map_err(|error| format!("读取 {} 失败: {error}", path.display()))?;
    let root = json::parse(&text).map_err(|error| format!("{}: {error}", path.display()))?;
    let mut config = decode(&root)?;
    config.source = path.display().to_string();
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_path() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../configs/CNRELWin7.2.0.json")
    }

    #[test]
    fn explicit_config_decodes_with_all_imports() {
        let config = load_from(&sample_path()).unwrap();
        assert_eq!(config.version, "CNRELWin7.2.0");
        assert_eq!(config.imports.len(), 41);
        assert_eq!(config.import("il2cpp_domain_get"), 0x4BB4A0);
        assert_eq!(config.globals.root_domain, 0x5BC8A70);
        assert_eq!(config.class.arena_index, 0xAC);
        assert_eq!(config.type_definition.name_salt, 0xA285A06D);
        assert!(config.switches.interfaces);
    }

    #[test]
    fn missing_file_is_an_error() {
        let error = load_from(Path::new("does-not-exist.json")).unwrap_err();
        assert!(error.contains("读取"));
    }
}
