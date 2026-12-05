use sseilinbu_il2cpp_vm::vm::{
    attributes::*, Il2cppArray, Il2cppClass, Il2cppField, Il2cppImage, Il2cppMethod, Il2cppString, Il2cppType,
    Il2cppValue,
};
use sseilinbu_il2cpp_vm::{diag, diag_progress};
use std::{
    borrow::Cow,
    collections::HashMap,
    io::{self, Write},
    sync::OnceLock,
};

use sseilinbu_il2cpp_vm::vm::Il2cppDomain;

const UNKNOWN_TYPE: &str = "<unknown>";
const MAX_TYPE_DEPTH: usize = 16;
const DECLARED_MEMBER_BINDING_FLAGS: u64 = 2 | 4 | 8 | 16 | 32;
const PROPERTY_INFO_ACCESSORS_AND_NAME: u8 = 2 | 4 | 32;
const RUNTIME_METHOD_INFO_METHOD_OFFSET: usize = 16;

pub struct FieldTypeResolver {
    definitions: Vec<Option<String>>,
}

impl FieldTypeResolver {
    fn new(domain: &Il2cppDomain) -> Self {
        let count = domain
            .assemblies()
            .iter()
            .map(|assembly| assembly.image().get_class_count())
            .sum();
        let mut definitions = vec![None; count];

        for assembly in domain.assemblies() {
            let image = assembly.image();
            let count = image.get_class_count();
            let image_name = image.name();
            diag!("[index] {image_name}: {count} classes");
            for index in 0..count {
                if index % 5000 == 0 {
                    diag_progress!("[index] {image_name}: class {index}/{count}");
                }
                let class = image.get_class(index);
                let Some(definition_index) = definition_index(class.token()) else {
                    continue;
                };
                let Some(slot) = definitions.get_mut(definition_index) else {
                    continue;
                };
                let name = class.il2cpp_type().name();
                if name != UNKNOWN_TYPE && !name.is_empty() {
                    *slot = Some(name.into_owned());
                }
            }
        }

        Self { definitions }
    }

    fn definition(&self, index: u32) -> Option<&str> {
        self.definitions.get(index as usize)?.as_deref()
    }

    pub fn class_name(&self, class: &Il2cppClass) -> Option<&str> {
        self.definitions.get(definition_index(class.token())?)?.as_deref()
    }

    pub fn simple_class_name(&self, class: &Il2cppClass) -> Option<&str> {
        simple_type_name(self.class_name(class)?)
    }

    fn name<'a>(&'a self, ty: &Il2cppType, class: &Il2cppClass) -> Cow<'a, str> {
        if let Some(name) = self.resolve(ty, class, 0) {
            return name;
        }

        // 泛型表未复验（sseilinbu-config 的 switches.generic_tables_verified=false），泛型实例/参数会走到这里。
        // 游戏自身的 il2cpp_type_get_name 在同一份 dump 的"属性/方法"路径上已验证可用
        // （例如 KeyValuePair<TKey,TValue> 的属性打出 TKey、方法参数打出 TKey/TValue）。
        if FIELD_TYPES_API_FALLBACK {
            return Cow::Owned(ty.name().into_owned());
        }

        Cow::Borrowed(UNKNOWN_TYPE)
    }

    fn resolve<'a>(&'a self, ty: &Il2cppType, class: &Il2cppClass, depth: usize) -> Option<Cow<'a, str>> {
        if depth >= MAX_TYPE_DEPTH {
            return None;
        }

        if let Some(name) = primitive_type_name(ty.type_enum()) {
            return Some(Cow::Borrowed(name));
        }

        match ty.type_enum() {
            15 => {
                let element = self.resolve(&ty.element_type()?, class, depth + 1)?;
                Some(Cow::Owned(format!("{element}*")))
            }
            17 | 18 => self.definition(ty.definition_index()?).map(Cow::Borrowed),
            19 | 30 => {
                let (parameter_index, container_index, position) = ty.generic_parameter()?;
                let (class_container, start, count) = class.generic_parameter_range()?;
                if container_index != class_container
                    || position >= count
                    || start.checked_add(position)? != parameter_index
                {
                    return None;
                }

                generic_parameter_name(self.class_name(class)?, count, position).map(Cow::Borrowed)
            }
            20 => {
                let rank = ty.array_rank()? as usize;
                if !(2..=32).contains(&rank) {
                    return None;
                }
                let element = self.resolve(&ty.element_type()?, class, depth + 1)?;
                Some(Cow::Owned(format!("{element}[{}]", ",".repeat(rank - 1))))
            }
            21 => {
                let (definition_index, raw_arguments) = ty.generic_instance()?;
                let definition = self.definition(definition_index)?;
                let arguments = raw_arguments
                    .iter()
                    .map(|argument| self.resolve(argument, class, depth + 1).map(Cow::into_owned))
                    .collect::<Option<Vec<_>>>()?;
                instantiate_generic(definition, &arguments).map(Cow::Owned)
            }
            29 => {
                let element = self.resolve(&ty.element_type()?, class, depth + 1)?;
                Some(Cow::Owned(format!("{element}[]")))
            }
            _ => None,
        }
    }
}

static FIELD_TYPES: OnceLock<FieldTypeResolver> = OnceLock::new();

pub fn type_names(domain: &Il2cppDomain) -> &'static FieldTypeResolver {
    FIELD_TYPES.get_or_init(|| FieldTypeResolver::new(domain))
}

fn definition_index(token: u32) -> Option<usize> {
    token.checked_sub(0x02000001).map(|index| index as usize)
}

fn simple_type_name(name: &str) -> Option<&str> {
    name.rsplit('.').next().filter(|name| !name.is_empty())
}

fn primitive_type_name(type_enum: u8) -> Option<&'static str> {
    Some(match type_enum {
        1 => "System.Void",
        2 => "System.Boolean",
        3 => "System.Char",
        4 => "System.SByte",
        5 => "System.Byte",
        6 => "System.Int16",
        7 => "System.UInt16",
        8 => "System.Int32",
        9 => "System.UInt32",
        10 => "System.Int64",
        11 => "System.UInt64",
        12 => "System.Single",
        13 => "System.Double",
        14 => "System.String",
        22 => "System.TypedReference",
        24 => "System.IntPtr",
        25 => "System.UIntPtr",
        28 => "System.Object",
        _ => return None,
    })
}

fn base_separator(has_base: bool) -> &'static str {
    if has_base {
        ","
    } else {
        " :"
    }
}

fn instantiate_generic(definition: &str, arguments: &[String]) -> Option<String> {
    let open = definition.rfind('<')?;
    if !definition.ends_with('>') {
        return None;
    }

    let prefix = &definition[..open];
    let parameters = &definition[open + 1..definition.len() - 1];
    if prefix.contains(['<', '>'])
        || parameters.is_empty()
        || parameters.contains(['<', '>'])
        || parameters.split(',').count() != arguments.len()
    {
        return None;
    }

    Some(format!("{prefix}<{}>", arguments.join(",")))
}

fn generic_parameter_name(definition: &str, count: u32, position: u32) -> Option<&str> {
    let open = definition.rfind('<')?;
    if !definition.ends_with('>') {
        return None;
    }

    let parameters = &definition[open + 1..definition.len() - 1];
    if parameters.contains(['<', '>']) {
        return None;
    }

    let parameters = parameters.split(',').collect::<Vec<_>>();
    if parameters.len() != count as usize || parameters.iter().any(|name| name.is_empty()) {
        return None;
    }

    parameters.get(position as usize).copied()
}

unsafe fn write_assemblies_list<W: Write>(out: &mut W, domain: &Il2cppDomain) -> io::Result<()> {
    for assembly in domain.assemblies() {
        let image = assembly.image();

        writeln!(
            out,
            "// Assembly {}.dll, class count: {}",
            image.name(),
            image.get_class_count()
        )?;
    }

    writeln!(out)
}

/// 把当前进程内 il2cpp 运行时反射出的结构写成 dump.cs 风格文本。
///
/// # Safety
///
/// 必须在已附加到 il2cpp 运行时的进程内调用；调用方需保证运行时已初始化完成。
pub unsafe fn dump<W: Write>(out: &mut W) -> io::Result<()> {
    diag!("[dump] stage 1: domain + attach_thread");
    let domain = Il2cppDomain::get();
    domain.attach_thread();
    diag!("[dump] stage 2: writing assemblies list");
    write_assemblies_list(out, &domain)?;
    diag!("[dump] stage 3: building type-name index (image/class counts)");
    let field_types = type_names(&domain);
    diag!("[dump] stage 4: type-name index done, building reflector");
    let declaration_reflector = DeclarationReflector::new();
    let mut declaration_fallbacks = 0usize;
    if declaration_reflector.is_none() {
        diag!("property/event reflection is unavailable; using accessor-name fallback");
    }
    diag!("[dump] stage 5: entering class loop");

    for assembly in domain.assemblies() {
        let image = assembly.image();
        let image_name = image.name();
        let class_count = image.get_class_count();
        let log_name: String = image_name.escape_debug().collect();
        let image_started = std::time::Instant::now();
        diag!("[dump] {log_name}: {class_count} classes");

        for i in 0..class_count {
            let class = image.get_class(i);
            if i % 50 == 0 || i + 1 == class_count {
                diag_progress!("[dump] {log_name}: class {i}/{class_count} token=0x{:X}", class.token());
            }
            class.init();
            class.init_methods();

            let namespace = class.namespace();
            let parent = class.parent_class();
            let is_enum = parent.as_ref().and_then(|parent| field_types.class_name(parent)) == Some("System.Enum");
            let is_interface = class.is_interface();

            writeln!(out, "// Assembly: {image_name}.dll, Namespace: {namespace}")?;

            if is_enum {
                let backing = class
                    .fields()
                    .find(|field| field.is_instance() && field.name() == "value__");
                let underlying_kind = backing.map(|field| field.il2cpp_type().type_enum()).unwrap_or(8);
                let underlying_name = backing
                    .map(|field| field_types.name(&field.il2cpp_type(), &class))
                    .unwrap_or(Cow::Borrowed("System.Int32"));

                writeln!(
                    out,
                    "enum {} : {} {{ // Token: 0x{:X}",
                    field_types.class_name(&class).unwrap_or(UNKNOWN_TYPE),
                    underlying_name,
                    class.token()
                )?;
                class
                    .fields()
                    .try_for_each(|field| write_enum_field(out, &field, &class, field_types, underlying_kind))?;
                writeln!(out, "}}\n")?;
                out.flush()?;
                continue;
            }

            write!(
                out,
                "{} {}",
                if is_interface { "interface" } else { "class" },
                field_types.class_name(&class).unwrap_or(UNKNOWN_TYPE)
            )?;

            let mut has_base = false;
            if !is_interface {
                if let Some(parent) = parent {
                    write!(out, " : {}", field_types.class_name(&parent).unwrap_or(UNKNOWN_TYPE))?;
                    has_base = true;
                }
            }

            for interface in class.interfaces() {
                write!(out, "{} {}", base_separator(has_base), interface.il2cpp_type().name())?;
                has_base = true;
            }

            writeln!(out, " {{ // Token: 0x{:X}", class.token())?;

            class
                .fields()
                .iter()
                .try_for_each(|field| write_class_field(out, &field, &class, field_types))?;

            writeln!(out)?;

            let (properties, events) = declaration_reflector
                .as_ref()
                .and_then(|reflector| reflector.collect(&class))
                .unwrap_or_else(|| {
                    declaration_fallbacks += 1;
                    collect_declarations(class.methods())
                });
            write_properties(out, &properties)?;
            write_events(out, &events)?;

            class
                .methods()
                .iter()
                .try_for_each(|method| write_class_method(out, &method))?;

            writeln!(out, "}}\n")?;
            out.flush()?;
        }
        diag!(
            "[dump] {log_name}: done ({class_count} classes in {:.1}s)",
            image_started.elapsed().as_secs_f32()
        );
    }
    diag!("[dump] stage 5 done");

    if declaration_fallbacks != 0 {
        diag!("property/event reflection fell back to accessor names for {declaration_fallbacks} types");
    }

    Ok(())
}

fn write_class_field<W: Write>(
    out: &mut W,
    field: &Il2cppField,
    class: &Il2cppClass,
    field_types: &FieldTypeResolver,
) -> io::Result<()> {
    let field_type = field.il2cpp_type();
    let attrs = field.attrs();

    write!(out, "    ")?;
    prepend_field_modifiers(out, attrs)?;
    write!(out, "{} {}", field_types.name(&field_type, class), field.name())?;

    if attrs & FIELD_ATTRIBUTE_LITERAL != 0 {
        // ponytail: protected literal storage is unsafe; restore values after decoding field metadata.
        write!(out, " = 0")?;
    }

    writeln!(out, "; // Offset: 0x{:X}, Token: 0x{:X}", field.offset(), field.token())
}

fn write_enum_field<W: Write>(
    out: &mut W,
    field: &Il2cppField,
    class: &Il2cppClass,
    field_types: &FieldTypeResolver,
    underlying_kind: u8,
) -> io::Result<()> {
    let name = field.name();
    let field_type = field.il2cpp_type();
    if field.attrs() & FIELD_ATTRIBUTE_LITERAL != 0 {
        writeln!(
            out,
            "    {name} = {}, // {} {name}; // Offset: 0x{:X}, Token: 0x{:X}",
            format_enum_value(underlying_kind, field.static_get_value()),
            field_types.name(&field_type, class),
            field.offset(),
            field.token()
        )
    } else {
        writeln!(
            out,
            "    // {} {name}; // Offset: 0x{:X}, Token: 0x{:X}",
            field_types.name(&field_type, class),
            field.offset(),
            field.token()
        )
    }
}

fn format_enum_value(type_enum: u8, raw: usize) -> String {
    match type_enum {
        4 => (raw as u8 as i8).to_string(),
        5 => (raw as u8).to_string(),
        6 => (raw as u16 as i16).to_string(),
        7 => (raw as u16).to_string(),
        8 => (raw as u32 as i32).to_string(),
        9 => (raw as u32).to_string(),
        10 => (raw as u64 as i64).to_string(),
        11 => (raw as u64).to_string(),
        _ => format!("0x{:X}", raw as u64),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AccessorKind {
    PropertyGet,
    PropertySet,
    EventAdd,
    EventRemove,
    EventRaise,
}

// 字段类型解析失败时回退到游戏 API（il2cpp_type_get_name）。可单独关闭以便定位回归。
const FIELD_TYPES_API_FALLBACK: bool = true;

struct ValueArgument(u64);

impl Il2cppValue for ValueArgument {
    fn as_raw(&self) -> usize {
        &self.0 as *const u64 as usize
    }
}

#[repr(C)]
#[derive(Default)]
struct MonoPropertyInfo {
    reflected_type: *const u8,
    declaring_type: *const u8,
    name: *const u8,
    get_method: *const u8,
    set_method: *const u8,
    attributes: u32,
}

#[repr(C)]
#[derive(Default)]
struct MonoEventInfo {
    declaring_type: *const u8,
    reflected_type: *const u8,
    name: *const u8,
    add_method: *const u8,
    remove_method: *const u8,
    raise_method: *const u8,
    attributes: u32,
    other_methods: *const u8,
}

struct DeclarationReflector {
    get_properties: Il2cppMethod,
    get_events: Il2cppMethod,
}

impl DeclarationReflector {
    unsafe fn new() -> Option<Self> {
        if !sseilinbu_il2cpp_vm::ffi::class_from_name_available() {
            sseilinbu_il2cpp_vm::ffi::probe_class_from_name();
            return None;
        }
        let corlib = sseilinbu_il2cpp_vm::ffi::il2cpp_get_corlib();
        if corlib.is_null() {
            return None;
        }
        let object = Il2cppImage::from(corlib).get_class_by_name("System", "Object")?;
        if object.name().as_ref() != "Object" || object.namespace().as_ref() != "System" {
            diag!(
                "[reflect] System.Object 自校验失败 name={:?} ns={:?}；反射关闭",
                object.name(),
                object.namespace()
            );
            return None;
        }
        let runtime_type = object.reflection_type().try_class()?;

        Some(Self {
            get_properties: find_member_enumerator(&runtime_type, "System.Reflection.PropertyInfo[]")?,
            get_events: find_member_enumerator(&runtime_type, "System.Reflection.EventInfo[]")?,
        })
    }

    unsafe fn collect(&self, class: &Il2cppClass) -> Option<(Vec<PropertyDeclaration>, Vec<EventDeclaration>)> {
        let reflected_type = class.reflection_type();
        if reflected_type.0.is_null() {
            return None;
        }
        let flags = ValueArgument(DECLARED_MEMBER_BINDING_FLAGS);
        let properties = self
            .get_properties
            .invoke::<Il2cppArray>(&reflected_type, &[&flags])
            .ok()?;
        let events = self.get_events.invoke::<Il2cppArray>(&reflected_type, &[&flags]).ok()?;
        if properties.0.is_null() || events.0.is_null() {
            return None;
        }

        let properties = properties
            .as_slice::<*const u8>()
            .iter()
            .copied()
            .map(|property| reflect_property(property))
            .collect::<Option<Vec<_>>>()?;
        let events = events
            .as_slice::<*const u8>()
            .iter()
            .copied()
            .map(|event| reflect_event(event))
            .collect::<Option<Vec<_>>>()?;
        Some((properties, events))
    }
}

fn find_member_enumerator(class: &Il2cppClass, return_type: &str) -> Option<Il2cppMethod> {
    class.methods().find(|method| {
        method.arg_count() == 1
            && method.arg_type(0).name() == "System.Reflection.BindingFlags"
            && method.return_type().name() == return_type
    })
}

unsafe fn reflected_method(method: *const u8) -> Option<Il2cppMethod> {
    if method.is_null() {
        return None;
    }
    let method = method
        .wrapping_add(RUNTIME_METHOD_INFO_METHOD_OFFSET)
        .cast::<*const u8>()
        .read_unaligned();
    (!method.is_null()).then_some(Il2cppMethod(method))
}

fn reflected_name(name: *const u8) -> Option<String> {
    if name.is_null() {
        return None;
    }
    let name = Il2cppString::from(name as usize).to_string();
    (!name.is_empty()).then_some(name)
}

unsafe fn reflect_property(property: *const u8) -> Option<PropertyDeclaration> {
    if !sseilinbu_il2cpp_vm::ffi::reflection_available() {
        return None;
    }
    if property.is_null() {
        return None;
    }
    let mut info = MonoPropertyInfo::default();
    sseilinbu_il2cpp_vm::ffi::mono_property_get_info(
        property,
        (&mut info as *mut MonoPropertyInfo).cast(),
        PROPERTY_INFO_ACCESSORS_AND_NAME,
    );
    let name = reflected_name(info.name)?;
    let getter = reflected_method(info.get_method);
    let setter = reflected_method(info.set_method).filter(|method| method.arg_count() != 0);
    (getter.is_some() || setter.is_some()).then_some(PropertyDeclaration { name, getter, setter })
}

unsafe fn reflect_event(event: *const u8) -> Option<EventDeclaration> {
    if !sseilinbu_il2cpp_vm::ffi::events_available() {
        return None;
    }
    if event.is_null() {
        return None;
    }
    let mut info = MonoEventInfo::default();
    sseilinbu_il2cpp_vm::ffi::mono_event_get_info(event, (&mut info as *mut MonoEventInfo).cast());
    let name = reflected_name(info.name)?;
    let add = reflected_method(info.add_method).filter(|method| method.arg_count() != 0);
    let remove = reflected_method(info.remove_method).filter(|method| method.arg_count() != 0);
    let raise = reflected_method(info.raise_method);
    (add.is_some() || remove.is_some() || raise.is_some()).then_some(EventDeclaration {
        name,
        add,
        remove,
        raise,
    })
}

struct PropertyDeclaration {
    name: String,
    getter: Option<Il2cppMethod>,
    setter: Option<Il2cppMethod>,
}

struct EventDeclaration {
    name: String,
    add: Option<Il2cppMethod>,
    remove: Option<Il2cppMethod>,
    raise: Option<Il2cppMethod>,
}

fn accessor_name(method_name: &str) -> Option<(AccessorKind, String)> {
    let (qualifier, simple_name) = method_name.rsplit_once('.').unwrap_or(("", method_name));
    let (kind, member_name) = [
        (AccessorKind::PropertyGet, "get_"),
        (AccessorKind::PropertySet, "set_"),
        (AccessorKind::EventAdd, "add_"),
        (AccessorKind::EventRemove, "remove_"),
        (AccessorKind::EventRaise, "raise_"),
    ]
    .into_iter()
    .find_map(|(kind, prefix)| simple_name.strip_prefix(prefix).map(|name| (kind, name)))?;
    if member_name.is_empty() {
        return None;
    }
    Some((
        kind,
        if qualifier.is_empty() {
            member_name.to_string()
        } else {
            format!("{qualifier}.{member_name}")
        },
    ))
}

fn collect_declarations(
    methods: impl IntoIterator<Item = Il2cppMethod>,
) -> (Vec<PropertyDeclaration>, Vec<EventDeclaration>) {
    let mut properties = Vec::new();
    let mut property_indexes = HashMap::new();
    let mut events = Vec::new();
    let mut event_indexes = HashMap::new();

    // ponytail: keep the old name heuristic only as a fallback when runtime reflection fails.
    for method in methods {
        if method.attrs() & METHOD_ATTRIBUTE_SPECIAL_NAME == 0 {
            continue;
        }
        let Some((kind, name)) = accessor_name(&method.name()) else {
            continue;
        };
        match kind {
            AccessorKind::PropertyGet | AccessorKind::PropertySet => {
                let arity = if kind == AccessorKind::PropertySet {
                    let Some(arity) = method.arg_count().checked_sub(1) else {
                        continue;
                    };
                    arity
                } else {
                    method.arg_count()
                };
                let key = (name.clone(), arity);
                let index = *property_indexes.entry(key).or_insert_with(|| {
                    let index = properties.len();
                    properties.push(PropertyDeclaration {
                        name,
                        getter: None,
                        setter: None,
                    });
                    index
                });
                match kind {
                    AccessorKind::PropertyGet => {
                        properties[index].getter.get_or_insert(method);
                    }
                    AccessorKind::PropertySet => {
                        properties[index].setter.get_or_insert(method);
                    }
                    _ => unreachable!(),
                }
            }
            AccessorKind::EventAdd | AccessorKind::EventRemove | AccessorKind::EventRaise => {
                if kind != AccessorKind::EventRaise && method.arg_count() == 0 {
                    continue;
                }
                let index = *event_indexes.entry(name.clone()).or_insert_with(|| {
                    let index = events.len();
                    events.push(EventDeclaration {
                        name,
                        add: None,
                        remove: None,
                        raise: None,
                    });
                    index
                });
                match kind {
                    AccessorKind::EventAdd => {
                        events[index].add.get_or_insert(method);
                    }
                    AccessorKind::EventRemove => {
                        events[index].remove.get_or_insert(method);
                    }
                    AccessorKind::EventRaise => {
                        events[index].raise.get_or_insert(method);
                    }
                    _ => unreachable!(),
                }
            }
        }
    }

    (properties, events)
}

fn write_properties<W: Write>(out: &mut W, properties: &[PropertyDeclaration]) -> io::Result<()> {
    if properties.is_empty() {
        return Ok(());
    }
    writeln!(out, "    // Properties")?;
    for property in properties {
        let method = property.getter.or(property.setter).unwrap();
        let type_name = if let Some(getter) = property.getter {
            getter.return_type().name()
        } else {
            let setter = property.setter.unwrap();
            setter.arg_type(setter.arg_count() - 1).name()
        };
        write!(out, "    ")?;
        prepend_method_modifiers(out, method.attrs())?;
        write!(out, "{type_name} {} {{", property.name)?;
        if property.getter.is_some() {
            write!(out, " get;")?;
        }
        if property.setter.is_some() {
            write!(out, " set;")?;
        }
        writeln!(out, " }}")?;
    }
    writeln!(out)
}

fn write_events<W: Write>(out: &mut W, events: &[EventDeclaration]) -> io::Result<()> {
    if events.is_empty() {
        return Ok(());
    }
    writeln!(out, "    // Events")?;
    for event in events {
        let method = event.add.or(event.remove).or(event.raise).unwrap();
        let type_name = event
            .add
            .or(event.remove)
            .map(|accessor| accessor.arg_type(accessor.arg_count() - 1).name())
            .unwrap_or(Cow::Borrowed(UNKNOWN_TYPE));
        write!(out, "    ")?;
        prepend_method_modifiers(out, method.attrs())?;
        writeln!(out, "event {type_name} {};", event.name)?;
    }
    writeln!(out)
}

fn write_class_method<W: Write>(out: &mut W, method: &Il2cppMethod) -> io::Result<()> {
    write!(
        out,
        "    // RVA: 0x{:X}\n    ",
        if method.address() != 0 {
            method.address() - sseilinbu_il2cpp_vm::ffi::base()
        } else {
            0
        }
    )?;

    prepend_method_modifiers(out, method.attrs())?;
    write!(out, "{} {}(", method.return_type().name(), method.name())?;

    for i in 0..method.arg_count() {
        if i != 0 {
            write!(out, ", ")?;
        }
        write!(out, "{} {}", method.arg_type(i).name(), method.arg_name(i))?;
    }

    write!(out, ") {{}}")?;
    if let Some(slot) = method.slot() {
        write!(out, " // Slot: {slot}")?;
    }
    writeln!(out, "\n")
}

fn prepend_field_modifiers<W: Write>(out: &mut W, attrs: u32) -> io::Result<()> {
    match attrs & FIELD_ATTRIBUTE_FIELD_ACCESS_MASK {
        FIELD_ATTRIBUTE_PUBLIC => write!(out, "public "),
        FIELD_ATTRIBUTE_PRIVATE => write!(out, "private "),
        FIELD_ATTRIBUTE_FAMILY => write!(out, "protected "),
        FIELD_ATTRIBUTE_ASSEMBLY | FIELD_ATTRIBUTE_FAM_AND_ASSEM => {
            write!(out, "internal ")
        }
        FIELD_ATTRIBUTE_FAM_OR_ASSEM => write!(out, "protected internal "),
        _ => Ok(()),
    }?;

    if attrs & FIELD_ATTRIBUTE_LITERAL != 0 {
        write!(out, "const ")?;
    } else if attrs & FIELD_ATTRIBUTE_STATIC != 0 {
        write!(out, "static ")?;
    }

    if attrs & FIELD_ATTRIBUTE_INIT_ONLY != 0 {
        write!(out, "readonly ")?;
    }

    Ok(())
}

fn prepend_method_modifiers<W: Write>(out: &mut W, attrs: u32) -> io::Result<()> {
    match attrs & METHOD_ATTRIBUTE_MEMBER_ACCESS_MASK {
        METHOD_ATTRIBUTE_PUBLIC => write!(out, "public "),
        METHOD_ATTRIBUTE_PRIVATE => write!(out, "private "),
        METHOD_ATTRIBUTE_FAMILY => write!(out, "protected "),
        METHOD_ATTRIBUTE_ASSEM | METHOD_ATTRIBUTE_FAM_AND_ASSEM => {
            write!(out, "internal ")
        }
        METHOD_ATTRIBUTE_FAM_OR_ASSEM => write!(out, "protected internal "),
        _ => Ok(()),
    }?;

    if attrs & METHOD_ATTRIBUTE_STATIC != 0 {
        write!(out, "static ")?;
    }
    if attrs & METHOD_ATTRIBUTE_ABSTRACT != 0 {
        write!(out, "abstract ")?;
        if attrs & METHOD_ATTRIBUTE_VTABLE_LAYOUT_MASK == METHOD_ATTRIBUTE_REUSE_SLOT {
            write!(out, "override ")?;
        }
    } else if attrs & METHOD_ATTRIBUTE_FINAL != 0 {
        if attrs & METHOD_ATTRIBUTE_VTABLE_LAYOUT_MASK == METHOD_ATTRIBUTE_REUSE_SLOT {
            write!(out, "sealed override ")?;
        }
    } else if attrs & METHOD_ATTRIBUTE_VIRTUAL != 0 {
        if attrs & METHOD_ATTRIBUTE_VTABLE_LAYOUT_MASK == METHOD_ATTRIBUTE_NEW_SLOT {
            write!(out, "virtual ")?;
        } else {
            write!(out, "override ")?;
        }
    }
    if attrs & METHOD_ATTRIBUTE_PINVOKE_IMPL != 0 {
        write!(out, "extern ")?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_only_proven_type_shapes() {
        assert_eq!(simple_type_name("Outer.Middle.Inner"), Some("Inner"));
        assert_eq!(simple_type_name("Outer."), None);
        assert_eq!(primitive_type_name(8), Some("System.Int32"));
        assert_eq!(primitive_type_name(19), None);
        assert_eq!(
            generic_parameter_name("System.Collections.Generic.Dictionary<TKey,TValue>", 2, 1),
            Some("TValue")
        );
        assert_eq!(generic_parameter_name("System.Tuple<T>", 2, 0), None);
        assert_eq!(
            instantiate_generic(
                "System.Collections.Generic.Dictionary<TKey,TValue>",
                &["System.String".into(), "System.Int32".into()]
            ),
            Some("System.Collections.Generic.Dictionary<System.String,System.Int32>".into())
        );
        assert_eq!(
            instantiate_generic(
                "System.Collections.Generic.Dictionary<TKey,TValue>.Enumerator",
                &["System.String".into()]
            ),
            None
        );
    }

    #[test]
    fn restores_enum_storage_and_accessor_names() {
        assert_eq!(base_separator(false), " :");
        assert_eq!(base_separator(true), ",");
        assert_eq!(format_enum_value(4, 0xFF), "-1");
        assert_eq!(format_enum_value(8, u32::MAX as usize), "-1");
        assert_eq!(format_enum_value(9, u32::MAX as usize), "4294967295");
        assert_eq!(format_enum_value(11, usize::MAX), u64::MAX.to_string());
        assert_eq!(
            accessor_name("Game.IFoo.get_Value"),
            Some((AccessorKind::PropertyGet, "Game.IFoo.Value".into()))
        );
        assert_eq!(
            accessor_name("add_Changed"),
            Some((AccessorKind::EventAdd, "Changed".into()))
        );
        assert_eq!(accessor_name("op_Addition"), None);
    }

    #[test]
    fn matches_mono_reflection_info_layouts() {
        assert_eq!(std::mem::size_of::<MonoPropertyInfo>(), 48);
        assert_eq!(std::mem::offset_of!(MonoPropertyInfo, name), 16);
        assert_eq!(std::mem::offset_of!(MonoPropertyInfo, get_method), 24);
        assert_eq!(std::mem::offset_of!(MonoPropertyInfo, set_method), 32);
        assert_eq!(std::mem::size_of::<MonoEventInfo>(), 64);
        assert_eq!(std::mem::offset_of!(MonoEventInfo, name), 16);
        assert_eq!(std::mem::offset_of!(MonoEventInfo, add_method), 24);
        assert_eq!(std::mem::offset_of!(MonoEventInfo, remove_method), 32);
        assert_eq!(std::mem::offset_of!(MonoEventInfo, raise_method), 40);
    }
}
