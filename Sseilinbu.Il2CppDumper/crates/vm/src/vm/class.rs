use super::*;

#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct Il2cppClass(pub *const u8);

pub struct Il2cppFields {
    class: *const u8,
    iter: usize,
}

impl Il2cppFields {
    pub fn iter(&self) -> Self {
        Self {
            class: self.class,
            iter: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.iter().count()
    }

    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }
}

impl Iterator for Il2cppFields {
    type Item = Il2cppField;

    fn next(&mut self) -> Option<Self::Item> {
        let field = unsafe { il2cpp_class_get_field_iter(self.class, &mut self.iter) };
        (!field.is_null()).then_some(Il2cppField(field))
    }
}

pub struct Il2cppMethods {
    class: *const u8,
    iter: usize,
}

impl Il2cppMethods {
    pub fn iter(&self) -> Self {
        Self {
            class: self.class,
            iter: 0,
        }
    }
}

impl Iterator for Il2cppMethods {
    type Item = Il2cppMethod;

    fn next(&mut self) -> Option<Self::Item> {
        let method = unsafe { il2cpp_class_get_method_iter(self.class, &mut self.iter) };
        (!method.is_null()).then_some(Il2cppMethod(method))
    }
}

impl std::fmt::Debug for Il2cppClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.il2cpp_type().name())
    }
}

impl Il2cppClass {
    pub fn init(&self) {
        // Current field/method iterators initialize the class lazily.
    }

    pub fn init_methods(&self) {
        // Current field/method iterators initialize the class lazily.
    }

    pub fn from_type_definition_index(index: u32) -> Option<Self> {
        let class = unsafe { class_from_type_definition_index(index) };
        ((class as usize) != 0).then_some(Self(class))
    }

    pub fn init_runtime(&self) {
        unsafe { il2cpp_runtime_class_init(self.0) };
    }

    pub fn flags(&self) -> u32 {
        unsafe { il2cpp_class_get_flags(self.0) }
    }

    pub fn name(&self) -> Cow<'static, str> {
        unsafe { cstr(il2cpp_class_get_type_definition_name(self.0)) }
    }

    pub fn namespace(&self) -> Cow<'static, str> {
        unsafe { cstr(il2cpp_class_get_namespace(self.0)) }
    }

    pub fn image(&self) -> Il2cppImage {
        unsafe { Il2cppImage::from(il2cpp_class_get_image(self.0)) }
    }

    pub fn parent_class(&self) -> Option<Self> {
        let ptr = unsafe { il2cpp_class_get_parent(self.0) };
        ((ptr as usize) != 0).then_some(Self(ptr))
    }

    pub fn is_interface(&self) -> bool {
        unsafe { il2cpp_class_is_interface(self.0) }
    }

    pub fn get_generic_argument(&self, index: usize) -> Il2cppType {
        unsafe { Il2cppType(il2cpp_class_get_generic_arg_type(self.0, index).cast()) }
    }

    pub fn get_generic_argument_count(&self) -> usize {
        unsafe { il2cpp_class_get_generic_arg_count(self.0) }
    }

    pub fn interfaces(&self) -> Vec<Il2cppClass> {
        let mut interfaces = Vec::new();
        let mut iter = 0;
        loop {
            let interface = unsafe { il2cpp_class_get_interfaces(self.0, &mut iter) };
            if interface.is_null() {
                return interfaces;
            }
            interfaces.push(Il2cppClass(interface));
        }
    }

    pub fn fields(&self) -> Il2cppFields {
        Il2cppFields { class: self.0, iter: 0 }
    }

    pub fn methods(&self) -> Il2cppMethods {
        Il2cppMethods { class: self.0, iter: 0 }
    }

    pub fn find_method(&self, name: &str, arg_types: &[&str]) -> Option<Il2cppMethod> {
        self.init();
        self.init_methods();

        for method in self.methods() {
            if method.name() == name && method.arg_count() == arg_types.len() {
                let fail = arg_types
                    .iter()
                    .enumerate()
                    .any(|(i, expected)| method.arg_type(i).name() != *expected);
                if !fail {
                    return Some(Il2cppMethod(method.0));
                }
            }
        }

        None
    }

    pub fn get_method(&self, name: &str, arg_count: i32) -> Option<Il2cppMethod> {
        self.init();
        self.init_methods();

        let ptr = unsafe { il2cpp_class_get_method_from_name(self.0, as_cstr!(name) as *const i8, arg_count) };

        (ptr as usize != 0).then_some(Il2cppMethod(ptr))
    }

    pub fn il2cpp_type(&self) -> Il2cppType {
        unsafe { Il2cppType(il2cpp_class_get_type(self.0)) }
    }

    pub fn reflection_type(&self) -> Il2cppObject {
        self.il2cpp_type().reflection_type()
    }

    pub fn token(&self) -> u32 {
        unsafe { il2cpp_class_get_token(self.0) }
    }

    pub fn generic_parameter_range(&self) -> Option<(u32, u32, u32)> {
        // 泛型容器表在 7.2 未复验；返回 None 让调用方回退到普通类型名。
        None
    }
}
