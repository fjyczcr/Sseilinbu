mod array;
mod assembly;
pub mod attributes;
mod class;
mod domain;
mod exception;
mod field;
mod image;
mod method;
mod object;
mod string;

use crate::ffi::*;
use crate::util::{as_cstr, cstr, read_memory};
use std::borrow::Cow;
use std::mem;

pub use array::Il2cppArray;
pub use assembly::Assembly;
pub use class::{Il2cppClass, Il2cppFields, Il2cppMethods};
pub use domain::Il2cppDomain;
pub use exception::Il2cppException;
pub use field::Il2cppField;
pub use image::Il2cppImage;
pub use method::Il2cppMethod;
pub use object::Il2cppObject;
pub use string::Il2cppString;

pub trait Il2cppValue {
    fn as_raw(&self) -> usize;
}

impl<T: Copy + Into<usize>> Il2cppValue for T {
    fn as_raw(&self) -> usize {
        (*self).into()
    }
}

// 7.2: ROOT_DOMAIN+0x68；具体偏移由配置提供（globals.generic_class_segment_offset）。
// The segment's internal layout (entries at +8, stride 32) is NOT re-verified yet.
fn generic_class_segment() -> usize {
    crate::ffi::root_domain().wrapping_add(sseilinbu_il2cpp_config::globals().generic_class_segment_offset)
}
// 7.1 的泛型参数/容器表编码在 7.2 未复验，相关解码已移除；
// 调用方（dumpcs-gen）按“未知”回退到普通类型名。重新取证后再按配置加回。

#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct Il2cppType(*const u128);

impl Il2cppType {
    fn data_index(&self) -> Option<u32> {
        read_memory(self.0.cast())
    }

    fn data_pointer(&self) -> Option<*const u8> {
        read_memory(self.0.cast())
    }

    fn generic_class(&self) -> Option<*const u8> {
        if self.type_enum() != 21 {
            return None;
        }

        let index = read_memory::<i32>(self.0.cast())?;
        let segment = read_memory::<*const u8>((crate::util::base() + generic_class_segment()) as *const *const u8)?;
        let entries = read_memory::<*const u8>(segment.wrapping_add(8).cast())?;
        let offset = (index as isize).checked_mul(32)?;
        let generic_class = (entries as usize).checked_add_signed(offset)? as *const u8;
        read_memory::<u32>(generic_class.cast())?;
        Some(generic_class)
    }

    pub fn definition_index(&self) -> Option<u32> {
        matches!(self.type_enum(), 17 | 18).then(|| self.data_index()).flatten()
    }

    pub fn generic_parameter(&self) -> Option<(u32, u32, u32)> {
        // 泛型参数表未复验（见文件头注释）；返回 None 让调用方回退到普通类型名。
        None
    }

    pub fn element_type(&self) -> Option<Self> {
        let data = self.data_pointer()?;
        let element = match self.type_enum() {
            15 | 29 => data.cast(),
            20 => read_memory::<*const u128>(data.cast())?,
            _ => return None,
        };

        (!element.is_null()).then_some(Self(element))
    }

    pub fn array_rank(&self) -> Option<u8> {
        (self.type_enum() == 20)
            .then(|| {
                let array = self.data_pointer()?;
                read_memory(array.wrapping_add(8).cast())
            })
            .flatten()
    }

    pub fn generic_instance(&self) -> Option<(u32, Vec<Self>)> {
        if !sseilinbu_il2cpp_config::switches().generic_tables_verified {
            return None;
        }
        let generic_class = self.generic_class()?;
        let definition_index = read_memory::<u32>(generic_class.cast())?;
        let instance = read_memory::<*const u8>(generic_class.wrapping_add(8).cast())?;
        let count = read_memory::<u32>(instance.cast())? as usize;
        if count == 0 || count > sseilinbu_il2cpp_config::generic_layout().max_arguments {
            return None;
        }

        let argv = read_memory::<*const *const u128>(instance.wrapping_add(8).cast())?;
        let mut arguments = Vec::with_capacity(count);
        for index in 0..count {
            let argument = read_memory(argv.wrapping_add(index))?;
            if argument.is_null() {
                return None;
            }
            arguments.push(Self(argument));
        }

        Some((definition_index, arguments))
    }

    pub fn name(&self) -> Cow<'static, str> {
        unsafe {
            if self.type_enum() == 15 {
                let Some(element) = self.element_type() else {
                    return Cow::Borrowed("<unknown>*");
                };

                return Cow::Owned(format!("{}*", element.name()));
            }

            let class = il2cpp_class_from_il2cpp_type(self.0.cast(), true);
            if class.is_null() {
                return Cow::Borrowed("<unknown>");
            }

            let class_type = il2cpp_class_get_type(class);
            if class_type.is_null() {
                return Cow::Borrowed("<unknown>");
            }

            cstr(il2cpp_type_get_name(class_type))
        }
    }

    pub fn attrs(&self) -> u32 {
        read_memory(self.0.wrapping_byte_add(8).cast()).unwrap_or_default()
    }

    pub fn type_enum(&self) -> u8 {
        read_memory(self.0.cast::<u8>().wrapping_add(10)).unwrap_or_default()
    }

    pub fn to_class(&self) -> Il2cppClass {
        unsafe { Il2cppClass(il2cpp_class_from_il2cpp_type(self.0.cast(), true)) }
    }

    pub fn to_class_checked(&self) -> Option<Il2cppClass> {
        let class = unsafe { il2cpp_class_from_il2cpp_type(self.0.cast(), false) };
        ((class as usize) != 0).then_some(Il2cppClass(class))
    }

    pub fn reflection_type(&self) -> Il2cppObject {
        unsafe { Il2cppObject(il2cpp_type_get_object(self.0)) }
    }
}

pub struct Void;

impl From<usize> for Void {
    fn from(_: usize) -> Self {
        Self
    }
}
