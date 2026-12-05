use super::*;

#[repr(transparent)]
pub struct Il2cppString(pub *const u8);

impl Il2cppValue for Il2cppString {
    fn as_raw(&self) -> usize {
        self.0 as usize
    }
}

impl std::fmt::Display for Il2cppString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_string())
    }
}

impl From<usize> for Il2cppString {
    fn from(value: usize) -> Self {
        Self(value as *const u8)
    }
}

impl Il2cppString {
    pub fn new(value: &str) -> Self {
        let text = std::ffi::CString::new(value).unwrap_or_default();
        Self(unsafe { il2cpp_string_new(text.as_ptr()) })
    }

    pub fn len(&self) -> usize {
        unsafe { *self.0.wrapping_add(16).cast::<u32>() as usize }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    // We can't implement a cheap, copy-less conversion because of utf-16, sigh
    #[allow(clippy::inherent_to_string_shadow_display)]
    pub fn to_string(&self) -> String {
        unsafe {
            String::from_utf16(std::slice::from_raw_parts(
                self.0.wrapping_add(20).cast::<u16>(),
                self.len(),
            ))
            .unwrap_or_default()
        }
    }
}
