use std::{
    borrow::Cow,
    fs::OpenOptions,
    io::Write as _,
    mem::size_of,
    sync::{Mutex, OnceLock},
};

use windows::Win32::System::Memory::{VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_GUARD, PAGE_NOACCESS};
use windows::{core::PCSTR, Win32::System::LibraryLoader::GetModuleHandleA};

static BASE: OnceLock<usize> = OnceLock::new();

#[inline]
pub fn base() -> usize {
    *BASE.get_or_init(|| unsafe { GetModuleHandleA(PCSTR::null()).unwrap().0 as usize })
}

/// # Safety
///
/// `s` 必须是以 NUL 结尾、生命周期覆盖返回值的有效 C 字符串。
#[inline]
pub unsafe fn cstr(s: *const i8) -> Cow<'static, str> {
    std::ffi::CStr::from_ptr(s).to_string_lossy()
}

pub(crate) fn read_memory<T: Copy>(ptr: *const T) -> Option<T> {
    if ptr.is_null() {
        return None;
    }

    let start = ptr as usize;
    let end = start.checked_add(size_of::<T>())?;
    let mut info = MEMORY_BASIC_INFORMATION::default();
    let queried = unsafe { VirtualQuery(Some(ptr.cast()), &mut info, size_of::<MEMORY_BASIC_INFORMATION>()) };
    let protection = info.Protect.0;
    let region_start = info.BaseAddress as usize;
    let region_end = region_start.checked_add(info.RegionSize)?;

    if queried == 0
        || info.State != MEM_COMMIT
        || protection & (PAGE_GUARD.0 | PAGE_NOACCESS.0) != 0
        || start < region_start
        || end > region_end
    {
        return None;
    }

    Some(unsafe { ptr.read_unaligned() })
}

pub(crate) fn write_memory<T: Copy>(ptr: *mut T, value: T) -> bool {
    if ptr.is_null() {
        return false;
    }

    let start = ptr as usize;
    let Some(end) = start.checked_add(size_of::<T>()) else {
        return false;
    };
    let mut info = MEMORY_BASIC_INFORMATION::default();
    let queried = unsafe { VirtualQuery(Some(ptr.cast()), &mut info, size_of::<MEMORY_BASIC_INFORMATION>()) };
    let protection = info.Protect.0;
    let region_start = info.BaseAddress as usize;
    let Some(region_end) = region_start.checked_add(info.RegionSize) else {
        return false;
    };

    if queried == 0
        || info.State != MEM_COMMIT
        || protection & (PAGE_GUARD.0 | PAGE_NOACCESS.0) != 0
        || start < region_start
        || end > region_end
    {
        return false;
    }

    unsafe { ptr.write_unaligned(value) };
    true
}

static DEBUG_LOG_LOCK: Mutex<()> = Mutex::new(());

/// 诊断日志：优先写启动器指定的 `SSEILINBU_LOG_PATH`，否则写系统临时目录。
/// 注入后 current_exe = 游戏 exe，但本函数绝不向游戏目录写文件。
pub fn debug_log(message: &str) {
    let _guard = match DEBUG_LOG_LOCK.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let path = std::env::var_os("SSEILINBU_LOG_PATH")
        .filter(|value| !value.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("sseilinbu-dump-debug.log"));
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(file, "{message}");
    }
}

macro_rules! import {
    ($name:ident($($arg_name:ident: $arg_type:ty),*) -> $ret_type:ty) => {
        #[allow(clippy::missing_safety_doc)]
        pub unsafe fn $name($($arg_name: $arg_type,)*) -> $ret_type {
            // 地址来自运行时配置（sseilinbu-config），只解析一次。
            static ADDRESS: ::std::sync::OnceLock<usize> = ::std::sync::OnceLock::new();
            let address = *ADDRESS.get_or_init(|| ::sseilinbu_il2cpp_config::import(stringify!($name)));
            type FuncType = unsafe extern "system" fn($($arg_type,)*) -> $ret_type;
            ::std::mem::transmute::<usize, FuncType>($crate::util::base() + address)($($arg_name,)*)
        }
    };
}

macro_rules! as_cstr {
    ($s:expr) => {
        ::std::ffi::CString::new($s).unwrap().to_bytes_with_nul().as_ptr()
    };
}

pub(crate) use as_cstr;
pub(crate) use import;
