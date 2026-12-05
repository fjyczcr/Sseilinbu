pub mod ffi;
mod util;
pub mod vm;

pub use util::{cstr, debug_log};

/// 诊断输出双写：控制台 eprintln + dump-debug.log 文件追加（控制台闪退时靠文件留证据）。
#[macro_export]
macro_rules! diag {
    ($($arg:tt)*) => {{
        eprintln!($($arg)*);
        $crate::debug_log(&format!($($arg)*));
    }};
}

/// 动态进度行：控制台用 \r 覆盖当前行，文件仍逐行完整记录（可 tail -f 实时看）。
#[macro_export]
macro_rules! diag_progress {
    ($($arg:tt)*) => {{
        let message = format!($($arg)*);
        use std::io::Write;
        let _ = write!(std::io::stderr(), "\r{message}");
        let _ = std::io::stderr().flush();
        $crate::debug_log(&message);
    }};
}

pub fn read_process_memory<T: Copy>(address: usize) -> Option<T> {
    util::read_memory(address as *const T)
}

pub fn write_process_memory<T: Copy>(address: *mut T, value: T) -> bool {
    util::write_memory(address, value)
}
