pub mod ffi;
mod util;
pub mod vm;

pub use util::{cstr, debug_log};

use std::io::Write;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// 结构化事件日志路径；未设置时只写文本日志。
const EVENT_LOG_ENV: &str = "SSEILINBU_EVENT_LOG";

static EVENT_LOG: OnceLock<Mutex<Option<std::fs::File>>> = OnceLock::new();

#[doc(hidden)]
pub fn event_log(message: &str, level: &str) {
    let slot = EVENT_LOG.get_or_init(|| {
        let file = std::env::var_os(EVENT_LOG_ENV)
            .filter(|path| !path.is_empty())
            .and_then(|path| std::fs::OpenOptions::new().create(true).append(true).open(path).ok());
        Mutex::new(file)
    });
    let Ok(mut guard) = slot.lock() else {
        return;
    };
    let Some(file) = guard.as_mut() else {
        return;
    };
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis())
        .unwrap_or(0);
    let _ = writeln!(
        file,
        "{{\"ts\":{timestamp},\"level\":\"{}\",\"message\":\"{}\"}}",
        json_escape(level),
        json_escape(message)
    );
}

fn json_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            character if (character as u32) < 0x20 => {
                escaped.push_str(&format!("\\u{:04x}", character as u32));
            }
            character => escaped.push(character),
        }
    }
    escaped
}

/// 诊断输出：结构化事件 + 文本日志；控制台由启动器 tail 事件日志统一渲染。
#[macro_export]
macro_rules! diag {
    ($($arg:tt)*) => {{
        let message = format!($($arg)*);
        $crate::event_log(&message, "info");
        $crate::debug_log(&message);
    }};
}

/// 进度输出：与 `diag!` 相同，但 level 为 `progress`，GUI 可单独过滤。
#[macro_export]
macro_rules! diag_progress {
    ($($arg:tt)*) => {{
        let message = format!($($arg)*);
        $crate::event_log(&message, "progress");
        $crate::debug_log(&message);
    }};
}

pub fn read_process_memory<T: Copy>(address: usize) -> Option<T> {
    util::read_memory(address as *const T)
}

pub fn write_process_memory<T: Copy>(address: *mut T, value: T) -> bool {
    util::write_memory(address, value)
}

#[cfg(test)]
mod tests {
    use super::json_escape;

    #[test]
    fn json_escape_quotes_and_controls() {
        assert_eq!(json_escape("a\"b\\c\n"), "a\\\"b\\\\c\\n");
        assert_eq!(json_escape("\u{1}"), "\\u0001");
    }
}
