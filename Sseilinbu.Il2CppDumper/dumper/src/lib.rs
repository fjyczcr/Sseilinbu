//! `sseilinbu-dumper.dll`：静态 proto 生成入口（被启动器调用）。
//!
//! 职责：读 exe + 元数据 + keys，还原 schema；可选合并运行时 dump.proto 的
//! 字段号/类型；按项目现有格式写出 .proto。

use std::ffi::{c_char, CStr};
use std::path::Path;

fn cstr<'a>(p: *const c_char) -> Result<&'a str, String> {
    if p.is_null() {
        return Err("空指针参数".into());
    }
    unsafe { CStr::from_ptr(p) }
        .to_str()
        .map_err(|e| format!("参数不是 UTF-8: {e}"))
}

unsafe fn write_err(buf: *mut c_char, len: usize, msg: &str) {
    if buf.is_null() || len == 0 {
        return;
    }
    let bytes = msg.as_bytes();
    let n = bytes.len().min(len - 1);
    std::ptr::copy_nonoverlapping(bytes.as_ptr() as *const c_char, buf, n);
    *buf.add(n) = 0;
}

fn today() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

fn run(game: &str, keys: &str, runtime: &str, out: &str, infer_oneofs: bool) -> Result<(), String> {
    let (exe, global, startup) = sseilinbu_il2cpp_static::game::layout(Path::new(game))?;
    let keys = sseilinbu_il2cpp_static::keys::Keys::load(Path::new(keys))?;
    let md = sseilinbu_il2cpp_static::metadata::Metadata::open(&exe, &global, &startup, keys)?;

    let mut sc = sseilinbu_il2cpp_static::schema::Schema::new(&md)?;
    sc.build()?;
    let indexes: Vec<u32> = sc.message_set.iter().copied().collect();
    let mut msgs = Vec::with_capacity(indexes.len());
    for i in indexes {
        msgs.push(sc.message(i)?);
    }
    if !runtime.is_empty() {
        let text = std::fs::read_to_string(runtime).map_err(|e| format!("读 {runtime} 失败: {e}"))?;
        let rt = sseilinbu_il2cpp_static::runtime_proto::RuntimeProto::parse(&text);
        let extra: std::collections::HashSet<String> = sc.enums()?.into_iter().map(|e| e.name).collect();
        sseilinbu_il2cpp_static::schema::merge_runtime(&mut msgs, &rt, &extra);
    }
    // `full` 的静态 seed pass 会传 false：先把完整的 `?` 留给运行时探针，
    // 等 runtime proto 合并后再统一推断；纯 static / 最终 patched pass 传 true。
    if infer_oneofs {
        sseilinbu_il2cpp_static::schema::infer_oneof_case_types(&mut msgs);
    }
    let enums = sc.referenced_enums(&msgs)?;

    // 静态阶段仍未解析字段的消息清单：运行时探针只跑这些消息。
    // 除了没有号，oneof case 类型未知（ty == "?"，渲染成注释、不写字段）也要算进来，
    // 否则这条消息不会被探针覆盖，合并时永远补不上 case 的类型与号。
    let mut unresolved = String::new();
    for msg in &msgs {
        if msg.fields.iter().any(|f| f.number.is_none() || f.ty == "?") {
            unresolved.push_str(&msg.name);
            unresolved.push('\n');
        }
    }
    let list_path = Path::new(out).with_extension("unresolved.txt");
    std::fs::write(&list_path, &unresolved).map_err(|e| format!("写 {} 失败: {e}", list_path.display()))?;

    let text = sseilinbu_il2cpp_static::schema::render(&msgs, &enums, &md.exe.version(), &today());
    std::fs::write(out, text).map_err(|e| format!("写 {out} 失败: {e}"))
}

unsafe fn dump_entry(
    game: *const c_char,
    keys: *const c_char,
    runtime: *const c_char,
    out: *const c_char,
    err: *mut c_char,
    err_len: usize,
    infer_oneofs: bool,
) -> i32 {
    let result = std::panic::catch_unwind(|| {
        let game = cstr(game)?;
        let keys = cstr(keys)?;
        let runtime = cstr(runtime)?;
        let out = cstr(out)?;
        run(game, keys, runtime, out, infer_oneofs)
    });
    match result {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            unsafe { write_err(err, err_len, &e) };
            1
        }
        Err(_) => {
            unsafe { write_err(err, err_len, "sseilinbu_dump_proto: 内部 panic") };
            2
        }
    }
}

/// 导出：`sseilinbu_dump_proto(game_dir, keys_json, runtime_proto_or_empty, out_proto)`。
/// 合并 runtime proto 后执行 oneof case 类型推断。
///
/// # Safety
///
/// 四个参数都必须是有效的 NUL 结尾 C 字符串。
#[no_mangle]
pub unsafe extern "C" fn sseilinbu_dump_proto(
    game: *const c_char,
    keys: *const c_char,
    runtime: *const c_char,
    out: *const c_char,
    err: *mut c_char,
    err_len: usize,
) -> i32 {
    unsafe { dump_entry(game, keys, runtime, out, err, err_len, true) }
}

/// 导出：`sseilinbu_dump_proto_seed(game_dir, keys_json, out_proto)`。
/// 只做静态 schema，不执行 oneof case 类型推断；供 `full` 的 seed pass 使用，
/// 让完整的 `?` 进入 unresolved 名单，交给 runtime dump 补类型。
///
/// # Safety
///
/// 三个参数都必须是有效的 NUL 结尾 C 字符串。
#[no_mangle]
pub unsafe extern "C" fn sseilinbu_dump_proto_seed(
    game: *const c_char,
    keys: *const c_char,
    out: *const c_char,
    err: *mut c_char,
    err_len: usize,
) -> i32 {
    let runtime = c"".as_ptr();
    unsafe { dump_entry(game, keys, runtime, out, err, err_len, false) }
}
