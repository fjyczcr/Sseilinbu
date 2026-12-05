//! `sseilinbu-analyze.dll`：二进制分析入口（被启动器调用）。
//!
//! 职责：读取 exe + 元数据 + keys，做一致性检查并输出一份报告（TSV）。
//! 后续 derive（key 派生）移植进来后，这里还会负责生成 keys JSON。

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

fn run(game: &str, keys: &str, out: &str) -> Result<(), String> {
    let (exe, global, startup) = sseilinbu_il2cpp_static::game::layout(Path::new(game))?;
    let keys = sseilinbu_il2cpp_static::keys::Keys::load(Path::new(keys))?;
    let md = sseilinbu_il2cpp_static::metadata::Metadata::open(&exe, &global, &startup, keys)?;

    let images = md.images()?;
    let types = md.types()?;
    let (mut fields, mut methods, mut props) = (0u64, 0u64, 0u64);
    let (mut named, mut namespaced) = (0usize, 0usize);
    for t in types.iter() {
        fields += t.field_count as u64;
        methods += t.method_count as u64;
        props += t.property_count as u64;
        if !t.name.is_empty() {
            named += 1;
        }
        if !t.namespace.is_empty() {
            namespaced += 1;
        }
    }
    let mut covered = vec![false; types.len()];
    for img in images.iter() {
        for i in img.type_start..img.type_start + img.type_count {
            if let Some(slot) = covered.get_mut(i as usize) {
                *slot = true;
            }
        }
    }
    let gaps = covered.iter().filter(|c| !**c).count();

    let mut report = String::new();
    report.push_str(&format!("version\t{}\n", md.exe.version()));
    report.push_str(&format!("keys\t{}\n", md.keys.build()));
    report.push_str(&format!("exe\t{}\n", exe.display()));
    report.push_str(&format!("images\t{}\n", images.len()));
    report.push_str(&format!("types\t{}\n", types.len()));
    report.push_str(&format!("fields\t{fields}\n"));
    report.push_str(&format!("methods\t{methods}\n"));
    report.push_str(&format!("properties\t{props}\n"));
    report.push_str(&format!("named\t{named}\n"));
    report.push_str(&format!("namespaced\t{namespaced}\n"));
    report.push_str(&format!("coverage_gaps\t{gaps}\n"));
    for img in images.iter().take(8) {
        report.push_str(&format!("image\t{}\t{}\t{}\n", img.index, img.name, img.type_count));
    }
    std::fs::write(out, report).map_err(|e| format!("写 {out} 失败: {e}"))
}

/// 导出：`sseilinbu_analyze(game_dir, keys_json, out_report)`，成功返回 0。
/// 从 exe + 元数据现场派生 keys（与 `sseilinbu-il2cpp-static keys` 同一实现）。
fn derive_keys(game: &str, out: &str) -> Result<(), String> {
    let (exe, global, startup) = sseilinbu_il2cpp_static::game::layout(Path::new(game))?;
    let outcome = sseilinbu_il2cpp_static::derive::derive(&exe, &global, &startup)?;
    let text = sseilinbu_il2cpp_static::derive::json_to_string(&outcome.draft.to_json());
    std::fs::write(out, text).map_err(|e| format!("写 {out} 失败: {e}"))
}

/// 导出：`sseilinbu_version(game_dir, out, out_len)`，把 exe 的版本串写进 out（成功返回 0）。
fn version(game: &str) -> Result<String, String> {
    let (exe, _, _) = sseilinbu_il2cpp_static::game::layout(Path::new(game))?;
    Ok(sseilinbu_il2cpp_static::pe::Pe::load(&exe)?.version())
}

/// 导出：`sseilinbu_derive_keys(game_dir, out_keys_json)`，成功返回 0。
///
/// # Safety
///
/// `game` 与 `out` 必须是有效的 NUL 结尾 C 字符串，且 `out` 指向可写缓冲区。
#[no_mangle]
pub unsafe extern "C" fn sseilinbu_derive_keys(
    game: *const c_char,
    out: *const c_char,
    err: *mut c_char,
    err_len: usize,
) -> i32 {
    let result = std::panic::catch_unwind(|| {
        let game = cstr(game)?;
        let out = cstr(out)?;
        derive_keys(game, out)
    });
    match result {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            unsafe { write_err(err, err_len, &e) };
            1
        }
        Err(_) => {
            unsafe { write_err(err, err_len, "sseilinbu_derive_keys: 内部 panic") };
            2
        }
    }
}

/// 导出：`sseilinbu_version(game_dir, out, out_len)`。
///
/// # Safety
///
/// `game` 必须是有效的 NUL 结尾 C 字符串；`out` 必须可写且长度至少为 `out_len`。
#[no_mangle]
pub unsafe extern "C" fn sseilinbu_version(game: *const c_char, out: *mut c_char, out_len: usize) -> i32 {
    let result = std::panic::catch_unwind(|| {
        let game = cstr(game)?;
        version(game)
    });
    match result {
        Ok(Ok(text)) => {
            unsafe { write_err(out, out_len, &text) };
            0
        }
        Ok(Err(_)) | Err(_) => 1,
    }
}

/// 导出：`sseilinbu_analyze(game_dir, keys_json, out_tsv, err, err_len)`。
///
/// # Safety
///
/// `game`、`keys`、`out` 必须是有效的 NUL 结尾 C 字符串；`err` 必须可写且长度至少为 `err_len`。
#[no_mangle]
pub unsafe extern "C" fn sseilinbu_analyze(
    game: *const c_char,
    keys: *const c_char,
    out: *const c_char,
    err: *mut c_char,
    err_len: usize,
) -> i32 {
    let result = std::panic::catch_unwind(|| {
        let game = cstr(game)?;
        let keys = cstr(keys)?;
        let out = cstr(out)?;
        run(game, keys, out)
    });
    match result {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            unsafe { write_err(err, err_len, &e) };
            1
        }
        Err(_) => {
            unsafe { write_err(err, err_len, "sseilinbu_analyze: 内部 panic") };
            2
        }
    }
}
