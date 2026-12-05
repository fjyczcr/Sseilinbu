//! 注入到游戏进程内的运行时 DLL。
//!
//! 启动器负责创建进程、注入并等待；DLL 只做三件事：
//! 1. 从 `SSEILINBU_CONFIG` 加载版本配置；
//! 2. 轮询 il2cpp 初始化；
//! 3. 按环境变量把 dump.cs / proto 写到启动器指定的工作区路径。
//!
//! DLL 不读取任何隐式路径，也不向游戏目录写文件。

use std::env;
use std::ffi::c_void;
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;

use windows::Win32::Foundation::{CloseHandle, BOOL, HMODULE};
use windows::Win32::System::Console::AllocConsole;
use windows::Win32::System::LibraryLoader::DisableThreadLibraryCalls;
use windows::Win32::System::SystemServices::DLL_PROCESS_ATTACH;
use windows::Win32::System::Threading::CreateThread;

use sseilinbu_il2cpp_vm::diag;

mod util;

const GENERATE_DUMP_CS_ENV: &str = "SSEILINBU_GENERATE_DUMP_CS";
const GENERATE_PROTO_ENV: &str = "SSEILINBU_GENERATE_PROTO";
const DUMP_CS_OUT_ENV: &str = "SSEILINBU_DUMP_CS_OUT";
const PROTO_OUT_ENV: &str = "SSEILINBU_PROTO_OUT";

/// 读取启动器指定的输出路径并创建文件；缺失即错误，不做任何回退。
fn create_output(env_name: &str) -> Result<(PathBuf, File), String> {
    let raw = env::var_os(env_name)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("缺少环境变量 {env_name}，启动器未指定输出路径"))?;
    let path = PathBuf::from(raw);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| format!("创建 {} 失败: {error}", parent.display()))?;
    }
    let file = File::create(&path).map_err(|error| format!("创建 {} 失败: {error}", path.display()))?;
    Ok((path, file))
}

unsafe fn dump_thread() -> Result<(), String> {
    use std::time::Duration;

    // 与上游冷环境测试一致：注入后给游戏进程分配控制台，便于观察 dump 进度。
    let _ = AllocConsole();
    println!(
        "Sseilinbu runtime loaded (pid {}), waiting for il2cpp initialization...",
        std::process::id()
    );

    let generate_dump_cs = env::var_os(GENERATE_DUMP_CS_ENV).is_some_and(|value| !value.is_empty());
    let generate_proto = env::var_os(GENERATE_PROTO_ENV).is_some_and(|value| !value.is_empty());
    // dump.cs 也要通过版本配置解析 il2cpp 导入地址，不能只在生成 proto 时加载。
    sseilinbu_il2cpp_config::init_from_env()?;

    while !sseilinbu_il2cpp_vm::ffi::il2cpp_is_fully_initialized() {
        std::thread::sleep(Duration::from_millis(100));
    }
    diag!("il2cpp is fully initialized now, time to dump!");

    if generate_dump_cs {
        diag!("generating dump.cs...");
        io::stdout().flush().map_err(|error| error.to_string())?;
        let (path, file) = create_output(DUMP_CS_OUT_ENV)?;
        diag!("output: {}", path.display());
        sseilinbu_il2cpp_dumpcs::dump(&mut BufWriter::new(file))
            .map_err(|error| format!("生成 dump.cs 失败: {error}"))?;
    }

    if generate_proto {
        diag!("generating dump.proto...");
        io::stdout().flush().map_err(|error| error.to_string())?;
        let (path, file) = create_output(PROTO_OUT_ENV)?;
        diag!("output: {}", path.display());
        sseilinbu_il2cpp_proto::dump(&mut BufWriter::new(file)).map_err(|error| format!("生成 proto 失败: {error}"))?;
    }

    if !generate_dump_cs && !generate_proto {
        diag!("no runtime outputs selected; il2cpp initialization completed.");
    }

    diag!("[runtime] done");
    Ok(())
}

unsafe extern "system" fn worker(_: *mut c_void) -> u32 {
    if util::is_wine() {
        util::patch_wintrust();
    }

    std::panic::set_hook(Box::new(|info| {
        sseilinbu_il2cpp_vm::debug_log(&format!("PANIC: {info}"));
    }));

    match std::panic::catch_unwind(|| dump_thread()) {
        Ok(Ok(())) => {}
        Ok(Err(error)) => diag!("[runtime] error: {error}"),
        Err(_) => diag!("[runtime] error: unexpected panic"),
    }
    0
}

#[no_mangle]
/// # Safety
/// Called only by the Windows loader with a valid module handle and reason code.
pub unsafe extern "system" fn DllMain(module: HMODULE, reason: u32, _: *mut c_void) -> BOOL {
    if reason == DLL_PROCESS_ATTACH {
        let _ = DisableThreadLibraryCalls(module);
        if let Ok(thread) = CreateThread(None, 0, Some(worker), None, Default::default(), None) {
            let _ = CloseHandle(thread);
        }
    }
    BOOL(1)
}
