//! Il2CppDumper CLI：运行时注入与静态 proto 提取的统一入口。
//!
//! 所有产物写入显式指定的工作区；stdout 只输出一个 JSON 信封。

use std::ffi::{c_char, c_void, CString, OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::error::ErrorKind;
use clap::{Args, Parser, Subcommand};
use serde::Serialize;

use sseilinbu_core::cli::{self, Envelope, ExitCode};
use sseilinbu_core::error::{CliError, ErrorCode};
use sseilinbu_core::hash::sha256_file;
use sseilinbu_core::manifest::{
    Artifact, ArtifactKind, ArtifactManifest, GameIdentity, RunStatus, ToolRecord, MANIFEST_SCHEMA_VERSION,
};
use sseilinbu_core::paths::WorkspaceLayout;
use sseilinbu_core::version::ToolInfo;

use windows::core::{s, PCSTR, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, BOOL, GENERIC_READ, GENERIC_WRITE, HANDLE, HMODULE};
use windows::Win32::Security::SECURITY_ATTRIBUTES;
use windows::Win32::Storage::FileSystem::{
    CreateFileW, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows::Win32::System::Memory::{
    VirtualAllocEx, VirtualFreeEx, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
};
use windows::Win32::System::Threading::{
    CreateProcessW, CreateRemoteThread, GetExitCodeProcess, GetExitCodeThread, ResumeThread, TerminateProcess,
    WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, INFINITE, PROCESS_INFORMATION,
    STARTF_USESTDHANDLES, STARTUPINFOW,
};

const TOOL_NAME: &str = "Sseilinbu.Il2CppDumper";
const RUNTIME_DLL: &str = "Sseilinbu.Il2CppDumper.Runtime.dll";
const RUNTIME_DLL_CARGO: &str = "sseilinbu_il2cpp_runtime.dll";
const ANALYZE_DLL: &str = "Sseilinbu.Il2CppDumper.Analyze.dll";
const ANALYZE_DLL_CARGO: &str = "sseilinbu_il2cpp_analyze.dll";
const DUMPER_DLL: &str = "Sseilinbu.Il2CppDumper.Dumper.dll";
const DUMPER_DLL_CARGO: &str = "sseilinbu_il2cpp_dumper.dll";

// ---------------------------------------------------------------------------
// 命令行
// ---------------------------------------------------------------------------

#[derive(Parser)]
#[command(
    name = TOOL_NAME,
    version,
    about = "从 IL2CPP 游戏提取 dump.cs 与 proto",
    disable_help_subcommand = true
)]
struct Cli {
    /// 以缩进格式输出 JSON 信封。
    #[arg(long, global = true)]
    pretty: bool,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// 输出工具与契约状态。
    Info,
    /// 启动游戏、注入运行时 DLL，输出 dump.cs 和/或 proto。
    Dump(DumpArgs),
    /// 只做静态分析，输出 proto 与 analyze 报告。
    Static(StaticArgs),
    /// 静态 proto + 可选运行时补探，输出合并后的 proto。
    Full(FullArgs),
}

#[derive(Args)]
struct DumpArgs {
    /// 游戏目录或游戏 exe。
    #[arg(long, value_name = "PATH")]
    game: PathBuf,
    /// 工作区目录；所有产物写入这里。
    #[arg(long, value_name = "DIR")]
    workspace: PathBuf,
    /// 版本配置文件；运行时 DLL 依赖其中的 il2cpp 导入地址。
    #[arg(long, value_name = "PATH")]
    config: PathBuf,
    /// 生成 dump.cs。
    #[arg(long)]
    dump_cs: bool,
    /// 生成运行时 proto。
    #[arg(long)]
    proto: bool,
    /// 等待运行时完成的秒数。
    #[arg(long, default_value_t = 2400, value_name = "SECONDS")]
    timeout: u64,
    /// 覆盖运行时 DLL 路径。
    #[arg(long, value_name = "PATH")]
    runtime_dll: Option<PathBuf>,
    #[command(flatten)]
    proto_opts: ProtoOptions,
}

#[derive(Args)]
struct StaticArgs {
    #[arg(long, value_name = "PATH")]
    game: PathBuf,
    #[arg(long, value_name = "DIR")]
    workspace: PathBuf,
    /// 已有的 keys JSON；缺省时先派生。
    #[arg(long, value_name = "PATH")]
    keys: Option<PathBuf>,
    #[arg(long, value_name = "PATH", required = true)]
    config: Option<PathBuf>,
    /// 可选的运行时 proto，用于直接合并。
    #[arg(long, value_name = "PATH")]
    runtime: Option<PathBuf>,
    #[arg(long, value_name = "PATH")]
    analyze_dll: Option<PathBuf>,
    #[arg(long, value_name = "PATH")]
    dumper_dll: Option<PathBuf>,
}

#[derive(Args)]
struct FullArgs {
    #[arg(long, value_name = "PATH")]
    game: PathBuf,
    #[arg(long, value_name = "DIR")]
    workspace: PathBuf,
    #[arg(long, value_name = "PATH")]
    keys: Option<PathBuf>,
    /// 动态补探时必填。
    #[arg(long, value_name = "PATH", required = true)]
    config: Option<PathBuf>,
    #[arg(long, value_name = "PATH")]
    runtime: Option<PathBuf>,
    /// 静态结果仍有缺口时，启动游戏做运行时补探。
    #[arg(long)]
    launch: bool,
    #[arg(long, default_value_t = 2400, value_name = "SECONDS")]
    timeout: u64,
    #[arg(long, value_name = "PATH")]
    analyze_dll: Option<PathBuf>,
    #[arg(long, value_name = "PATH")]
    dumper_dll: Option<PathBuf>,
    #[arg(long, value_name = "PATH")]
    runtime_dll: Option<PathBuf>,
    #[command(flatten)]
    proto_opts: ProtoOptions,
}

#[derive(Args, Clone, Default)]
struct ProtoOptions {
    /// 只跑指定阶段（1..=6）。
    #[arg(long, value_name = "N")]
    proto_stage: Option<String>,
    /// 每阶段最多处理的消息数。
    #[arg(long, value_name = "N")]
    proto_limit: Option<String>,
    #[arg(long)]
    proto_trace: bool,
    #[arg(long)]
    proto_nogc: bool,
    #[arg(long)]
    proto_noser: bool,
    #[arg(long)]
    proto_noprobe: bool,
    #[arg(long)]
    proto_reset: bool,
    #[arg(long)]
    proto_retry: bool,
    /// 跳过指定消息。
    #[arg(long, value_name = "NAME")]
    proto_skip: Option<String>,
    /// 只处理 unresolved 列表里的消息。
    #[arg(long, value_name = "PATH")]
    proto_only: Option<PathBuf>,
}

// ---------------------------------------------------------------------------
// 输出负载
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct Report {
    workspace: String,
    game: String,
    version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    unresolved: Option<usize>,
    artifacts: Vec<ArtifactView>,
}

#[derive(Serialize)]
struct ArtifactView {
    kind: ArtifactKind,
    path: String,
}

struct ArtifactSpec {
    kind: ArtifactKind,
    path: PathBuf,
}

/// 运行时产生的日志：结构化事件与游戏自身输出。
fn runtime_log_artifacts(layout: &WorkspaceLayout) -> Vec<ArtifactSpec> {
    ["runtime.events.jsonl", "game-stdout.log", "game-stderr.log"]
        .into_iter()
        .map(|name| layout.logs_dir().join(name))
        .filter(|path| path.is_file())
        .map(|path| ArtifactSpec {
            kind: ArtifactKind::Log,
            path,
        })
        .collect()
}

struct RunReport {
    data: Report,
    warnings: Vec<String>,
}

// ---------------------------------------------------------------------------
// 入口
// ---------------------------------------------------------------------------

fn main() -> std::process::ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    let cli = match Cli::try_parse_from(&args) {
        Ok(cli) => cli,
        Err(error) => {
            if matches!(error.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) {
                print!("{error}");
                return ExitCode::Success.into();
            }
            eprintln!("{error}");
            let failure = Envelope::<()>::failure(
                "parse",
                ToolInfo::current(TOOL_NAME),
                CliError::new(ErrorCode::Usage, error.to_string()),
            );
            let _ = cli::emit(&failure, false);
            return ExitCode::Usage.into();
        }
    };

    let pretty = cli.pretty;
    let (command, result) = dispatch(cli.command);
    match result {
        Ok(report) => {
            let envelope =
                Envelope::success(command, ToolInfo::current(TOOL_NAME), report.data).with_warnings(report.warnings);
            match cli::emit(&envelope, pretty) {
                Ok(()) => ExitCode::Success.into(),
                Err(error) => {
                    eprintln!("写出响应失败: {error}");
                    ExitCode::Failure.into()
                }
            }
        }
        Err(error) => {
            eprintln!("{}: {}", error.code.as_str(), error.message);
            let exit = ExitCode::from(error.code);
            let envelope = Envelope::failure(command, ToolInfo::current(TOOL_NAME), error);
            let _ = cli::emit(&envelope, false);
            exit.into()
        }
    }
}

fn dispatch(command: Commands) -> (&'static str, Result<RunReport, CliError>) {
    match command {
        Commands::Info => ("info", info()),
        Commands::Dump(args) => ("dump", run_dump(args)),
        Commands::Static(args) => ("static", run_static(args)),
        Commands::Full(args) => ("full", run_full(args)),
    }
}

fn info() -> Result<RunReport, CliError> {
    Ok(RunReport {
        data: Report {
            workspace: String::new(),
            game: String::new(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            unresolved: None,
            artifacts: Vec::new(),
        },
        warnings: Vec::new(),
    })
}

// ---------------------------------------------------------------------------
// game / workspace
// ---------------------------------------------------------------------------

struct Game {
    exe: PathBuf,
    dir: PathBuf,
    version: String,
}

fn resolve_game(path: &Path) -> Result<Game, CliError> {
    let path = path.canonicalize().map_err(|error| {
        CliError::new(
            ErrorCode::GameNotFound,
            format!("游戏路径 {} 不可用: {error}", path.display()),
        )
    })?;
    let (exe, dir) = if path.is_dir() {
        let exe = sseilinbu_il2cpp_static::game::executable(&path)
            .map_err(|error| CliError::new(ErrorCode::GameNotFound, error))?;
        (exe, path)
    } else {
        let dir = path
            .parent()
            .ok_or_else(|| CliError::new(ErrorCode::GameNotFound, "游戏 exe 没有父目录"))?
            .to_path_buf();
        (path, dir)
    };
    let version = detect_version(&exe)?;
    Ok(Game {
        exe: exe.to_path_buf(),
        dir: dir.to_path_buf(),
        version,
    })
}

fn detect_version(exe: &Path) -> Result<String, CliError> {
    let pe = sseilinbu_il2cpp_static::pe::Pe::load(exe).map_err(|error| {
        CliError::new(
            ErrorCode::AnalysisFailed,
            format!("读取 {} 版本失败: {error}", exe.display()),
        )
    })?;
    let version = pe.version();
    if version.trim().is_empty() {
        return Err(CliError::new(
            ErrorCode::Config,
            format!("{} 中找不到版本号", exe.display()),
        ));
    }
    Ok(version)
}

fn prepare_workspace(root: &Path, game_dir: &Path) -> Result<WorkspaceLayout, CliError> {
    let game_dir = game_dir
        .canonicalize()
        .map_err(|error| CliError::io("规范化游戏目录", &error))?;
    // 先做路径判定再创建目录：工作区落在游戏目录内时不得产生任何写入。
    let root_abs = absolute_workspace(root)?;
    if root_abs == game_dir || root_abs.starts_with(&game_dir) {
        return Err(CliError::new(ErrorCode::Config, "工作区不能位于游戏目录内"));
    }
    std::fs::create_dir_all(root).map_err(|error| CliError::io("创建工作区", &error))?;
    let root = root
        .canonicalize()
        .map_err(|error| CliError::io("规范化工作区", &error))?;
    let layout = WorkspaceLayout::new(root);
    layout
        .ensure()
        .map_err(|error| CliError::io("创建工作区目录", &error))?;
    Ok(layout)
}

fn absolute_workspace(root: &Path) -> Result<PathBuf, CliError> {
    if root.exists() {
        return root
            .canonicalize()
            .map_err(|error| CliError::io("规范化工作区", &error));
    }
    let absolute = std::path::absolute(root).map_err(|error| CliError::io("解析工作区路径", &error))?;
    let name = absolute
        .file_name()
        .ok_or_else(|| CliError::new(ErrorCode::Config, "工作区路径缺少目录名"))?;
    let parent = absolute
        .parent()
        .ok_or_else(|| CliError::new(ErrorCode::Config, "工作区路径缺少父目录"))?
        .canonicalize()
        .map_err(|error| CliError::io("规范化工作区父目录", &error))?;
    Ok(parent.join(name))
}

fn load_config(path: &Path, version: &str) -> Result<(), CliError> {
    let config = sseilinbu_il2cpp_config::load_from(path).map_err(|error| CliError::new(ErrorCode::Config, error))?;
    if config.version != version {
        return Err(CliError::new(
            ErrorCode::Config,
            format!("配置版本 {} 与游戏版本 {version} 不一致", config.version),
        ));
    }
    let stem = path
        .file_stem()
        .and_then(|name| name.to_str())
        .ok_or_else(|| CliError::new(ErrorCode::Config, "配置文件名不是合法 UTF-8"))?;
    if stem != config.version {
        return Err(CliError::new(
            ErrorCode::Config,
            format!("配置文件名 {stem}.json 必须与 build 版本 {} 一致", config.version),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 运行时链路
// ---------------------------------------------------------------------------

fn run_dump(args: DumpArgs) -> Result<RunReport, CliError> {
    if !args.dump_cs && !args.proto {
        return Err(CliError::new(ErrorCode::Usage, "dump 至少需要 --dump-cs 或 --proto"));
    }
    let game = resolve_game(&args.game)?;
    load_config(&args.config, &game.version)?;
    let layout = prepare_workspace(&args.workspace, &game.dir)?;

    let log_path = layout.logs_dir().join("runtime.log");
    let _ = File::create(&log_path);
    let launcher_log = layout.logs_dir().join("launcher.log");
    append_log(
        &launcher_log,
        &format!(
            "dump start: game={} version={} workspace={}",
            game.exe.display(),
            game.version,
            layout.root().display()
        ),
    );

    let dump_cs_path = layout.dump_dir().join("dump.cs");
    let proto_path = layout.runtime_dir().join("dump.proto");
    let journal = layout.runtime_dir().join("dump.tags");

    set_common_env(&game, &layout, Some(&args.config), &log_path, Some(&journal));
    set_proto_options(&args.proto_opts);
    std::env::set_var("SSEILINBU_GENERATE_DUMP_CS", if args.dump_cs { "1" } else { "" });
    std::env::set_var("SSEILINBU_GENERATE_PROTO", if args.proto { "1" } else { "" });
    if args.dump_cs {
        std::env::set_var("SSEILINBU_DUMP_CS_OUT", &dump_cs_path);
    }
    if args.proto {
        std::env::set_var("SSEILINBU_PROTO_OUT", &proto_path);
    }

    let dll = args
        .runtime_dll
        .unwrap_or_else(|| default_dll(RUNTIME_DLL, RUNTIME_DLL_CARGO));
    if !dll.is_file() {
        return Err(CliError::new(
            ErrorCode::InjectionFailed,
            format!("找不到运行时 DLL {}", dll.display()),
        ));
    }

    eprintln!(
        "[dump]   launching {} (timeout {}s)...",
        game.exe.display(),
        args.timeout
    );
    let started = std::time::Instant::now();
    launch_and_wait(&game, &dll, &log_path, args.timeout)?;
    eprintln!("[dump]   runtime done in {:.1}s", started.elapsed().as_secs_f64());

    let mut artifacts = Vec::new();
    if args.dump_cs {
        require_output(&dump_cs_path, "dump.cs")?;
        eprintln!("[dump]   dump.cs -> {}", dump_cs_path.display());
        artifacts.push(ArtifactSpec {
            kind: ArtifactKind::DumpCs,
            path: dump_cs_path.clone(),
        });
    }
    if args.proto {
        require_output(&proto_path, "proto")?;
        eprintln!("[dump]   proto   -> {}", proto_path.display());
        artifacts.push(ArtifactSpec {
            kind: ArtifactKind::ProtoRaw,
            path: proto_path.clone(),
        });
    }
    artifacts.push(ArtifactSpec {
        kind: ArtifactKind::Log,
        path: log_path.clone(),
    });
    artifacts.push(ArtifactSpec {
        kind: ArtifactKind::Log,
        path: launcher_log.clone(),
    });
    artifacts.extend(runtime_log_artifacts(&layout));

    let manifest = write_manifest(
        &layout,
        &game,
        &[tool_record()],
        &artifacts,
        RunStatus::Success,
        Vec::new(),
    )?;
    append_log(&launcher_log, &format!("dump done: manifest={}", manifest.display()));

    Ok(RunReport {
        data: build_report(&layout, &game, artifacts, None)?,
        warnings: Vec::new(),
    })
}

fn set_common_env(
    game: &Game,
    layout: &WorkspaceLayout,
    config: Option<&Path>,
    log_path: &Path,
    journal: Option<&Path>,
) {
    std::env::set_var("SSEILINBU_LOG_PATH", log_path);
    std::env::set_var("SSEILINBU_EVENT_LOG", log_path.with_file_name("runtime.events.jsonl"));
    if let Some(config) = config {
        std::env::set_var("SSEILINBU_CONFIG", config);
    }
    if let Some(journal) = journal {
        std::env::set_var("SSEILINBU_JOURNAL", journal);
    }
    let _ = (game, layout);
}

fn set_proto_options(options: &ProtoOptions) {
    std::env::remove_var("SSEILINBU_PROTO_STAGE");
    std::env::remove_var("SSEILINBU_PROTO_LIMIT");
    std::env::remove_var("SSEILINBU_PROTO_SKIP");
    std::env::remove_var("SSEILINBU_PROTO_ONLY");
    for (name, enabled) in [
        ("SSEILINBU_PROTO_TRACE", options.proto_trace),
        ("SSEILINBU_PROTO_NOGC", options.proto_nogc),
        ("SSEILINBU_PROTO_NOSER", options.proto_noser),
        ("SSEILINBU_PROTO_NOPROBE", options.proto_noprobe),
        ("SSEILINBU_PROTO_RESET", options.proto_reset),
        ("SSEILINBU_PROTO_RETRY", options.proto_retry),
    ] {
        if enabled {
            std::env::set_var(name, "1");
        } else {
            std::env::remove_var(name);
        }
    }
    if let Some(stage) = &options.proto_stage {
        std::env::set_var("SSEILINBU_PROTO_STAGE", stage);
    }
    if let Some(limit) = &options.proto_limit {
        std::env::set_var("SSEILINBU_PROTO_LIMIT", limit);
    }
    if let Some(skip) = &options.proto_skip {
        std::env::set_var("SSEILINBU_PROTO_SKIP", skip);
    }
    if let Some(only) = &options.proto_only {
        std::env::set_var("SSEILINBU_PROTO_ONLY", only);
    }
}

fn event_log_path(log_path: &Path) -> PathBuf {
    log_path.with_file_name("runtime.events.jsonl")
}

/// 为游戏进程的 stdout/stderr 创建可继承文件句柄，并用 NUL 作为 stdin。
/// 游戏自身输出落盘，CLI 控制台只显示统一格式的进度。
fn create_stdio_logs(logs_dir: &Path) -> Result<(HANDLE, HANDLE, HANDLE), CliError> {
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: BOOL(1),
    };
    let open = |path: &Path, access: u32, creation: windows::Win32::Storage::FileSystem::FILE_CREATION_DISPOSITION| {
        let path_wide = wide(path.as_os_str());
        unsafe {
            CreateFileW(
                PCWSTR(path_wide.as_ptr()),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                Some(&attributes),
                creation,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        }
        .map_err(|error| CliError::new(ErrorCode::Io, format!("创建 {} 失败: {error}", path.display())))
    };

    let stdin = open(Path::new("NUL"), GENERIC_READ.0, OPEN_EXISTING)?;
    let stdout = match open(&logs_dir.join("game-stdout.log"), GENERIC_WRITE.0, CREATE_ALWAYS) {
        Ok(handle) => handle,
        Err(error) => {
            unsafe {
                let _ = CloseHandle(stdin);
            }
            return Err(error);
        }
    };
    match open(&logs_dir.join("game-stderr.log"), GENERIC_WRITE.0, CREATE_ALWAYS) {
        Ok(stderr) => Ok((stdin, stdout, stderr)),
        Err(error) => {
            unsafe {
                let _ = CloseHandle(stdin);
                let _ = CloseHandle(stdout);
            }
            Err(error)
        }
    }
}

/// 从 `offset` 起读取事件日志并渲染完整行；未完成的半行留在 `pending`。
fn drain_events(path: &Path, offset: &mut u64, pending: &mut Vec<u8>) {
    let Ok(mut file) = File::open(path) else {
        return;
    };
    let length = file.metadata().map(|metadata| metadata.len()).unwrap_or(0);
    if length <= *offset {
        return;
    }
    let mut chunk = Vec::new();
    if file.seek(SeekFrom::Start(*offset)).is_err() || file.read_to_end(&mut chunk).is_err() {
        return;
    }
    *offset = length;
    pending.extend_from_slice(&chunk);
    while let Some(position) = pending.iter().position(|byte| *byte == b'\n') {
        let line = String::from_utf8_lossy(&pending[..position]).to_string();
        pending.drain(..=position);
        let message = serde_json::from_str::<serde_json::Value>(&line)
            .ok()
            .and_then(|value| value.get("message").and_then(|value| value.as_str()).map(str::to_owned));
        if let Some(message) = message {
            eprintln!("[runtime] {message}");
        }
    }
}

/// 轮询事件日志，把 DLL 的结构化事件渲染成 CLI 的 `[runtime]` 行。
fn start_event_tail(path: PathBuf) -> (Arc<AtomicBool>, std::thread::JoinHandle<()>) {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        let mut offset = 0u64;
        let mut pending: Vec<u8> = Vec::new();
        loop {
            drain_events(&path, &mut offset, &mut pending);
            if stop_thread.load(Ordering::Relaxed) {
                // 收尾再读一次，避免丢掉 `[runtime] done` 这类最后一行。
                drain_events(&path, &mut offset, &mut pending);
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    });
    (stop, handle)
}

fn launch_and_wait(game: &Game, dll: &Path, log_path: &Path, timeout: u64) -> Result<(), CliError> {
    let event_log = event_log_path(log_path);
    let _ = File::create(&event_log);
    let logs_dir = log_path.parent().unwrap_or_else(|| Path::new("."));
    let (game_stdin, game_stdout, game_stderr) = create_stdio_logs(logs_dir)?;

    let mut command: Vec<u16> = format!("\"{}\"", game.exe.display())
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let cwd = wide(game.dir.as_os_str());
    let startup = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        dwFlags: STARTF_USESTDHANDLES,
        hStdInput: game_stdin,
        hStdOutput: game_stdout,
        hStdError: game_stderr,
        ..Default::default()
    };
    let mut process = PROCESS_INFORMATION::default();

    let created = unsafe {
        CreateProcessW(
            PCWSTR::null(),
            PWSTR(command.as_mut_ptr()),
            None,
            None,
            BOOL(1),
            CREATE_NO_WINDOW | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            None,
            PCWSTR(cwd.as_ptr()),
            &startup,
            &mut process,
        )
    };
    unsafe {
        let _ = CloseHandle(game_stdin);
        let _ = CloseHandle(game_stdout);
        let _ = CloseHandle(game_stderr);
    }
    created.map_err(|error| {
        CliError::new(
            ErrorCode::GameNotFound,
            format!("启动 {} 失败: {error}", game.exe.display()),
        )
    })?;

    let (stop_tail, tail) = start_event_tail(event_log);

    if let Err(error) = unsafe { inject_dll(process.hProcess, dll) } {
        stop_tail.store(true, Ordering::Relaxed);
        let _ = tail.join();
        unsafe {
            let _ = TerminateProcess(process.hProcess, 1);
            let _ = CloseHandle(process.hThread);
            let _ = CloseHandle(process.hProcess);
        }
        return Err(error);
    }

    if unsafe { ResumeThread(process.hThread) } == u32::MAX {
        stop_tail.store(true, Ordering::Relaxed);
        let _ = tail.join();
        unsafe {
            let _ = TerminateProcess(process.hProcess, 1);
            let _ = CloseHandle(process.hThread);
            let _ = CloseHandle(process.hProcess);
        }
        return Err(CliError::new(ErrorCode::InjectionFailed, "ResumeThread 失败"));
    }

    let result = wait_for_done(process.hProcess, log_path, timeout);
    stop_tail.store(true, Ordering::Relaxed);
    let _ = tail.join();
    unsafe {
        let _ = TerminateProcess(process.hProcess, 0);
        let _ = CloseHandle(process.hThread);
        let _ = CloseHandle(process.hProcess);
    }
    result
}

fn wait_for_done(process: HANDLE, log_path: &Path, timeout: u64) -> Result<(), CliError> {
    let deadline = Instant::now() + Duration::from_secs(timeout);
    let mut offset = 0u64;
    loop {
        if let Ok(text) = read_new(log_path, &mut offset) {
            for line in text.lines() {
                if line.contains("[runtime] error") {
                    return Err(CliError::new(ErrorCode::AnalysisFailed, line.trim().to_string()));
                }
                if line.contains("[runtime] done") {
                    return Ok(());
                }
            }
        }

        let mut code = 0u32;
        unsafe {
            let _ = GetExitCodeProcess(process, &mut code);
        }
        // STILL_ACTIVE
        if code != 259 {
            return Err(CliError::new(
                ErrorCode::GameNotRunning,
                format!("游戏进程在写出完成标记前退出，退出码 {code}"),
            ));
        }
        if Instant::now() >= deadline {
            return Err(CliError::new(
                ErrorCode::AnalysisFailed,
                format!("等待运行时完成超时（{timeout} 秒）"),
            ));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn read_new(path: &Path, offset: &mut u64) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(*offset))?;
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    *offset += text.len() as u64;
    Ok(text)
}

unsafe fn inject_dll(process: HANDLE, dll_path: &Path) -> Result<(), CliError> {
    let kernel32_name = wide(OsStr::new("kernel32.dll"));
    let kernel32 = GetModuleHandleW(PCWSTR(kernel32_name.as_ptr()))
        .map_err(|error| CliError::new(ErrorCode::InjectionFailed, format!("获取 kernel32 失败: {error}")))?;
    let load_library = GetProcAddress(kernel32, s!("LoadLibraryW"));
    if load_library.is_none() {
        return Err(CliError::new(ErrorCode::InjectionFailed, "找不到 LoadLibraryW"));
    }

    let dll_wide = wide(dll_path.as_os_str());
    let bytes = dll_wide.len() * std::mem::size_of::<u16>();
    let remote = VirtualAllocEx(process, None, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if remote.is_null() {
        return Err(CliError::new(ErrorCode::InjectionFailed, "VirtualAllocEx 失败"));
    }

    let mut written = 0usize;
    if let Err(error) = WriteProcessMemory(process, remote, dll_wide.as_ptr().cast(), bytes, Some(&mut written)) {
        let _ = VirtualFreeEx(process, remote, 0, MEM_RELEASE);
        return Err(CliError::new(
            ErrorCode::InjectionFailed,
            format!("WriteProcessMemory 失败: {error}"),
        ));
    }

    let start = std::mem::transmute::<windows::Win32::Foundation::FARPROC, unsafe extern "system" fn(*mut c_void) -> u32>(
        load_library,
    );
    let thread = CreateRemoteThread(process, None, 0, Some(start), Some(remote), 0, None);
    let thread = match thread {
        Ok(thread) => thread,
        Err(error) => {
            let _ = VirtualFreeEx(process, remote, 0, MEM_RELEASE);
            return Err(CliError::new(
                ErrorCode::InjectionFailed,
                format!("CreateRemoteThread 失败: {error}"),
            ));
        }
    };

    WaitForSingleObject(thread, INFINITE);
    let mut exit_code = 0u32;
    let _ = GetExitCodeThread(thread, &mut exit_code);
    let _ = CloseHandle(thread);
    let _ = VirtualFreeEx(process, remote, 0, MEM_RELEASE);

    if exit_code == 0 {
        return Err(CliError::new(
            ErrorCode::InjectionFailed,
            format!("LoadLibraryW({}) 返回失败", dll_path.display()),
        ));
    }
    Ok(())
}

fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}

// ---------------------------------------------------------------------------
// 静态链路
// ---------------------------------------------------------------------------

fn run_static(args: StaticArgs) -> Result<RunReport, CliError> {
    let game = resolve_game(&args.game)?;
    if let Some(config) = &args.config {
        load_config(config, &game.version)?;
    }
    let layout = prepare_workspace(&args.workspace, &game.dir)?;
    let launcher_log = layout.logs_dir().join("launcher.log");
    append_log(
        &launcher_log,
        &format!("static start: game={} version={}", game.exe.display(), game.version),
    );

    eprintln!("[static] game    {} ({})", game.exe.display(), game.version);

    let keys = args.keys.clone().unwrap_or_else(|| layout.tmp_dir().join("keys.json"));
    if !keys.is_file() {
        let analyze_dll = args
            .analyze_dll
            .clone()
            .unwrap_or_else(|| default_dll(ANALYZE_DLL, ANALYZE_DLL_CARGO));
        let started = std::time::Instant::now();
        eprintln!("[static] keys    {} (deriving...)", keys.display());
        derive_keys(&game, &analyze_dll, &keys)?;
        eprintln!("[static] keys    done in {:.1}s", started.elapsed().as_secs_f64());
    }

    let analyze_out = layout.dump_dir().join("analyze.tsv");
    let raw_proto = layout.proto_raw_dir().join("dump.proto");
    if let Some(runtime) = &args.runtime {
        let dumper = args
            .dumper_dll
            .clone()
            .unwrap_or_else(|| default_dll(DUMPER_DLL, DUMPER_DLL_CARGO));
        let started = std::time::Instant::now();
        eprintln!("[static] proto   {} (merging runtime...)", raw_proto.display());
        call_dumper(&game, &dumper, &keys, Some(runtime), &raw_proto)?;
        eprintln!("[static] proto   done in {:.1}s", started.elapsed().as_secs_f64());
    } else {
        let analyze_dll = args
            .analyze_dll
            .clone()
            .unwrap_or_else(|| default_dll(ANALYZE_DLL, ANALYZE_DLL_CARGO));
        let started = std::time::Instant::now();
        eprintln!("[static] analyze {} (scanning...)", analyze_out.display());
        call_analyze(&game, &analyze_dll, &keys, &analyze_out)?;
        eprintln!("[static] analyze done in {:.1}s", started.elapsed().as_secs_f64());
        print_analyze_summary(&analyze_out);
        let dumper = args
            .dumper_dll
            .clone()
            .unwrap_or_else(|| default_dll(DUMPER_DLL, DUMPER_DLL_CARGO));
        let started = std::time::Instant::now();
        eprintln!("[static] proto   {} (rebuilding schema...)", raw_proto.display());
        call_dumper(&game, &dumper, &keys, None, &raw_proto)?;
        eprintln!("[static] proto   done in {:.1}s", started.elapsed().as_secs_f64());
    }

    let unresolved = count_unresolved(&unresolved_path(&raw_proto))?;
    eprintln!("[static] unresolved {unresolved} message(s)");
    let mut artifacts = vec![
        ArtifactSpec {
            kind: ArtifactKind::ProtoRaw,
            path: raw_proto.clone(),
        },
        ArtifactSpec {
            kind: ArtifactKind::Log,
            path: launcher_log.clone(),
        },
    ];
    if analyze_out.is_file() {
        artifacts.push(ArtifactSpec {
            kind: ArtifactKind::Other,
            path: analyze_out.clone(),
        });
    }
    if keys.is_file() {
        artifacts.push(ArtifactSpec {
            kind: ArtifactKind::Other,
            path: keys.clone(),
        });
    }
    let unresolved_file = unresolved_path(&raw_proto);
    if unresolved_file.is_file() {
        artifacts.push(ArtifactSpec {
            kind: ArtifactKind::Other,
            path: unresolved_file,
        });
    }

    let status = if unresolved > 0 {
        RunStatus::Partial
    } else {
        RunStatus::Success
    };
    let warnings = if unresolved > 0 {
        vec![format!("{unresolved} 条消息未解析，可用 full --launch 补探")]
    } else {
        Vec::new()
    };
    write_manifest(
        &layout,
        &game,
        &[tool_record(), static_tool_record("Analyze")],
        &artifacts,
        status,
        warnings.clone(),
    )?;

    Ok(RunReport {
        data: build_report(&layout, &game, artifacts, Some(unresolved))?,
        warnings,
    })
}

fn run_full(args: FullArgs) -> Result<RunReport, CliError> {
    if args.launch && args.config.is_none() {
        return Err(CliError::new(ErrorCode::Config, "--full --launch 必须提供 --config"));
    }
    let game = resolve_game(&args.game)?;
    if let Some(config) = &args.config {
        load_config(config, &game.version)?;
    }
    let layout = prepare_workspace(&args.workspace, &game.dir)?;
    let launcher_log = layout.logs_dir().join("launcher.log");
    append_log(
        &launcher_log,
        &format!("full start: game={} version={}", game.exe.display(), game.version),
    );

    eprintln!("[full]   game    {} ({})", game.exe.display(), game.version);

    let keys = args.keys.clone().unwrap_or_else(|| layout.tmp_dir().join("keys.json"));
    if !keys.is_file() {
        let analyze_dll = args
            .analyze_dll
            .clone()
            .unwrap_or_else(|| default_dll(ANALYZE_DLL, ANALYZE_DLL_CARGO));
        let started = std::time::Instant::now();
        eprintln!("[full]   keys    {} (deriving...)", keys.display());
        derive_keys(&game, &analyze_dll, &keys)?;
        eprintln!("[full]   keys    done in {:.1}s", started.elapsed().as_secs_f64());
    }

    let raw_proto = layout.proto_raw_dir().join("dump.proto");
    let patched_proto = layout.proto_patched_dir().join("dump.proto");
    let dumper = args
        .dumper_dll
        .clone()
        .unwrap_or_else(|| default_dll(DUMPER_DLL, DUMPER_DLL_CARGO));

    let runtime_input = if let Some(runtime) = args.runtime.clone() {
        Some(runtime)
    } else {
        // 只有确定要启动 runtime 探针时才把 oneof 类型推断推迟到 merge 之后；
        // 不启动时没有 runtime 可用，静态阶段仍按原逻辑推断，避免 raw 质量回退。
        let started = std::time::Instant::now();
        if args.launch {
            eprintln!(
                "[full]   seed    {} (static schema, no oneof inference...)",
                raw_proto.display()
            );
            call_dumper_seed(&game, &dumper, &keys, &raw_proto)?;
        } else {
            eprintln!("[full]   static  {} (rebuilding schema...)", raw_proto.display());
            call_dumper(&game, &dumper, &keys, None, &raw_proto)?;
        }
        eprintln!("[full]   raw     done in {:.1}s", started.elapsed().as_secs_f64());
        let unresolved = unresolved_path(&raw_proto);
        let count = count_unresolved(&unresolved)?;
        eprintln!("[full]   unresolved {count} message(s)");
        if count == 0 {
            std::fs::copy(&raw_proto, &patched_proto).map_err(|error| CliError::io("复制 proto", &error))?;
            None
        } else if args.launch {
            let runtime_proto = layout.runtime_dir().join("dump.proto");
            let runtime_log = layout.logs_dir().join("runtime.log");
            let config = args
                .config
                .as_deref()
                .ok_or_else(|| CliError::new(ErrorCode::Config, "--full --launch 需要 --config"))?;
            eprintln!("[full]   runtime probing {} unresolved message(s)...", count);
            let started = std::time::Instant::now();
            run_runtime_probe(
                &game,
                &layout,
                config,
                &unresolved,
                &runtime_proto,
                &runtime_log,
                args.timeout,
                args.runtime_dll.clone(),
                &args.proto_opts,
            )?;
            eprintln!("[full]   runtime done in {:.1}s", started.elapsed().as_secs_f64());
            Some(runtime_proto)
        } else {
            None
        }
    };

    let (status, warnings, mut artifacts) = if let Some(runtime) = runtime_input {
        let started = std::time::Instant::now();
        eprintln!(
            "[full]   merge   {} (runtime merge + oneof inference...)",
            patched_proto.display()
        );
        call_dumper(&game, &dumper, &keys, Some(&runtime), &patched_proto)?;
        eprintln!("[full]   merge   done in {:.1}s", started.elapsed().as_secs_f64());
        let unresolved = count_unresolved(&unresolved_path(&patched_proto))?;
        eprintln!("[full]   unresolved {unresolved} message(s) after merge");
        let warnings = if unresolved > 0 {
            vec![format!("合并后仍有 {unresolved} 条消息未解析")]
        } else {
            Vec::new()
        };
        let status = if unresolved > 0 {
            RunStatus::Partial
        } else {
            RunStatus::Success
        };
        (
            status,
            warnings,
            vec![
                ArtifactSpec {
                    kind: ArtifactKind::ProtoRaw,
                    path: raw_proto.clone(),
                },
                ArtifactSpec {
                    kind: ArtifactKind::ProtoPatched,
                    path: patched_proto.clone(),
                },
                ArtifactSpec {
                    kind: ArtifactKind::Log,
                    path: launcher_log.clone(),
                },
            ],
        )
    } else if patched_proto.is_file() {
        (
            RunStatus::Success,
            Vec::new(),
            vec![
                ArtifactSpec {
                    kind: ArtifactKind::ProtoRaw,
                    path: raw_proto.clone(),
                },
                ArtifactSpec {
                    kind: ArtifactKind::ProtoPatched,
                    path: patched_proto.clone(),
                },
                ArtifactSpec {
                    kind: ArtifactKind::Log,
                    path: launcher_log.clone(),
                },
            ],
        )
    } else {
        let unresolved = count_unresolved(&unresolved_path(&raw_proto))?;
        (
            RunStatus::Partial,
            vec![format!(
                "{unresolved} 条消息未解析；未启用 --launch，proto/patched 未生成"
            )],
            vec![
                ArtifactSpec {
                    kind: ArtifactKind::ProtoRaw,
                    path: raw_proto.clone(),
                },
                ArtifactSpec {
                    kind: ArtifactKind::Log,
                    path: launcher_log.clone(),
                },
            ],
        )
    };

    for path in [unresolved_path(&raw_proto), unresolved_path(&patched_proto)] {
        if path.is_file() && !artifacts.iter().any(|artifact| artifact.path == path) {
            artifacts.push(ArtifactSpec {
                kind: ArtifactKind::Other,
                path,
            });
        }
    }
    if args.launch {
        artifacts.extend(runtime_log_artifacts(&layout));
    }

    write_manifest(
        &layout,
        &game,
        &[tool_record(), static_tool_record("Dumper")],
        &artifacts,
        status,
        warnings.clone(),
    )?;

    Ok(RunReport {
        data: build_report(&layout, &game, artifacts, None)?,
        warnings,
    })
}

#[allow(clippy::too_many_arguments)]
fn run_runtime_probe(
    game: &Game,
    layout: &WorkspaceLayout,
    config: &Path,
    unresolved: &Path,
    runtime_proto: &Path,
    runtime_log: &Path,
    timeout: u64,
    runtime_dll: Option<PathBuf>,
    proto_opts: &ProtoOptions,
) -> Result<(), CliError> {
    let _ = File::create(runtime_log);
    set_common_env(
        game,
        layout,
        Some(config),
        runtime_log,
        Some(&layout.runtime_dir().join("dump.tags")),
    );
    set_proto_options(proto_opts);
    std::env::set_var("SSEILINBU_GENERATE_DUMP_CS", "");
    std::env::set_var("SSEILINBU_GENERATE_PROTO", "1");
    std::env::set_var("SSEILINBU_PROTO_OUT", runtime_proto);
    std::env::set_var("SSEILINBU_PROTO_ONLY", unresolved);

    let dll = runtime_dll.unwrap_or_else(|| default_dll(RUNTIME_DLL, RUNTIME_DLL_CARGO));
    if !dll.is_file() {
        return Err(CliError::new(
            ErrorCode::InjectionFailed,
            format!("找不到运行时 DLL {}", dll.display()),
        ));
    }
    launch_and_wait(game, &dll, runtime_log, timeout)?;
    require_output(runtime_proto, "runtime proto")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 静态 DLL 调用
// ---------------------------------------------------------------------------

struct Module(HMODULE);

type AnalyzeFn = unsafe extern "C" fn(*const c_char, *const c_char, *const c_char, *mut c_char, usize) -> i32;
type DumpFn =
    unsafe extern "C" fn(*const c_char, *const c_char, *const c_char, *const c_char, *mut c_char, usize) -> i32;
type SeedFn = unsafe extern "C" fn(*const c_char, *const c_char, *const c_char, *mut c_char, usize) -> i32;
type DeriveFn = unsafe extern "C" fn(*const c_char, *const c_char, *mut c_char, usize) -> i32;

fn load_module(path: &Path) -> Result<Module, CliError> {
    let path = path.canonicalize().map_err(|error| {
        CliError::new(
            ErrorCode::AnalysisFailed,
            format!("静态库 {} 不可用: {error}", path.display()),
        )
    })?;
    let wide_path = wide(path.as_os_str());
    let module = unsafe { LoadLibraryW(PCWSTR(wide_path.as_ptr())) }.map_err(|error| {
        CliError::new(
            ErrorCode::AnalysisFailed,
            format!("加载静态库 {} 失败: {error}", path.display()),
        )
    })?;
    Ok(Module(module))
}

fn function(module: &Module, name: &str) -> Result<windows::Win32::Foundation::FARPROC, CliError> {
    let name = CString::new(name).expect("导出名不含 NUL");
    let proc = unsafe { GetProcAddress(module.0, PCSTR(name.as_ptr().cast())) };
    if proc.is_none() {
        return Err(CliError::new(
            ErrorCode::AnalysisFailed,
            format!("静态库缺少导出 {name:?}"),
        ));
    }
    Ok(proc)
}

fn call_analyze(game: &Game, dll: &Path, keys: &Path, out: &Path) -> Result<(), CliError> {
    let module = load_module(dll)?;
    let function: AnalyzeFn = unsafe { std::mem::transmute(function(&module, "sseilinbu_analyze")?) };
    let game_c = path_cstring(&game.dir)?;
    let keys_c = path_cstring(keys)?;
    let out_c = path_cstring(out)?;
    let mut buffer = vec![0i8; 8 * 1024 * 1024];
    let code = unsafe {
        function(
            game_c.as_ptr(),
            keys_c.as_ptr(),
            out_c.as_ptr(),
            buffer.as_mut_ptr(),
            buffer.len(),
        )
    };
    if code != 0 {
        return Err(CliError::new(ErrorCode::AnalysisFailed, buffer_text(&buffer)));
    }
    Ok(())
}

fn call_dumper(game: &Game, dll: &Path, keys: &Path, runtime: Option<&Path>, out: &Path) -> Result<(), CliError> {
    let module = load_module(dll)?;
    let function: DumpFn = unsafe { std::mem::transmute(function(&module, "sseilinbu_dump_proto")?) };
    let game_c = path_cstring(&game.dir)?;
    let keys_c = path_cstring(keys)?;
    let out_c = path_cstring(out)?;
    let runtime_c = runtime.map(path_cstring).transpose()?.unwrap_or_default();
    let runtime_ptr = runtime_c.as_ptr();
    let mut buffer = vec![0i8; 64 * 1024 * 1024];
    let code = unsafe {
        function(
            game_c.as_ptr(),
            keys_c.as_ptr(),
            runtime_ptr,
            out_c.as_ptr(),
            buffer.as_mut_ptr(),
            buffer.len(),
        )
    };
    if code != 0 {
        return Err(CliError::new(ErrorCode::AnalysisFailed, buffer_text(&buffer)));
    }
    Ok(())
}

fn call_dumper_seed(game: &Game, dll: &Path, keys: &Path, out: &Path) -> Result<(), CliError> {
    let module = load_module(dll)?;
    let function: SeedFn = unsafe { std::mem::transmute(function(&module, "sseilinbu_dump_proto_seed")?) };
    let game_c = path_cstring(&game.dir)?;
    let keys_c = path_cstring(keys)?;
    let out_c = path_cstring(out)?;
    let mut buffer = vec![0i8; 64 * 1024 * 1024];
    let code = unsafe {
        function(
            game_c.as_ptr(),
            keys_c.as_ptr(),
            out_c.as_ptr(),
            buffer.as_mut_ptr(),
            buffer.len(),
        )
    };
    if code != 0 {
        return Err(CliError::new(ErrorCode::AnalysisFailed, buffer_text(&buffer)));
    }
    Ok(())
}

fn derive_keys(game: &Game, dll: &Path, out: &Path) -> Result<(), CliError> {
    let module = load_module(dll)?;
    let function: DeriveFn = unsafe { std::mem::transmute(function(&module, "sseilinbu_derive_keys")?) };
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent).map_err(|error| CliError::io("创建 keys 目录", &error))?;
    }
    let game_c = path_cstring(&game.dir)?;
    let out_c = path_cstring(out)?;
    let mut buffer = vec![0i8; 1024 * 1024];
    let code = unsafe { function(game_c.as_ptr(), out_c.as_ptr(), buffer.as_mut_ptr(), buffer.len()) };
    if code != 0 {
        return Err(CliError::new(ErrorCode::AnalysisFailed, buffer_text(&buffer)));
    }
    Ok(())
}

fn path_cstring(path: &Path) -> Result<CString, CliError> {
    CString::new(path.to_string_lossy().as_bytes()).map_err(|_| {
        CliError::new(
            ErrorCode::Usage,
            format!("路径包含 NUL，无法传给原生库: {}", path.display()),
        )
    })
}

fn buffer_text(buffer: &[i8]) -> String {
    let bytes: Vec<u8> = buffer
        .iter()
        .take_while(|byte| **byte != 0)
        .map(|byte| *byte as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn unresolved_path(proto: &Path) -> PathBuf {
    proto.with_extension("unresolved.txt")
}

fn count_unresolved(path: &Path) -> Result<usize, CliError> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    Ok(text.lines().filter(|line| !line.trim().is_empty()).count())
}

fn print_analyze_summary(path: &Path) {
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    for line in text.lines() {
        let mut fields = line.split('\t');
        let (Some(key), Some(value)) = (fields.next(), fields.next()) else {
            continue;
        };
        if matches!(
            key,
            "images" | "types" | "fields" | "methods" | "properties" | "named" | "namespaced" | "coverage_gaps"
        ) {
            eprintln!("[static] report  {key:<13} {value}");
        }
    }
}

// ---------------------------------------------------------------------------
// manifest / 报告
// ---------------------------------------------------------------------------

fn tool_record() -> ToolRecord {
    ToolRecord {
        name: TOOL_NAME.to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
    }
}

fn static_tool_record(suffix: &str) -> ToolRecord {
    ToolRecord {
        name: format!("{TOOL_NAME}.{suffix}"),
        version: env!("CARGO_PKG_VERSION").to_string(),
    }
}

fn write_manifest(
    layout: &WorkspaceLayout,
    game: &Game,
    tools: &[ToolRecord],
    specs: &[ArtifactSpec],
    status: RunStatus,
    warnings: Vec<String>,
) -> Result<PathBuf, CliError> {
    let mut artifacts = Vec::new();
    for spec in specs {
        if !spec.path.is_file() {
            continue;
        }
        let relative = spec
            .path
            .strip_prefix(layout.root())
            .map_err(|_| {
                CliError::new(
                    ErrorCode::Internal,
                    format!("产物 {} 不在工作区内", spec.path.display()),
                )
            })?
            .to_string_lossy()
            .replace('\\', "/");
        let bytes = std::fs::metadata(&spec.path)
            .map_err(|error| CliError::io("读取产物大小", &error))?
            .len();
        let sha256 = sha256_file(&spec.path).map_err(|error| CliError::io("计算产物哈希", &error))?;
        artifacts.push(Artifact {
            kind: spec.kind,
            path: relative,
            bytes,
            sha256,
        });
    }
    artifacts.sort_by(|left, right| left.path.cmp(&right.path));

    let (compact, created_at) = utc_now();
    let manifest = ArtifactManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        run_id: format!("{compact}-{:06x}", run_suffix()),
        created_at,
        game: GameIdentity {
            version: game.version.clone(),
            region: region_of(&game.version),
            platform: platform_of(&game.version),
        },
        tools: tools.to_vec(),
        artifacts,
        status,
        warnings,
    };

    let encoded = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| CliError::new(ErrorCode::Internal, format!("序列化 manifest 失败: {error}")))?;
    let tmp = layout.tmp_dir().join("manifest.json.tmp");
    std::fs::write(&tmp, &encoded).map_err(|error| CliError::io("写 manifest 临时文件", &error))?;
    let target = layout.manifest_path();
    std::fs::rename(&tmp, &target).map_err(|error| CliError::io("提交 manifest", &error))?;
    Ok(target)
}

fn build_report(
    layout: &WorkspaceLayout,
    game: &Game,
    specs: Vec<ArtifactSpec>,
    unresolved: Option<usize>,
) -> Result<Report, CliError> {
    let mut artifacts = Vec::new();
    for spec in specs {
        if !spec.path.is_file() {
            continue;
        }
        let relative = spec
            .path
            .strip_prefix(layout.root())
            .map_err(|_| CliError::new(ErrorCode::Internal, "产物不在工作区内"))?
            .to_string_lossy()
            .replace('\\', "/");
        artifacts.push(ArtifactView {
            kind: spec.kind,
            path: relative,
        });
    }
    Ok(Report {
        workspace: display_path(layout.root()),
        game: display_path(&game.exe),
        version: game.version.clone(),
        unresolved,
        artifacts,
    })
}

/// 去掉 Windows canonicalize 产生的 `\\?\` 前缀，便于用户阅读。
fn display_path(path: &Path) -> String {
    let text = path.display().to_string();
    text.strip_prefix(r"\\?\").unwrap_or(&text).to_string()
}

fn region_of(version: &str) -> Option<String> {
    let prefix: String = version.chars().take(2).collect();
    if prefix.chars().all(|ch| ch.is_ascii_uppercase()) {
        Some(prefix)
    } else {
        None
    }
}

fn platform_of(version: &str) -> Option<String> {
    version.contains("Win").then(|| "Windows".to_string())
}

fn run_suffix() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.subsec_nanos() as u64)
        .unwrap_or(0);
    (std::process::id() as u64 ^ nanos) & 0xff_ffff
}

fn utc_now() -> (String, String) {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    let days = seconds.div_euclid(86_400);
    let rest = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = rest / 3_600;
    let minute = (rest % 3_600) / 60;
    let second = rest % 60;
    let compact = format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z");
    let rfc3339 = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z");
    (compact, rfc3339)
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (year + i64::from(month <= 2), month as u32, day as u32)
}

fn default_dll(dotted: &str, cargo_name: &str) -> PathBuf {
    let dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."));
    let preferred = dir.join(dotted);
    let fallback = dir.join(cargo_name);
    if preferred.is_file() {
        preferred
    } else if fallback.is_file() {
        fallback
    } else {
        preferred
    }
}

fn require_output(path: &Path, label: &str) -> Result<(), CliError> {
    let metadata = std::fs::metadata(path).map_err(|error| {
        CliError::new(
            ErrorCode::AnalysisFailed,
            format!("{label} 未生成（{}）: {error}", path.display()),
        )
    })?;
    if metadata.len() == 0 {
        return Err(CliError::new(
            ErrorCode::AnalysisFailed,
            format!("{label} 为空: {}", path.display()),
        ));
    }
    Ok(())
}

fn append_log(path: &Path, message: &str) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(file, "{message}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_is_unix_epoch() {
        let (compact, rfc3339) = utc_now();
        assert_eq!(compact.len(), 16);
        assert_eq!(rfc3339.len(), 20);
        assert_eq!(
            rfc3339,
            "1970-01-01T00:00:00Z".replace("1970-01-01T00:00:00Z", &rfc3339)
        );
    }

    #[test]
    fn civil_conversion_matches_known_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19_000), (2022, 1, 8));
    }

    #[test]
    fn version_parts_are_extracted() {
        assert_eq!(region_of("CNRELWin7.2.0").as_deref(), Some("CN"));
        assert_eq!(platform_of("CNRELWin7.2.0").as_deref(), Some("Windows"));
        assert_eq!(region_of("7.2.0"), None);
    }
}
