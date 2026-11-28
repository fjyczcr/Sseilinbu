use clap::error::ErrorKind;
use clap::{Parser, Subcommand};
use serde_json::json;
use sseilinbu_core::cli;
use sseilinbu_core::error::{CliError, ErrorCode};
use sseilinbu_core::version::ToolInfo;

const TOOL_NAME: &str = "sseilinbu-il2cpp";

#[derive(Debug, Parser)]
#[command(
    name = TOOL_NAME,
    version,
    about = "某动漫游戏 Il2CppDumper 独立 CLI",
    long_about = "Il2CppDumper 的独立命令行入口；迁移完成后提供静态与运行时 dump 命令。"
)]
struct Cli {
    /// 以缩进格式输出 JSON，便于人工查看
    #[arg(long, global = true)]
    pretty: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// 显示工具与当前迁移阶段
    Info,
}

fn parse_args() -> Cli {
    match Cli::try_parse() {
        Ok(args) => args,
        Err(err) => match err.kind() {
            ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                let _ = err.print();
                std::process::exit(0);
            }
            _ => {
                let tool = ToolInfo::current(TOOL_NAME);
                let error = CliError::new(ErrorCode::Usage, err.to_string());
                let envelope = cli::Envelope::failure("parse", tool, error);
                let _ = cli::emit(&envelope, false);
                std::process::exit(2);
            }
        },
    }
}

fn main() -> std::process::ExitCode {
    let args = parse_args();
    let tool = ToolInfo::current(TOOL_NAME);

    let (command_name, result) = match &args.command {
        Command::Info => (
            "info",
            Ok(json!({
                "module": "Il2CppDumper",
                "phase": "awaiting-migration",
                "capabilities": ["dump.cs", "proto", "runtime injection"],
                "implemented": false,
                "note": "上游实现尚未迁入；命令面在 P1 审计后回填",
            })),
        ),
    };

    cli::finish(command_name, tool, result, args.pretty).into()
}
