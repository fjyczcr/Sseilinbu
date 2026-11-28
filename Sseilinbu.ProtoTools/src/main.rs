use clap::error::ErrorKind;
use clap::{Parser, Subcommand};
use serde_json::json;
use sseilinbu_core::cli;
use sseilinbu_core::error::{CliError, ErrorCode};
use sseilinbu_core::version::ToolInfo;
use std::path::PathBuf;

const TOOL_NAME: &str = "sseilinbu-proto";

#[derive(Debug, Parser)]
#[command(
    name = TOOL_NAME,
    version,
    about = "proto 翻译、拆分与 PacketOpcodes 生成工具",
    long_about = "消费 nameTranslation.txt，翻译 proto 中的混淆名，拆分为单文件并生成 PacketOpcodes.java。"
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
    /// 显示工具与当前阶段信息
    Info,
    /// 按名称映射翻译 proto（尚未实现）
    Translate {
        /// 待翻译 proto 所在目录
        #[arg(long = "in", value_name = "DIR")]
        input: PathBuf,
        /// nameTranslation.txt
        #[arg(long, value_name = "FILE")]
        mapping: PathBuf,
        /// 输出目录
        #[arg(long = "out", value_name = "DIR")]
        output: PathBuf,
        /// 存在未映射名称时直接失败
        #[arg(long)]
        strict: bool,
    },
    /// 拆分为单文件（尚未实现）
    Split {
        /// 待拆分 proto 所在目录
        #[arg(long = "in", value_name = "DIR")]
        input: PathBuf,
        /// 输出目录
        #[arg(long = "out", value_name = "DIR")]
        output: PathBuf,
    },
    /// 生成 PacketOpcodes.java（尚未实现）
    Opcodes {
        /// 已拆分 proto 所在目录
        #[arg(long = "in", value_name = "DIR")]
        input: PathBuf,
        /// 输出 Java 文件
        #[arg(long = "out", value_name = "FILE")]
        output: PathBuf,
        /// 目标 Java 包名
        #[arg(long, value_name = "NAME")]
        package: Option<String>,
    },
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
                "module": "ProtoTools",
                "phase": "scaffolding",
                "implemented": false,
                "note": "Python 版移植尚未开始",
            })),
        ),
        Command::Translate { .. } => ("translate", Err(CliError::not_implemented("translate"))),
        Command::Split { .. } => ("split", Err(CliError::not_implemented("split"))),
        Command::Opcodes { .. } => ("opcodes", Err(CliError::not_implemented("opcodes"))),
    };

    cli::finish(command_name, tool, result, args.pretty).into()
}
