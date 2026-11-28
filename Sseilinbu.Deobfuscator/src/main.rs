use clap::error::ErrorKind;
use clap::{Parser, Subcommand};
use serde_json::json;
use sseilinbu_core::cli;
use sseilinbu_core::error::{CliError, ErrorCode};
use sseilinbu_core::version::ToolInfo;
use std::path::PathBuf;

const TOOL_NAME: &str = "sseilinbu-deobf";

#[derive(Debug, Parser)]
#[command(
    name = TOOL_NAME,
    version,
    about = "proto 反混淆工具（研究中）",
    long_about = "根据 dump 结果推断混淆名到真实名的映射，生成 nameTranslation.txt。"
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
    /// 生成名称映射（尚未实现）
    Map {
        /// 工作区目录
        #[arg(long, value_name = "PATH")]
        workspace: PathBuf,
        /// 额外参照的旧版本工作区
        #[arg(long, value_name = "DIR")]
        reference: Option<PathBuf>,
        /// 输出文件，默认 <workspace>/deobf/nameTranslation.txt
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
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
                "module": "Deobfuscator",
                "phase": "research",
                "implemented": false,
                "note": "反混淆算法尚未确定，当前仅登记模块边界",
            })),
        ),
        Command::Map { .. } => ("map", Err(CliError::not_implemented("map"))),
    };

    cli::finish(command_name, tool, result, args.pretty).into()
}
