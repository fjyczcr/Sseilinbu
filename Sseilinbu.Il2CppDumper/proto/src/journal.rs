//! 探针进度日志（断点续跑）。
//!
//! 行格式（纯文本，逐行 append + flush）：
//!   `# Sseilinbu proto tag journal`      文件头
//!   `> MESSAGE`                               开始处理某条消息（先写）
//!   `= MESSAGE<TAB>F1=3,F2=8<TAB>ONEOFS`      处理完 + 已拿到的 tag + oneof 快照（后写）
//!
//! `ONEOFS` 为空可省略（旧格式两列仍可读）；非空时每条 oneof 用 `;` 分隔：
//!   `name|discriminator|caseEnum|tag:case:type,tag:case:type`
//! 保留 oneof 是为了 `--proto-only`：被跳过的消息本轮拿不到 case_enum（进程内类指针），
//! 只能靠快照渲染，否则整块会退化成 `// !! no tag`。
//!
//! 崩溃恢复：读到文件尾若最后一条是 `>` 而没有配对的 `=`，说明**上次就是崩在这条消息**，
//! 本次自动跳过它（并打日志），于是每轮都必然向前推进。

use crate::model::{OneofInfo, OneofSnapshot, ProtoMessage};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::PathBuf;

/// 启动器把 journal 指向工作区；未设置时只写系统临时目录，不落游戏目录。
const PATH_ENV: &str = "SSEILINBU_JOURNAL";
const HEADER: &str = "# Sseilinbu proto tag journal";

fn default_path() -> PathBuf {
    std::env::temp_dir().join("sseilinbu-dump.tags")
}

fn candidates_for(explicit: Option<PathBuf>) -> Vec<PathBuf> {
    match explicit {
        Some(path) if !path.as_os_str().is_empty() => vec![path],
        _ => vec![default_path()],
    }
}

fn candidates() -> Vec<PathBuf> {
    // 显式指定了 journal 路径就只认它：加载时若文件不存在按冷启动处理，不能回退到
    // 上一次运行留下的临时文件，否则会出现"读旧日志、写新文件"的假热启动。
    candidates_for(std::env::var_os(PATH_ENV).map(PathBuf::from))
}

pub struct State {
    pub tags: HashMap<String, Vec<(String, u32)>>,
    /// 持久化的 oneof 快照（消息名 → oneof 列表）。
    pub oneofs: HashMap<String, Vec<OneofSnapshot>>,
    /// 序列化探针已经试过的消息（无论拿到多少 tag）：再跑一轮不必重试，省时间也少一次踩雷机会。
    pub attempted: std::collections::HashSet<String>,
    pub crashed: Option<String>,
    pub path: Option<PathBuf>,
}

pub fn load() -> State {
    let mut state = State {
        tags: HashMap::new(),
        oneofs: HashMap::new(),
        attempted: std::collections::HashSet::new(),
        crashed: None,
        path: None,
    };

    let Some(path) = existing_path() else {
        return state;
    };
    let Ok(file) = File::open(&path) else {
        return state;
    };

    let mut pending: Option<String> = None;
    for line in BufReader::new(file).lines().map_while(Result::ok) {
        if let Some(name) = line.strip_prefix("> ") {
            pending = Some(name.trim().to_string());
            continue;
        }
        let Some(rest) = line.strip_prefix("= ") else {
            continue;
        };
        pending = None;
        let mut columns = rest.split('\t');
        let name = columns.next().unwrap_or(rest).trim().to_string();
        let fields = columns.next().unwrap_or("");
        let oneofs = columns.next().unwrap_or("");
        state.attempted.insert(name.clone());
        let entries = fields
            .split(',')
            .filter_map(|pair| pair.split_once('='))
            .filter_map(|(field, tag)| {
                tag.trim()
                    .parse::<u32>()
                    .ok()
                    .map(|tag| (field.trim().to_string(), tag))
            })
            .collect::<Vec<_>>();
        state.tags.insert(name.clone(), entries);
        let restored = parse_oneofs(oneofs);
        if !restored.is_empty() {
            state.oneofs.insert(name, restored);
        }
    }

    state.crashed = pending;
    state.path = Some(path);
    state
}

fn parse_oneofs(text: &str) -> Vec<OneofSnapshot> {
    text.split(';')
        .filter(|entry| !entry.trim().is_empty())
        .filter_map(|entry| {
            let mut parts = entry.split('|');
            let name = parts.next()?.to_string();
            let discriminator = parts.next().unwrap_or("").to_string();
            let case_enum_name = parts.next().unwrap_or("").to_string();
            let cases = parts
                .next()
                .unwrap_or("")
                .split(',')
                .filter(|case| !case.trim().is_empty())
                .filter_map(|case| {
                    let mut parts = case.split(':');
                    let tag = parts.next()?.trim().parse::<u32>().ok()?;
                    let name = parts.next().unwrap_or("").to_string();
                    let ty = parts.next().unwrap_or("bytes").to_string();
                    Some((tag, name, ty))
                })
                .collect();
            Some(OneofSnapshot {
                name,
                discriminator,
                case_enum_name,
                cases,
            })
        })
        .collect()
}

fn clean(text: &str) -> String {
    text.replace([';', '|', ',', ':', '\t', '\n'], "_")
}

fn snapshot(oneof: &OneofInfo) -> OneofSnapshot {
    let cases = crate::probe::enum_variants(&oneof.case_enum)
        .into_iter()
        .filter(|(_, value)| *value != 0)
        .map(|(variant, value)| {
            let tag = value as u32;
            let ty = oneof.variants.get(&tag).cloned().unwrap_or_else(|| "bytes".to_string());
            (tag, crate::emit::case_name(&variant, &oneof.case_enum), ty)
        })
        .collect();
    OneofSnapshot {
        name: oneof.name.clone(),
        discriminator: oneof.discriminator.clone(),
        case_enum_name: oneof.case_enum.name().into_owned(),
        cases,
    }
}

fn encode_oneofs(snapshots: &[OneofSnapshot]) -> String {
    snapshots
        .iter()
        .map(|oneof| {
            let cases = oneof
                .cases
                .iter()
                .map(|(tag, name, ty)| format!("{tag}:{}:{}", clean(name), clean(ty)))
                .collect::<Vec<_>>()
                .join(",");
            format!(
                "{}|{}|{}|{cases}",
                clean(&oneof.name),
                clean(&oneof.discriminator),
                clean(&oneof.case_enum_name)
            )
        })
        .collect::<Vec<_>>()
        .join(";")
}

fn existing_path() -> Option<PathBuf> {
    candidates().into_iter().find(|path| path.is_file())
}

/// 打开日志用于追加；truncate=true 时清空重来。
pub fn open(truncate: bool) -> Option<Journal> {
    for path in candidates() {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let opened = if truncate {
            File::create(&path)
        } else {
            OpenOptions::new().create(true).append(true).open(&path)
        };
        if let Ok(file) = opened {
            return Some(Journal {
                writer: BufWriter::new(file),
                path,
                header_written: !truncate,
            });
        }
    }
    None
}

pub struct Journal {
    writer: BufWriter<File>,
    path: PathBuf,
    header_written: bool,
}

impl Journal {
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    pub fn started(&mut self, message: &str) {
        if !self.header_written {
            let _ = writeln!(self.writer, "{HEADER}");
            self.header_written = true;
        }
        let _ = writeln!(self.writer, "> {message}");
        let _ = self.writer.flush();
    }

    pub fn finished(&mut self, message: &ProtoMessage) {
        let tags = message
            .fields
            .iter()
            .filter(|field| field.tag != 0)
            .map(|field| format!("{}={}", field.name, field.tag))
            .collect::<Vec<_>>()
            .join(",");
        // 本轮跑过 merge 探针 → oneofs 是活的；被跳过 → 只有 apply() 恢复出来的快照。
        let snapshots = if message.oneofs.is_empty() {
            message.oneofs_restored.clone()
        } else {
            message.oneofs.iter().map(snapshot).collect()
        };
        let oneofs = encode_oneofs(&snapshots);
        if oneofs.is_empty() {
            let _ = writeln!(self.writer, "= {}\t{tags}", message.name);
        } else {
            let _ = writeln!(self.writer, "= {}\t{tags}\t{oneofs}", message.name);
        }
        let _ = self.writer.flush();
    }
}

/// 把日志里已有的 tag（以及 oneof 快照）灌回消息模型，返回 (恢复的消息数, 恢复的字段数)。
pub fn apply(state: &State, messages: &mut [ProtoMessage]) -> (usize, usize) {
    let mut fields = 0usize;
    let mut restored = 0usize;

    for message in messages.iter_mut() {
        if let Some(oneofs) = state.oneofs.get(&message.name) {
            message.oneofs_restored = oneofs.clone();
            // 被跳过的消息没有跑 classify_oneof，storage/discriminator 标记也得一起补回来，
            // 否则这两个字段会被当成普通字段渲染成 `// !! no tag`。
            for oneof in oneofs {
                for field in message.fields.iter_mut() {
                    if field.name == oneof.name {
                        field.is_oneof_storage = true;
                    }
                    if !oneof.discriminator.is_empty() && field.name == oneof.discriminator {
                        field.is_discriminator = true;
                    }
                }
            }
        }
        let Some(entries) = state.tags.get(&message.name) else {
            continue;
        };
        let mut applied = 0usize;
        for (name, tag) in entries {
            if let Some(field) = message.fields.iter_mut().find(|field| &field.name == name) {
                if field.tag == 0 {
                    field.tag = *tag;
                    field.traced = true;
                    applied += 1;
                }
            }
        }
        if applied != 0 {
            fields += applied;
            restored += 1;
        }
    }

    (restored, fields)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oneof_snapshot_round_trips() {
        let text = "FLPGMLOFAKP|MGMEHNAEICF|MODKIKMAIBF|11:PersistComp:NNOOJJOKKNO,12:SyncTopoComp:BFFHPELOCCL";
        let parsed = parse_oneofs(text);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, "FLPGMLOFAKP");
        assert_eq!(parsed[0].discriminator, "MGMEHNAEICF");
        assert_eq!(parsed[0].case_enum_name, "MODKIKMAIBF");
        assert_eq!(
            parsed[0].cases,
            vec![
                (11, "PersistComp".to_string(), "NNOOJJOKKNO".to_string()),
                (12, "SyncTopoComp".to_string(), "BFFHPELOCCL".to_string()),
            ]
        );
        assert_eq!(encode_oneofs(&parsed), text);
    }

    #[test]
    fn empty_third_column_means_no_oneofs() {
        assert!(parse_oneofs("").is_empty());
    }

    #[test]
    fn explicit_journal_path_does_not_fall_back() {
        let explicit = candidates_for(Some(PathBuf::from("Q:\\out\\dump.tags")));
        assert_eq!(explicit, vec![PathBuf::from("Q:\\out\\dump.tags")]);

        // 未设置时只有系统临时目录一个候选，不写游戏目录。
        let default = candidates_for(None);
        assert_eq!(default.len(), 1);
        assert_eq!(default[0], default_path());

        // 空字符串视同未设置，避免把工作目录当成 journal 路径。
        let empty = candidates_for(Some(PathBuf::new()));
        assert_eq!(empty, vec![default_path()]);
    }
}
