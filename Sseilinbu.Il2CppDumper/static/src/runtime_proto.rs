//! 解析运行时 dump 出的 proto 文本，只取「消息 → 字段（名字/号/类型/oneof）」，
//! 以及每个 oneof 的 case 列表（名字/类型/号）与 case enum 注释，用于静态+动态合并。

use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct RtField {
    pub name: String,
    pub number: u32,
    pub ty: String,
    pub oneof: Option<String>,
}

#[derive(Debug, Default, Clone)]
pub struct RtOneof {
    pub name: String,
    pub case_enum: Option<String>,
    pub discriminator: Option<String>,
    pub cases: Vec<RtField>,
}

#[derive(Debug, Default, Clone)]
pub struct RtMsg {
    pub fields: Vec<RtField>,
    pub oneofs: Vec<RtOneof>,
}

#[derive(Debug, Default)]
pub struct RuntimeProto {
    pub msgs: HashMap<String, RtMsg>,
}

fn strip_label(s: &str) -> &str {
    let s = s.trim();
    for p in ["repeated ", "optional "] {
        if let Some(rest) = s.strip_prefix(p) {
            return rest.trim();
        }
    }
    s
}

/// `// case enum: HOHNCPMLJLF (discriminator: ABFJPOEMJNA)`
fn parse_case_enum(line: &str) -> Option<(String, Option<String>)> {
    let rest = line.strip_prefix("// case enum:")?.trim();
    let mut parts = rest.splitn(2, " (discriminator:");
    let name = parts.next()?.trim().to_string();
    let discriminator = parts
        .next()
        .map(|d| d.trim().trim_end_matches(')').trim().to_string())
        .filter(|d| !d.is_empty());
    Some((name, discriminator))
}

impl RuntimeProto {
    pub fn parse(text: &str) -> Self {
        let mut out = RuntimeProto::default();
        let mut cur: Option<String> = None;
        let mut oneof: Option<usize> = None;
        // `// case enum:` 注释写在 oneof 块之后，这里记住刚关闭的块。
        let mut last_oneof: Option<usize> = None;
        let mut enum_depth = 0usize;
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with("enum ") {
                enum_depth += 1;
                continue;
            }
            if enum_depth > 0 {
                if line == "}" {
                    enum_depth -= 1;
                } else if line.ends_with('{') {
                    enum_depth += 1;
                }
                continue;
            }
            if let Some(rest) = line.strip_prefix("message ") {
                if let Some(name) = rest.split_whitespace().next() {
                    let name = name.trim_end_matches('{');
                    out.msgs.entry(name.to_string()).or_default();
                    cur = Some(name.to_string());
                }
                continue;
            }
            if let Some(rest) = line.strip_prefix("oneof ") {
                if let Some(msg) = cur.as_ref() {
                    let entry = out.msgs.entry(msg.clone()).or_default();
                    entry.oneofs.push(RtOneof {
                        name: rest.trim_end_matches('{').trim().to_string(),
                        ..RtOneof::default()
                    });
                    oneof = Some(entry.oneofs.len() - 1);
                }
                continue;
            }
            if line == "}" {
                if let Some(idx) = oneof.take() {
                    // 结束 oneof 块；后面的 `// case enum:` 注释属于它。
                    last_oneof = Some(idx);
                } else {
                    cur = None;
                    last_oneof = None;
                }
                continue;
            }
            if line.starts_with("//") {
                if let (Some(msg), Some((case_enum, discriminator))) = (cur.as_ref(), parse_case_enum(line)) {
                    let idx = oneof.or(last_oneof);
                    if let Some(idx) = idx {
                        if let Some(entry) = out.msgs.get_mut(msg) {
                            if let Some(ro) = entry.oneofs.get_mut(idx) {
                                ro.case_enum = Some(case_enum);
                                ro.discriminator = discriminator;
                            }
                        }
                    }
                }
                continue;
            }
            let Some(msg) = cur.as_ref() else { continue };
            // <type> <name> = <number>;
            let Some(eq) = line.find('=') else { continue };
            let Some(semi) = line[eq..].find(';') else { continue };
            let num_part = line[eq + 1..eq + semi].trim();
            let Ok(number) = num_part.parse::<u32>() else { continue };
            let left = line[..eq].trim();
            let mut it = left.rsplitn(2, char::is_whitespace);
            let Some(name) = it.next() else { continue };
            let Some(ty) = it.next() else { continue };
            let field = RtField {
                name: name.trim().to_string(),
                number,
                ty: strip_label(ty).to_string(),
                oneof: oneof.map(|_| {
                    out.msgs
                        .get(msg)
                        .and_then(|m| m.oneofs.get(oneof.unwrap_or(0)))
                        .map(|o| o.name.clone())
                        .unwrap_or_default()
                }),
            };
            if let Some(entry) = out.msgs.get_mut(msg) {
                if let Some(idx) = oneof {
                    if let Some(ro) = entry.oneofs.get_mut(idx) {
                        ro.cases.push(field.clone());
                    }
                }
                entry.fields.push(field);
            }
        }
        out
    }

    pub fn field_by_name(&self, msg: &str, name: &str) -> Option<&RtField> {
        self.msgs.get(msg)?.fields.iter().find(|f| f.name == name)
    }

    pub fn field_by_number(&self, msg: &str, number: u32) -> Option<&RtField> {
        self.msgs.get(msg)?.fields.iter().find(|f| f.number == number)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_oneof_block_and_case_enum() {
        let text = r#"
message Msg {
    // Fields
    uint64 A = 8;
    oneof Payload {
        Foo MusicRecord = 1;
        Bar Other = 2;
    }
    // case enum: CaseEnum (discriminator: Disc)
}
"#;
        let rt = RuntimeProto::parse(text);
        let m = rt.msgs.get("Msg").expect("message parsed");
        assert_eq!(m.oneofs.len(), 1);
        let oneof = &m.oneofs[0];
        assert_eq!(oneof.name, "Payload");
        assert_eq!(oneof.case_enum.as_deref(), Some("CaseEnum"));
        assert_eq!(oneof.discriminator.as_deref(), Some("Disc"));
        assert_eq!(oneof.cases.len(), 2);
        assert_eq!(oneof.cases[0].name, "MusicRecord");
        assert_eq!(oneof.cases[0].ty, "Foo");
        assert_eq!(oneof.cases[0].number, 1);
        assert_eq!(m.fields[0].name, "A");
        assert!(m.fields[0].oneof.is_none());
        assert_eq!(m.fields[1].oneof.as_deref(), Some("Payload"));
    }
}
