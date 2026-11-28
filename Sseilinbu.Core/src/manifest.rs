use serde::{Deserialize, Serialize};

/// 产物清单的 schema 版本；破坏性变更时递增。
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

/// 一次 dump / 转换运行的产物清单，写入 `<workspace>/manifest.json`。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactManifest {
    pub schema_version: u32,
    pub run_id: String,
    /// RFC 3339 UTC 时间。由调用方生成，Core 不引入时间库。
    pub created_at: String,
    pub game: GameIdentity,
    pub tools: Vec<ToolRecord>,
    pub artifacts: Vec<Artifact>,
    pub status: RunStatus,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GameIdentity {
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolRecord {
    pub name: String,
    pub version: String,
}

/// 单个产物条目。`path` 始终是相对工作区根目录的 POSIX 风格路径。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Artifact {
    pub kind: ArtifactKind,
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    DumpCs,
    ProtoRaw,
    ProtoPatched,
    NameTranslation,
    ProtoSplit,
    PacketOpcodes,
    Log,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Success,
    Partial,
    Failed,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn artifact_kind_uses_snake_case() {
        let value = serde_json::to_value(ArtifactKind::PacketOpcodes).expect("serialize kind");
        assert_eq!(value, serde_json::json!("packet_opcodes"));
    }

    #[test]
    fn manifest_round_trips() {
        let manifest = ArtifactManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            run_id: "run-0001".to_owned(),
            created_at: "2026-01-01T00:00:00Z".to_owned(),
            game: GameIdentity {
                version: "CNRELWin0.0.0".to_owned(),
                region: Some("CN".to_owned()),
                platform: Some("Windows".to_owned()),
            },
            tools: vec![ToolRecord {
                name: "sseilinbu-il2cpp".to_owned(),
                version: "0.1.0".to_owned(),
            }],
            artifacts: vec![Artifact {
                kind: ArtifactKind::DumpCs,
                path: "dump/dump.cs".to_owned(),
                bytes: 42,
                sha256: "0".repeat(64),
            }],
            status: RunStatus::Success,
            warnings: Vec::new(),
        };

        let encoded = serde_json::to_string(&manifest).expect("serialize manifest");
        let decoded: ArtifactManifest = serde_json::from_str(&encoded).expect("deserialize manifest");
        assert_eq!(decoded.schema_version, MANIFEST_SCHEMA_VERSION);
        assert_eq!(decoded.artifacts.len(), 1);
        assert_eq!(decoded.status, RunStatus::Success);
    }
}
