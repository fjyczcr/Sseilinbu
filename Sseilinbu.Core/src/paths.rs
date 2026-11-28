use std::path::{Path, PathBuf};

/// 产物目录（相对工作区根目录）。
pub const DUMP_DIR: &str = "dump";
pub const RUNTIME_DIR: &str = "runtime";
pub const PROTO_RAW_DIR: &str = "proto/raw";
pub const PROTO_PATCHED_DIR: &str = "proto/patched";
pub const DEOBF_DIR: &str = "deobf";
pub const PROTO_FINAL_DIR: &str = "proto_final";
pub const JAVA_DIR: &str = "java";
pub const LOGS_DIR: &str = "logs";
pub const TMP_DIR: &str = "tmp";

const STANDARD_DIRS: [&str; 9] = [
    DUMP_DIR,
    RUNTIME_DIR,
    PROTO_RAW_DIR,
    PROTO_PATCHED_DIR,
    DEOBF_DIR,
    PROTO_FINAL_DIR,
    JAVA_DIR,
    LOGS_DIR,
    TMP_DIR,
];

/// 工作区布局。
///
/// 工作区由用户指定，所有模块必须把产物写到同一布局，便于 GUI 展示与后续模块接力。
#[derive(Debug, Clone)]
pub struct WorkspaceLayout {
    root: PathBuf,
}

impl WorkspaceLayout {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        self.root.as_path()
    }

    pub fn manifest_path(&self) -> PathBuf {
        self.root.join("manifest.json")
    }

    pub fn dump_dir(&self) -> PathBuf {
        self.root.join(DUMP_DIR)
    }

    pub fn runtime_dir(&self) -> PathBuf {
        self.root.join(RUNTIME_DIR)
    }

    pub fn proto_raw_dir(&self) -> PathBuf {
        self.root.join(PROTO_RAW_DIR)
    }

    pub fn proto_patched_dir(&self) -> PathBuf {
        self.root.join(PROTO_PATCHED_DIR)
    }

    pub fn deobf_dir(&self) -> PathBuf {
        self.root.join(DEOBF_DIR)
    }

    pub fn proto_final_dir(&self) -> PathBuf {
        self.root.join(PROTO_FINAL_DIR)
    }

    pub fn java_dir(&self) -> PathBuf {
        self.root.join(JAVA_DIR)
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.root.join(LOGS_DIR)
    }

    pub fn tmp_dir(&self) -> PathBuf {
        self.root.join(TMP_DIR)
    }

    /// 创建全部标准目录；已存在时视为成功。
    pub fn ensure(&self) -> std::io::Result<()> {
        for relative in STANDARD_DIRS {
            std::fs::create_dir_all(self.root.join(relative))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_exposes_contract_paths() {
        let layout = WorkspaceLayout::new(r"G:\workspace");

        assert_eq!(layout.root(), Path::new(r"G:\workspace"));
        assert_eq!(layout.manifest_path(), PathBuf::from(r"G:\workspace\manifest.json"));
        assert_eq!(layout.dump_dir(), PathBuf::from(r"G:\workspace\dump"));
        assert_eq!(layout.proto_raw_dir(), PathBuf::from(r"G:\workspace\proto\raw"));
        assert_eq!(layout.proto_final_dir(), PathBuf::from(r"G:\workspace\proto_final"));
    }
}
