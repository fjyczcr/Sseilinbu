//! 游戏目录布局识别。
//!
//! 静态分析只需要三样东西：exe、global-metadata.dat、startup-metadata.dat。
//! 这里不绑定任何具体游戏名：在目录下寻找 `*_Data/Managed/Metadata/global-metadata.dat`，
//! 再由 `*_Data` 推导同名的 exe。

use std::path::{Path, PathBuf};

fn metadata_dirs(dir: &Path) -> Vec<(PathBuf, PathBuf)> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let data_dir = entry.path();
        if !data_dir.is_dir() {
            continue;
        }
        let meta = data_dir.join("Managed").join("Metadata");
        if meta.join("global-metadata.dat").is_file() {
            found.push((data_dir, meta));
        }
    }
    found.sort();
    found
}

fn exe_for_data(dir: &Path, data_dir: &Path) -> Option<PathBuf> {
    let stem = data_dir.file_name()?.to_str()?.strip_suffix("_Data")?;
    let exe = dir.join(format!("{stem}.exe"));
    exe.is_file().then_some(exe)
}

/// 只定位可执行文件，不要求 Metadata 存在；用于运行时注入。
pub fn executable(dir: &Path) -> Result<PathBuf, String> {
    for (data_dir, _) in metadata_dirs(dir) {
        if let Some(exe) = exe_for_data(dir, &data_dir) {
            return Ok(exe);
        }
    }

    let mut candidates: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|error| format!("读取 {} 失败: {error}", dir.display()))?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && path
                    .extension()
                    .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"))
        })
        .collect();
    candidates.sort();
    candidates
        .into_iter()
        .next()
        .ok_or_else(|| format!("{} 下没有可执行文件", dir.display()))
}

pub fn layout(dir: &Path) -> Result<(PathBuf, PathBuf, PathBuf), String> {
    let candidates = metadata_dirs(dir);
    if candidates.is_empty() {
        return Err(format!(
            "{} 下没有找到 */Managed/Metadata/global-metadata.dat",
            dir.display()
        ));
    }

    for (data_dir, meta) in &candidates {
        if let Some(exe) = exe_for_data(dir, data_dir) {
            return Ok((exe, meta.join("global-metadata.dat"), meta.join("startup-metadata.dat")));
        }
    }

    let (_, meta) = &candidates[0];
    let exe = executable(dir)?;
    Ok((exe, meta.join("global-metadata.dat"), meta.join("startup-metadata.dat")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target/test-tmp")
            .join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        root
    }

    #[test]
    fn discovers_generic_unity_layout() {
        let root = scratch("game");
        let meta = root.join("Sample_Data/Managed/Metadata");
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::write(meta.join("global-metadata.dat"), b"meta").unwrap();
        std::fs::write(root.join("Sample.exe"), b"exe").unwrap();

        let (exe, global, startup) = layout(&root).unwrap();
        assert_eq!(exe, root.join("Sample.exe"));
        assert_eq!(global, meta.join("global-metadata.dat"));
        assert_eq!(startup, meta.join("startup-metadata.dat"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_metadata_is_reported() {
        let root = scratch("game-empty");
        std::fs::create_dir_all(&root).unwrap();
        assert!(layout(&root).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }
}
