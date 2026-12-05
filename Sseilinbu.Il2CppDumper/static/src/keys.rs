//! keys 文件的点路径访问（`tables.types.columns.name.steps`）。

use crate::chain;
use crate::json::{self, Json};
use std::path::Path;

pub struct Keys {
    pub data: Json,
    pub path: Option<String>,
}

impl Keys {
    pub fn load(path: &Path) -> Result<Keys, String> {
        Ok(Keys {
            data: json::parse_file(path)?,
            path: Some(path.display().to_string()),
        })
    }

    pub fn from_data(data: Json, path: Option<String>) -> Keys {
        Keys { data, path }
    }

    pub fn build(&self) -> &str {
        self.get("build").ok().and_then(|v| v.as_str()).unwrap_or("unknown")
    }

    pub fn get(&self, dotted: &str) -> Result<&Json, String> {
        let mut node = &self.data;
        for part in dotted.split('.') {
            node = node.get(part).ok_or_else(|| {
                format!(
                    "keys 文件{} 缺少 '{dotted}'",
                    self.path.as_deref().map(|p| format!(" {p}")).unwrap_or_default()
                )
            })?;
        }
        Ok(node)
    }

    pub fn int(&self, dotted: &str) -> Result<u64, String> {
        chain::parse_int(self.get(dotted)?)
    }

    pub fn opt(&self, dotted: &str) -> Option<&Json> {
        self.get(dotted).ok()
    }
}
