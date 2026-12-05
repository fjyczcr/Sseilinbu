//! exe 的读层：RVA 读、指针解引用（指针存的是绝对 VA）、函数边界。

use crate::pe::{FuncMap, Pe};
use std::path::Path;
use std::sync::OnceLock;

pub struct Binary {
    pub pe: Pe,
    pub base: u64,
    funcs: OnceLock<Result<FuncMap, String>>,
}

impl Binary {
    pub fn load(path: &Path) -> Result<Binary, String> {
        let pe = Pe::load(path)?;
        let base = pe.imagebase;
        Ok(Binary {
            pe,
            base,
            funcs: OnceLock::new(),
        })
    }

    pub fn u32(&self, rva: u32) -> Result<u32, String> {
        self.pe.u32(rva)
    }

    pub fn u64(&self, rva: u32) -> Result<u64, String> {
        self.pe.u64(rva)
    }

    /// 读一个「绝对 VA」指针，返回 RVA（0 保持 0）。
    pub fn ptr(&self, rva: u32) -> Result<u32, String> {
        let v = self.u64(rva)?;
        if v == 0 {
            return Ok(0);
        }
        let rva = v
            .checked_sub(self.base)
            .ok_or_else(|| format!("指针 {v:#x} 小于 image base {:#x}", self.base))?;
        u32::try_from(rva).map_err(|_| format!("指针 {v:#x} 超出 32 位 RVA"))
    }

    pub fn read(&self, rva: u32, n: usize) -> Result<&[u8], String> {
        self.pe.read(rva, n)
    }

    pub fn funcs(&self) -> Result<&FuncMap, String> {
        self.funcs
            .get_or_init(|| {
                let (b, e) = self.pe.functions()?;
                Ok(FuncMap::new(b, e))
            })
            .as_ref()
            .map_err(|e| e.clone())
    }

    pub fn version(&self) -> String {
        self.pe.version()
    }
}
