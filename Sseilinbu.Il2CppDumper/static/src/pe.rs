//! PE32+（x86-64）只读解析：节表、数据目录、异常目录函数表、build 串。
//!
//! 与工具的 Python 原型保持同样的语义：RVA -> 文件偏移查节，读不到就报错而不是静默返回空。

use std::path::Path;

pub const DIR_EXCEPTION: usize = 3;
const RUNTIME_FUNCTION_SIZE: usize = 12;

#[derive(Debug, Clone)]
pub struct Section {
    pub name: String,
    pub vaddr: u32,
    pub vsize: u32,
    pub rptr: u32,
    pub rsize: u32,
    pub executable: bool,
}

#[derive(Debug)]
pub struct Pe {
    pub buf: Vec<u8>,
    pub imagebase: u64,
    pub sections: Vec<Section>,
    pub datadirs: Vec<(u32, u32)>,
}

impl Pe {
    pub fn load(path: &Path) -> Result<Pe, String> {
        let buf = std::fs::read(path).map_err(|e| format!("读取 {} 失败: {e}", path.display()))?;
        Pe::parse(buf, &path.display().to_string())
    }

    pub fn parse(buf: Vec<u8>, what: &str) -> Result<Pe, String> {
        if buf.len() < 0x40 || &buf[0..2] != b"MZ" {
            return Err(format!("{what}: 不是 PE 文件"));
        }
        let pe = u32::from_le_bytes(buf[0x3C..0x40].try_into().unwrap()) as usize;
        if pe + 24 > buf.len() || &buf[pe..pe + 4] != b"PE\0\0" {
            return Err(format!("{what}: 没有 PE 头"));
        }
        let coff = pe + 4;
        let nsec = u16::from_le_bytes(buf[coff + 2..coff + 4].try_into().unwrap()) as usize;
        let optsz = u16::from_le_bytes(buf[coff + 16..coff + 18].try_into().unwrap()) as usize;
        let opt = coff + 20;
        let magic = u16::from_le_bytes(buf[opt..opt + 2].try_into().unwrap());
        if magic != 0x20B {
            return Err(format!("{what}: 不是 PE32+（x64）"));
        }
        let imagebase = u64::from_le_bytes(buf[opt + 24..opt + 32].try_into().unwrap());
        let ndd = u32::from_le_bytes(buf[opt + 108..opt + 112].try_into().unwrap()) as usize;
        let ddoff = opt + 112;
        let mut datadirs = Vec::with_capacity(ndd);
        for i in 0..ndd {
            let o = ddoff + i * 8;
            let rva = u32::from_le_bytes(buf[o..o + 4].try_into().unwrap());
            let size = u32::from_le_bytes(buf[o + 4..o + 8].try_into().unwrap());
            datadirs.push((rva, size));
        }
        let mut sections = Vec::with_capacity(nsec);
        let sec = opt + optsz;
        for i in 0..nsec {
            let o = sec + i * 40;
            if o + 40 > buf.len() {
                return Err(format!("{what}: 节表截断"));
            }
            let name = String::from_utf8_lossy(&buf[o..o + 8])
                .trim_end_matches('\0')
                .to_string();
            let vsize = u32::from_le_bytes(buf[o + 8..o + 12].try_into().unwrap());
            let vaddr = u32::from_le_bytes(buf[o + 12..o + 16].try_into().unwrap());
            let rsize = u32::from_le_bytes(buf[o + 16..o + 20].try_into().unwrap());
            let rptr = u32::from_le_bytes(buf[o + 20..o + 24].try_into().unwrap());
            let flags = u32::from_le_bytes(buf[o + 36..o + 40].try_into().unwrap());
            sections.push(Section {
                name,
                vaddr,
                vsize,
                rptr,
                rsize,
                executable: flags & 0x2000_0000 != 0,
            });
        }
        Ok(Pe {
            buf,
            imagebase,
            sections,
            datadirs,
        })
    }

    pub fn section_of(&self, rva: u32) -> Option<&Section> {
        self.sections
            .iter()
            .find(|s| s.vaddr <= rva && rva < s.vaddr.saturating_add(s.vsize.max(s.rsize)))
    }

    pub fn off(&self, rva: u32) -> Option<usize> {
        let s = self.section_of(rva)?;
        let o = (rva - s.vaddr) as usize + s.rptr as usize;
        if o < self.buf.len() {
            Some(o)
        } else {
            None
        }
    }

    /// 读取 RVA 处 n 字节；越界报错（原型里会静默变短，容易掩盖布局错误）。
    pub fn read(&self, rva: u32, n: usize) -> Result<&[u8], String> {
        let o = self.off(rva).ok_or_else(|| format!("RVA {rva:#x} 不在任何节内"))?;
        let end = o.checked_add(n).ok_or_else(|| format!("RVA {rva:#x} 长度溢出"))?;
        if end > self.buf.len() {
            return Err(format!("RVA {rva:#x} 读 {n} 字节越界（文件 {} 字节）", self.buf.len()));
        }
        Ok(&self.buf[o..end])
    }

    pub fn u32(&self, rva: u32) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.read(rva, 4)?.try_into().unwrap()))
    }

    pub fn u64(&self, rva: u32) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.read(rva, 8)?.try_into().unwrap()))
    }

    /// 异常目录（x64 unwind）里的函数边界；返回按起点排序的 (begin, end) RVA。
    pub fn functions(&self) -> Result<(Vec<u32>, Vec<u32>), String> {
        let (rva, size) = *self.datadirs.get(DIR_EXCEPTION).ok_or("没有异常目录")?;
        if rva == 0 || size == 0 {
            return Err("异常目录为空，无法获取函数边界".into());
        }
        let data = self.read(rva, size as usize)?;
        let mut pairs = Vec::with_capacity(data.len() / RUNTIME_FUNCTION_SIZE);
        for chunk in data.as_chunks::<RUNTIME_FUNCTION_SIZE>().0 {
            let begin = u32::from_le_bytes(chunk[0..4].try_into().unwrap());
            let end = u32::from_le_bytes(chunk[4..8].try_into().unwrap());
            if end > begin {
                pairs.push((begin, end));
            }
        }
        pairs.sort_unstable_by_key(|p| p.0);
        pairs.dedup_by_key(|p| p.0);
        Ok((pairs.iter().map(|p| p.0).collect(), pairs.iter().map(|p| p.1).collect()))
    }

    /// 在文件里找 `(OS|CN)(REL|CB|PROD|BETA)Win<digits.>` 形式的 build 串。
    pub fn version(&self) -> String {
        const CHANNELS: [&[u8]; 4] = [b"REL", b"CB", b"PROD", b"BETA"];
        const REGIONS: [&[u8]; 2] = [b"OS", b"CN"];
        let buf = &self.buf;
        let mut i = 0usize;
        while i + 8 < buf.len() {
            let region = REGIONS.iter().find(|r| buf[i..].starts_with(r));
            if let Some(region) = region {
                let after_region = i + region.len();
                if let Some(channel) = CHANNELS.iter().find(|c| buf[after_region..].starts_with(c)) {
                    let mut p = after_region + channel.len();
                    if buf[p..].starts_with(b"Win") {
                        p += 3;
                        let start_digits = p;
                        while p < buf.len() && (buf[p].is_ascii_digit() || buf[p] == b'.') {
                            p += 1;
                        }
                        if p > start_digits {
                            return String::from_utf8_lossy(&buf[i..p]).to_string();
                        }
                    }
                }
            }
            i += 1;
        }
        "unknown".into()
    }
}

/// 函数起点查询表。
#[derive(Debug, Default, Clone)]
pub struct FuncMap {
    begins: Vec<u32>,
    ends: Vec<u32>,
}

impl FuncMap {
    pub fn new(begins: Vec<u32>, ends: Vec<u32>) -> FuncMap {
        FuncMap { begins, ends }
    }

    pub fn of(&self, rva: u32) -> Option<u32> {
        let i = self.begins.partition_point(|&b| b <= rva);
        if i == 0 {
            return None;
        }
        let i = i - 1;
        (rva < self.ends[i]).then_some(self.begins[i])
    }

    pub fn end(&self, begin: u32) -> u32 {
        match self.begins.binary_search(&begin) {
            Ok(i) => self.ends[i],
            Err(_) => begin,
        }
    }

    pub fn len(&self) -> usize {
        self.begins.len()
    }

    pub fn is_empty(&self) -> bool {
        self.begins.is_empty()
    }
}
